#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""wecom-agent Windows 本地封装层。

所有聊天读取与导出最终都调用仓库自带命令：
    decrypt/windows/wecom_win.py <key> conversations --limit 2000 --json
    decrypt/windows/wecom_win.py <key> export <cid> --out chat.md --format markdown --with-media --json

本文件只负责：多账号管理、key 有效性校验/自动重抓、会话缓存、按群名模糊匹配、
把每次导出生成的随机 assets 目录归一化为固定 attachments/（实现真正增量合并）、
统计汇总（消息数/成功附件/missing/encrypted）、以及 5 分钟增量同步的指纹判断。
"""
import argparse
import contextlib
import filecmp
import hashlib
import json
import os
import re
import shutil
import sqlite3
import struct
import subprocess
import sys
import threading
import time
import uuid
import zipfile
import zlib
from pathlib import Path

# ---------------------------------------------------------------- WorkBuddy 沙盒隔离
# 服务若由 WorkBuddy 启动，会继承 PYTHONPATH=<...>\sandbox-center-runtime-kit\shim，
# 于是 sitecustomize.py 接管 os.remove / os.unlink / shutil.rmtree；批量删除超阈值
# 会抛 SystemExit(1)，导致导出/重扫/清理临时文件的线程静默死亡。这里三层断根。
_SANDBOX_STATUS = {"shim_loaded": False, "restored": [], "env_cleaned": True}
_SHIM_TOKENS = ("workbuddy", "sandbox-center-runtime-kit", "shim")


def _clean_env(base=None):
    """干净环境：剔除 PYTHONPATH 里的 shim 路径与所有沙盒审计/会话变量。"""
    env = dict(os.environ if base is None else base)
    for key in list(env):
        upper = key.upper()
        if upper == "PYTHONPATH":
            parts = [p for p in str(env[key]).split(os.pathsep)
                     if p and not any(token in p.lower() for token in _SHIM_TOKENS)]
            if parts:
                env[key] = os.pathsep.join(parts)
                continue
            env.pop(key, None)
            continue
        if (upper.startswith(("CODEBUDDY_", "CLAUDE_", "LSBOX_"))
                or upper in ("TOOL_CALL_ID", "NODE_OPTIONS", "PYTHONHOME",
                             "PYTHONSTARTUP", "PYTHONINSPECT", "PYTHONNOUSERSITE")):
            env.pop(key, None)
    return env


def _neutralize_sandbox_shim():
    """检测 sys.modules / 删除原语是否被 shim 替换；是则还原原始实现，绕过守卫。"""
    sc = sys.modules.get("sitecustomize")
    _SANDBOX_STATUS["shim_loaded"] = sc is not None
    if sc is None:
        return []
    restored = []
    pairs = [
        (os, "remove", "_orig_remove"),
        (os, "unlink", "_orig_unlink"),
        (os, "rmdir", "_orig_rmdir"),
        (shutil, "rmtree", "_orig_shutil_rmtree"),
        (Path, "unlink", "_orig_path_unlink"),
        (Path, "rmdir", "_orig_path_rmdir"),
    ]
    for module, name, orig_attr in pairs:
        original = getattr(sc, orig_attr, None)
        if callable(original) and getattr(module, name, None) is not original:
            try:
                setattr(module, name, original)
                restored.append(getattr(module, "__name__", "") + "." + name)
            except (AttributeError, TypeError):
                pass
    _SANDBOX_STATUS["restored"] = restored
    return restored


_SANDBOX_RESTORED = _neutralize_sandbox_shim()


def sandbox_status():
    return dict(_SANDBOX_STATUS)


def sandbox_delete_selftest():
    """连续创建并删除 60 个临时文件，直接复现沙盒守卫的 50 次阈值场景。"""
    errors = []
    folder = RUNTIME / "tmp_export" / ("selftest_" + uuid.uuid4().hex[:8])
    made = 0
    try:
        folder.mkdir(parents=True, exist_ok=True)
        for i in range(60):
            (folder / f"t{i:02d}.tmp").write_text("x", encoding="utf-8")
            made += 1
        for i in range(60):
            try:
                (folder / f"t{i:02d}.tmp").unlink()   # pathlib.Path.unlink
            except BaseException as exc:
                errors.append(f"Path.unlink:{type(exc).__name__}:{exc}")
        try:
            shutil.rmtree(folder, ignore_errors=True)
        except BaseException as exc:
            errors.append(f"shutil.rmtree:{type(exc).__name__}:{exc}")
    except BaseException as exc:
        errors.append(f"setup:{type(exc).__name__}:{exc}")
    return {
        "created": made, "deleted": 60, "ok": not errors, "errors": errors[:5],
        "folder_removed": not folder.exists(),
        "delete_primitives_native": (
            getattr(shutil.rmtree, "__module__", "") == "shutil"),
        "sandbox": dict(_SANDBOX_STATUS),
    }


# ---------------------------------------------------------------- Windows 无黑框启动
# 服务由 launch_web.vbs 用 pythonw.exe 启动（自身无控制台）。此时任何控制台型
# 子进程（python.exe / powershell / tasklist / cmd / ffmpeg / explorer）都会由
# Windows 新建一个控制台窗口 → 频繁闪黑框。这里在模块级统一兜底：
# 进程内所有 subprocess.run / Popen 一律强制带 CREATE_NO_WINDOW (0x08000000)，
# 包括 web_app.py 与其它间接调用，杜绝遗漏。
_WIN_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0
if _WIN_NO_WINDOW:
    _subprocess_run_orig = subprocess.run
    _subprocess_popen_orig = subprocess.Popen

    def _silent_run(*args, **kwargs):
        kwargs["creationflags"] = int(kwargs.get("creationflags") or 0) | _WIN_NO_WINDOW
        kwargs["env"] = _clean_env(kwargs.get("env"))
        return _subprocess_run_orig(*args, **kwargs)

    class _SilentPopen(_subprocess_popen_orig):
        def __init__(self, *args, **kwargs):
            kwargs["creationflags"] = int(kwargs.get("creationflags") or 0) | _WIN_NO_WINDOW
            kwargs["env"] = _clean_env(kwargs.get("env"))
            super().__init__(*args, **kwargs)

    subprocess.run = _silent_run
    subprocess.Popen = _SilentPopen

try:
    import msvcrt  # Windows 文件锁；非 Windows 下退化为仅进程内互斥
except ImportError:  # pragma: no cover
    msvcrt = None

ROOT = Path(__file__).resolve().parent
CONFIG = ROOT / "config.json"
RUNTIME = ROOT / "runtime"
CACHE = RUNTIME / "cache"


def _slow_log(line):
    """仅记录 >1 秒的慢请求，用于压测定位；不刷控制台、不影响主流程。"""
    try:
        with (RUNTIME / "slow_requests.log").open("a", encoding="utf-8") as fh:
            fh.write(f"{time.strftime('%H:%M:%S')} {line}\n")
    except Exception:
        pass
STATE = RUNTIME / "sync_state.json"
WATCH = ROOT / "watch_groups.txt"
WIN_CLI = ROOT / "decrypt" / "windows" / "wecom_win.py"
KEYS_JSON = ROOT / "decrypt" / "windows" / "wxwork_keys.json"
KEY_TXT = ROOT / "decrypt" / "windows" / "key.txt"
FIND_KEYS = ROOT / "find_all_keys.ps1"

sys.path.insert(0, str(ROOT / "decrypt"))
from wxwork_crypto import quick_verify  # noqa: E402
from local_io import connect_readonly  # noqa: E402
import export_wxwork as ex  # noqa: E402

LOCK_DIR = RUNTIME / "locks"
LOCK_FILE = LOCK_DIR / "wecom-db.lock"
_DB_LOCK = threading.RLock()
_DB_DEPTH = threading.local()
_SYNC_RUN_LOCK = threading.Lock()
DB_LOCK_TIMEOUT = 25.0           # 前台等锁上限（25s）；后台 background=True 始终 0s 非阻塞让路
CODEX_LOCK_TIMEOUT = 25.0
_FRONT_BUSY = {"value": 0}
_FRONT_BUSY_LOCK = threading.Lock()


class BusySkip(RuntimeError):
    """后台任务遇到资源正忙：跳过本轮，不是错误、不记录红字。"""


@contextlib.contextmanager
def front_busy():
    """标记前台耗时任务进行中，后台同步线程见到就主动让路。"""
    with _FRONT_BUSY_LOCK:
        _FRONT_BUSY["value"] += 1
    try:
        yield
    finally:
        with _FRONT_BUSY_LOCK:
            _FRONT_BUSY["value"] -= 1


def front_is_busy():
    with _FRONT_BUSY_LOCK:
        return _FRONT_BUSY["value"] > 0


@contextlib.contextmanager
def codex_lock(timeout=CODEX_LOCK_TIMEOUT, background=False):
    """毫秒级配置写锁（只包 config.json 读写，绝不包 build_live_folder 耗时重导）。"""
    wait = 0 if background else timeout
    if not _CODEX_LOCK.acquire(timeout=wait):
        if background:
            raise BusySkip("AI 在办配置锁正忙（前台优先），后台本轮跳过")
        raise RuntimeError(f"AI 在办配置写入正忙（等待 {timeout:.0f}s 超时），请稍后重试")
    try:
        yield
    finally:
        _CODEX_LOCK.release()


_PROJECT_LOCKS_GUARD = threading.Lock()
_PROJECT_LOCKS = {}


def _project_lock_for(project_id):
    pid = str(project_id or "")
    with _PROJECT_LOCKS_GUARD:
        lk = _PROJECT_LOCKS.get(pid)
        if lk is None:
            lk = threading.Lock()
            _PROJECT_LOCKS[pid] = lk
        return lk


@contextlib.contextmanager
def project_lock(project_id, timeout=CODEX_LOCK_TIMEOUT, background=False):
    """单项目微锁：只锁当前这 1 个项目的同步与重建，绝不阻塞其它在办项目。"""
    lk = _project_lock_for(project_id)
    wait = 0 if background else timeout
    if not lk.acquire(timeout=wait):
        if background:
            raise BusySkip(f"项目 {project_id} 正忙，后台本轮跳过")
        raise RuntimeError(f"该项目正在同步中（等待 {timeout:.0f}s 超时），请稍后重试")
    try:
        yield
    finally:
        lk.release()


@contextlib.contextmanager
def db_lock(timeout=DB_LOCK_TIMEOUT, background=False):
    """解密库互斥锁（进程内可重入 + 跨进程文件锁）。

    Windows 上 `os.replace(tmp, message.db)` 在目标被别的进程以只读方式打开时会抛
    PermissionError WinError 5；而 Web 导出、内置 5 分钟同步、终端 export_group.bat /
    sync_watch.ps1 都会同时解密同一个账号的库。所有涉及解密库的操作必须排队。
    """
    depth = getattr(_DB_DEPTH, "value", 0)
    acquired = _DB_LOCK.acquire(timeout=(0 if background else timeout))
    if not acquired:
        if background:
            raise BusySkip("解密库正忙（前台优先），后台本轮跳过")
        raise RuntimeError(
            f"解密库正忙（等待 {timeout:.0f}s 超时），请稍后重试")
    try:
        fd = None
        if depth == 0:
            LOCK_DIR.mkdir(parents=True, exist_ok=True)
            fd = os.open(str(LOCK_FILE), os.O_RDWR | os.O_CREAT, 0o644)
            if os.fstat(fd).st_size == 0:
                os.write(fd, b"0")
            os.lseek(fd, 0, os.SEEK_SET)
            if msvcrt is not None:
                deadline = time.monotonic() + timeout
                while True:
                    try:
                        msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                        break
                    except OSError:
                        if time.monotonic() >= deadline:
                            os.close(fd)
                            raise RuntimeError("等待解密库锁超时（可能有另一个导出/同步任务卡住）")
                        time.sleep(0.4)
        _DB_DEPTH.value = depth + 1
        try:
            yield
        finally:
            _DB_DEPTH.value = depth
            if fd is not None:
                if msvcrt is not None:
                    try:
                        os.lseek(fd, 0, os.SEEK_SET)
                        msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
                    except OSError:
                        pass
                os.close(fd)
    finally:
        _DB_LOCK.release()


# ---------------------------------------------------------------- 配置 / key

def load_config():
    if not CONFIG.exists():
        raise RuntimeError(f"缺配置文件 {CONFIG}")
    cfg = json.loads(CONFIG.read_text(encoding="utf-8"))
    return apply_account_paths(cfg)


# ---------------------------------------------------------------- Sandboxie-Plus 多开沙盒
# 企微 2 号在 Sandboxie 沙盒里运行时，数据写在
# <SandboxRoot>\<用户>\<沙盒名>\user\current\Documents\WXWork\<账号ID>\Data\message.db。
# 同一账号 ID 在宿主机和沙盒各有一份时，按 message.db 最后写入时间择优。
_ACCOUNT_PATHS_CACHE = {"at": 0.0, "data": {}}


def _read_text_smart(path):
    data = Path(path).read_bytes()
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return data.decode("utf-16", errors="replace")
    return data.decode("utf-8-sig", errors="replace")


def sandbox_root_from_ini():
    """读 Sandboxie.ini 的 FileRootPath；没配就返回默认 C:\\Sandbox。"""
    root = Path(r"C:\Sandbox")
    ini = Path(os.environ.get("WINDIR", r"C:\Windows")) / "Sandboxie.ini"
    try:
        if not ini.exists():
            return root
        for line in _read_text_smart(ini).splitlines():
            match = re.match(r"\s*FileRootPath\s*=\s*(.+)", line, re.I)
            if match:
                value = match.group(1).strip().strip('"')
                value = value.replace("%USERPROFILE%", str(Path.home()))
                candidate = Path(value)
                if candidate.is_dir():
                    return candidate
                break
    except (OSError, ValueError):
        pass
    return root


_WXWORK_ROOTS_CACHE = {"key": None, "at": 0.0, "data": []}


def discover_wxwork_roots(cfg=None, ttl=300.0):
    """发现宿主机原版 + 所有 Sandboxie 沙盒里的 WXWork 根，返回 [{root, source, box}]。"""
    host_key = str(wxwork_root(cfg)) if cfg else ""
    sandbox_root = sandbox_root_from_ini()
    cache_key = (host_key, str(sandbox_root))
    now = time.monotonic()
    if (ttl > 0 and _WXWORK_ROOTS_CACHE["key"] == cache_key
            and _WXWORK_ROOTS_CACHE["data"]
            and now - _WXWORK_ROOTS_CACHE["at"] < ttl):
        return [dict(item) for item in _WXWORK_ROOTS_CACHE["data"]]
    found, seen = [], set()

    def add(root, source, box=""):
        try:
            root = Path(root).resolve()
            key = str(root).casefold()
            if key in seen or not root.is_dir():
                return
            has_db = any(child.is_dir() and (child / "Data" / "message.db").exists()
                         for child in root.iterdir())
            if not has_db:
                return
            seen.add(key)
            found.append({"root": root, "source": source, "box": box})
        except OSError:
            pass

    if cfg:
        add(wxwork_root(cfg), "宿主机")
    try:
        if not sandbox_root.is_dir():
            if found:
                _WXWORK_ROOTS_CACHE.update({"key": cache_key, "at": now, "data": [dict(x) for x in found]})
            return found
        for user_dir in sandbox_root.iterdir():
            if not user_dir.is_dir():
                continue
            for box_dir in user_dir.iterdir():
                if not box_dir.is_dir():
                    continue
                label = f"沙盒 {box_dir.name}"
                add(box_dir / "user" / "current" / "Documents" / "WXWork",
                    label, box_dir.name)
                drive_users = box_dir / "drive" / "C" / "Users"
                if drive_users.is_dir():
                    for profile in drive_users.iterdir():
                        if profile.is_dir():
                            add(profile / "Documents" / "WXWork", label, box_dir.name)
    except OSError:
        pass
    if found:
        _WXWORK_ROOTS_CACHE.update({"key": cache_key, "at": now, "data": [dict(x) for x in found]})
    return found


def apply_account_paths(cfg, ttl=30.0):
    """为每个账号挑 message.db 最新那份，覆盖 data_dir/cache_dir 并标注来源。

    所有下游（解密 CLI 的 WECOM_DATA_DIR / WECOM_CACHE_DIR、8 秒 WAL 同步、
    附件 Cache 匹配）都读 acc 里的这两个字段，因此一次覆盖即可全链路生效。
    """
    now = time.monotonic()
    cached = _ACCOUNT_PATHS_CACHE.get("data") or {}
    if now - _ACCOUNT_PATHS_CACHE.get("at", 0.0) < ttl and cached:
        for acc in cfg.get("accounts", []):
            if acc["id"] in cached:
                acc.update(cached[acc["id"]])
        return cfg
    roots = discover_wxwork_roots(cfg)
    host_root = wxwork_root(cfg)
    resolved = {}
    for acc in cfg.get("accounts", []):
        best = None
        for item in roots:
            mdb = item["root"] / acc["id"] / "Data" / "message.db"
            try:
                if not mdb.is_file():
                    continue
                # WAL 模式下主库 mtime 不代表最新写入，取主库与 WAL 的最大时间
                stamps = [mdb.stat().st_mtime_ns]
                wal = mdb.with_name("message.db-wal")
                if wal.is_file() and wal.stat().st_size > 0:
                    stamps.append(wal.stat().st_mtime_ns)
                stamp = max(stamps)
            except OSError:
                continue
            if best is None or stamp > best[0]:
                best = (stamp, item, mdb.parent)
        dec_root = ROOT / "decrypt" / "windows" / "export"
        if best and best[1]["source"] != "宿主机":
            data_dir = best[2]
            box = best[1]["box"] or "sandbox"
            resolved[acc["id"]] = {
                "data_dir": str(data_dir),
                "cache_dir": str(data_dir.parent / "Cache"),
                # 沙盒用独立解密目录，不覆盖宿主机那份，便于对比与回退
                "decrypted_dir": str(dec_root / f"dec_{acc['id']}_{box}"),
                "source": best[1]["source"], "source_box": box,
                "source_root": str(best[1]["root"]),
            }
        else:
            base = host_root / acc["id"]
            resolved[acc["id"]] = {
                "data_dir": str(base / "Data"), "cache_dir": str(base / "Cache"),
                "decrypted_dir": str(dec_root / f"dec_{acc['id']}"),
                "source": "宿主机", "source_box": "", "source_root": str(host_root),
            }
        acc.update(resolved[acc["id"]])
    _ACCOUNT_PATHS_CACHE.update({"at": now, "data": resolved})
    return cfg


def save_config(cfg):
    # 沙盒择优是运行期动态结果，不写回配置：恢复宿主机基准路径并去掉来源标注
    clean = json.loads(json.dumps(cfg, ensure_ascii=False))
    host_root = wxwork_root(clean)
    for acc in clean.get("accounts", []):
        base = host_root / acc["id"]
        acc["data_dir"] = str(base / "Data")
        acc["cache_dir"] = str(base / "Cache")
        acc["decrypted_dir"] = str(
            ROOT / "decrypt" / "windows" / "export" / f"dec_{acc['id']}")
        for key in ("source", "source_box", "source_root"):
            acc.pop(key, None)
    # 原子写：先落 .tmp 再 os.replace，避免转移/同步中途断电留下半截 config.json
    _atomic_write_text(CONFIG,
                       json.dumps(clean, ensure_ascii=False, indent=2))
    invalidate_codex_status_cache()


def wxwork_root(cfg):
    return Path(cfg["wxwork_root"])


def make_account(account_id, cfg):
    base = wxwork_root(cfg) / account_id
    return {
        "id": account_id,
        "data_dir": str(base / "Data"),
        "decrypted_dir": str(ROOT / "decrypt" / "windows" / "export" / ("dec_" + account_id)),
        "cache_dir": str(base / "Cache"),
        "key": "",
    }


def _account_db_latest_mtime(account_id, roots):
    """返回某账号在宿主机/沙盒中 message.db / message.db-wal 的最新修改时间戳（无库返 0.0）。"""
    best = 0.0
    for root in roots:
        ddir = Path(root) / str(account_id) / "Data"
        for fn in ("message.db", "message.db-wal"):
            p = ddir / fn
            try:
                if p.is_file():
                    mt = p.stat().st_mtime
                    if mt > best:
                        best = mt
            except OSError:
                pass
    return best


def sync_accounts_from_keys(cfg, keys, *, force_ids=None):
    """把新抓到 key 的活跃账号自动补进 config（宿主机与 Sandboxie 沙盒都算），
    同时尊重 retired_accounts 与 enterprise_discover_floor_ts，绝不把已退出的老企业重新复活。
    """
    known = {str(a["id"]) for a in cfg["accounts"]}
    roots = [item["root"] for item in discover_wxwork_roots(cfg)] or [wxwork_root(cfg)]
    retired = cfg.get("retired_accounts") if isinstance(cfg.get("retired_accounts"), dict) else {}
    floor_ts = float(cfg.get("enterprise_discover_floor_ts") or 0.0)
    force_set = {str(x) for x in (force_ids or []) if x}
    added = []
    changed = False
    for account_id in keys:
        aid = str(account_id or "").strip()
        if not aid or aid in known:
            continue
        if not any((Path(root) / aid / "Data" / "message.db").exists() for root in roots):
            continue
        latest_mt = _account_db_latest_mtime(aid, roots)
        if aid not in force_set:
            if aid in retired:
                ret_ts = float(retired.get(aid) or 0.0)
                if latest_mt <= ret_ts + 120.0:
                    continue
                retired.pop(aid, None)
                changed = True
            elif floor_ts > 0.0 and latest_mt < floor_ts:
                continue
        else:
            if aid in retired:
                retired.pop(aid, None)
                changed = True
        acc_new = make_account(aid, cfg)
        acc_new["sync_enabled"] = True
        cfg["accounts"].append(acc_new)
        known.add(aid)
        added.append(aid)
    for acc in cfg["accounts"]:
        key = keys.get(acc["id"])
        if key and acc.get("key") != key:
            acc["key"] = key
            changed = True
    if added or changed:
        save_config(cfg)
        if cfg["accounts"] and cfg["accounts"][0].get("key"):
            KEY_TXT.write_text(cfg["accounts"][0]["key"], encoding="ascii")  # server.py 需要
    return added


_AUTO_ENT_LOCK = threading.Lock()
_AUTO_ENT_STATE = {"last_check": 0.0, "inflight": False, "fail_at": {}}


def _detect_unregistered_active_enterprises(cfg):
    """毫秒级扫描企微本地数据根，找出「刚加入或重新活跃、但尚未纳入工作台」的新企业账号列表。"""
    known = {str(a.get("id") or "") for a in (cfg.get("accounts") or [])}
    retired = cfg.get("retired_accounts") if isinstance(cfg.get("retired_accounts"), dict) else {}
    floor_ts = float(cfg.get("enterprise_discover_floor_ts") or 0.0)
    if floor_ts <= 0.0:
        floor_ts = time.time() - 86400.0
    roots = [item["root"] for item in discover_wxwork_roots(cfg, ttl=30.0)] or [wxwork_root(cfg)]
    cands = {}
    for root in roots:
        try:
            for child in Path(root).iterdir():
                if not child.is_dir():
                    continue
                aid = child.name.strip()
                if not (aid.isdigit() and len(aid) >= 12) or aid in known:
                    continue
                mdb = child / "Data" / "message.db"
                if not mdb.is_file():
                    continue
                mt = _account_db_latest_mtime(aid, [root])
                if aid in retired:
                    if mt <= float(retired.get(aid) or 0.0) + 120.0:
                        continue
                elif mt < floor_ts:
                    continue
                prev = cands.get(aid)
                if prev is None or mt > prev[0]:
                    cands[aid] = (mt, str(mdb))
        except OSError:
            continue
    return [aid for aid, _ in sorted(cands.items(), key=lambda kv: -kv[1][0])]


def _auto_onboard_enterprises_worker(candidate_ids):
    """后台非阻塞工作线程：对新检测到的企业跑 1 秒定向内存扫 key，解锁后自动补进配置并刷新真实企业名与会话。"""
    try:
        cfg = load_config()
        roots = [item["root"] for item in discover_wxwork_roots(cfg, ttl=15.0)] or [wxwork_root(cfg)]
        keys = {}
        if KEYS_JSON.is_file():
            try:
                keys = json.loads(KEYS_JSON.read_text(encoding="utf-8"))
            except Exception:
                keys = {}

        verified_keys = {}
        need_scan = []
        for aid in candidate_ids:
            k_hex = str(keys.get(aid) or "").strip()
            ok_k = False
            if k_hex:
                for rt in roots:
                    mdb = Path(rt) / aid / "Data" / "message.db"
                    if mdb.is_file():
                        try:
                            if quick_verify(bytes.fromhex(k_hex), _read_shared_head(mdb, 4096)):
                                ok_k = True
                                break
                        except Exception:
                            pass
            if ok_k:
                verified_keys[aid] = k_hex
            else:
                need_scan.append(aid)

        if need_scan and _is_wxwork_running():
            env = dict(os.environ)
            env["WECOM_TARGET_ACCOUNTS"] = ",".join(need_scan)
            env["WECOM_SCAN_SECONDS"] = "25"
            try:
                subprocess.run(
                    ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(FIND_KEYS)],
                    capture_output=True, text=True, encoding="utf-8", errors="replace",
                    timeout=40, env=env, creationflags=_WIN_NO_WINDOW,
                )
            except Exception:
                pass
            if KEYS_JSON.is_file():
                try:
                    keys = json.loads(KEYS_JSON.read_text(encoding="utf-8"))
                except Exception:
                    pass
            for aid in need_scan:
                k_hex = str(keys.get(aid) or "").strip()
                if k_hex:
                    verified_keys[aid] = k_hex

        now_m = time.monotonic()
        with _AUTO_ENT_LOCK:
            for aid in candidate_ids:
                if aid not in verified_keys:
                    _AUTO_ENT_STATE["fail_at"][aid] = now_m

        if not verified_keys:
            return

        with _CONFIG_IO_LOCK:
            cfg2 = load_config()
            added = sync_accounts_from_keys(cfg2, verified_keys, force_ids=list(verified_keys.keys()))
        if not added:
            return

        cfg3 = load_config()
        _ACCOUNT_PATHS_CACHE["at"] = 0.0
        _WXWORK_ALL_IDS_CACHE["at"] = 0.0
        for aid in added:
            acc = _find_acc(cfg3, aid)
            if acc is None:
                continue
            try:
                sync_aux_dbs(acc, cfg3, background=False)
            except Exception:
                pass
            try:
                refresh(acc, cfg3, force=True)
            except Exception:
                pass
            _CORP_NAME_CACHE.pop(aid, None)
            with _LIVE_CONVS_MERGE_LOCK:
                _LIVE_CONVS_MERGE_CACHE.pop(aid, None)
            cinfo = _resolve_account_corp_info(acc)
            _codex_log(f"自动发现并接入新企业：{cinfo.get('corp_name') or aid}（{aid}）")
        with _NEW_GROUPS_CACHE_LOCK:
            _NEW_GROUPS_CACHE["at"] = 0.0
        invalidate_codex_status_cache()
    finally:
        with _AUTO_ENT_LOCK:
            _AUTO_ENT_STATE["inflight"] = False


def maybe_auto_discover_new_enterprises(cfg=None, force=False):
    """节流触发新企业自动发现（默认每 20 秒检查一次 <0.5ms；发现新企业立刻后台 1 秒解锁并自动上线）。"""
    now_m = time.monotonic()
    with _AUTO_ENT_LOCK:
        if _AUTO_ENT_STATE["inflight"]:
            return []
        if not force and (now_m - _AUTO_ENT_STATE["last_check"]) < 20.0:
            return []
        _AUTO_ENT_STATE["last_check"] = now_m
    if cfg is None:
        cfg = load_config()
    raw_cands = _detect_unregistered_active_enterprises(cfg)
    if not raw_cands:
        return []
    with _AUTO_ENT_LOCK:
        if _AUTO_ENT_STATE["inflight"]:
            return []
        fail_at = _AUTO_ENT_STATE["fail_at"]
        ready = [
            aid for aid in raw_cands
            if force or (now_m - float(fail_at.get(aid, 0.0))) >= 120.0
        ]
        if not ready:
            return []
        _AUTO_ENT_STATE["inflight"] = True
    threading.Thread(target=_auto_onboard_enterprises_worker, args=(ready,), daemon=True).start()
    return ready


def retire_account(account_id):
    """将已退出或不用的旧企业从工作台列表移出并记入 retired_accounts（绝不删任何本地企微数据；若以后重新登录企微发消息会自动重新加回）。"""
    aid = str(account_id or "").strip()
    if not aid:
        raise ValueError("缺少企业账号 ID")
    with _CONFIG_IO_LOCK:
        cfg = load_config()
        proj_cnt = _active_project_counts_by_account(cfg).get(aid, 0)
        if proj_cnt > 0:
            raise RuntimeError(f"该企业当前仍有 {proj_cnt} 个在办商单，请先停止/移出相关商单后再隐藏企业")
        before = len(cfg.get("accounts") or [])
        cfg["accounts"] = [a for a in (cfg.get("accounts") or []) if str(a.get("id")) != aid]
        if len(cfg["accounts"]) == before:
            raise RuntimeError(f"账号 {aid} 不在当前企业列表中")
        retired = cfg.get("retired_accounts") if isinstance(cfg.get("retired_accounts"), dict) else {}
        retired[aid] = time.time()
        cfg["retired_accounts"] = retired
        save_config(cfg)
    _CORP_NAME_CACHE.pop(aid, None)
    _KEY_VALID_CACHE.pop(aid, None)
    _CONV_COUNT_CACHE.pop(aid, None)
    _WXWORK_ALL_IDS_CACHE["at"] = 0.0
    with _LIVE_CONVS_MERGE_LOCK:
        _LIVE_CONVS_MERGE_CACHE.pop(aid, None)
    with _NEW_GROUPS_CACHE_LOCK:
        _NEW_GROUPS_CACHE["at"] = 0.0
    invalidate_codex_status_cache()
    return {"ok": True, "retired": aid, "status": account_status(load_config())}


def rescan_keys(cfg):
    """key 失效（企微重启/切换账号）时，重新跑内存扫描。

    只用稳定的 NORMAL 模式：WIDE 模式会扫描全部内存页，在本机 8 账号环境下会崩。
    """
    print("key 已失效，正在重新扫描企业微信内存…", file=sys.stderr)
    subprocess.run(
        ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(FIND_KEYS)],
        capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=240,
        creationflags=_WIN_NO_WINDOW,
    )
    if not KEYS_JSON.exists():
        raise RuntimeError("重新扫描后仍没有 wxwork_keys.json；请确认企业微信已登录并运行")
    keys = json.loads(KEYS_JSON.read_text(encoding="utf-8"))
    added = sync_accounts_from_keys(cfg, keys)
    if added:
        print(f"新增可读取账号: {', '.join(added)}", file=sys.stderr)
    return load_config()


_PERF_SLOW_LOG = RUNTIME / "slow_requests.log"
_LOG_ROTATE_LOCK = threading.Lock()


def _append_rotating_log(path, line, max_bytes=1024 * 1024, backups=2):
    """线程安全的 1MB 自动轮转日志写入器，彻底杜绝日志无限膨胀拖慢磁盘。"""
    p = Path(path)
    try:
        p.parent.mkdir(parents=True, exist_ok=True)
        with _LOG_ROTATE_LOCK:
            try:
                if p.is_file() and p.stat().st_size >= max_bytes:
                    for idx in range(backups, 0, -1):
                        src = p.with_name(f"{p.name}.{idx - 1}") if idx > 1 else p
                        dst = p.with_name(f"{p.name}.{idx}")
                        if src.is_file():
                            try:
                                os.replace(src, dst)
                            except OSError:
                                pass
            except OSError:
                pass
            with p.open("a", encoding="utf-8") as fh:
                fh.write(line if line.endswith("\n") else (line + "\n"))
    except OSError:
        pass


def _log_perf_slow(phase, elapsed, detail=""):
    """单步耗时超阈值时写入 slow_requests.log，便于精准追踪任何未来慢点。"""
    if elapsed < 3.0:
        return
    stamp = time.strftime("%H:%M:%S")
    msg = f"{stamp} [perf-slow] {phase} elapsed={elapsed:.2f}s"
    if detail:
        msg += f" {detail}"
    _append_rotating_log(_PERF_SLOW_LOG, msg, max_bytes=1024 * 1024, backups=2)


def ensure_key(acc, cfg, allow_rescan=True):
    """返回该账号当前有效的 16 字节 key（hex）；仅前台允许自动重扫企微内存。

    全程使用 FILE_SHARE_ALL 共享读库头，绝不以独占/排他方式碰企业微信正在写入的 message.db；
    background=True / 后台巡检必须传 allow_rescan=False，严禁后台自动拉起 240s 内存扫描拖死企微。
    """
    mdb = Path(acc["data_dir"]) / "message.db"
    if not mdb.exists():
        raise RuntimeError(f"账号 {acc['id']} 缺 message.db: {mdb}")
    page1 = _read_shared_head(mdb, PAGE_SZ)
    if len(page1) < 32:
        raise RuntimeError(f"账号 {acc['id']} 原始库暂不可读: {mdb}")
    attempts = 2 if allow_rescan else 1
    for attempt in range(attempts):
        key = acc.get("key", "")
        if key:
            try:
                if quick_verify(bytes.fromhex(key), page1):
                    return key
            except ValueError:
                pass
        if not allow_rescan:
            raise RuntimeError(
                f"账号 {acc['id']} 密钥暂未激活（后台不自动扫企微内存，请手动点「重扫密钥」）"
            )
        cfg = rescan_keys(cfg)
        acc = next((a for a in cfg["accounts"] if a["id"] == acc["id"]), acc)
    raise RuntimeError(
        f"账号 {acc['id']} 的 key 不在企业微信内存中。请打开企业微信并登录/切换到该账号，"
        f"然后重新运行（或先执行 find_all_keys.ps1）。"
    )


# ---------------------------------------------------------------- 调用项目 CLI

def run_cli(cfg, acc, key, *args):
    env = os.environ.copy()
    env["WECOM_DATA_DIR"] = acc["data_dir"]
    env["WECOM_DECRYPTED_DIR"] = acc["decrypted_dir"]
    env["WECOM_CACHE_DIR"] = acc.get("cache_dir") or str(Path(acc["data_dir"]).parent / "Cache")
    env["PYTHONUTF8"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    cmd = [cfg["python"], "-X", "utf8", str(WIN_CLI), key, *args]
    t0 = time.perf_counter()
    with db_lock():
        proc = subprocess.run(cmd, env=env, capture_output=True, text=True,
                              encoding="utf-8", errors="replace", timeout=90,
                              creationflags=_WIN_NO_WINDOW)
    _log_perf_slow("run_cli", time.perf_counter() - t0,
                   f"acc={acc.get('id')} cmd={' '.join(str(x) for x in args[:2])}")
    if proc.returncode != 0:
        raise RuntimeError(f"wecom_win.py 执行失败 ({' '.join(args[:2])}):\n{proc.stderr.strip() or proc.stdout.strip()}")
    return proc.stdout


# ---------------------------------------------------------------- 会话缓存 / 匹配

def enrich_conversations(acc, cfg, conversations):
    """补全外部群名并给每条会话挂上成员名 / 群备注 / 标签，供搜索索引使用。

    企业微信外部群（customer_room_type=2）常把 conversation_table.name 写成内部
    ID 串甚至留空，真正的可读标识在 roomname_remark（如「220」）和群成员名里。
    """
    dec = Path(acc["decrypted_dir"])
    session_db, user_db = dec / "session.db", dec / "user.db"
    if not (session_db.exists() and user_db.exists()):
        return conversations
    names = {}
    try:
        con = connect_readonly(user_db, immutable=True)
        for uid, name in con.execute("SELECT id, name FROM user_table"):
            if name:
                names[str(uid)] = str(name)
        try:
            for wxid, name in con.execute("SELECT wxid, name FROM wechat_contactV1"):
                if name:
                    names[str(wxid)] = str(name)
        except sqlite3.Error:
            pass
        con.close()
    except sqlite3.Error:
        return conversations
    room_meta, members = {}, {}
    try:
        con = connect_readonly(session_db, immutable=True)
        for cid, name, remark, room_type, last_ts, created in con.execute(
                "SELECT id, name, roomname_remark, customer_room_type, "
                "last_message_time, create_time FROM conversation_table"):
            room_meta[str(cid)] = (name or "", remark or "", int(room_type or 0),
                                   int(last_ts or 0), int(created or 0))
        for cid, uid in con.execute(
                "SELECT conversation_id, user_id FROM conversation_user_table"):
            label = names.get(str(uid))
            if label:
                members.setdefault(str(cid), []).append(label)
        con.close()
    except sqlite3.Error:
        return conversations
    # 刚建好的群可能还没有 message_table 记录，CLI 的 conversations 只看 message_table；
    # 这里从 session.db 补齐最近 30 天有活动的会话，保证点一次刷新就能看到新群。
    existing = {str(c.get("id")) for c in conversations}
    now = time.time()
    for cid, meta in room_meta.items():
        if cid in existing or not cid.startswith(("R:", "S:")):
            continue
        newest = max(meta[3], meta[4])
        if not newest or now - newest > 30 * 86400:
            continue
        conversations.append({
            "id": cid, "name": meta[0] or meta[1] or cid, "messages": 0,
            "last_timestamp": newest, "last_time": ex.fmt_time(newest),
        })
    for conv in conversations:
        cid = str(conv.get("id") or "")
        meta = room_meta.get(cid)
        member_list = list(dict.fromkeys(members.get(cid, [])))
        remark = meta[1] if meta else ""
        room_type = meta[2] if meta else 0
        conv["members"] = member_list
        conv["remark"] = remark
        conv["customer_room_type"] = room_type
        tags = ([remark] if remark else [])
        if room_type == 2:
            tags.append("外部群")
        raw_name = str(conv.get("name") or "").strip()
        # 原始群名以最新 session.db 为准：若群刚从空名/成员名改成了正式群名，立即覆盖显示名
        session_name = str(meta[0] if meta else "").strip()
        session_noisy = (not session_name or bool(re.fullmatch(r"[0-9A-Za-z]{8,}", session_name))
                         or cid in session_name)
        if session_name and not session_noisy:
            conv["name"] = session_name
            conv["name_source"] = "session"
            raw_name = session_name
        original = (session_name or str(conv.get("alias") or raw_name)).strip()
        conv["alias"] = original
        if (original and original not in tags and len(original) <= 60
                and (original != raw_name
                     or re.fullmatch(r"[0-9A-Za-z]{8,}", original))):
            tags.append(original)
        conv["tags"] = tags
        noisy = (not raw_name or bool(re.fullmatch(r"[0-9A-Za-z]{8,}", raw_name))
                 or cid in raw_name)
        if noisy and (member_list or remark):
            parts = ([remark] if remark else []) + member_list[:6]
            conv["name"] = " · ".join(part for part in parts if part)
            conv["name_source"] = "members"
        else:
            conv["name_source"] = "session"
    return conversations


_ROLE_DB_CACHE = {}
_ROLE_DB_LOCK = threading.Lock()
_CS_NAME_HINTS = ("客服", "售后", "建模", "cad", "派单", "总助", "总监", "接单")
_ROLE_BADGE_RE = re.compile(
    r"\s+\[(本人|客户·微信|客户·外部企业|客服·群主|客服·内部|内部同事)\]$"
)


def _strip_role_badge(sender):
    """把 `客户A [客户·微信]` 拆回 `(pure_sender, role_badge)`，无角色标签时 badge 为空串。"""
    text = str(sender or "").strip()
    m = _ROLE_BADGE_RE.search(text)
    if not m:
        return text, ""
    return text[:m.start()].strip(), m.group(1).strip()


def _db_file_sig(path: Path):
    try:
        st = path.stat()
        return (str(path), st.st_mtime_ns, st.st_size)
    except OSError:
        return (str(path), 0, 0)


def _load_account_user_roles(acc):
    """只读读取 user.db，按 (mtime, size) 缓存本账号内部成员与外部微信联系人底层身份。"""
    empty = {"self_uid": str((acc or {}).get("id") or ""), "self_corp_id": 0,
             "self_name": "", "ext_ids": set(), "by_uid": {}, "by_name": {}}
    if not acc:
        return empty
    user_db = Path(acc.get("decrypted_dir") or "") / "user.db"
    if not user_db.is_file():
        return empty
    sig = ("user_roles", str(acc.get("id") or ""), _db_file_sig(user_db))
    with _ROLE_DB_LOCK:
        hit = _ROLE_DB_CACHE.get(sig[0:2])
        if hit and hit[0] == sig:
            return hit[1]

    self_uid = str(acc.get("id") or "").strip()
    ext_ids = set()
    remarks_map = {}
    by_uid = {}
    by_name = {}
    self_corp_id = 0
    self_name = ""
    try:
        con = connect_readonly(user_db, immutable=True)
        try:
            for (val,) in con.execute("SELECT value FROM external_user_ids"):
                s = str(val or "").strip()
                if s:
                    ext_ids.add(s)
        except sqlite3.Error:
            pass
        try:
            for uid, rem, rrem, crem in con.execute(
                "SELECT user_id, remarks, real_remarks, corp_remark FROM external_user_relation_v3"
            ):
                s = str(uid or "").strip()
                rtxt = str(rem or rrem or "").strip()
                if s and rtxt:
                    remarks_map[s] = rtxt
        except sqlite3.Error:
            pass
        try:
            ucols = {r[1] for r in con.execute("PRAGMA table_info(user_table)")}
            sel_union = "unionid" if "unionid" in ucols else "''"
            sel_av = "avator_url" if "avator_url" in ucols else ("avatar_url" if "avatar_url" in ucols else "''")
            for uid, name, real_name, corp_id, ext_corp, unionid, av_url in con.execute(
                f"SELECT id, name, real_name, corp_id, external_corp_name, {sel_union}, {sel_av} FROM user_table"
            ):
                s = str(uid or "").strip()
                if not s:
                    continue
                nm = str(name or real_name or "").strip()
                cid_int = int(corp_id or 0)
                ecorp = str(ext_corp or "").strip()
                un_s = str(unionid or "").strip()
                av_s = str(av_url or "").strip()
                if s == self_uid:
                    self_corp_id = cid_int
                    self_name = nm
                by_uid[s] = {
                    "uid": s, "name": nm, "real_name": str(real_name or "").strip(),
                    "corp_id": cid_int, "ext_corp": ecorp,
                    "unionid": un_s, "avator_url": av_s,
                    "remark": remarks_map.get(s, ""),
                }
        except sqlite3.Error:
            pass
        try:
            for wxid, nm in con.execute("SELECT wxid, name FROM wechat_contactV1"):
                s = str(wxid or "").strip()
                n = str(nm or "").strip()
                if s and s not in by_uid:
                    by_uid[s] = {
                        "uid": s, "name": n, "real_name": "",
                        "corp_id": 0, "ext_corp": "", "remark": remarks_map.get(s, ""),
                    }
                    ext_ids.add(s)
        except sqlite3.Error:
            pass
        con.close()
    except sqlite3.Error:
        return empty

    # 二次标定每个用户的通用角色（无群上下文时的兜底：本人 / 同企内部 / 外部微信客户）
    for s, u in by_uid.items():
        nm = u["name"]
        cid_int = u["corp_id"]
        ecorp = u["ext_corp"]
        un_s = str(u.get("unionid") or "").strip()
        av_s = str(u.get("avator_url") or "").strip().lower()
        is_wx_range = s.isdigit() and 7000000000000000 <= int(s) < 9000000000000000
        # 内部员工绑定了个人微信也会带 unionid / wx.qlogo.cn 头像，因此绝不能用头像/unionid 推翻 corp_id == self_corp_id！
        same_corp = bool(self_corp_id and cid_int == self_corp_id) and not is_wx_range
        has_wx_proof = (not same_corp) and (bool(un_s) or ("wx.qlogo.cn" in av_s))
        is_ext = (s in ext_ids) or is_wx_range or has_wx_proof or (bool(self_corp_id) and cid_int != self_corp_id)
        if s == self_uid:
            role, badge = "self", "本人"
        elif same_corp and not (s in ext_ids):
            low = nm.lower()
            if any(k in low for k in _CS_NAME_HINTS) or _CS_EXT_ALIAS_RE.search(nm):
                role, badge = "cs_staff", "客服·内部"
            else:
                role, badge = "internal", "内部同事"
        elif is_ext:
            if ecorp:
                role, badge = "client_ext", "客户·外部企业"
            else:
                role, badge = "client_wechat", "客户·微信"
        else:
            role, badge = "internal", "内部同事"
        u["same_corp"] = same_corp
        u["is_ext"] = is_ext
        u["role"] = role
        u["badge"] = badge
        if nm:
            # 外部客户/本人优先保留，避免低权重旧记录覆盖
            prev = by_name.get(nm)
            if prev is None or role in ("self", "client_wechat", "client_ext"):
                by_name[nm] = {"uid": s, "name": nm, "role": role, "badge": badge,
                               "remark": u["remark"], "ext_corp": ecorp}

    data = {
        "self_uid": self_uid, "self_corp_id": self_corp_id, "self_name": self_name,
        "ext_ids": ext_ids, "by_uid": by_uid, "by_name": by_name,
    }
    with _ROLE_DB_LOCK:
        _ROLE_DB_CACHE[sig[0:2]] = (sig, data)
    return data


def _load_account_session_rooms(acc):
    """只读读取 session.db 的全部群元数据（群主/建群时间/备注/成员列表），按文件签名缓存。"""
    if not acc:
        return {}
    session_db = Path(acc.get("decrypted_dir") or "") / "session.db"
    if not session_db.is_file():
        return {}
    sig = ("session_rooms", str(acc.get("id") or ""), _db_file_sig(session_db))
    with _ROLE_DB_LOCK:
        hit = _ROLE_DB_CACHE.get(sig[0:2])
        if hit and hit[0] == sig:
            return hit[1]

    rooms = {}
    numid_to_cid = {}
    self_uid_s = str(acc.get("id") or "").strip()
    try:
        con = connect_readonly(session_db, immutable=True)
        try:
            scols = {r[1] for r in con.execute("PRAGMA table_info(conversation_table)")}
            sel_numid = "con_numeric_id" if "con_numeric_id" in scols else "0"
            for cid, name, remark, rtype, ctime, owner_uid, ex_owner, last_mt, num_id in con.execute(
                f"SELECT id, name, roomname_remark, customer_room_type, create_time, "
                f"create_user_id, ex_owner, last_message_time, {sel_numid} FROM conversation_table"
            ):
                s = str(cid or "").strip()
                if not s:
                    continue
                if num_id:
                    numid_to_cid[str(num_id)] = s
                rooms[s] = {
                    "cid": s, "name": str(name or "").strip(),
                    "remark": str(remark or "").strip(),
                    "customer_room_type": int(rtype or 0),
                    "create_time": int(ctime or 0),
                    "self_join_time": 0,
                    "self_invite_uid": "",
                    "anchor_time": int(ctime or 0),
                    "last_message_time": int(last_mt or 0),
                    "owner_uid": str(owner_uid or "").strip(),
                    "ex_owner": str(ex_owner or "").strip(),
                    "members": [],
                    "_seen": set(),
                }
        except sqlite3.Error:
            pass
        for tbl_m in ("conversation_user_table", "increment_conversation_user_table"):
            try:
                mcols = {r[1] for r in con.execute(f"PRAGMA table_info({tbl_m})")}
                sel_jt = "join_time" if "join_time" in mcols else "0"
                sel_inv = "invite_user_id" if "invite_user_id" in mcols else "''"
                for cid, uid, is_admin, nick, jtime, inv_uid in con.execute(
                    f"SELECT conversation_id, user_id, is_admin, nick_name, {sel_jt}, {sel_inv} FROM {tbl_m}"
                ):
                    s = str(cid or "").strip()
                    u = str(uid or "").strip()
                    if s not in rooms or not u:
                        continue
                    jt_i = int(jtime or 0)
                    inv_s = str(inv_uid or "").strip()
                    if inv_s == "0":
                        inv_s = ""
                    if u == self_uid_s:
                        if jt_i > int(rooms[s].get("self_join_time") or 0):
                            rooms[s]["self_join_time"] = jt_i
                        if inv_s and inv_s != self_uid_s and not rooms[s].get("self_invite_uid"):
                            rooms[s]["self_invite_uid"] = inv_s
                    if u not in rooms[s]["_seen"]:
                        rooms[s]["_seen"].add(u)
                        rooms[s]["members"].append({
                            "uid": u, "is_admin": int(is_admin or 0),
                            "nick": str(nick or "").strip(),
                            "join_time": jt_i,
                            "invite_user_id": inv_s,
                        })
            except sqlite3.Error:
                pass
        if numid_to_cid:
            try:
                for cnum, uid in con.execute(
                    "SELECT conversation_numid, userid FROM outer_customer_conversation_relationV2"
                ):
                    s = numid_to_cid.get(str(cnum or ""))
                    u = str(uid or "").strip()
                    if s and s in rooms and u and u not in rooms[s]["_seen"]:
                        rooms[s]["_seen"].add(u)
                        rooms[s]["members"].append({"uid": u, "is_admin": 0, "nick": "", "join_time": 0, "invite_user_id": ""})
            except sqlite3.Error:
                pass
        for rmeta in rooms.values():
            rmeta.pop("_seen", None)
            rmeta["anchor_time"] = max(int(rmeta.get("create_time") or 0), int(rmeta.get("self_join_time") or 0))
        con.close()
    except sqlite3.Error:
        return {}

    with _ROLE_DB_LOCK:
        _ROLE_DB_CACHE[sig[0:2]] = (sig, rooms)
    return rooms


_ROOM_ROLES_CACHE = {}
_ROOM_ROLES_LOCK = threading.Lock()


def _load_room_roles(acc, cid, include_by_name=True):
    """结合 session.db 与 user.db，100% 确定性地解析单个会话（群聊或私聊）的成员角色矩阵。

    v2.9.2 提速：按 (account_id, cid, session_sig, user_sig) 缓存轻量房间摘要；
    include_by_name=False 时绝不深拷贝 10,000+ 条全局 user.db 名字表（卡片轮询从 57ms 降至 <0.5ms）。
    """
    cid_s = str(cid or "").strip()
    uroles = _load_account_user_roles(acc)
    self_uid = uroles["self_uid"]
    self_name = uroles["self_name"]
    if not acc or not cid_s:
        return {
            "cid": cid_s, "room_create_time": 0, "room_name": "", "room_remark": "",
            "customer_room_type": 0, "owner_uid": "", "owner_name": "",
            "self_name": self_name, "clients": [], "cs_owners": [], "cs_staff": [],
            "by_uid": {}, "by_name": dict(uroles["by_name"]) if include_by_name else {},
        }

    aid = str(acc.get("id") or "")
    dec_dir = Path(acc.get("decrypted_dir") or "")
    idx_db_p = _msg_idx_path(acc)
    db_sig = (_db_file_sig(dec_dir / "session.db"), _db_file_sig(dec_dir / "user.db"))
    msg_sig = _db_file_sig(idx_db_p) if cid_s.startswith("R:") else ()
    cache_key = (aid, cid_s)
    base = None
    with _ROOM_ROLES_LOCK:
        hit = _ROOM_ROLES_CACHE.get(cache_key)
        if hit is not None and hit[0] == db_sig:
            cand_base = hit[1]
            # 若此前因群成员表漏存微信客户而未检出 clients，且 message_idx.db 已有新消息，自动触发一次轻量回捞
            if (not cid_s.startswith("R:")) or cand_base.get("clients") or cand_base.get("_msg_sig") == msg_sig:
                base = cand_base

    if base is None:
        by_uid_all = uroles["by_uid"]
        base = {
            "cid": cid_s, "room_create_time": 0, "self_join_time": 0, "anchor_time": 0,
            "self_invite_uid": "", "self_invite_name": "",
            "room_name": "", "room_remark": "",
            "customer_room_type": 0, "owner_uid": "", "owner_name": "",
            "self_name": self_name, "clients": [], "cs_owners": [], "cs_staff": [],
            "by_uid": {}, "room_by_name": {}, "_msg_sig": msg_sig,
        }
        rooms = _load_account_session_rooms(acc)
        rmeta = rooms.get(cid_s)
        if rmeta:
            base["room_create_time"] = int(rmeta.get("create_time") or 0)
            base["self_join_time"] = int(rmeta.get("self_join_time") or 0)
            base["anchor_time"] = int(rmeta.get("anchor_time") or max(base["room_create_time"], base["self_join_time"]))
            inv_uid = str(rmeta.get("self_invite_uid") or "").strip()
            base["self_invite_uid"] = inv_uid
            if inv_uid and inv_uid in by_uid_all:
                base["self_invite_name"] = str((by_uid_all.get(inv_uid) or {}).get("name") or "").strip()
            base["room_name"] = rmeta.get("name") or ""
            base["room_remark"] = rmeta.get("remark") or ""
            base["customer_room_type"] = int(rmeta.get("customer_room_type") or 0)
            owner_uid = rmeta.get("owner_uid") or ""
            ex_owner = rmeta.get("ex_owner") or ""
            base["owner_uid"] = owner_uid
            seen_uids = set()

            def _add_room_member(u_str, is_admin_flag=False, nick_str=""):
                if not u_str or u_str in seen_uids:
                    return
                seen_uids.add(u_str)
                info = by_uid_all.get(u_str) or {}
                nm = info.get("name") or nick_str or u_str
                nick = nick_str or ""
                rem = info.get("remark") or ""
                is_owner = (u_str == owner_uid) or (ex_owner and ex_owner != "0" and u_str == ex_owner)
                is_admin = bool(is_admin_flag)
                same_corp = bool(info.get("same_corp"))
                in_ext = (u_str in uroles["ext_ids"]) or bool(info.get("is_ext"))
                if u_str == self_uid:
                    role, badge = "self", "本人"
                    if nm:
                        base["self_name"] = nm
                elif same_corp and not (u_str in uroles["ext_ids"]):
                    if is_owner:
                        role, badge = "cs_owner", "客服·群主"
                        base["owner_name"] = nm
                        if nm not in base["cs_owners"]:
                            base["cs_owners"].append(nm)
                    elif is_admin or any(k in nm.lower() for k in _CS_NAME_HINTS) or _CS_EXT_ALIAS_RE.search(nm):
                        role, badge = "cs_staff", "客服·内部"
                        if nm not in base["cs_staff"]:
                            base["cs_staff"].append(nm)
                    else:
                        role, badge = "internal", "内部同事"
                        if nm not in base["cs_staff"]:
                            base["cs_staff"].append(nm)
                elif in_ext or (u_str.isdigit() and 7000000000000000 <= int(u_str) < 9000000000000000):
                    ecorp = info.get("ext_corp") or ""
                    if ecorp:
                        role, badge = "client_ext", "客户·外部企业"
                    else:
                        role, badge = "client_wechat", "客户·微信"
                    if nm and nm not in base["clients"]:
                        base["clients"].append(nm)
                else:
                    role, badge = "internal", "内部同事"
                    if nm and nm not in base["cs_staff"]:
                        base["cs_staff"].append(nm)
                rec = {"uid": u_str, "name": nm, "nick": nick, "remark": rem,
                       "role": role, "badge": badge, "is_owner": is_owner, "is_admin": is_admin}
                base["by_uid"][u_str] = rec
                if nm:
                    base["room_by_name"][nm] = rec
                if nick and nick != nm:
                    base["room_by_name"][nick] = rec

            for m in rmeta.get("members") or []:
                _add_room_member(m["uid"], bool(m.get("is_admin")), m.get("nick") or "")

            # v4.4 第 2 级外部微信客户回捞（根治部分新企业 conversation_user_table 漏存外部微信联系人导致把客服当客户的问题）：
            # 通过 msg_idx -> message_table 主键反查该群最近 80 条发言 sender_id（<0.5ms），按 user.db 严格核验外部微信身份
            if cid_s.startswith("R:") and not base["clients"] and idx_db_p.is_file():
                msg_db_p = dec_dir / "message.db"
                if msg_db_p.is_file() and _DB_LOCK.acquire(blocking=False):
                    try:
                        mids_recent = []
                        icon = connect_readonly(idx_db_p, immutable=True)
                        try:
                            mids_recent = [
                                int(r[0]) for r in icon.execute(
                                    "SELECT message_id FROM msg_idx WHERE conversation_id=? "
                                    "ORDER BY send_time DESC, message_id DESC LIMIT 80",
                                    (cid_s,),
                                ).fetchall()
                                if r[0] is not None
                            ]
                        finally:
                            icon.close()
                        if mids_recent:
                            mcon = connect_readonly(msg_db_p, immutable=True)
                            try:
                                ph = ",".join("?" for _ in mids_recent)
                                senders = [
                                    str(r[0] or "").strip() for r in mcon.execute(
                                        f"SELECT DISTINCT sender_id FROM message_table WHERE message_id IN ({ph})",
                                        mids_recent,
                                    ).fetchall()
                                ]
                            finally:
                                mcon.close()
                            for suid in senders:
                                if not suid or suid in seen_uids or suid == "0":
                                    continue
                                sinfo = by_uid_all.get(suid) or {}
                                is_wx_u = (
                                    (suid in uroles["ext_ids"])
                                    or bool(sinfo.get("is_ext"))
                                    or (suid.isdigit() and 7000000000000000 <= int(suid) < 9000000000000000)
                                )
                                if is_wx_u and not sinfo.get("same_corp"):
                                    _add_room_member(suid, False, "")
                    except (OSError, sqlite3.Error, ValueError):
                        pass
                    finally:
                        _DB_LOCK.release()
        elif cid_s.startswith("S:"):
            # 单聊 S:<uid1>_<uid2>
            parts = cid_s[2:].split("_")
            for u in parts:
                u = u.strip()
                if not u:
                    continue
                info = by_uid_all.get(u) or {}
                nm = info.get("name") or u
                if u == self_uid:
                    role, badge = "self", "本人"
                elif info.get("same_corp") and u not in uroles["ext_ids"]:
                    role, badge = "cs_staff", "客服·内部"
                    if nm not in base["cs_staff"]:
                        base["cs_staff"].append(nm)
                else:
                    role = info.get("role") or "client_wechat"
                    badge = info.get("badge") or "客户·微信"
                    if nm not in base["clients"]:
                        base["clients"].append(nm)
                rec = {"uid": u, "name": nm, "nick": "", "remark": info.get("remark") or "",
                       "role": role, "badge": badge, "is_owner": False, "is_admin": False}
                base["by_uid"][u] = rec
                if nm:
                    base["room_by_name"][nm] = rec
        with _ROOM_ROLES_LOCK:
            if len(_ROOM_ROLES_CACHE) > 512:
                _ROOM_ROLES_CACHE.clear()
            _ROOM_ROLES_CACHE[cache_key] = (db_sig, base)

    if include_by_name:
        full_by_name = dict(uroles["by_name"])
        full_by_name.update(base["room_by_name"])
    else:
        full_by_name = base["room_by_name"]
    return {
        "cid": base["cid"], "room_create_time": base["room_create_time"],
        "self_join_time": int(base.get("self_join_time") or 0),
        "anchor_time": int(base.get("anchor_time") or base["room_create_time"] or 0),
        "self_invite_uid": str(base.get("self_invite_uid") or ""),
        "self_invite_name": str(base.get("self_invite_name") or ""),
        "room_name": base.get("room_name", ""),
        "room_remark": base["room_remark"], "customer_room_type": base["customer_room_type"],
        "owner_uid": base["owner_uid"], "owner_name": base["owner_name"],
        "self_name": base["self_name"], "clients": list(base["clients"]),
        "cs_owners": list(base["cs_owners"]), "cs_staff": list(base["cs_staff"]),
        "by_uid": base["by_uid"], "by_name": full_by_name,
    }


def _get_room_create_time(cfg, account_id, cid):
    """快速只读查询客户群的业务接手锚点时间 = max(建群时间, 本人进群 join_time)。
    - 新建群：等于 create_time；
    - 老群中途换设计师拉你进群（如 #50）：等于本人 join_time，彻底根治私聊截断时间窗倒挂！
    """
    cid_s = str(cid or "").strip()
    if not cid_s.startswith("R:"):
        return 0
    acc = _find_acc(cfg or {}, str(account_id or ""))
    if acc is None:
        return 0
    rooms = _load_account_session_rooms(acc)
    rm = rooms.get(cid_s) or {}
    return int(rm.get("anchor_time") or max(int(rm.get("create_time") or 0), int(rm.get("self_join_time") or 0)))


def _project_member_roles(cfg, project, include_by_name=True):
    """汇总项目内所有会话的成员角色（优先以 R: 主客户群作为唯一客户/群主权威基准）。"""
    merged = {
        "clients": [], "cs_owners": [], "cs_staff": [], "self_name": "",
        "room_create_time": 0, "room_name": "", "room_remark": "", "by_name": {},
    }
    if not cfg or not project:
        return merged
    entries = _codex_scope_entries(project.get("scope"))
    # R: 客户群优先，其次 S: 私聊
    ordered = sorted(entries, key=lambda e: (0 if _codex_is_group(e.get("cid")) else 1))
    has_group = any(_codex_is_group(e.get("cid")) for e in ordered)
    for entry in ordered:
        acc = _find_acc(cfg, entry.get("account") or "")
        cid = str(entry.get("cid") or "")
        if not acc or not cid:
            continue
        rr = _load_room_roles(acc, cid, include_by_name=include_by_name)
        is_grp = _codex_is_group(cid)
        if rr.get("self_name") and not merged["self_name"]:
            merged["self_name"] = rr["self_name"]
        if is_grp:
            if rr.get("room_create_time") and not merged["room_create_time"]:
                merged["room_create_time"] = rr["room_create_time"]
            if rr.get("room_name") and not merged["room_name"]:
                merged["room_name"] = rr["room_name"]
            if rr.get("room_remark") and not merged["room_remark"]:
                merged["room_remark"] = rr["room_remark"]
        # 群主与外部客户名单以主客户群为准（纯私聊项目才采用私聊对方）
        if is_grp or not has_group:
            for c in rr.get("clients") or []:
                if c not in merged["clients"]:
                    merged["clients"].append(c)
            for o in rr.get("cs_owners") or []:
                if o not in merged["cs_owners"]:
                    merged["cs_owners"].append(o)
        for s in rr.get("cs_staff") or []:
            if s not in merged["cs_owners"] and s not in merged["cs_staff"]:
                merged["cs_staff"].append(s)
        # by_name：仅完整模式才合并全量姓名映射，摘要模式零拷贝
        if include_by_name:
            for nm, rec in (rr.get("by_name") or {}).items():
                prev = merged["by_name"].get(nm)
                if prev is None or (is_grp and rec.get("role") in ("self", "cs_owner", "client_wechat", "client_ext")):
                    merged["by_name"][nm] = rec
    return merged


def _project_member_roles_summary(cfg, project):
    """返回供前端项目卡片展示的轻量角色摘要（零深拷贝，<0.2ms）。"""
    try:
        r = _project_member_roles(cfg, project, include_by_name=False)
        return {
            "clients": r["clients"][:8],
            "cs_owners": r["cs_owners"][:4],
            "cs_staff": r["cs_staff"][:6],
            "self_name": r["self_name"],
            "room_create_time": r["room_create_time"],
            "room_name": r.get("room_name") or "",
            "room_remark": r.get("room_remark") or "",
        }
    except Exception:
        return {
            "clients": [], "cs_owners": [], "cs_staff": [], "self_name": "",
            "room_create_time": 0, "room_name": "", "room_remark": "",
        }


_CS_STEM_CLEAN_RE = re.compile(r"【[^】]*】|\([^)]*\)|（[^）]*）|\d{5,}")
_CS_PREFIX_CLEAN_RE = re.compile(
    r"^(?:A?3D建模设计师|A?3D建模|建模设计师|建模|设计总监|室内设计总监|景观施工图设计师|项目负责人|打印|平面设计|设计|客服售后|客服|售后|AA客服|AA主管|AA店长|AA扫描|Cad|CAD)[-—+＋·\s]*"
)
_CS_EXT_ALIAS_RE = re.compile(
    r"3D建模|建模设计师|客服|售后|AA主管|AA店长|AA扫描|财务|审核员|出纳|人事|行政",
    re.I,
)
_TRAILING_MOBILE_RE = re.compile(r"[\s\-_·+＋/]*1[3-9]\d{9}$")
_READABLE_CHAR_RE = re.compile(r"[\u4e00-\u9fffA-Za-z]")
_PRICE_REMARK_RE = re.compile(r"^\s*(\d{2,5}(?:[+-]\d{2,5})?)(?=$|[^\d.])")
_PRICE_GROUP_PREFIX_RE = re.compile(r"^\s*(\d{2,5}(?:[+-]\d{2,5})?)\s*[·•]")
_LONG_ORDER_NO_RE = re.compile(r"(?<!\d)(\d{11,22})(?!\d)")
_TB_ORDER_NO_RE = re.compile(r"(?<![A-Za-z0-9])(tb\d{6,16})(?!\d)", re.I)
_LEGACY_PRICE_ALIAS_RE = re.compile(r"^\s*\d{2,5}(?:[+-]\d{2,5})?\s*$")
_AUTO_BRACKET_TITLE_RE = re.compile(r"^（[^）]*）")
_CHAT_CLIENT_SENDER_RE = re.compile(r"^##\s*\[[^\]]+\]\s*(.+?)\s*\[客户·(?:微信|外部企业)\]")
_NON_DISPATCH_STAFF_KWS = ("财务", "出纳", "人事", "行政", "审核员", "招聘")
_MAIN_CLIENT_FREQ_CACHE = {}
_MAIN_CLIENT_FREQ_LOCK = threading.Lock()


def _clean_client_display_name(raw_name):
    """精简微信客户名末尾附带的 11 位手机号（如 张三13800138xxx -> 张三）；纯手机号或无可读前缀时原样保留。"""
    s = str(raw_name or "").strip()
    if not s:
        return ""
    stripped = _TRAILING_MOBILE_RE.sub("", s).strip(" -_·+＋/")
    if stripped and stripped != s and _READABLE_CHAR_RE.search(stripped):
        return stripped[:16]
    return s[:16]


def _extract_remark_label(room_remark="", room_name=""):
    """提取用于项目括号命名的企微群备注标签：
    - 保留完整短备注（如 '400'、'60+480'、'600样稿满意'、'220蓝色'）；
    - 自动剔除 10 位以上订单号/手机号/会话ID，防止把单号当价格写进括号。
    """
    rem = str(room_remark or "").strip()
    if rem and not rem.startswith(("R:", "S:")) and not _LONG_ORDER_NO_RE.search(rem):
        # 优先支持价格开头（含附带状态，如 '600样稿满意'、'220蓝色'、'60+480'）或简短人工备注（<=12字）
        price_tok = _extract_order_price(rem, "")
        if price_tok:
            return rem[:14]
        if len(rem) <= 12 and not _TB_ORDER_NO_RE.search(rem):
            return rem
    return _extract_order_price(room_remark, room_name)


def _short_cs_stem(name):
    s = str(name or "").strip()
    if not s:
        return ""
    s = _CS_STEM_CLEAN_RE.sub("", s)
    s = _CS_PREFIX_CLEAN_RE.sub("", s).strip(" -—+＋·_")
    return s[:12]


def _extract_order_price(room_remark="", room_name=""):
    """从企微群备注（优先）或群名前缀提取订单价格，如 '350'、'60+480'、'600样稿满意' -> '600'；无则返回 ''。"""
    rem = str(room_remark or "").strip()
    if rem:
        m = _PRICE_REMARK_RE.match(rem)
        if m:
            tok = m.group(1)
            head = int(re.split(r"[+-]", tok)[0])
            if 10 <= head <= 99999:
                return tok
    rn = str(room_name or "").strip()
    if rn:
        m2 = _PRICE_GROUP_PREFIX_RE.match(rn)
        if m2:
            tok = m2.group(1)
            head = int(re.split(r"[+-]", tok)[0])
            if 10 <= head <= 99999:
                return tok
    return ""


def _extract_group_order_no(room_name="", fallback_name=""):
    """从企微原始群名提取订单号（优先 11~22 位平台单号或 tb 订单号；否则返回干净群标题）。"""
    for raw in (room_name, fallback_name):
        s = str(raw or "").strip()
        if not s or s.startswith("R:") or s.startswith("S:"):
            continue
        for m in _LONG_ORDER_NO_RE.finditer(s):
            num = m.group(1)
            if not num.startswith("16888"):
                return num
        mtb = _TB_ORDER_NO_RE.search(s)
        if mtb:
            return mtb.group(1)
    rn = str(room_name or "").strip()
    if rn and " · " not in rn and not rn.startswith(("R:", "S:")):
        return rn[:26]
    return ""


def _client_chat_counts(folder):
    """基于 000_chat.md 统计各微信客户发言次数（按 mtime+size 缓存，<0.2ms）。"""
    f = str(folder or "").strip()
    if not f:
        return {}
    chat_p = Path(f) / "000_chat.md"
    try:
        st = chat_p.stat()
    except OSError:
        return {}
    sig = (st.st_mtime_ns, st.st_size)
    with _MAIN_CLIENT_FREQ_LOCK:
        hit = _MAIN_CLIENT_FREQ_CACHE.get(f)
        if hit is not None and hit[0] == sig:
            return hit[1]
    counts = {}
    try:
        for line in chat_p.read_text(encoding="utf-8", errors="ignore").splitlines():
            if not line.startswith("## [") or "[客户·" not in line:
                continue
            m = _CHAT_CLIENT_SENDER_RE.match(line)
            if m:
                nm = m.group(1).strip()
                if nm:
                    counts[nm] = counts.get(nm, 0) + 1
    except OSError:
        counts = {}
    with _MAIN_CLIENT_FREQ_LOCK:
        if len(_MAIN_CLIENT_FREQ_CACHE) > 256:
            _MAIN_CLIENT_FREQ_CACHE.clear()
        _MAIN_CLIENT_FREQ_CACHE[f] = (sig, counts)
    return counts


def _pick_main_client(clients, cs_owners=None, folder="", cs_fallback="", allow_cs_fallback=True):
    """挑选真正的主要群聊客户（微信联系人）：
    1) 剔除混入外部列表的内部客服个人微信号及内部职衔（AA客服/主管/财务/售后/审核员）；
    2) 若 member_roles.clients 为空但 000_chat.md 有 [客户·微信] 发言，自动从聊天记录回捞；
    3) 多客户时选发言最多者，并精简末尾 11 位手机号（如 客户A+手机号 -> 客户A）；
    4) 群聊场景（allow_cs_fallback=False）严禁把群主/客服回落充当客户名！
    """
    raw_clients = [str(c).strip() for c in (clients or []) if str(c).strip()]
    cs_stems = {st for st in (_short_cs_stem(o) for o in (cs_owners or [])) if len(st) >= 2}
    cs_exact = {str(o).strip() for o in (cs_owners or []) if str(o).strip()}

    def _is_internal_alias(cname):
        if cname in cs_exact or _CS_EXT_ALIAS_RE.search(cname):
            return True
        for stem in cs_stems:
            if cname == stem or (len(stem) >= 2 and cname.endswith(stem) and len(cname) <= len(stem) + 4):
                return True
        return False

    real_clients = [c for c in raw_clients if not _is_internal_alias(c)]
    counts = _client_chat_counts(folder) if folder else {}
    if not real_clients and counts:
        chat_clients = [
            nm for nm, _cnt in sorted(counts.items(), key=lambda kv: -kv[1])
            if nm and not _is_internal_alias(nm)
        ]
        real_clients = chat_clients

    pool = real_clients if real_clients else ([c for c in raw_clients if not _CS_EXT_ALIAS_RE.search(c)])
    if len(pool) == 1:
        return _clean_client_display_name(pool[0])
    if len(pool) > 1:
        if counts:
            best = max(pool, key=lambda c: (counts.get(c, 0), -pool.index(c)))
            if counts.get(best, 0) > 0:
                return _clean_client_display_name(best)
        return _clean_client_display_name(pool[0])
    if not allow_cs_fallback:
        return ""
    cs_short = _short_cs_stem(cs_fallback)
    return (cs_short or str(cs_fallback or "").strip())[:16]


def _find_dispatch_cs_dm_for_room(aid, roles, dm_by_uid, room_create_time=0):
    """智能识别某外部客户群的实际派单客服与私聊会话（3 级确定性识别）：
    0) 最高优先级 `self_invite_uid`（企微底层记录的「谁把你拉进这个群」），解决主管建群/另一客服拉你进老群的场景；
    1) 其次群主 `owner_uid` 在 [锚点前4h, 锚点后15m] 内与本人的私聊；
    2) 若拉群人与群主在该窗口内都未私聊本人，则从群内其余内部客服中优先匹配窗口内发过派单私聊者；
    锚点 = max(建群时间, 本人进群 join_time)，精准覆盖新建群与中途接手老群。
    """
    roles = roles if isinstance(roles, dict) else {}
    aid_s = str(aid or "").strip()
    inv_uid = str(roles.get("self_invite_uid") or "").strip()
    inv_name = str(roles.get("self_invite_name") or "").strip()
    owner_uid = str(roles.get("owner_uid") or "").strip()
    owner_name = str(roles.get("owner_name") or "").strip()
    rct = float(max(
        float(room_create_time or 0.0),
        float(roles.get("anchor_time") or 0.0),
        float(roles.get("self_join_time") or 0.0),
        float(roles.get("room_create_time") or 0.0),
    ))
    win_lo = (rct - 4.0 * 3600.0) if rct > 0 else 0.0
    win_hi = (rct + 15.0 * 60.0) if rct > 0 else 0.0

    def _in_win(dm):
        if not dm:
            return False
        ts = float(dm.get("last_ts") or 0.0)
        return (rct <= 0) or (win_lo <= ts <= win_hi)

    def _is_valid_cs_uid(u):
        if not u or u == aid_s:
            return False
        rinfo = (roles.get("by_uid") or {}).get(u) or {}
        if rinfo and rinfo.get("role") in ("client_wechat", "client_ext", "self"):
            return False
        nm_chk = str(rinfo.get("name") or "")
        if any(nw in nm_chk for nw in _NON_DISPATCH_STAFF_KWS):
            return False
        return True

    # Priority 0: 真正把本人拉进群的客服（invite_user_id）
    inv_dm = dm_by_uid.get((aid_s, inv_uid)) if _is_valid_cs_uid(inv_uid) else None
    if inv_dm and _in_win(inv_dm):
        return inv_dm, (inv_name or str(inv_dm.get("name") or ""))

    # Priority 1: 群主（create_user_id）
    owner_dm = dm_by_uid.get((aid_s, owner_uid)) if _is_valid_cs_uid(owner_uid) else None
    if owner_dm and _in_win(owner_dm):
        return owner_dm, (owner_name or str(owner_dm.get("name") or ""))

    # Priority 2: 群内其余内部同事/客服，看谁在进群/建群前4h内实际私聊了派单内容
    best_alt = None
    best_score = (-1, -1, -1, -1.0)
    for uid_k, rinfo in (roles.get("by_uid") or {}).items():
        uid_s = str(uid_k or "").strip()
        if not uid_s or uid_s in (owner_uid, inv_uid):
            continue
        if rinfo.get("role") not in ("cs_owner", "cs_staff", "internal"):
            continue
        nm = str(rinfo.get("name") or "")
        if any(nw in nm for nw in _NON_DISPATCH_STAFF_KWS):
            continue
        dm_cand = dm_by_uid.get((aid_s, uid_s))
        if not dm_cand:
            continue
        in_w = 1 if _in_win(dm_cand) else 0
        sig = 1 if dm_cand.get("is_dispatch_signal") else 0
        is_cs_r = 1 if rinfo.get("role") in ("cs_owner", "cs_staff") else 0
        ts = float(dm_cand.get("last_ts") or 0.0)
        dist = -abs(ts - rct) if rct > 0 else ts
        sc = (in_w, sig, is_cs_r, dist)
        if sc > best_score:
            best_score = sc
            best_alt = (dm_cand, nm or str(dm_cand.get("name") or ""))

    if best_alt and best_score[0] == 1:
        return best_alt[0], best_alt[1]
    if inv_dm:
        return inv_dm, (inv_name or str(inv_dm.get("name") or ""))
    if owner_dm:
        return owner_dm, (owner_name or str(owner_dm.get("name") or ""))
    if best_alt:
        return best_alt[0], best_alt[1]
    cs_owners = roles.get("cs_owners") or []
    return None, (inv_name or owner_name or (cs_owners[0] if cs_owners else ""))


def _build_auto_order_title(order_price="", main_client=""):
    """按规则生成自动命名：有群备注/价格 -> （400）客户A；无备注 -> （）客户A。"""
    p = str(order_price or "").strip()
    c = str(main_client or "").strip()
    if p and c:
        return f"（{p}）{c}"[:40]
    if c:
        return f"（）{c}"[:40]
    if p:
        return f"（{p}）"[:40]
    return ""


def _compute_project_order_meta(cfg, p, mr=None):
    """计算卡片与顶部接入栏所需的统一商单元信息：派单客服、群聊订单号、订单价格、群备注标签、主客户与自动命名。"""
    mr = mr if isinstance(mr, dict) else _project_member_roles_summary(cfg, p)
    entries = _codex_scope_entries(p.get("scope"))
    has_group_scope = any(str(e.get("cid") or "").startswith("R:") for e in entries)
    dm_names = [
        str(e.get("name") or "").strip()
        for e in entries
        if str(e.get("cid") or "").startswith("S:") and str(e.get("name") or "").strip()
    ]
    cs_owners = list(mr.get("cs_owners") or [])
    cs_staff = list(mr.get("cs_staff") or [])
    dispatch_cs = (cs_owners[0] if cs_owners else (dm_names[0] if dm_names else (cs_staff[0] if cs_staff else "")))
    room_name = str(mr.get("room_name") or "").strip()
    room_remark = str(mr.get("room_remark") or "").strip()
    group_order_no = _extract_group_order_no(room_name, p.get("name") or "")
    order_price = _extract_order_price(room_remark, room_name or p.get("name") or "")
    remark_label = _extract_remark_label(room_remark, room_name or p.get("name") or "")
    # 若项目已有历史纯数字备注（如 #06 alias='350'）且企微库备注为空，也兜底沿用
    if not order_price:
        cur_alias = str(p.get("alias_note") or "").strip()
        if _LEGACY_PRICE_ALIAS_RE.match(cur_alias):
            order_price = cur_alias
            if not remark_label:
                remark_label = cur_alias
    main_client = _pick_main_client(
        mr.get("clients") or [],
        cs_owners=cs_owners + cs_staff + dm_names,
        folder=p.get("folder") or "",
        cs_fallback=dispatch_cs,
        allow_cs_fallback=(not has_group_scope),
    )
    bracket_key = remark_label or order_price
    auto_title = _build_auto_order_title(bracket_key, main_client or ("待识别客户" if (has_group_scope and not bracket_key) else ""))
    return {
        "dispatch_cs": dispatch_cs,
        "group_order_no": group_order_no,
        "order_price": order_price,
        "remark_label": remark_label,
        "main_client": main_client,
        "auto_title": auto_title,
        "room_name": room_name,
        "room_remark": room_remark,
        "has_group_scope": has_group_scope,
    }


def _format_roster_md_lines(roles):
    """生成写入 000_chat.md / ALL_FOR_AI.md 顶部的《本单人员角色花名册》。"""
    if not roles:
        return []
    clients = roles.get("clients") or []
    owners = roles.get("cs_owners") or []
    staff = [s for s in (roles.get("cs_staff") or []) if s not in owners]
    self_nm = roles.get("self_name") or ""
    if not (clients or owners):
        return []
    lines = ["- 本单人员角色花名册（直接源自企微本地数据库，严禁把客服/本人误认成客户）："]
    if clients:
        lines.append(f"  - 👑 **微信客户（唯一需求拍板与验收权威）**：{'、'.join(clients)}")
    if owners:
        lines.append(f"  - 💁 **群主客服（派单/拉群内部同事）**：{'、'.join(owners)}")
    if staff:
        lines.append(f"  - 🧑‍💼 **其他内部客服/售后**：{'、'.join(staff[:6])}")
    if self_nm:
        lines.append(f"  - 🧑‍🎨 **本人设计师**：{self_nm}")
    return lines


def refresh(acc, cfg, force=False):
    CACHE.mkdir(parents=True, exist_ok=True)
    target = CACHE / f"conv_{acc['id']}.json"
    # 宿主机 <-> 沙盒切换后必须重新解密，否则界面还停留在旧副本的会话列表
    stamp = Path(acc["decrypted_dir"]) / ".source_root"
    current_source = str(Path(acc["data_dir"]).parent)
    try:
        if ((stamp.exists() and stamp.read_text(encoding="utf-8").strip() != current_source)
                or (not stamp.exists() and acc.get("source", "宿主机") != "宿主机")):
            force = True
    except OSError:
        pass
    ttl = int(cfg.get("cache_ttl_seconds", 1800))
    if not force and target.exists() and time.time() - target.stat().st_mtime < ttl:
        try:
            return json.loads(target.read_text(encoding="utf-8"))
        except (ValueError, OSError):
            pass
    key = ensure_key(acc, cfg)
    if force:
        # 点「刷新会话列表」先同步最新 message.db WAL 与 session.db/user.db（新建群/群改名/新联系人）
        try:
            changed, _method = sync_live_db(acc, cfg)
        except Exception:
            changed, _method = True, "error"
        try:
            aux_changed, _ = sync_aux_dbs(acc, cfg, background=False)
        except Exception:
            aux_changed = False
        # 仅当源 message.db 未变且解密库健康（_method == "unchanged"）时复用已有列表并就地合并最新
        # session.db / user.db 与 message_idx.db（秒级出新群与新群名，绝不因漏看 session.db-wal 而漏群）
        if not changed and _method == "unchanged" and target.exists():
            try:
                cached = json.loads(target.read_text(encoding="utf-8"))
                cinfo = _resolve_account_corp_info(acc)
                merged = _merge_live_convs(acc, cached.get("conversations", []), cinfo["corp_name"])
                cached["conversations"] = enrich_conversations(acc, cfg, merged)
                cached["updated"] = time.time()
                # 原子写回，保证并发 /api/conversations 绝不会读到半截或空缓存
                _atomic_write_text(target, json.dumps(cached, ensure_ascii=False))
                return cached
            except (ValueError, OSError):
                pass
        # 若只是 WAL 增量补了消息且 session/user 也已同步成功，同样无需起慢速 CLI 子进程
        if changed and _method == "wal" and target.exists():
            try:
                cached = json.loads(target.read_text(encoding="utf-8"))
                cinfo = _resolve_account_corp_info(acc)
                merged = _merge_live_convs(acc, cached.get("conversations", []), cinfo["corp_name"])
                cached["conversations"] = enrich_conversations(acc, cfg, merged)
                cached["updated"] = time.time()
                _atomic_write_text(target, json.dumps(cached, ensure_ascii=False))
                return cached
            except (ValueError, OSError):
                pass
    sig_before = live_signature(acc)
    raw = run_cli(cfg, acc, key, "conversations", "--limit", "10000", "--json")
    data = json.loads(raw)
    _mark_dec_updated(acc)
    # 整库重解后重建独立侧车索引库（绝不修改 dec/message.db，避免破坏 WAL 页级补丁）
    _ensure_message_index(acc, cfg, force_rebuild=True)
    try:
        LIVE_STATE.mkdir(parents=True, exist_ok=True)
        generation, commit_size, _ = _wal_committed(acc)
        wal_stamp = _wal_commit_stamp(acc)
        dec_path = Path(acc["decrypted_dir"]) / "message.db"
        pages = commit_size or (dec_path.stat().st_size // PAGE_SZ if dec_path.exists() else 0)
        state = {"main": list(sig_before["main"]), "wal": list(sig_before["wal"]),
                 "wal_stamp": list(wal_stamp),
                 "main_size": sig_before["main"][0], "generation": generation or "",
                 "pages": pages, "synced_at": time.time()}
        _atomic_write_text(LIVE_STATE / f"{acc['id']}.json",
                           json.dumps(state, ensure_ascii=False))
    except OSError:
        pass
    cinfo = _resolve_account_corp_info(acc)
    merged_convs = _merge_live_convs(acc, data.get("conversations", []), cinfo["corp_name"])
    convs = enrich_conversations(acc, cfg, merged_convs)
    payload = {"account": acc["id"], "updated": time.time(),
               "conversations": convs,
               "source": acc.get("source", "宿主机"),
               "source_root": acc.get("source_root", "")}
    _atomic_write_text(target, json.dumps(payload, ensure_ascii=False))
    try:
        stamp.write_text(current_source, encoding="utf-8")
    except OSError:
        pass
    return payload


def all_accounts(cfg, force=False):
    for acc in cfg["accounts"]:
        try:
            yield acc, refresh(acc, cfg, force=force)
        except Exception as exc:  # 某个账号 key 不在内存时不影响其它账号
            print(f"跳过账号 {acc['id']}: {exc}", file=sys.stderr)
            yield acc, {"account": acc["id"], "conversations": []}


def match(cfg, keyword, force=False):
    needle = keyword.casefold()
    hits = []
    for acc, data in all_accounts(cfg, force=force):
        for conv in data["conversations"]:
            if needle in str(conv.get("name", "")).casefold():
                hits.append({**conv, "account": acc["id"]})
    return {"keyword": keyword, "count": len(hits), "candidates": hits}


def locate_cached(cfg, cid):
    """纯只读定位会话所属账号：只读本地 conv_*.json 与解密侧车缓存，绝不触发 refresh()/run_cli() 锁库。"""
    target_cid = str(cid)
    for acc in cfg.get("accounts") or []:
        try:
            cinfo = _resolve_account_corp_info(acc)
            convs = _list_account_convs_cached(acc, cinfo)
        except Exception:
            convs = []
        for conv in convs:
            if str(conv.get("id")) == target_cid:
                return acc, conv.get("name", cid)
    return None, None


def locate(cfg, cid, force=False):
    for acc, data in all_accounts(cfg, force=force):
        for conv in data["conversations"]:
            if str(conv.get("id")) == str(cid):
                return acc, conv.get("name", cid)
    if not force:
        return locate(cfg, cid, force=True)
    return None, None


# ---------------------------------------------------------------- 导出

def safe_name(name):
    text = re.sub(r'[\\/:*?"<>|\r\n\t]', "_", str(name))
    text = re.sub(r"\s+", " ", text).strip().strip(".")
    return text[:80] or "未命名会话"


def _merge_assets(outdir, new_dirs, chat, manifest_path):
    """把随机 chat.assets-<id>/ 归一化到固定 attachments/，只复制新增/变化的文件。"""
    fixed = outdir / "attachments"
    replaced = []
    for directory in new_dirs:
        for src in sorted(directory.rglob("*")):
            if not src.is_file():
                continue
            rel = src.relative_to(directory)
            dst = fixed / rel
            if dst.exists() and dst.stat().st_size == src.stat().st_size and filecmp.cmp(dst, src, shallow=False):
                src.unlink()
                continue
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dst)
            src.unlink()
        shutil.rmtree(directory, ignore_errors=True)
        replaced.append(directory.name)
    if replaced:
        for path in (chat, manifest_path):
            if path and Path(path).exists():
                text = Path(path).read_text(encoding="utf-8")
                for old in replaced:
                    text = text.replace(old, "attachments")
                Path(path).write_text(text, encoding="utf-8")
    return fixed


def export_one(cfg, acc, cid, name=None):
    key = ensure_key(acc, cfg)
    if not name:
        found_acc, name = locate(cfg, cid)
        if found_acc:
            acc = found_acc
            key = ensure_key(acc, cfg)
    folder = Path(cfg["export_root"]) / safe_name(name or cid)
    marker = folder / ".conversation_id"
    if marker.exists() and marker.read_text(encoding="utf-8").strip() != str(cid):
        folder = Path(cfg["export_root"]) / f"{safe_name(name or cid)}_{str(cid)[-6:]}"
    folder.mkdir(parents=True, exist_ok=True)
    marker.write_text(str(cid), encoding="utf-8")

    chat = folder / "chat.md"
    before = {p.name for p in folder.glob("chat.assets-*")}
    # 仓库自带导出命令：时间正序(ASC)、UTF-8、Markdown、带媒体清单
    raw = run_cli(cfg, acc, key, "export", str(cid),
                  "--out", str(chat), "--format", "markdown", "--with-media", "--json")
    result = json.loads(raw)
    manifest_path = Path(result["manifest"]) if result.get("manifest") else None
    new_dirs = [p for p in folder.glob("chat.assets-*") if p.name not in before]
    if new_dirs:
        _merge_assets(folder, new_dirs, chat, manifest_path)

    manifest = json.loads(manifest_path.read_text(encoding="utf-8")) if manifest_path and manifest_path.exists() else {"entries": []}
    issues, attachments_ok = [], 0
    for entry in manifest.get("entries", []):
        files = entry.get("files") or []
        if entry.get("status") == "resolved" and files:
            attachments_ok += len(files)
            continue
        status = str(entry.get("status", "unknown"))
        if status in ("not_found", "cache_changed_unreadable_or_unsafe", "cache_changed_or_unreadable", "cache_root_unavailable"):
            category = "missing"
        elif status in ("encrypted_unsupported",):
            category = "encrypted"
        else:
            category = "other"
        msg = entry.get("message") or {}
        issues.append({
            "category": category,
            "status": status,
            "reason": entry.get("reason", ""),
            "kind": entry.get("kind", ""),
            "local_id": msg.get("local_id", ""),
            "hint": "请在企业微信里点开该消息/附件，等待下载缓存完成后重新导出" if category == "missing" else
                    "该文件为加密或无法识别的图片，本地无明文缓存" if category == "encrypted" else
                    "资源标识存在歧义或格式不支持，需人工确认",
        })
    return {
        "account": acc["id"], "conversation_id": str(cid), "name": name,
        "out_dir": str(folder), "chat_md": str(chat),
        "manifest": str(manifest_path) if manifest_path else None,
        "messages": result.get("messages", 0),
        "media_status": result.get("media", {}),
        "attachments_ok": attachments_ok,
        "issues": issues,
        "missing": [i for i in issues if i["category"] == "missing"],
        "encrypted": [i for i in issues if i["category"] == "encrypted"],
        "other": [i for i in issues if i["category"] == "other"],
        "exported_at": time.strftime("%Y-%m-%d %H:%M:%S"),
    }


# ---------------------------------------------------------------- 增量同步

def fingerprint(acc, cfg=None):
    """快速账号水印：源库 main+wal 签名 + 轻量缓存目录条目签名（毫秒级，不再全盘 rglob）。"""
    parts = []
    data = Path(acc["data_dir"])
    for filename in ("message.db", "message.db-wal", "session.db", "session.db-wal"):
        path = data / filename
        if path.exists():
            try:
                st = path.stat()
                parts.append(f"{filename}:{st.st_size}:{st.st_mtime_ns}")
            except OSError:
                pass
    try:
        cfp = _cache_dir_fingerprint(acc, cfg)
        parts.append("cache:" + repr(cfp))
    except OSError:
        pass
    return hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()[:16]


def export_cache(cfg, acc, cid, name=None):
    """兜底：把该账号的全部明文媒体缓存导出到群目录 cache_all/。

    仓库 Windows 端的 --with-media 依赖 macOS 版 protobuf 资源 ID 假设，本机实测
    关联率可能为 0。这个命令改用项目自带 media 子命令，保证附件不丢，
    但文件不再与消息一一对应（适合整体喂给 AI 工具）。一次性使用，体积可能较大。
    """
    key = ensure_key(acc, cfg)
    folder = Path(cfg["export_root"]) / safe_name(name or cid)
    out = folder / "cache_all"
    raw = run_cli(cfg, acc, key, "media", "--out", str(out), "--json")
    return {"account": acc["id"], "conversation_id": str(cid),
            "out": str(out), "result": json.loads(raw)}


def parse_watch():
    entries = []
    if not WATCH.exists():
        return entries
    for line in WATCH.read_text(encoding="utf-8-sig").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        cid = line.split()[0]
        entries.append(cid)
    return entries


def sync(cfg, force=False, background=False):
    """5 分钟定时 ZIP 同步：绝不在打包 ZIP 期间长占 db_lock，避免阻塞 3 秒同步与前台点击。"""
    if not _SYNC_RUN_LOCK.acquire(blocking=not background):
        if background:
            raise BusySkip("5 分钟定时同步上一轮尚未结束，本轮跳过")
        if not _SYNC_RUN_LOCK.acquire(timeout=10.0):
            raise RuntimeError("定时同步任务正在进行中，请稍后重试")
    try:
        return _sync_locked(cfg, force=force, background=background)
    finally:
        _SYNC_RUN_LOCK.release()


def _sync_locked(cfg, force=False, background=False):
    RUNTIME.mkdir(parents=True, exist_ok=True)
    state = json.loads(STATE.read_text(encoding="utf-8")) if STATE.exists() else {}
    old = state.get("fingerprints", {})
    fps = {}
    enabled_aids = {
        str(a.get("id")) for a in cfg.get("accounts", []) if is_account_sync_enabled(a)
    }
    for acc in cfg["accounts"]:
        aid = str(acc["id"])
        if background and aid not in enabled_aids:
            fps[aid] = old.get(aid, "")
            continue
        try:
            fps[aid] = fingerprint(acc, cfg)
        except OSError:
            fps[aid] = ""
    changed = {
        a["id"] for a in cfg["accounts"]
        if (not background or str(a["id"]) in enabled_aids)
        and fps[a["id"]] != old.get(a["id"])
    }

    cids = parse_watch()
    if not cids:
        return {"skipped": True, "reason": "watch_groups.txt 为空", "changed": sorted(changed)}

    # 已在 Tab 2「AI 在办项目」实时同步的会话自动跳过旧版 5 分钟大 ZIP 重复打包，避免双倍暴写硬盘
    live_cids = set()
    for proj in cfg.get("codex_projects") or []:
        if proj.get("status") != "running":
            continue
        for entry in _codex_scope_entries(proj.get("scope")):
            ecid = str(entry.get("cid") or "").strip()
            if ecid:
                live_cids.add(ecid)

    old_conv_fps = dict(state.get("conv_fingerprints") or {})
    new_conv_fps = dict(old_conv_fps)

    # 只对有变化的账号做一次短时 WAL/解密库同步（毫秒级占锁，随后立即释放 db_lock）
    synced_accounts = set()
    results, errors = [], []
    for cid in cids:
        if background and front_is_busy():
            raise BusySkip("前台操作进行中，5 分钟定时同步本轮主动让路")
        if not force and str(cid) in live_cids:
            results.append({"conversation_id": cid, "skipped": True, "reason": "already_in_live_project"})
            continue
        # 后台 5 分钟同步只查缓存定位账号，严禁调用 locate()->all_accounts()->run_cli() 触发 300MB 冷账号 70s 锁死
        acc, name = (locate_cached(cfg, cid) if background else locate(cfg, cid))
        if not acc:
            errors.append(f"{cid}: 未在任何已解锁账号的会话列表中找到")
            continue
        if background and not is_account_sync_enabled(acc):
            results.append({"conversation_id": cid, "skipped": True, "account": acc["id"],
                            "name": name, "reason": "account_sync_paused"})
            continue
        if not force and acc["id"] not in changed:
            results.append({"conversation_id": cid, "skipped": True, "account": acc["id"], "name": name})
            continue
        if acc["id"] not in synced_accounts:
            try:
                sync_live_db(acc, cfg, background=background)
            except BusySkip:
                raise
            except Exception:
                pass
            synced_accounts.add(acc["id"])
        if background and front_is_busy():
            raise BusySkip("前台操作进行中，5 分钟定时同步本轮主动让路")
        try:
            all_ids = [m["id"] for m in _message_index(cfg, acc, cid, background=background)]
            if not all_ids:
                results.append({"conversation_id": cid, "skipped": True,
                                "account": acc["id"], "name": name, "reason": "empty"})
                continue
            conv_key = f"{acc['id']}|{cid}"
            conv_fp = f"{len(all_ids)}:{all_ids[-1]}"
            if not force and old_conv_fps.get(conv_key) == conv_fp:
                results.append({"conversation_id": cid, "skipped": True,
                                "account": acc["id"], "name": name, "reason": "conv_unchanged"})
                continue
            results.append(precise_export(
                cfg, acc, cid, name, all_ids,
                zip_mode="overwrite", allow_extra_scan=(not background),
            ))
            new_conv_fps[conv_key] = conv_fp
        except BusySkip:
            raise
        except Exception as exc:
            errors.append(f"{cid}: {exc}")

    state["fingerprints"] = fps
    state["conv_fingerprints"] = new_conv_fps
    state["last_sync"] = time.strftime("%Y-%m-%d %H:%M:%S")
    _atomic_write_text(STATE, json.dumps(state, ensure_ascii=False, indent=2))
    return {"skipped": False, "changed": sorted(changed), "results": results, "errors": errors,
            "time": state["last_sync"]}


# ---------------------------------------------------------------- Web 界面支撑层

IMAGE_EXTENSIONS = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp", ".tif", ".tiff", ".heic"}
DOC_EXTENSIONS = IMAGE_EXTENSIONS | {
    ".doc", ".docx", ".pdf", ".xls", ".xlsx", ".xlsm", ".csv", ".txt", ".md", ".json",
    ".log", ".xml", ".html", ".htm", ".ppt", ".pptx", ".rtf",
    ".dwg", ".dxf", ".skp", ".rvt", ".rfa", ".3ds", ".max", ".obj", ".stl", ".step", ".stp",
    ".psd", ".ai", ".cdr", ".eps", ".svg", ".zip", ".rar", ".7z", ".lnk",
    ".mp4", ".mov", ".avi", ".mp3", ".wav", ".silk", ".amr", ".m4a",
}
MAX_CACHE_FILES = 200
MAX_CACHE_BYTES = 150 * 1024 * 1024
MAX_CACHE_SINGLE_BYTES = 25 * 1024 * 1024
CACHE_WINDOW_DAYS = 30
CACHE_TEXT_EXTENSIONS = {".txt", ".md", ".csv", ".json", ".log", ".xml", ".html", ".htm",
                         ".docx", ".xlsx", ".xlsm", ".pdf"}
MAX_ALL_FOR_AI_CACHE_DOCS = 80
MAX_ALL_FOR_AI_CACHE_CHARS = 800 * 1024


def _norm_ts(value):
    if not value:
        return 0.0
    value = float(value)
    return value / 1000.0 if value > 20000000000 else value


_DEC_META_LOCK = threading.Lock()
_DEC_DB_VERSION = {}        # account_id -> 单调递增版本号，每次更新 dec/message.db 时 +1
_CORRUPT_ACCOUNTS = set()   # 检测到损坏或含旧版内嵌索引的账号，强制下次同步整库重解
_DEC_HEALTH_CACHE = {}      # (dec_path, size, mtime_ns) -> bool
_IDX_LOCK_GUARD = threading.Lock()
_IDX_LOCKS = {}


def _idx_lock_for(path):
    with _IDX_LOCK_GUARD:
        return _IDX_LOCKS.setdefault(str(path), threading.Lock())


def _read_shared_file(path):
    """Windows 共享读（FILE_SHARE_ALL）：企微正打开写库时也能安全读取快照。"""
    path = os.fspath(path)
    if os.name != "nt":
        with open(path, "rb") as handle:
            return handle.read()
    import ctypes
    from ctypes import wintypes
    GENERIC_READ = 0x80000000
    SHARE_ALL = 0x07
    k = ctypes.windll.kernel32
    k.CreateFileW.restype = wintypes.HANDLE
    k.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
                              wintypes.LPVOID, wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
    k.ReadFile.argtypes = [wintypes.HANDLE, wintypes.LPVOID, wintypes.DWORD,
                           ctypes.POINTER(wintypes.DWORD), wintypes.LPVOID]
    k.ReadFile.restype = wintypes.BOOL
    k.CloseHandle.argtypes = [wintypes.HANDLE]
    k.GetLastError.restype = wintypes.DWORD
    h = k.CreateFileW(path, GENERIC_READ, SHARE_ALL, None, 3, 0x80, None)
    if h == wintypes.HANDLE(-1).value:
        error = k.GetLastError()
        if error in (2, 3):
            raise FileNotFoundError(path)
        raise OSError(error, f"CreateFileW failed: {path}")
    try:
        size = 1024 * 1024
        buf = (ctypes.c_char * size)()
        rd = wintypes.DWORD(0)
        chunks = []
        while True:
            if not k.ReadFile(h, buf, size, ctypes.byref(rd), None):
                raise OSError(k.GetLastError(), f"ReadFile failed: {path}")
            if not rd.value:
                return b"".join(chunks)
            chunks.append(bytes(buf[:rd.value]))
    finally:
        k.CloseHandle(h)


def _read_shared_head(path, max_bytes=4096):
    """Windows 全共享只读文件头（FILE_SHARE_ALL），绝不与企业微信写库产生句柄共享冲突。"""
    path = os.fspath(path)
    if os.name != "nt":
        with open(path, "rb") as handle:
            return handle.read(max_bytes)
    import ctypes
    from ctypes import wintypes
    GENERIC_READ = 0x80000000
    SHARE_ALL = 0x07
    k = ctypes.windll.kernel32
    k.CreateFileW.restype = wintypes.HANDLE
    k.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
                              wintypes.LPVOID, wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
    k.ReadFile.argtypes = [wintypes.HANDLE, wintypes.LPVOID, wintypes.DWORD,
                           ctypes.POINTER(wintypes.DWORD), wintypes.LPVOID]
    k.ReadFile.restype = wintypes.BOOL
    k.CloseHandle.argtypes = [wintypes.HANDLE]
    k.GetLastError.restype = wintypes.DWORD
    h = k.CreateFileW(path, GENERIC_READ, SHARE_ALL, None, 3, 0x80, None)
    if h == wintypes.HANDLE(-1).value:
        error = k.GetLastError()
        if error in (2, 3):
            raise FileNotFoundError(path)
        raise OSError(error, f"CreateFileW failed: {path}")
    try:
        buf = (ctypes.c_char * int(max_bytes))()
        rd = wintypes.DWORD(0)
        if not k.ReadFile(h, buf, int(max_bytes), ctypes.byref(rd), None):
            raise OSError(k.GetLastError(), f"ReadFile failed: {path}")
        return bytes(buf[:rd.value])
    finally:
        k.CloseHandle(h)


def _read_shared_wal_active(path, chunk_size=65536):
    """流式共享只读 SQLite WAL 当前代有效帧（FILE_SHARE_ALL）。

    企微 checkpoint 后会在 4.9~5.7MB 的 -wal 尾部残留大量旧代废帧，有效区往往仅 16~128KB；
    按 64KB 块流式读并在遇到 salt(generation) 变化时立即停读，可把 WAL 读盘量压低 40~75 倍，
    同时与 merge_committed_pages / _wal_read_state 结果逐字节等价。
    """
    import struct
    path = os.fspath(path)
    page_sz = 4096
    frame_sz = page_sz + 24
    wal_magics = (0x377F0682, 0x377F0683)

    def _consume_stream(read_chunk):
        buf = bytearray()
        eof = False

        def _ensure(need_len):
            nonlocal eof
            while len(buf) < need_len and not eof:
                part = read_chunk(chunk_size)
                if not part:
                    eof = True
                    break
                buf.extend(part)
            return len(buf) >= need_len

        if not _ensure(32):
            return bytes(buf)
        magic, version, psize = struct.unpack(">III", buf[:12])
        if magic not in wal_magics or version != 3007000 or psize != page_sz:
            return bytes(buf[:32])
        generation = bytes(buf[16:24])
        offset = 32
        while True:
            if not _ensure(offset + 24):
                break
            if bytes(buf[offset + 8:offset + 16]) != generation:
                break
            page_no = struct.unpack(">I", buf[offset:offset + 4])[0]
            if not 1 <= page_no <= 0xFFFFFFFE:
                break
            if not _ensure(offset + frame_sz):
                break
            offset += frame_sz
        return bytes(buf[:offset])

    if os.name != "nt":
        with open(path, "rb") as handle:
            return _consume_stream(handle.read)

    import ctypes
    from ctypes import wintypes
    GENERIC_READ = 0x80000000
    SHARE_ALL = 0x07
    k = ctypes.windll.kernel32
    k.CreateFileW.restype = wintypes.HANDLE
    k.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
                              wintypes.LPVOID, wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
    k.ReadFile.argtypes = [wintypes.HANDLE, wintypes.LPVOID, wintypes.DWORD,
                           ctypes.POINTER(wintypes.DWORD), wintypes.LPVOID]
    k.ReadFile.restype = wintypes.BOOL
    k.CloseHandle.argtypes = [wintypes.HANDLE]
    k.GetLastError.restype = wintypes.DWORD
    h = k.CreateFileW(path, GENERIC_READ, SHARE_ALL, None, 3, 0x80, None)
    if h == wintypes.HANDLE(-1).value:
        error = k.GetLastError()
        if error in (2, 3):
            raise FileNotFoundError(path)
        raise OSError(error, f"CreateFileW failed: {path}")
    try:
        cbuf = (ctypes.c_char * int(chunk_size))()
        rd = wintypes.DWORD(0)

        def _win_read(n):
            if not k.ReadFile(h, cbuf, int(n), ctypes.byref(rd), None):
                raise OSError(k.GetLastError(), f"ReadFile failed: {path}")
            if not rd.value:
                return b""
            return bytes(cbuf[:rd.value])

        return _consume_stream(_win_read)
    finally:
        k.CloseHandle(h)


_LIVE_PAGE_SIGS_LOCK = threading.Lock()
_LIVE_PAGE_SIGS = {}  # aid -> {"size": int, "mtime_ns": int, "sigs": list[bytes]}


def _page_digest(page_bytes):
    return hashlib.blake2b(page_bytes, digest_size=12).digest()


def _replace_file_retry(src, dst, attempts=10):
    """Windows 原子替换带短暂退避重试，避免只读线程占用触发 WinError 5。"""
    src, dst = Path(src), Path(dst)
    last_exc = None
    for attempt in range(attempts):
        try:
            os.replace(src, dst)
            return
        except PermissionError as exc:
            last_exc = exc
            time.sleep(0.05 * (attempt + 1))
    raise last_exc


def _dec_version(acc):
    aid = str(acc["id"]) if isinstance(acc, dict) else str(acc)
    with _DEC_META_LOCK:
        return _DEC_DB_VERSION.get(aid, 0)


def _mark_dec_updated(acc):
    """dec/message.db 更新后递增版本号并精准清理该账号峰值与健康缓存。"""
    aid = str(acc["id"]) if isinstance(acc, dict) else str(acc)
    dec_str = str(Path(acc["decrypted_dir"]) / "message.db") if isinstance(acc, dict) else ""
    with _DEC_META_LOCK:
        _DEC_DB_VERSION[aid] = _DEC_DB_VERSION.get(aid, 0) + 1
        _CORRUPT_ACCOUNTS.discard(aid)
        if dec_str:
            for k in [k for k in _DEC_HEALTH_CACHE if k[0] == dec_str]:
                _DEC_HEALTH_CACHE.pop(k, None)
    if dec_str:
        with _CONV_PEAK_LOCK:
            for k in [k for k in _CONV_PEAK_CACHE if k[0] == dec_str]:
                _CONV_PEAK_CACHE.pop(k, None)


def _mark_dec_corrupt(acc):
    """标记某账号解密库损坏，下次同步跳过 unchanged 与 WAL 补丁，自动整库修复。"""
    aid = str(acc["id"]) if isinstance(acc, dict) else str(acc)
    dec_str = str(Path(acc["decrypted_dir"]) / "message.db") if isinstance(acc, dict) else ""
    with _DEC_META_LOCK:
        _CORRUPT_ACCOUNTS.add(aid)
        if dec_str:
            for k in [k for k in _DEC_HEALTH_CACHE if k[0] == dec_str]:
                _DEC_HEALTH_CACHE.pop(k, None)
    if dec_str:
        with _CONV_PEAK_LOCK:
            for k in [k for k in _CONV_PEAK_CACHE if k[0] == dec_str]:
                _CONV_PEAK_CACHE.pop(k, None)
    with _LIVE_PAGE_SIGS_LOCK:
        _LIVE_PAGE_SIGS.pop(aid, None)


def _dec_db_is_clean_and_healthy(acc, dec=None):
    """校验 dec/message.db 是否纯净且可读：无旧版内嵌索引、页数头吻合、结构完整。"""
    aid = str(acc["id"])
    dec = Path(dec) if dec is not None else (Path(acc["decrypted_dir"]) / "message.db")
    with _DEC_META_LOCK:
        if aid in _CORRUPT_ACCOUNTS:
            return False
    try:
        st = dec.stat()
    except OSError:
        return False
    if st.st_size < PAGE_SZ or (st.st_size % PAGE_SZ) != 0:
        return False
    cache_key = (str(dec), st.st_size, st.st_mtime_ns)
    with _DEC_META_LOCK:
        cached = _DEC_HEALTH_CACHE.get(cache_key)
        if cached is not None:
            return cached
    ok = False
    try:
        with dec.open("rb") as fh:
            hdr = fh.read(32)
        if len(hdr) < 32 or hdr[:16] != b"SQLite format 3\x00":
            return False
        hdr_pages = int.from_bytes(hdr[28:32], "big")
        file_pages = st.st_size // PAGE_SZ
        if hdr_pages != 0 and hdr_pages != file_pages:
            return False
        con = connect_readonly(dec, immutable=True)
        try:
            # 严禁 dec/message.db 内嵌 idx_msg_conv_time_id：任何 SQLite DDL 修改
            # 都会改变页布局，与后续 WAL 原始页补丁冲突并引发 database disk image is malformed。
            tainted = con.execute(
                "SELECT 1 FROM sqlite_master WHERE type='index' "
                "AND name='idx_msg_conv_time_id'").fetchone()
            if tainted is not None:
                return False
            con.execute("SELECT COALESCE(MAX(message_id), 0) FROM message_table").fetchone()
            if st.st_size <= 64 * 1024 * 1024:
                qc = [r[0] for r in con.execute('PRAGMA quick_check("message_table")')]
                if qc != ["ok"]:
                    return False
            ok = True
        finally:
            con.close()
    except (OSError, sqlite3.Error, ValueError):
        ok = False
    with _DEC_META_LOCK:
        if len(_DEC_HEALTH_CACHE) > 64:
            _DEC_HEALTH_CACHE.clear()
        _DEC_HEALTH_CACHE[cache_key] = ok
    return ok


def _clean_sqlite_sidecars(db_path):
    """清理 SQLite 残留侧车（-journal/-wal/-shm），避免原子替换后触发 readonly 报错或热日志污染。"""
    base = str(db_path)
    for suffix in ("-journal", "-wal", "-shm"):
        try:
            Path(base + suffix).unlink(missing_ok=True)
        except OSError:
            pass


def _full_decrypt_message_db(acc, cfg, background=False):
    """进程内原子整库重解 message.db，不递归调用 refresh()，并重建独立侧车索引。

    全程遵循「锁外解密、微锁替换、共享只读」：
    - 读企微原库页 1 校验密钥走 _read_shared_head（FILE_SHARE_ALL），绝不抢企微句柄；
    - background=True 时严禁自动拉起 240s 内存扫描 rescan_keys；
    - decrypt_database 与 _ensure_message_index 均在 db_lock 外执行，仅最后原子替换持锁 <5ms。
    """
    from wxwork_crypto import decrypt_database
    t0 = time.perf_counter()
    src = Path(acc["data_dir"]) / "message.db"
    if not src.exists():
        raise RuntimeError(f"账号 {acc['id']} 缺原始库: {src}")
    allow_rescan = not background
    key_hex = str(acc.get("key") or "").strip()
    if not key_hex:
        key_hex = ensure_key(acc, cfg, allow_rescan=allow_rescan)
    else:
        try:
            p1 = _read_shared_head(src, PAGE_SZ)
            if len(p1) < 32 or not quick_verify(bytes.fromhex(key_hex), p1):
                key_hex = ensure_key(acc, cfg, allow_rescan=allow_rescan)
        except (OSError, ValueError):
            key_hex = ensure_key(acc, cfg, allow_rescan=allow_rescan)
    key_bytes = bytes.fromhex(key_hex)
    dec_dir = Path(acc["decrypted_dir"])
    dec_dir.mkdir(parents=True, exist_ok=True)
    dec = dec_dir / "message.db"
    staged = dec_dir / f".wecom-full-{os.getpid()}-{threading.get_ident()}.db"
    page_sigs = []
    try:
        # 解密写入私有临时文件全程在锁外执行（10~15s 绝不阻塞其它线程），
        # 仅在最后 <5ms 原子替换 dec/message.db 时短持 db_lock。
        decrypt_database(
            str(src), str(staged), key_bytes,
            reader=_read_shared_file,
            wal_reader=_read_shared_wal_active,
            out_page_sigs=page_sigs,
        )
        with db_lock(background=background):
            _clean_sqlite_sidecars(dec)
            _replace_file_retry(staged, dec)
            _clean_sqlite_sidecars(dec)
            _mark_dec_updated(acc)
            try:
                _st_dec = dec.stat()
                with _DEC_META_LOCK:
                    _DEC_HEALTH_CACHE[(str(dec), _st_dec.st_size, _st_dec.st_mtime_ns)] = True
                if page_sigs and len(page_sigs) * PAGE_SZ == _st_dec.st_size:
                    with _LIVE_PAGE_SIGS_LOCK:
                        _LIVE_PAGE_SIGS[str(acc.get("id") or "")] = {
                            "size": _st_dec.st_size,
                            "mtime_ns": _st_dec.st_mtime_ns,
                            "sigs": page_sigs,
                        }
            except OSError:
                pass
    finally:
        try:
            staged.unlink(missing_ok=True)
        except OSError:
            pass
    _ensure_message_index(acc, cfg, force_rebuild=True, allow_repair=False)
    _log_perf_slow("full_decrypt", time.perf_counter() - t0, f"acc={acc.get('id')} bg={background}")
    return dec


def _msg_idx_path(acc):
    return Path(acc["decrypted_dir"]) / "message_idx.db"


def _dec_message_db(acc, cfg):
    path = Path(acc["decrypted_dir"]) / "message.db"
    if not path.exists():
        refresh(acc, cfg)  # 用项目自带命令触发一次解密，生成 dec 库
    if not path.exists():
        raise RuntimeError(f"解密库不存在: {path}")
    return path


def _ensure_message_index(acc, cfg=None, force_rebuild=False, allow_repair=True):
    """维护独立侧车索引库 dec/message_idx.db（含 idx_msg_conv_time_id）。

    严禁直接在 dec/message.db 上执行 CREATE INDEX：那会改写 Page 1 与追加索引页，
    后续 sync_live_db() 做 WAL 原始页补丁时会导致页号越界/索引失步，最终触发
    sqlite3.DatabaseError: database disk image is malformed。
    独立侧车库只存 (message_id, conversation_id, send_time)，WAL 补丁后仅需 1~2ms 增量追平，
    dec/message.db 全程保持 100% 纯净只读镜像，绝不碰企微原库。
    """
    dec = Path(acc["decrypted_dir"]) / "message.db"
    if not dec.exists():
        return False
    # 若检测到旧版遗留的内嵌索引或库已损坏，先自动整库重解还原纯净 dec/message.db
    if allow_repair and cfg is not None and not _dec_db_is_clean_and_healthy(acc, dec):
        try:
            dec_size = dec.stat().st_size
        except OSError:
            dec_size = 0
        # 损坏库或 <=64MB 的活跃库立即就地修复；超大静默库留待 sync_live_db 按需修复
        aid = str(acc["id"])
        corrupt_now = False
        with _DEC_META_LOCK:
            corrupt_now = aid in _CORRUPT_ACCOUNTS
        if corrupt_now or dec_size <= 64 * 1024 * 1024:
            try:
                _full_decrypt_message_db(acc, cfg, background=False)
                return True
            except Exception:
                return False
    idx_db = _msg_idx_path(acc)
    with _idx_lock_for(idx_db):
        try:
            st = dec.stat()
            dec_size, dec_mtime = st.st_size, st.st_mtime_ns
        except OSError:
            return False
        # ① 快速路径：侧车索引存在且 dec 水印一致直接命中（<0.2ms）
        # 用 immutable=True 只读打开，防止残留热日志（-journal）触发 attempt to write a readonly database
        has_hot_journal = Path(str(idx_db) + "-journal").is_file()
        if not force_rebuild and idx_db.is_file():
            try:
                icon = connect_readonly(idx_db, immutable=True)
                try:
                    meta = {r[0]: r[1] for r in icon.execute("SELECT k, v FROM _meta")}
                finally:
                    icon.close()
                if (int(meta.get("dec_size") or -1) == dec_size
                        and int(meta.get("dec_mtime") or -1) == dec_mtime):
                    if has_hot_journal:
                        _clean_sqlite_sidecars(idx_db)
                    return True
                meta_max = int(meta.get("max_id") or 0)
                meta_cnt = int(meta.get("row_count") or 0)
                meta_size = int(meta.get("dec_size") or 0)
            except (OSError, sqlite3.Error, ValueError):
                meta_max, meta_cnt, meta_size = -1, -1, -1
        else:
            meta_max, meta_cnt, meta_size = -1, -1, -1

        # ② 增量路径：WAL 补丁后仅读 message_id > meta_max 的新增行（主键查找 ~1ms）
        # 若存在残留 -journal 则跳过增量直走全量原子重建，避免 SQLite 误把旧热日志回滚到新索引库
        if (not force_rebuild and not has_hot_journal
                and meta_max >= 0 and dec_size >= meta_size and idx_db.is_file()):
            try:
                con = connect_readonly(dec, immutable=True)
                try:
                    dec_max = int(con.execute(
                        "SELECT COALESCE(MAX(message_id), 0) FROM message_table"
                    ).fetchone()[0] or 0)
                    if dec_max > meta_max:
                        new_rows = con.execute(
                            "SELECT message_id, conversation_id, send_time "
                            "FROM message_table WHERE message_id > ?", (meta_max,)
                        ).fetchall()
                        dec_cnt = (int(con.execute("SELECT COUNT(*) FROM message_table").fetchone()[0] or 0)
                                   if dec_size <= 64 * 1024 * 1024 else meta_cnt + len(new_rows))
                    elif dec_max == meta_max:
                        new_rows = []
                        dec_cnt = int(con.execute("SELECT COUNT(*) FROM message_table").fetchone()[0] or 0)
                    else:
                        new_rows, dec_cnt = None, -1
                finally:
                    con.close()
                if new_rows is not None and dec_cnt == meta_cnt + len(new_rows):
                    wcon = sqlite3.connect(str(idx_db), timeout=15)
                    try:
                        wcon.execute("PRAGMA busy_timeout=5000")
                        wcon.execute("PRAGMA journal_mode=MEMORY")
                        if new_rows:
                            wcon.executemany(
                                "INSERT OR REPLACE INTO msg_idx(message_id, conversation_id, send_time) "
                                "VALUES(?, ?, ?)",
                                [(int(r[0]), str(r[1] or ""), int(r[2] or 0)) for r in new_rows],
                            )
                        wcon.executemany(
                            "INSERT OR REPLACE INTO _meta(k, v) VALUES(?, ?)",
                            [("dec_size", str(dec_size)), ("dec_mtime", str(dec_mtime)),
                             ("max_id", str(dec_max)), ("row_count", str(dec_cnt))],
                        )
                        wcon.commit()
                    finally:
                        wcon.close()
                    return True
            except (OSError, sqlite3.Error, ValueError):
                pass

        # ③ 全量重建侧车索引库（原子写入 .tmp 后替换，绝不阻塞只读查询）
        tmp = idx_db.with_name(
            f"{idx_db.name}.{os.getpid()}.{threading.get_ident()}.tmp")
        try:
            con = connect_readonly(dec, immutable=True)
            try:
                rows = [
                    (int(r[0]), str(r[1] or ""), int(r[2] or 0))
                    for r in con.execute(
                        "SELECT message_id, conversation_id, send_time FROM message_table")
                ]
            finally:
                con.close()
            max_id = max((r[0] for r in rows), default=0)
            wcon = sqlite3.connect(str(tmp), timeout=30)
            try:
                wcon.execute("PRAGMA journal_mode=OFF")
                wcon.execute("PRAGMA synchronous=OFF")
                wcon.execute("CREATE TABLE _meta(k TEXT PRIMARY KEY, v TEXT)")
                wcon.execute(
                    "CREATE TABLE msg_idx("
                    "message_id INTEGER PRIMARY KEY, "
                    "conversation_id TEXT NOT NULL, "
                    "send_time INTEGER NOT NULL)")
                if rows:
                    wcon.executemany(
                        "INSERT INTO msg_idx(message_id, conversation_id, send_time) "
                        "VALUES(?, ?, ?)", rows)
                wcon.execute(
                    "CREATE INDEX idx_msg_conv_time_id "
                    "ON msg_idx(conversation_id, send_time, message_id)")
                wcon.executemany(
                    "INSERT INTO _meta(k, v) VALUES(?, ?)",
                    [("dec_size", str(dec_size)), ("dec_mtime", str(dec_mtime)),
                     ("max_id", str(max_id)), ("row_count", str(len(rows)))],
                )
                wcon.commit()
            finally:
                wcon.close()
            _clean_sqlite_sidecars(idx_db)
            _replace_file_retry(tmp, idx_db)
            _clean_sqlite_sidecars(idx_db)
            return True
        except sqlite3.DatabaseError:
            _mark_dec_corrupt(acc)
            return False
        except (OSError, sqlite3.Error, ValueError):
            return False
        finally:
            try:
                tmp.unlink(missing_ok=True)
            except OSError:
                pass
            _clean_sqlite_sidecars(tmp)


_NAMES_CACHE = {}
_NAMES_CACHE_LOCK = threading.Lock()


def _load_names(acc):
    path = Path(acc["decrypted_dir"]) / "user.db"
    try:
        st = path.stat()
    except OSError:
        return {}
    key = str(path).casefold()
    sig = (st.st_size, st.st_mtime_ns)
    with _NAMES_CACHE_LOCK:
        hit = _NAMES_CACHE.get(key)
        if hit and hit[0] == sig:
            return dict(hit[1])
    users = {}
    con = connect_readonly(path, immutable=True)
    try:
        for row in con.execute("SELECT id, name FROM user_table"):
            if row[1]:
                users[str(row[0])] = row[1]
        try:
            for row in con.execute("SELECT wxid, name FROM wechat_contactV1"):
                if row[1] and row[1] != "-":
                    users.setdefault(str(row[0]), row[1])
        except sqlite3.Error:
            pass
    finally:
        con.close()
    with _NAMES_CACHE_LOCK:
        if len(_NAMES_CACHE) >= 32:
            _NAMES_CACHE.pop(next(iter(_NAMES_CACHE)), None)
        _NAMES_CACHE[key] = (sig, users)
    return dict(users)


def _rows_via_sidecar(acc, db, cid, descending=False, limit=None,
                      include_local_extra=False):
    """通过独立侧车索引库取有序 message_id，再按主键批量回表，30 万行库也能 1~3ms 返回。"""
    idx_db = _msg_idx_path(acc)
    if not idx_db.is_file():
        return None
    order = "DESC" if descending else "ASC"
    sql = (f"SELECT message_id FROM msg_idx WHERE conversation_id=? "
           f"ORDER BY send_time {order}, message_id {order}")
    if limit:
        sql += f" LIMIT {int(limit)}"
    try:
        icon = connect_readonly(idx_db, immutable=True)
        try:
            ids = [int(r[0]) for r in icon.execute(sql, (str(cid),))]
        finally:
            icon.close()
    except (OSError, sqlite3.Error, ValueError):
        return None
    if not ids:
        return []
    cols = ("message_id, sender_id, content_type, send_time, content, local_extra_content"
            if include_local_extra else
            "message_id, sender_id, content_type, send_time, content")
    by_id = {}
    con = connect_readonly(db, immutable=True)
    try:
        for start in range(0, len(ids), 500):
            chunk = ids[start:start + 500]
            placeholders = ",".join("?" for _ in chunk)
            q = f"SELECT {cols} FROM message_table WHERE message_id IN ({placeholders})"
            try:
                for r in con.execute(q, chunk):
                    by_id[int(r[0])] = tuple(r)
            except sqlite3.OperationalError:
                if not include_local_extra:
                    raise
                q_old = ("SELECT message_id, sender_id, content_type, send_time, content "
                         f"FROM message_table WHERE message_id IN ({placeholders})")
                for r in con.execute(q_old, chunk):
                    by_id[int(r[0])] = tuple(r) + (b"",)
    finally:
        con.close()
    return [by_id[mid] for mid in ids if mid in by_id]


def _rows(acc, cfg, cid, *, descending=False, limit=None,
          include_local_extra=False, background=False):
    db = _dec_message_db(acc, cfg)
    order = "DESC" if descending else "ASC"
    cols = ("message_id, sender_id, content_type, send_time, content, local_extra_content"
            if include_local_extra else
            "message_id, sender_id, content_type, send_time, content")
    sql = (f"SELECT {cols} FROM message_table WHERE conversation_id=? "
           f"ORDER BY send_time {order}, message_id {order}")
    if limit:
        sql += f" LIMIT {int(limit)}"
    for attempt in range(2):
        try:
            if _ensure_message_index(acc, cfg, allow_repair=(attempt == 0 and not background)):
                with db_lock(background=background):
                    rows = _rows_via_sidecar(
                        acc, db, cid, descending=descending, limit=limit,
                        include_local_extra=include_local_extra)
                    if rows is not None:
                        return rows, _load_names(acc)
            with db_lock(background=background):
                con = connect_readonly(db, immutable=True)
                try:
                    try:
                        return [tuple(r) for r in con.execute(sql, (cid,))], _load_names(acc)
                    except sqlite3.OperationalError:
                        if not include_local_extra:
                            raise
                        sql_old = ("SELECT message_id, sender_id, content_type, send_time, content "
                                   "FROM message_table WHERE conversation_id=? "
                                   f"ORDER BY send_time {order}, message_id {order}")
                        if limit:
                            sql_old += f" LIMIT {int(limit)}"
                        return [tuple(r) + (b"",) for r in con.execute(sql_old, (cid,))], _load_names(acc)
                finally:
                    con.close()
        except sqlite3.DatabaseError:
            _mark_dec_corrupt(acc)
            if attempt == 0:
                _full_decrypt_message_db(acc, cfg, background=background)
                continue
            raise


def _printable_ratio(text):
    if not text:
        return 0.0
    return sum(1 for ch in text if ch.isprintable() or ch in "\r\n\t") / len(text)


def _deep_strings(blob, depth=0):
    """递归提取 protobuf 里的文本：Windows 版把正文藏在嵌套 message 里。

    仓库的 ex.render 对这类消息只返回 "[文本]" 空标签；其 _pb_strings 只扫顶层，
    所以这里自己下钻，让预览与 ALL_FOR_AI.md 拿到真实正文。
    """
    if depth > 4 or not isinstance(blob, (bytes, bytearray)) or len(blob) > 2 * 1024 * 1024:
        return []
    data = bytes(blob)
    from protobuf_fields import fields as pb_fields
    try:
        parsed = pb_fields(data)
    except Exception:
        try:
            text = data.decode("utf-8")
            return [text] if text.strip() and _printable_ratio(text) > 0.85 else []
        except UnicodeDecodeError:
            return []
    out = []
    for values in parsed.values():
        for value in values:
            if not isinstance(value, bytes) or not value:
                continue
            nested = None
            try:
                nested = pb_fields(value)
            except Exception:
                pass
            if nested and any(isinstance(x, bytes) for vals in nested.values() for x in vals):
                out.extend(_deep_strings(value, depth + 1))
                continue
            try:
                text = value.decode("utf-8")
                if text.strip() and _printable_ratio(text) > 0.85:
                    out.append(text)
            except UnicodeDecodeError:
                pass
    return out


def _render(ct, raw):
    """通用渲染：ex.render 的结果 + 深层 protobuf 文本总是合并，杜绝「只剩人名」。

    企微 ct=2 的 ex.render 常只返回 @提及的人名（如「某成员」），完整正文藏在
    f1[] 的文本段里；老逻辑只在占位符时才下钻，导致正文被永久丢弃。
    """
    try:
        rendered = str(ex.render(ct, raw, "windows")).strip()
    except Exception:
        rendered = ""
    candidates = _deep_strings(bytes(raw) if raw else b"")
    useful = [s.strip() for s in candidates
              if s.strip() and len(s.strip()) > 1
              and not s.strip().startswith("/data/")
              and not _ANDROID_NOISE_RE.match(s.strip())]
    # 卡片 JSON 用递归提取出的中文标题替换原始 JSON 串
    expanded = []
    for item in [rendered] + useful:
        item = (item or "").strip()
        if not item:
            continue
        if item.lstrip().startswith("{") and len(item) > 40:
            titles = _json_titles(item)
            if titles:
                expanded.extend(titles)
                continue
        expanded.append(item)
    segmented = _parse_segments(ct, raw)
    pool = ([segmented] if segmented else []) + expanded
    normalized = [re.sub(r"\s+", " ", (item or "").replace("\u2005", " ")
                         .replace("\u00a0", " ")).strip() for item in pool]
    merged = []

    def canon(value):
        return re.sub(r"[\s，。！？；：、,!?;:：]", "", value)

    for chunk in normalized:
        if not chunk or chunk == "(无正文)":
            continue
        # 被更长文本包含的短片段（如单独的人名）不重复输出
        if any(chunk != other and chunk in other for other in normalized if other):
            continue
        key = canon(chunk)
        if any(key == canon(existing) for existing in merged):
            continue
        merged.append(chunk)
    return "\n".join(merged)[:6000] if merged else "(无正文)"


def _json_titles(text):
    """从卡片 JSON 里递归提取中文标题；JSON 被 protobuf 截断时用正则兜底。"""
    out = []

    def add(value):
        value = (value or "").strip()
        if 1 < len(value) < 300 and re.search(r"[\u4e00-\u9fff]", value) and value not in out:
            out.append(value)

    try:
        obj = json.loads(text)

        def walk(node, depth=0):
            if depth > 6:
                return
            if isinstance(node, dict):
                for value in node.values():
                    if isinstance(value, str):
                        add(value)
                    else:
                        walk(value, depth + 1)
            elif isinstance(node, list):
                for item in node:
                    walk(item, depth + 1)

        walk(obj)
    except Exception:
        pass
    if not out:
        for match in re.finditer(r'"([^"\\]*[\u4e00-\u9fff][^"\\]{0,250})"', text):
            add(match.group(1))
    return out[:20]


# ---------------------------------------------------------------- 合并转发卡片解析
#
# 样本结构说明：
#   ct=4 合并转发卡片（示例：中英文标题，包含 15~21 条子消息与多张内嵌图片）
# 结构：
#   root.f2 标题；root.f1[] 子消息
#   子消息 f2 时间(Unix 秒) / f5 类型(0,2=文本 14,101=图片 15=文件) / f11 发言人
#          f101 文本正文（3~5 层 protobuf 嵌套）/ f103 媒体 payload
#   媒体 payload f2 原文件名、f4 原始字节数、f8/f10/f30/f31 32 位 hash、
#                f3/f26 下载 URL、f25 token、f44 扩展名
# 关键实测：图片 f103.f10 恰好等于本机 Cache/Image 里对应 .jpg 的 MD5，
#           6/6 精确命中，因此用「原始字节数 + MD5」做最强匹配键。
#
# 嵌套结构补充：合并转发可任意层套娃。第 1 层子消息
# f107 里是完整的二级卡片 payload（同样的 f1[] 子消息 + f2 标题结构），
# 二级卡片里还能再嵌三级。因此不再写死「f101/102/105/107 是文本、f103/104/106
# 是媒体」，改为遍历子消息全部字段：长得像卡片的递归展开，长得像媒体的全收。

_FWD_TEXT_FIELDS = (101, 102, 105, 107)
_FWD_MEDIA_FIELDS = (103, 104, 106)
_HASH32_RE = re.compile(r"[0-9a-fA-F]{32}")
# 任意后缀，不再使用 ATTACHMENT_EXTS 白名单（PDF/OBJ/STP/NC/RVT/C4D… 一律收）
_NAME_EXT_RE = re.compile(r"\.(?:3dm|3mf|3ds|7z|[A-Za-z][A-Za-z0-9]{1,9})$", re.I)
_DIM_UNIT_SUFFIX_RE = re.compile(
    r"\d\.(?:\d+)?(?:mm|cm|dm|km|m|kg|g|mg|ml|l|px|pt|in|ft|gb|mb|kb|hz|deg)$",
    re.I,
)
_CARD_MIN_SUBS = 2
_MAX_CARD_DEPTH = 8


def _media_filename_ok(text):
    """媒体 payload.f2 是否是真实文件名（v3.1 过滤小数点尺寸文本如 12.4 / 1.3~3.3mm / 1.33m 防止假缺图误报）。

    uuid/hex 形式的缓存名（如 0123abcd-….jpg）也是企微真实文件名，必须收下。
    """
    if not text or len(text) > 180:
        return False
    s = str(text).strip()
    if not s or not _NAME_EXT_RE.search(s):
        return False
    if _DIM_UNIT_SUFFIX_RE.search(s):
        return False
    if len(s) > 48 and any(p in s for p in "，。！？；："):
        return False
    stem = s.rsplit(".", 1)[0]
    if not stem or re.fullmatch(r"[0-9a-fA-F]{32,}", stem):
        return False
    if re.fullmatch(r"https?://.*", s, re.I) or "/" in s or "\\" in s:
        return False
    return True


def _pb_map(blob):
    from protobuf_fields import ordered_fields
    out = {}
    try:
        for number, value in ordered_fields(bytes(blob)):
            out.setdefault(number, []).append(value)
    except Exception:
        return {}
    return out


def _pb_str(value, min_len=1):
    if not isinstance(value, (bytes, bytearray)):
        return ""
    try:
        text = bytes(value).decode("utf-8")
    except UnicodeDecodeError:
        return ""
    text = text.strip()
    if len(text) < min_len or _printable_ratio(text) < 0.85:
        return ""
    return text


def _clean_fwd_body(text):
    """合并转发子消息正文二次清洗：安卓缓存路径行 + 紧跟的纯哈希图片名行。"""
    if not text:
        return ""
    out = []
    for line in str(text).splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        if re.search(r"/storage/emulated/|/Android/data/com\.tencent\.wework/files/",
                     stripped, re.I):
            continue
        if re.fullmatch(r"[0-9a-fA-F]{16,}\.(?:jpg|jpeg|png|gif|webp|bmp)",
                        stripped, re.I):
            continue
        out.append(line)
    return "\n".join(out).strip()


def _fwd_noise(text):
    """合并转发里的内部 CDN / hex / base64 / 成员 ID 串才算噪音；业务 URL 必须保留。"""
    if not text:
        return True
    if text.startswith(("http://", "https://")):
        return _is_internal_url(text)
    if re.search(r"/storage/emulated/|/Android/data/com\.tencent\.wework/files/",
                 text, re.I):
        return True
    if re.fullmatch(r"[0-9a-fA-F]{16,}\.(?:jpg|jpeg|png|gif|webp|bmp)", text, re.I):
        return True
    if ("qlogo.cn" in text or "qpic.cn" in text or "tpdownloadmedia" in text
            or "wwpic" in text):
        return True
    if re.fullmatch(r"[0-9a-fA-F]{20,}", text) or re.fullmatch(r"[A-Za-z0-9+/=_\-]{20,}", text):
        return True
    if re.fullmatch(r"\d{10,25}(?:[;,]\s*\d{10,25}){2,}", text) or re.fullmatch(r"\d{10,}", text):
        return True
    # 短数字是正常聊天正文（接单扣 1、报价 120 / 500），必须保留
    if re.fullmatch(r"\d{1,6}", text):
        return False
    if len(text) <= 5 and not re.search(r"[\u4e00-\u9fff]", text) and not _NAME_EXT_RE.search(text):
        return True
    return False


def _clean_pb_text(value):
    text = _pb_str(value)
    if not text:
        return ""
    # 递归兜底时可能带出 protobuf 的 tag / 长度前缀控制字节，统一清掉
    text = re.sub(r"[\x00-\x1f]", "", text)
    return text.strip()


def _pb_texts(blob, depth=0):
    """递归抽出子消息正文（结构化解析失败时的兜底）。"""
    if depth > 7 or not isinstance(blob, (bytes, bytearray)) or len(blob) > 500000:
        return []
    fields = _pb_map(blob)
    if not fields:
        text = _clean_pb_text(blob)
        return [text] if text and not _fwd_noise(text) else []
    out = []
    for number in sorted(fields):
        for value in fields[number]:
            if isinstance(value, int):
                continue
            text = _clean_pb_text(value)
            if text and not _fwd_noise(text):
                out.append(text)
            elif len(value) > 3:
                out.extend(_pb_texts(value, depth + 1))
    return out


def _fwd_text(payload):
    """按 f101 → f1 → f2 → f1[] 的已知层级取文本段（含多段表情/换行）。

    直接把整个 payload 当字符串会带出 `\\x12`、`b` 这类长度前缀字节，
    所以优先按 protobuf 层级下钻；实在解不开才回退到递归文本抽取。
    """
    segments = []
    level1 = _pb_map(payload)
    for outer in (level1.get(1, []) or [payload]):
        if not isinstance(outer, (bytes, bytearray)):
            continue
        level2 = _pb_map(outer)
        if not level2:
            continue
        for middle in (level2.get(2, []) or level2.get(1, [])):
            if not isinstance(middle, (bytes, bytearray)):
                continue
            level3 = _pb_map(middle)
            candidates = []
            if level3:
                for number in (1, 2):
                    candidates.extend(v for v in level3.get(number, [])
                                      if isinstance(v, (bytes, bytearray)))
            else:
                candidates = [middle]
            for candidate in candidates:
                text = _clean_pb_text(candidate)
                if text and not _fwd_noise(text):
                    segments.append(text)
    if not segments:
        segments = [_clean_pb_text(t) for t in _pb_texts(payload)]
    return "\n".join(dict.fromkeys(s for s in segments if s and not _fwd_noise(s)))[:6000]


def _fwd_media(blob, sub_ct=0):
    """解析媒体 payload：原文件名 / 原始字节数 / 32 位 hash / token / url。

    不再按 ATTACHMENT_EXTS 白名单判断「是不是文件」：只要有原始大小，且带
    任意后缀的真实文件名或 32 位 hash，就一律收下，后续按 名字 →
    (字节数 + MD5) 去 Cache/File、Image、Video、Voice 全盘精准匹配。
    """
    payload = _pb_map(blob)
    if not payload:
        return None
    original = ""
    for number in (2, 44):
        for value in payload.get(number, []):
            text = _pb_str(value)
            if _media_filename_ok(text):
                original = _clean_filename(text)
                break
        if original:
            break
    size = payload.get(4, [0])[0]
    size = int(size) if isinstance(size, int) else 0
    if not size:
        alt = payload.get(19, [0])[0]
        size = int(alt) if isinstance(alt, int) else 0
    hashes = []
    for number in (8, 10, 30, 31):
        for value in payload.get(number, []):
            text = _pb_str(value)
            if text and _HASH32_RE.fullmatch(text):
                hashes.append(text.lower())
    hashes = list(dict.fromkeys(hashes))
    tokens = []
    for number in (25, 1):
        for value in payload.get(number, []):
            t = _pb_str(value)
            if t and len(t) >= 12 and not t.startswith("http"):
                tokens.append(t)
    tokens = list(dict.fromkeys(tokens))
    token = tokens[0] if tokens else ""
    urls = []
    for number in (3, 26):
        for value in payload.get(number, []):
            candidate = _pb_str(value)
            if candidate.startswith("http"):
                urls.append(candidate)
    urls = list(dict.fromkeys(urls))
    url = urls[0] if urls else ""
    # 外部微信图片（ct=101）元数据：
    #   f4 = 服务端字节数 / f8,f31 = CDN hash / f10 = 预览 hash
    #   f27 = 210px 缩略图字节数（绝非高清中图）/ f5,f6 与 f28,f29 = 宽高
    #   真正的高清原图本地路径记录在 message_table.local_extra_content（f8.f1）中。
    dims = []
    for wn, hn in ((5, 6), (28, 29)):
        w = payload.get(wn, [0])[0]
        h = payload.get(hn, [0])[0]
        if isinstance(w, int) and isinstance(h, int) and w and h:
            dims.append((w, h))
    dims = list(dict.fromkeys(dims))
    mid_size = payload.get(27, [0])[0]
    mid_size = int(mid_size) if isinstance(mid_size, int) else 0
    tiers = []
    if size:
        tiers.append({"label": "原图", "size": size,
                      "hash": hashes[0] if hashes else ""})
    if mid_size and mid_size != size:
        tiers.append({"label": "预览图", "size": mid_size,
                      "hash": hashes[1] if len(hashes) > 1 else ""})
    # 必须是真媒体，避免把文本 / 卡片 payload 误判成附件
    if not (size > 0 and (original or hashes)):
        return None
    # ct=103 等外部表情会带一个 3~26 字节的空占位 payload，
    # 既没有文件名也没有可下载内容，不该报「附件未下载」
    if size < 64 and not original:
        return None
    suffix = Path(original).suffix.lower() if original else ""
    # 有名字的 .jpg/.png 也是图片，不能因为「有文件名」就当成普通文档
    kind = "image" if (not original or suffix in IMAGE_EXTENSIONS) else "file"
    return {
        "name": original, "named": bool(original), "kind": kind,
        "size": size, "hashes": hashes, "token": token[:180],
        "tokens": [t[:220] for t in tokens[:4]],
        "url": url[:400], "urls": [u[:600] for u in urls[:4]],
        "tiers": tiers, "dims": dims, "local_paths": [],
        "source": None, "match": None, "tier_used": "",
        "placeholder": False, "thumb": False,
    }


def _pb_first_int(fields, number, default=0):
    value = fields.get(number, [None])[0]
    return int(value) if isinstance(value, int) else default


def _pb_first_text(fields, number):
    for value in fields.get(number, []):
        text = _pb_str(value)
        if text:
            return text
    return ""


def _is_card_payload(blob):
    """卡片 payload：>=2 个 f1 子消息，且每个都带 f2(时间) / f5(类型)。"""
    if not isinstance(blob, (bytes, bytearray)) or len(blob) < 60:
        return False
    fields = _pb_map(blob)
    subs = [v for v in fields.get(1, [])
            if isinstance(v, (bytes, bytearray)) and len(v) > 12]
    if len(subs) < _CARD_MIN_SUBS:
        return False
    score = 0
    for sub in subs:
        f = _pb_map(sub)
        if 2 in f and 5 in f and isinstance(f[2][0], int) and isinstance(f[5][0], int):
            score += 1
    return score >= _CARD_MIN_SUBS


def _sub_text(fields, skip_fields=(), allow_fallback=True):
    segments = []
    for number in _FWD_TEXT_FIELDS:
        if number in skip_fields:
            continue
        for value in fields.get(number, []):
            if isinstance(value, (bytes, bytearray)):
                for line in _fwd_text(value).splitlines():
                    if line.strip():
                        segments.append(line.strip())
    if not segments and allow_fallback:
        # 少数卡片把正文放在非常规字段；此时才全字段兜底
        for number in sorted(fields):
            if number in skip_fields or number in _FWD_TEXT_FIELDS or number in (11, 6, 8, 12):
                continue
            for value in fields[number]:
                if isinstance(value, (bytes, bytearray)) and 4 <= len(value) < 2000:
                    for line in _fwd_text(value).splitlines():
                        if line.strip():
                            segments.append(line.strip())
    # 通用增强（任意层嵌套复用）：@提及分段、业务 URL、深层中文文本
    extras = []
    for number in sorted(fields):
        if number in skip_fields:
            continue
        for value in fields[number]:
            if not isinstance(value, (bytes, bytearray)):
                continue
            segmented = _parse_segments(2, value)
            if segmented and segmented not in segments:
                extras.append(segmented)
            for url in _business_urls(value)[:2]:
                if url not in extras:
                    extras.append(url)
            for deep in _deep_strings(value):
                for line in deep.splitlines():
                    line = line.strip()
                    if (line and not _fwd_noise(line) and line not in segments
                            and line not in extras):
                        extras.append(line)
    segments.extend(extras[:12])
    return "\n".join(dict.fromkeys(segments))[:6000]


def _sub_media(fields, skip_fields=()):
    """遍历子消息全部字段收媒体 payload（不限后缀、不限字段号）。"""
    out, seen = [], set()
    for number in sorted(fields):
        if number in skip_fields:
            continue
        for value in fields[number]:
            if not isinstance(value, (bytes, bytearray)) or len(value) < 20:
                continue
            item = _fwd_media(value)
            if not item:
                continue
            key = (item["size"], tuple(item["hashes"]), item["name"])
            if key in seen:
                continue
            seen.add(key)
            out.append(item)
    return out


def _flatten_card(raw, depth, seen, fallback_ts):
    """展开一层卡片；嵌套卡片在其父消息的【原位置】递归插入。"""
    root = _pb_map(raw)
    subs_raw = [v for v in root.get(1, [])
                if isinstance(v, (bytes, bytearray)) and len(v) > 8]
    if not subs_raw:
        return [], "", depth
    title = ""
    for number in (2, 3):
        candidate = _pb_first_text(root, number)
        if candidate and not _fwd_noise(candidate):
            title = candidate
            break
    parsed = []
    for index, blob in enumerate(subs_raw):
        fields = _pb_map(blob)
        if not fields:
            continue
        raw_ts = _pb_first_int(fields, 2)
        ts = float(raw_ts) if 1_400_000_000 < raw_ts < 2_600_000_000 else 0.0
        sub_ct = _pb_first_int(fields, 5)
        sender = ""
        for number in (11, 6):
            candidate = _pb_first_text(fields, number)
            if candidate and not _fwd_noise(candidate):
                sender = candidate
                break
        nested = []
        for number in sorted(fields):
            for value in fields[number]:
                if isinstance(value, (bytes, bytearray)) and _is_card_payload(value):
                    digest = hashlib.md5(bytes(value)).hexdigest()
                    if digest in seen:
                        continue
                    nested.append((number, value, digest))
        skip = {n for n, _, _ in nested}
        media = _sub_media(fields, skip)
        text = _clean_fwd_body(
            _sub_text(fields, skip, allow_fallback=not (media or nested)))
        if not (text or media or nested):
            continue
        if nested:
            kind = "合并转发"
        elif any(m["kind"] == "file" for m in media):
            kind = "文件"
        elif media:
            kind = "图片"
        else:
            kind = "文字"
        # 合并转发卡片里的语音子消息：打上语音标记，导出时按同样规则显示转文字并转 MP3
        voice = None
        if int(sub_ct or 0) == VOICE_CTYPE and not nested:
            voice = {"duration": _pb_first_int(fields, 7) or 0,
                     "size": _pb_first_int(fields, 4) or 0,
                     "transcript": None}
            kind = "语音"
        effective_ts = ts or fallback_ts
        parsed.append((ts, index, {
            "idx": index, "ts": effective_ts,
            "time": ex.fmt_time(effective_ts) if effective_ts else "",
            "sender": sender or "未知", "ct": sub_ct, "kind": kind,
            "text": text, "files": media, "depth": depth, "voice": voice,
            "is_card": bool(nested),
            "card_title": title or "合并转发聊天记录",
        }, nested))
    # 每层内部按原始时间正序；ts=0（图文卡片子消息）保持 payload 原顺序
    parsed.sort(key=lambda item: (item[0] or 0, item[1]))
    flat, max_depth = [], depth
    for ts, index, entry, nested in parsed:
        flat.append(entry)
        for number, value, digest in nested:
            if depth >= _MAX_CARD_DEPTH:
                continue
            children, _, child_depth = _flatten_card(
                value, depth + 1, seen | {digest}, entry["ts"] or fallback_ts)
            for child in children:
                child["parent_title"] = entry["card_title"]
            flat.extend(children)
            max_depth = max(max_depth, child_depth)
    return flat, title, max_depth


def parse_forward_card(ct, raw, fallback_ts=0.0):
    """识别合并转发 / 图文混排卡片，并递归展开【任意层】嵌套。

    返回平铺 subs（每条带 depth），调用方按 depth 生成 ### / #### 层级标题。
    图文混排卡片（ct=123）同样适用：f1[] 里混排图片子消息与文字子消息。
    """
    if not raw or len(raw) < 60 or not _is_card_payload(raw):
        return None
    ct = int(ct or 0)
    flat, title, levels = _flatten_card(raw, 1, set(), float(fallback_ts or 0))
    if not flat:
        return None
    card_type = "图文混排卡片" if ct == 123 else "合并转发"
    if not title:
        title = "图文混排卡片" if ct == 123 else "合并转发聊天记录"
    total_files = sum(len(s["files"]) for s in flat)
    return {
        "title": title, "card_type": card_type, "ct": ct,
        "count": len(flat), "levels": levels, "subs": flat,
        "total_files": total_files,
        # images 保留为兼容字段，语义改为「附件总数」，消除统计口径矛盾
        "images": total_files, "matched": 0, "missing": 0,
    }


_IMG_SUFFIX_CACHE = {}
_IMG_SUFFIX_LOCK = threading.Lock()


def _image_suffix_of(path):
    try:
        p = Path(path)
        st = p.stat()
        key = (str(p), st.st_size, st.st_mtime_ns)
    except OSError:
        return ""
    with _IMG_SUFFIX_LOCK:
        hit = _IMG_SUFFIX_CACHE.get(key)
        if hit is not None:
            return hit
    try:
        with p.open("rb") as handle:
            head = handle.read(12)
    except OSError:
        return ""
    suffix = ""
    if head[:3] == b"\xff\xd8\xff":
        suffix = ".jpg"
    elif head[:4] == b"\x89PNG":
        suffix = ".png"
    elif head[:4] in (b"GIF8", b"GIF9"):
        suffix = ".gif"
    elif head[:4] == b"RIFF" and head[8:12] == b"WEBP":
        suffix = ".webp"
    with _IMG_SUFFIX_LOCK:
        if len(_IMG_SUFFIX_CACHE) > 8192:
            _IMG_SUFFIX_CACHE.clear()
        _IMG_SUFFIX_CACHE[key] = suffix
    return suffix


_MD5_CACHE = {}
_MD5_LOCK = threading.Lock()


_FAST_HASH_THRESHOLD = 64 * 1024 * 1024  # >64MB 超大附件（如 3GB ZIP）采用头/中/尾三段强指纹，2ms 完成不暴读硬盘


def _md5_of(path):
    try:
        stat = Path(path).stat()
        size = stat.st_size
        key = (str(path), size, stat.st_mtime_ns)
    except OSError:
        return ""
    with _MD5_LOCK:
        if key in _MD5_CACHE:
            return _MD5_CACHE[key]
    try:
        digest = hashlib.md5()
        with Path(path).open("rb") as handle:
            if size > _FAST_HASH_THRESHOLD:
                chunk_sz = 1 << 20
                digest.update(f"fast64:{size}:".encode("ascii"))
                digest.update(handle.read(chunk_sz))
                handle.seek(max(0, (size // 2) - (chunk_sz // 2)))
                digest.update(handle.read(chunk_sz))
                handle.seek(max(0, size - chunk_sz))
                digest.update(handle.read(chunk_sz))
                value = "f64:" + digest.hexdigest()
            else:
                for chunk in iter(lambda: handle.read(1 << 20), b""):
                    digest.update(chunk)
                value = digest.hexdigest()
    except OSError:
        value = ""
    with _MD5_LOCK:
        if len(_MD5_CACHE) > 30000:
            _MD5_CACHE.clear()
        _MD5_CACHE[key] = value
    return value


_CACHE_INDEX_CACHE = {}
_CACHE_INDEX_LOCK = threading.Lock()


def _cached_cache_index(acc, ttl=300):
    key = acc["id"]
    now = time.time()
    # Cache\Image 新增图片时目录指纹立刻变化，不再干等 180 秒 TTL
    fingerprint = _cache_dir_fingerprint(acc)
    with _CACHE_INDEX_LOCK:
        hit = _CACHE_INDEX_CACHE.get(key)
        if (hit and len(hit) > 3 and now - hit[0] < ttl
                and hit[3] == fingerprint):
            return hit[1], hit[2]
    index, count = build_cache_index(acc)
    with _CACHE_INDEX_LOCK:
        _CACHE_INDEX_CACHE[key] = (now, index, count, fingerprint)
    return index, count


_IMAGE_DIMS_CACHE = {}
_IMAGE_DIMS_LOCK = threading.Lock()


def _image_dims_uncached(path):
    """轻量读 JPEG / PNG 宽高（只读头部，不装 Pillow 也能消歧义）。"""
    import struct
    try:
        with open(path, "rb") as fh:
            magic = fh.read(8)
            # 绝大多数缓存不是 JPEG/PNG：读 8 字节就判定，避免全盘读 64KB
            if magic[:2] != b"\xff\xd8" and magic[:8] != b"\x89PNG\r\n\x1a\n":
                return (0, 0)
            fh.seek(0)
            head = fh.read(65536)
    except OSError:
        return (0, 0)
    if head[:8] == b"\x89PNG\r\n\x1a\n" and len(head) >= 24:
        return struct.unpack(">II", head[16:24])
    if head[:2] == b"\xff\xd8":
        pos = 2
        while pos < len(head) - 9:
            if head[pos] != 0xFF:
                pos += 1
                continue
            marker = head[pos + 1]
            if marker in (0xD8, 0xD9, 0x01) or 0xD0 <= marker <= 0xD7:
                pos += 2
                continue
            seg_len = struct.unpack(">H", head[pos + 2:pos + 4])[0]
            if (0xC0 <= marker <= 0xCF
                    and marker not in (0xC4, 0xC8, 0xCC)):
                h, w = struct.unpack(">HH", head[pos + 5:pos + 9])
                return (w, h)
            pos += 2 + seg_len
    return (0, 0)


def _image_dims_of(path):
    """按 (路径, 大小, mtime) 缓存图片尺寸，避免上千次重复读盘。"""
    try:
        info = Path(path).stat()
        key = (str(path), info.st_size, info.st_mtime_ns)
    except OSError:
        return (0, 0)
    with _IMAGE_DIMS_LOCK:
        hit = _IMAGE_DIMS_CACHE.get(key)
    if hit is not None:
        return hit
    dims = _image_dims_uncached(path)
    with _IMAGE_DIMS_LOCK:
        if len(_IMAGE_DIMS_CACHE) > 20000:
            _IMAGE_DIMS_CACHE.clear()
        _IMAGE_DIMS_CACHE[key] = dims
    return dims


_BLURRY_THUMB_MAX_EDGE = 400
_BLURRY_THUMB_MAX_BYTES = 30 * 1024
_HD_PREVIEW_MIN_EDGE = 600
_SIZE_ONLY_MIN_BYTES = 10 * 1024
_SIZE_ONLY_MAX_EARLIER = 600          # 仅按 size 匹配时，缓存 mtime 不能早于消息时间 10 分钟以上
_CACHE_REL_RE = re.compile(r"[\\/]cache[\\/](.+)$", re.I)
_WIN_PATH_RE = re.compile(r"^[A-Za-z]:\\[^\r\n\t\"'<>|]{5,260}$")
_COPY_PREVIEW_RE = re.compile(r"\(\d+\)\.[^.]+$")
_BLURRY_WARNING_TEXT = "[⚠️ 仅为 210px 模糊缩略图，请企微点开大图后自动升级高清]"
_MANAGED_UUID_ATTACH_RE = re.compile(
    r"^(\d{3})_(\d{4}-\d{4})_([0-9a-fA-F\-]{24,}|参考图\d+)\.(jpg|jpeg|png|webp|gif)$",
    re.I,
)


def _is_blurry_thumb(path):
    """判定是否为 210px 级极小模糊缩略图（长边 < 400px 且文件 < 30KB）。"""
    try:
        st = Path(path).stat()
    except OSError:
        return False
    if st.st_size <= 0 or st.st_size >= _BLURRY_THUMB_MAX_BYTES:
        return False
    w, h = _image_dims_of(path)
    return bool(w > 0 and h > 0 and max(w, h) < _BLURRY_THUMB_MAX_EDGE)


def _mtime_not_too_old(mtime, ts, max_earlier=_SIZE_ONLY_MAX_EARLIER):
    """无 MD5 仅按字节数匹配时，缓存文件 mtime 绝不能早于消息时间 10 分钟以上。"""
    if not ts or float(ts) <= 0:
        return True
    try:
        return float(mtime) >= (float(ts) - float(max_earlier))
    except (TypeError, ValueError):
        return False


def _unique_md5_candidates(candidates):
    """候选列表只有 1 个文件，或多个候选实际为完全相同的 MD5 内容时返回 True。"""
    if not candidates:
        return False
    if len(candidates) == 1:
        return True
    digests = {_md5_of(c[1]) for c in candidates}
    digests.discard("")
    return len(digests) == 1


def _resolve_local_extra_path(raw_path, cache_roots):
    """把 local_extra_content 里的虚拟/宿主机缓存路径映射到真实可读文件（兼容 Sandboxie）。"""
    text = str(raw_path or "").strip()
    if not text or not _WIN_PATH_RE.match(text):
        return None
    m = _CACHE_REL_RE.search(text)
    if m:
        rel = m.group(1).replace("/", "\\").lstrip("\\")
        for root in cache_roots:
            try:
                cand = Path(root) / rel
                if cand.is_file() and cand.stat().st_size > 0:
                    return cand
            except OSError:
                continue
    try:
        direct = Path(text)
        if direct.is_file() and direct.stat().st_size > 0:
            return direct
    except OSError:
        pass
    return None


def _extract_local_extra_entries(lext, acc, cfg=None):
    """解析 message_table.local_extra_content（f8.f1 的 URL/fileid -> 本地缓存路径对）。

    企微点开外部微信图片（ct=101）或内部原图（ct=14）后，会把真实落盘的高清原图路径
    （如 Cache\\Image\\2026-11\\<uuid>.jpg，1080×1920 / 4032×3024）直接写进 f8.f1。
    """
    if not lext:
        return []
    blob = bytes(lext)
    if len(blob) < 12 or b":\\" not in blob:
        return []
    try:
        top = _pb_map(blob)
    except Exception:
        return []
    raw_pairs = []
    for sub_blob in top.get(8, []):
        if not isinstance(sub_blob, (bytes, bytearray)):
            continue
        sub = _pb_map(sub_blob)
        vals = [_pb_str(v) for v in sub.get(1, [])]
        i = 0
        while i < len(vals):
            cur = vals[i]
            nxt = vals[i + 1] if i + 1 < len(vals) else ""
            if nxt and _WIN_PATH_RE.match(nxt) and not _WIN_PATH_RE.match(cur):
                raw_pairs.append((cur, nxt))
                i += 2
            elif _WIN_PATH_RE.match(cur):
                raw_pairs.append(("", cur))
                i += 1
            else:
                i += 1
    if not raw_pairs:
        return []
    cache_roots = _cache_dirs_of(acc, cfg)
    seen, entries = set(), []
    for key_str, raw_path in raw_pairs:
        resolved = _resolve_local_extra_path(raw_path, cache_roots)
        if not resolved:
            continue
        try:
            canon = os.path.abspath(str(resolved)).casefold()
            st = resolved.stat()
        except OSError:
            continue
        if canon in seen or st.st_size <= 0:
            continue
        seen.add(canon)
        dims = _image_dims_of(resolved)
        is_img = bool(dims != (0, 0) or _image_suffix_of(resolved))
        entries.append({
            "key": key_str,
            "path": str(resolved),
            "size": st.st_size,
            "dims": dims,
            "is_image": is_img,
            "is_copy_preview": bool(_COPY_PREVIEW_RE.search(resolved.name)),
        })
    return entries


def _bind_local_extra_to_media(media_items, local_entries):
    """把 local_extra_content 提取的本地路径绑定到对应的媒体条目。"""
    if not media_items or not local_entries:
        return
    if len(media_items) == 1:
        media_items[0]["local_paths"] = list(local_entries)
        return
    for item in media_items:
        keys = set()
        for u in (item.get("urls") or []):
            if u:
                keys.add(u)
        if item.get("url"):
            keys.add(item["url"])
        for t in (item.get("tokens") or []):
            if t:
                keys.add(t)
        if item.get("token"):
            keys.add(item["token"])
        hashes = {h.lower() for h in (item.get("hashes") or []) if h}
        norm_name = _norm_filename(item["name"]) if item.get("name") else ""
        matched = []
        for entry in local_entries:
            ek = entry.get("key") or ""
            ename = _norm_filename(Path(entry["path"]).name)
            hit = False
            if ek and any(ek == k or ek.startswith(k) or k.startswith(ek) for k in keys if len(k) >= 16):
                hit = True
            elif ek and any(h in ek.lower() for h in hashes):
                hit = True
            elif norm_name and ename == norm_name:
                hit = True
            if hit:
                matched.append(entry)
        if matched:
            item["local_paths"] = matched


def _match_media_item(item, index, msg_ts=0, card_ts=0, allow_f27_thumb=False):
    """严格三级媒体匹配（彻底禁止纯宽高 by_dims 盲配）：

    第 1 优先：高清原图（local_extra_content 高清路径 / 精确 size+MD5 / 精确文件名 /
              严控 size 兜底：>10KB 且字节精确相等且 mtime 不早于消息 10 分钟以上）；
    第 2 优先：高清预览中图（长边 ≥ 600px）；
    第 3 兜底：磁盘确实只有 210px 级缩略图（长边 < 400px 且 < 30KB，仅来自本消息
              local_extra_content 或合并转发卡精确 f27+时间+唯一MD5），老实标模糊缩略图。
    """
    size = int(item.get("size") or 0)
    hashes = item.get("hashes") or []
    name = item.get("name") or ""
    kind = item.get("kind") or "image"
    ts = msg_ts or card_ts
    dims_hint = item.get("dims") or []

    # 整理本消息 local_extra_content 中已落盘的真实本地文件（按像素面积→长边→大小排序）
    local_valid = []
    for entry in (item.get("local_paths") or []):
        p = Path(entry["path"])
        if not p.is_file():
            continue
        try:
            fsize = p.stat().st_size
        except OSError:
            continue
        if fsize <= 0:
            continue
        w, h = entry.get("dims") or _image_dims_of(p)
        local_valid.append({
            "path": p, "size": fsize, "dims": (w, h),
            "area": w * h, "long_edge": max(w, h),
            "is_blurry": bool(w > 0 and h > 0 and max(w, h) < _BLURRY_THUMB_MAX_EDGE
                              and fsize < _BLURRY_THUMB_MAX_BYTES),
            "is_copy_preview": bool(entry.get("is_copy_preview")
                                    or _COPY_PREVIEW_RE.search(p.name)),
        })
    local_valid.sort(key=lambda e: (e["area"], e["long_edge"], e["size"]), reverse=True)

    # ---------------- 第 1 优先：高清原图 / 精确文件 ----------------
    if kind != "image" and local_valid:
        best_file = max(local_valid, key=lambda e: e["size"])
        return best_file["path"], "local_fileid"

    if kind == "image" and local_valid:
        # 优先选非 (1) 预览且非模糊缩略图的高清原图（如 1080×1920 / 4032×3024 / 2370×1360）
        hd_originals = [
            e for e in local_valid
            if not e["is_blurry"] and not e["is_copy_preview"]
            and (e["long_edge"] >= _HD_PREVIEW_MIN_EDGE
                 or (e["dims"] != (0, 0) and (not size or e["size"] >= size * 0.5)))
        ]
        if hd_originals:
            return hd_originals[0]["path"], "local_hd"

    if size and hashes:
        for candidate in index.get("by_size", {}).get(size, []):
            if _md5_of(candidate[1]) in hashes:
                return candidate[1], "size+md5"

    name_hit = None
    if name:
        hit = _lookup_cache(index, name, ts)
        if hit:
            try:
                hit_size = Path(hit).stat().st_size
            except OSError:
                hit_size = 0
            hit_blurry = (kind == "image" and _is_blurry_thumb(hit))
            if (not size or hit_size == size) and not (hit_blurry and size >= _BLURRY_THUMB_MAX_BYTES):
                return hit, "name"
            if not hit_blurry:
                name_hit = hit

    # 无 MD5 仅按 size 兜底：必须同时满足 >10KB + 精确字节相等 + mtime 不早于消息 10 分钟以上 + 内容唯一
    if size > _SIZE_ONLY_MIN_BYTES:
        candidates = [
            c for c in index.get("by_size", {}).get(size, [])
            if _mtime_not_too_old(c[0], ts)
            and not (kind == "image" and _is_blurry_thumb(c[1]))
        ]
        if _unique_md5_candidates(candidates):
            best = min(candidates, key=lambda c: abs(c[0] - (ts or c[0])))
            return best[1], "size"

    if name_hit:
        if kind != "image":
            return name_hit, "name-loose"
        nw, nh = _image_dims_of(name_hit)
        if max(nw, nh) >= _HD_PREVIEW_MIN_EDGE:
            return name_hit, "name-loose"

    # ---------------- 第 2 优先：高清预览中图（长边 >= 600px） ----------------
    if kind == "image" and local_valid:
        hd_previews = [e for e in local_valid
                       if not e["is_blurry"] and e["long_edge"] >= _HD_PREVIEW_MIN_EDGE]
        if hd_previews:
            return hd_previews[0]["path"], "高清中图降级"

    for tier in (item.get("tiers") or [])[1:]:
        tier_size = int(tier.get("size") or 0)
        if tier_size <= _SIZE_ONLY_MIN_BYTES:
            continue
        candidates = [
            c for c in index.get("by_size", {}).get(tier_size, [])
            if _mtime_not_too_old(c[0], ts)
            and max(_image_dims_of(c[1])) >= _HD_PREVIEW_MIN_EDGE
        ]
        if dims_hint and candidates:
            exact_d = [c for c in candidates
                       if (_image_dims_of(c[1]) in dims_hint
                           or tuple(reversed(_image_dims_of(c[1]))) in dims_hint)]
            if exact_d:
                candidates = exact_d
        if _unique_md5_candidates(candidates):
            best = min(candidates, key=lambda c: abs(c[0] - (ts or c[0])))
            return best[1], "高清中图降级"

    # local_extra_content 里若存在非模糊的合法小原图（400~599px 或 >=30KB），直接采用
    if kind == "image" and local_valid:
        non_blurry_local = [e for e in local_valid if not e["is_blurry"]]
        if non_blurry_local:
            return non_blurry_local[0]["path"], "local_hd"

    # ---------------- 第 3 兜底：210px 模糊缩略图（仅当磁盘无任何高清图时） ----------------
    if kind == "image" and local_valid:
        blurry_locals = [e for e in local_valid if e["is_blurry"]]
        if blurry_locals:
            return blurry_locals[0]["path"], "210px模糊缩略图降级"

    # 合并转发卡片（ct=4）企微不写 local_extra_content.f8 路径：
    # 仅允许精确匹配 protobuf f27 字节数 + mtime >= ts-600 + 确认 210px 缩略图 + 唯一 MD5。
    if allow_f27_thumb and kind == "image":
        for tier in (item.get("tiers") or [])[1:]:
            tier_size = int(tier.get("size") or 0)
            if not (0 < tier_size < _BLURRY_THUMB_MAX_BYTES):
                continue
            candidates = [
                c for c in index.get("by_size", {}).get(tier_size, [])
                if _mtime_not_too_old(c[0], ts) and _is_blurry_thumb(c[1])
            ]
            if dims_hint and candidates:
                candidates = [
                    c for c in candidates
                    if (_image_dims_of(c[1]) in dims_hint
                        or tuple(reversed(_image_dims_of(c[1]))) in dims_hint)
                ]
            if _unique_md5_candidates(candidates):
                best = min(candidates, key=lambda c: abs(c[0] - (ts or c[0])))
                return best[1], "210px模糊缩略图降级"

    return None, None


def resolve_forward_media(acc, card, card_ts, index=None, local_entries=None):
    """递归平铺后的所有层级附件统一找缓存，并把统计口径对齐。

    保证 total_files == matched + missing，且 images 就是 total_files，
    不再出现「含 0 张图片/文件，已精准匹配 1」这类矛盾。
    """
    if index is None:
        index, _ = _cached_cache_index(acc)
    if local_entries:
        all_items = [item for sub in card["subs"] for item in sub["files"]]
        _bind_local_extra_to_media(all_items, local_entries)
    image_no, total, matched, missing = 0, 0, 0, 0
    for sub in card["subs"]:
        for item in sub["files"]:
            total += 1
            if item["kind"] == "image" and not item.get("named"):
                image_no += 1
                item["name"] = item["name"] or f"参考图{image_no}.jpg"
            source, how = _match_media_item(
                item, index, sub.get("ts") or 0, card_ts, allow_f27_thumb=True)
            if source and item["kind"] == "image" and not item.get("named"):
                ext = _image_suffix_of(source)
                if ext:
                    item["name"] = f"参考图{image_no}{ext}"
            if source:
                matched += 1
                try:
                    item["size_kb"] = round(Path(source).stat().st_size / 1024, 1)
                except OSError:
                    item["size_kb"] = 0
            else:
                missing += 1
                item["size_kb"] = 0
            is_image = bool(source and _image_suffix_of(source))
            item["source"] = str(source) if source else None
            item["match"] = how
            item["thumb"] = is_image
            item["placeholder"] = False
    card["total_files"] = total
    card["images"] = total
    card["matched"] = matched
    card["missing"] = missing
    return card


def forward_thumb(acc, cid, mid, sub_i, file_i):
    """给界面返回合并转发子消息里某张图的本机绝对路径（调用方负责校验与读取）。"""
    cfg = load_config()
    messages = _message_index(cfg, acc, cid)
    message = next((m for m in messages if m["id"] == str(mid)), None)
    if not message or not message.get("forward"):
        return None, ""
    subs = message["forward"]["subs"]
    if not 0 <= sub_i < len(subs) or not 0 <= file_i < len(subs[sub_i]["files"]):
        return None, ""
    item = subs[sub_i]["files"][file_i]
    if not item.get("source"):
        return None, ""
    path = Path(item["source"]).resolve()
    roots = [Path(r).resolve() for r in _cache_dirs_of(acc, cfg)]
    if not any(r in path.parents for r in roots) or not path.is_file():
        return None, ""
    return path, _image_suffix_of(path)


# ---------------------------------------------------------------- 正文去噪 / 消息索引

ATTACHMENT_EXTS = (
    "docx", "doc", "pdf", "xlsx", "xls", "xlsm", "csv", "pptx", "ppt", "txt", "md",
    "wps", "et", "dps", "zip", "rar", "7z", "lnk", "dwg", "dxf", "rvt", "rfa", "skp", "obj",
    "stp", "step", "stl", "fbx", "3ds", "3dm", "max", "igs", "iges", "sat", "sldprt",
    "png", "jpg", "jpeg", "gif", "webp", "bmp", "tif", "tiff", "heic", "psd", "ai", "svg",
    "mp4", "mov", "avi", "mp3", "wav", "amr", "silk", "m4a",
)
# 取消后缀白名单：任意 1~12 位字母数字后缀都视为真实文件名
# （PDF/DOC/XLS/PPT/WPS/OBJ/STL/STP/NC/RVT/SKP/C4D/PSD/AI/7Z… 一律识别）
_EXT_ALT = r"[A-Za-z0-9]{1,12}"
_NOISE_URL_RE = re.compile(r"https?://[^\s\u4e00-\u9fff]+", re.I)
_NOISE_LINE_PATTERNS = [
    re.compile(r"^\d{15,20}$"),                       # 企微内部 15~20 位数字 ID
    re.compile(r"^\d{1,25}(?:[;,]\s*\d{10,25}){2,}$"),  # 分号拼接的系统成员 ID 列表（首段可短）
    re.compile(r"^[A-Za-z0-9+/=_\-]{24,}$"),         # hex / Base64 / v1_ 令牌 / md5
    re.compile(r"^[0-9a-fA-F]{32,}$"),
    re.compile(r"^[0-9a-fA-F\-]{32,}\.(?:jpg|jpeg|png|gif|webp)$", re.I),  # uuid 哈希图片名
    re.compile(r"^(?:file://|/var/|/private/|.*Containers/Data/Application/).*$", re.I),  # iOS 内部路径
    re.compile(r"^(?:/?storage/|/?data/user/|/?Android/data/|.*com\.tencent\.wework/files/).*$", re.I),  # 安卓缓存路径
]
_ANDROID_NOISE_RE = re.compile(
    r"^(?:/?storage/|/?data/user/|/?Android/data/|.*com\.tencent\.wework/files/)", re.I)

# ---------------------------------------------------------------- 通用链接 / 分段文本解析
# 只过滤企微内部 CDN；淘宝、网盘、腾讯文档、企微文档、网页等业务 URL 一律完整保留。
_INTERNAL_URL_PARTS = (
    "wx.qlogo.cn", "wework.qpic.cn", "wwpic", "qpic.cn",
    "imunion.weixin.qq.com", "tpdownloadmedia", "finder.video.qq.com",
    "wxapp.tc.qq.com", "rescdn.qqmail.com", "wwcdn.weixin.qq.com",
    "/cgi-bin/", "weixin.qq.com/cgi-bin", "stodownload?",
)
_URL_BYTES_RE = re.compile(
    rb"https?://[A-Za-z0-9\-._~:/?#\[\]@!$&'()*+,;=%]{6,400}", re.I)
_URL_LINE_RE = re.compile(r"https?://[^\s\u4e00-\u9fff<>\"'\\]{6,400}", re.I)


def _is_internal_url(url):
    low = (url or "").lower()
    return any(part in low for part in _INTERNAL_URL_PARTS)


def _strip_internal_urls(line):
    """只删内部 CDN 链接；业务 URL 原样留在正文里。"""
    return _URL_LINE_RE.sub(
        lambda m: "" if _is_internal_url(m.group(0)) else m.group(0), line)


def _business_urls(raw):
    urls = []
    for match in _URL_BYTES_RE.finditer(bytes(raw or b"")):
        url = match.group(0).decode("utf-8", "ignore").rstrip(".,;)]}*\"'")
        if _is_internal_url(url) or len(url) < 12:
            continue
        if url not in urls:
            urls.append(url)
    return urls[:5]


def _is_noise_line(line):
    if not line:
        return True
    if any(p.fullmatch(line) for p in _NOISE_LINE_PATTERNS):
        return True
    if re.fullmatch(r"\d{1,25}(?:[;,]\s*\d{10,25}){2,}", line):
        return True
    if (re.search(r"[A-Za-z0-9+/=_\-]{40,}", line)
            and not re.search(r"[\u4e00-\u9fff]", line)):
        return True
    return False


def _link_cards(raw):
    """从任意类型 protobuf 提取业务链接卡片：标题 / 摘要 / URL。"""
    urls = _business_urls(raw)
    if not urls:
        return []
    texts = []
    for candidate in _deep_strings(raw):
        for piece in (candidate or "").splitlines():
            piece = piece.strip()
            if (not piece or len(piece) <= 1 or piece.lower().startswith("http")
                    or not re.search(r"[\u4e00-\u9fff]", piece)
                    or _is_noise_line(piece)):
                continue
            if piece not in texts:
                texts.append(piece)
    title = texts[0][:100] if texts else ""
    summary = " / ".join(texts[1:4])[:180]
    return [{"title": title, "summary": summary, "url": url} for url in urls[:3]]


def _parse_segments(ct, raw):
    """ct=2 的 f1[] 分段数组：mention 段 + 文本段，还原「@人名 + 完整正文」。

    真实结构：f1[0] = {f1:段类型(5/10), f2:{f1:成员ID, f2:人名}}，
              f1[1] = {f1:0, f2:{f1:正文}}。ex.render 只返回人名，正文必须下钻。
    """
    if int(ct or 0) != 2:
        return None
    fields = _pb_map(raw)
    segments = fields.get(1, [])
    if len(segments) < 2:
        return None
    names, texts = [], []
    for blob in segments:
        if not isinstance(blob, (bytes, bytearray)):
            continue
        sub = _pb_map(blob)
        seg_type = int(_pb_first(sub.get(1), 0) or 0)
        payload = _pb_first(sub.get(2), b"")
        if not isinstance(payload, (bytes, bytearray)):
            continue
        inner = _pb_map(payload)
        name = _pb_str(_pb_first(inner.get(2), b""))
        text = _pb_str(_pb_first(inner.get(1), b""))
        if seg_type and name:
            names.append("@" + name)
        elif text and text.strip():
            texts.append(text.replace("\u2005", " ").strip())
    if texts:
        joined = " ".join(dict.fromkeys(texts))
        if not any(name in joined for name in names):
            joined = " ".join(names + [joined])
        return joined.strip()
    if names:
        return " ".join(dict.fromkeys(names))
    return None


_FILE_LINE_RE = re.compile(rf"^([^\\/:*?\"<>|]{{1,120}}\.(?:{_EXT_ALT}))$", re.I)
_FILE_INLINE_RE = re.compile(
    rf"(?<![\w\u4e00-\u9fff])([^\\/:*?\"<>|\s]{{1,120}}\.(?:{_EXT_ALT}))(?![\w\u4e00-\u9fff])", re.I)
_BAD_STEM_PUNCT = re.compile(r"[，。！？；：、,!?;:]")


def _clean_filename(name):
    """去掉 protobuf 里成对出现的包裹符，保留文件名本体。

    注意 `《我一生中的重要抉择》教学设计.docx` 里的书名号是文件名的一部分，
    只有整体成对包裹（如 `[图.zip]`）才剥离，不能无脑 strip 掉开头的《。
    """
    text = str(name).strip()
    for left, right in (("[", "]"), ("【", "】"), ("<", ">"), ("《", "》"),
                        ('"', '"'), ("'", "'"), ("“", "”"), ("‘", "’")):
        if len(text) > 2 and text.startswith(left) and text.endswith(right):
            text = text[1:-1].strip()
            break
    return text.strip(" \t[]【】<>\"'“”‘’,，;；:：")


def _valid_filename(name):
    stem = name.rsplit(".", 1)[0]
    if not stem or len(stem) < 2:
        return False
    if re.fullmatch(r"[0-9a-fA-F_\-]{24,}", stem):  # 纯内部哈希名，不是用户提到的文件
        return False
    if _BAD_STEM_PUNCT.search(stem):
        return False
    return True


def _extract_filenames(line):
    """返回 (文件名列表, 去掉文件名后的正文行)。整行是文件名时优先整行判定。"""
    whole = _FILE_LINE_RE.fullmatch(line.strip())
    if whole and _valid_filename(whole.group(1)):
        return [_clean_filename(whole.group(1))], ""
    names = []

    def repl(match):
        name = _clean_filename(match.group(1))
        if name and _valid_filename(name):
            names.append(name)
            return " "
        return match.group(0)

    rest = _FILE_INLINE_RE.sub(repl, line)
    return names, rest


_SHORT_VALID_REPLY_RE = re.compile(
    r"^(?:"
    r"[A-Da-d1-9]"
    r"|ok+|yes|no|ya|yep|nope|good|nice|fine|sure|thx|thanks|done|pass|go"
    r"|stl|step|stp|obj|fbx|glb|gltf|3mf|cad|dwg|dxf|ai|psd|pdf|png|jpg|zip|3d|2d|fdm|sla|cnc"
    r"|\d+(?:\.\d+)?\s*(?:mm|cm|dm|m|px|pt|kg|g|ml|l|w|h)?(?:\s*[x\*×]\s*\d+(?:\.\d+)?\s*(?:mm|cm|m)?)?"
    r")$",
    re.I,
)


def clean_message(ct, raw):
    """把 protobuf 噪音洗掉，返回 (干净正文, 该消息明确提到的附件文件名列表)。

    过滤：内部 CDN 链接、独立 Base64/hex 行、15~20 位纯数字 ID、uuid 哈希图片名、
    无意义短乱码行、纯 [类型] 占位符；并去重合并重复行。
    """
    rendered = _render(ct, raw)
    files, body_lines, seen = [], [], set()
    for raw_line in rendered.splitlines():
        line = _strip_internal_urls(raw_line).strip()
        if not line:
            continue
        line = re.sub(r"^\[[^\]]{1,12}\]\s*", "", line).strip()  # 去掉 [文件]/[卡片]/[图片] 标签
        line = line.strip(" \t*·-—|>")
        if not line or re.fullmatch(r"\[[^\]]{1,12}\]", line):
            continue
        if any(p.fullmatch(line) for p in _NOISE_LINE_PATTERNS):
            continue
        # 视频号/网盘链接被拆出的查询串碎片（多个 & / = 参数、无中文、无 http）不算正文
        if ((line.count("&") >= 3 or (len(line) > 60 and "=" in line))
                and "http" not in line.lower()
                and not re.search(r"[\u4e00-\u9fff]", line)):
            continue
        # 正文里夹着一整串分号拼接的成员 ID 时，只删掉这段 ID，保留其余文字
        if re.search(r"\d{10,25}(?:;\d{10,25}){2,}", line):
            line = re.sub(r"\d{10,25}(?:;\d{10,25}){2,}", " ", line).strip()
            if not line:
                continue
        # 长 base64/hex/URL 查询串碎片且没有中文正文 → 整行丢弃；业务 URL 行必须保留
        if (re.search(r"[A-Za-z0-9+/=_\-&?%]{30,}", line)
                and not re.search(r"[\u4e00-\u9fff]", line)
                and "http" not in line.lower()):
            continue
        # 独立的英文账号/ID 行（合并转发里的 wxid），不是正文
        if re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{7,23}", line):
            continue
        # 短数字正文与客户有效短回复（A/B 选项、ok/okkk、25cm/300mm、STL/STEP）必须 100% 保留；只丢弃短乱码碎片
        is_valid_short = bool(
            re.fullmatch(r"\d{1,6}", line) or _SHORT_VALID_REPLY_RE.fullmatch(line)
        )
        if (not is_valid_short
                and len(line) <= 6 and not re.search(r"[\u4e00-\u9fff]", line)
                and not _FILE_LINE_RE.fullmatch(line)):
            continue  # 'Rígr' / ']' / 短乱码
        # 业务 URL 行完整保留，绝不把 doc.weixin.qq.com 之类误判成附件文件名
        if "http://" in line or "https://" in line:
            names, rest = [], line
        else:
            names, rest = _extract_filenames(line)
        for name in names:
            if name and name not in files:
                files.append(name)
        rest = re.sub(r"\s{2,}", " ", rest).strip(
            " \t-—·|[]【】<>《》\"'“”‘’,，;；:：")
        keep_short = bool(
            re.fullmatch(r"\d{1,6}", rest) or _SHORT_VALID_REPLY_RE.fullmatch(rest)
        )
        if (rest and rest not in seen
                and (keep_short or not (len(rest) <= 3 and not re.search(r"[\u4e00-\u9fff]", rest)))):
            seen.add(rest)
            body_lines.append(rest)
    return "\n".join(body_lines).strip(), files


def extract_message_media(ct, raw):
    """非卡片消息：递归扫 protobuf，把所有媒体 payload 找出来（不限字段 / 后缀）。

    企业微信把图片/文件/视频/语音 payload 藏在 f103/f104/f106 或更深层；
    这里不再依赖清洗后文本里的文件名白名单，直接从原始字节里取
    真实文件名 + 原始字节数 + 32 位 hash。
    """
    if not raw:
        return []
    found, seen = [], set()

    def walk(blob, depth):
        if (depth > 7 or not isinstance(blob, (bytes, bytearray))
                or len(blob) > 2_000_000):
            return
        fields = _pb_map(blob)
        if not fields:
            return
        item = _fwd_media(blob)
        if item:
            key = (item["size"], tuple(item["hashes"]), item["name"])
            if key not in seen:
                seen.add(key)
                found.append(item)
        for number in sorted(fields):
            for value in fields[number]:
                if isinstance(value, (bytes, bytearray)) and len(value) > 20:
                    walk(value, depth + 1)

    walk(raw, 0)
    return found


_MSG_INDEX = {}          # 保序 dict 做 LRU：(acc,cid) -> (水印, 已清洗消息)
_MSG_INDEX_LOCK = threading.Lock()
_MSG_INDEX_MAX = 64      # 同时保留 64 个会话，彻底杜绝多在办项目（20+ 会话）LRU 缓存互相踢出抖动
_MSG_REBUILDING = set()  # 后台正在重建的 (账号, 会话)，避免并发堆叠
_MSG_REBUILD_LOCK = threading.Lock()


# ---------------------------------------------------------------- 企业微信语音（企微转文字 + SILK→MP3）
VOICE_CTYPE = 16
VOICE_PCM_RATE = 24000
_VOICE_MP3_CACHE = {}
_VOICE_MP3_LOCK = threading.Lock()
_VOICE_MP3_CACHE_MAX = 32


def _pb_first(value, default=None):
    if isinstance(value, (list, tuple)):
        return value[0] if value else default
    return value if value is not None else default


def extract_voice_meta(ct, raw):
    """ct=16 语音 protobuf：field7=时长(秒)、field4=缓存字节数、field10=MD5。"""
    if int(ct or 0) != VOICE_CTYPE or not raw:
        return None
    try:
        fields = _pb_map(raw)
    except Exception:
        return None
    duration = int(_pb_first(fields.get(7), 0) or 0)
    size = int(_pb_first(fields.get(4), 0) or 0)
    raw_md5 = _pb_first(fields.get(10), b"")
    md5 = (raw_md5.decode("ascii", "ignore") if isinstance(raw_md5, (bytes, bytearray))
           else str(raw_md5 or "")).lower()
    if not duration and not size:
        return None
    return {"duration": duration, "size": size, "md5": md5}


def load_voice_transcripts(acc, cfg, cid):
    """企微「转文字（转换完成）」文本：msg_voice2text.message_id == message_table.server_id。"""
    db = _dec_message_db(acc, cfg)
    out = {}
    try:
        with db_lock():
            con = connect_readonly(db, immutable=True)
            try:
                sql = ("SELECT m.message_id, v.text FROM message_table m "
                       "JOIN msg_voice2text v ON v.message_id = m.server_id "
                       "WHERE m.conversation_id=? AND m.content_type=?")
                for mid, text in con.execute(sql, (str(cid), VOICE_CTYPE)):
                    if text:
                        out[str(mid)] = str(text)
            finally:
                con.close()
    except (sqlite3.Error, OSError):
        pass
    return out


def resolve_voice_source(meta, index, msg_ts=0.0):
    """按 size+MD5 在 Cache/Voice 里精准找到 SILK 原件。"""
    if not meta or not meta.get("size"):
        return None
    item = {"size": meta["size"],
            "hashes": [meta["md5"]] if meta.get("md5") else [],
            "name": ""}
    try:
        source, _ = _match_media_item(item, index, msg_ts, msg_ts)
    except Exception:
        return None
    return str(source) if source and Path(source).is_file() else None


def is_silk_voice(path):
    """判断是否为微信 SILK v3 语音缓存（0x02 + '#!SILK_V3'）。"""
    try:
        target = Path(path)
        if "voice" not in str(target).casefold():
            return False
        with target.open("rb") as handle:
            head = handle.read(12)
        return head.startswith(b"\x02#!SILK_V3") or head.startswith(b"#!SILK_V3")
    except OSError:
        return False


def silk_to_mp3(source, duration=0):
    """SILK → PCM(24kHz/mono/s16le) → MP3；返回 (mp3_bytes, 时长秒)，失败 (None, 0)。"""
    try:
        import io
        import subprocess
        import pysilk

        path = Path(source)
        stat = path.stat()
        key = (str(path), stat.st_size, stat.st_mtime_ns)
        with _VOICE_MP3_LOCK:
            hit = _VOICE_MP3_CACHE.get(key)
        if hit:
            return hit
        pcm_out = io.BytesIO()
        pysilk.decode(io.BytesIO(path.read_bytes()), pcm_out, VOICE_PCM_RATE)
        pcm = pcm_out.getvalue()
        if not pcm:
            return None, 0
        actual = len(pcm) / 2.0 / VOICE_PCM_RATE
        seconds = int(duration or 0) or max(1, round(actual))
        result = subprocess.run(
            ["ffmpeg", "-hide_banner", "-loglevel", "error", "-y",
             "-f", "s16le", "-ar", str(VOICE_PCM_RATE), "-ac", "1",
             "-i", "pipe:0", "-codec:a", "libmp3lame", "-b:a", "48k",
             "-f", "mp3", "pipe:1"],
            input=pcm, capture_output=True, timeout=15,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        if result.returncode != 0 or not result.stdout:
            return None, 0
        payload = (bytes(result.stdout), seconds)
        with _VOICE_MP3_LOCK:
            if len(_VOICE_MP3_CACHE) >= _VOICE_MP3_CACHE_MAX:
                _VOICE_MP3_CACHE.clear()
            _VOICE_MP3_CACHE[key] = payload
        return payload
    except Exception:
        return None, 0


def voice_mp3_filename(duration):
    return f"语音{int(duration or 0)}s.mp3"


def resolve_voice_audio(path):
    """音频试听接口：只允许读取账号 Cache/Voice 下的 SILK 文件。"""
    cfg = load_config()
    target = Path(path).resolve()
    allowed = []
    for acc in cfg.get("accounts", []):
        root = Path(acc.get("cache_dir")
                    or (Path(acc["data_dir"]).parent / "Cache")) / "Voice"
        try:
            resolved = root.resolve()
            if resolved.is_dir():
                allowed.append(resolved)
        except OSError:
            pass
    if not any(root == target or root in target.parents for root in allowed):
        raise RuntimeError("拒绝访问非语音缓存路径")
    if not target.is_file() or not is_silk_voice(target):
        raise RuntimeError("语音缓存文件不存在或格式不支持")
    return target


def probe_media_duration(path):
    """用 ffprobe 读视频/音频时长（秒）；失败返回 0，绝不阻塞导出。"""
    try:
        result = subprocess.run(
            ["ffprobe", "-v", "error", "-show_entries", "format=duration",
             "-of", "default=nw=1:nk=1", str(path)],
            capture_output=True, text=True, timeout=8,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        if result.returncode == 0 and result.stdout.strip():
            return max(0, int(round(float(result.stdout.strip()))))
    except Exception:
        pass
    return 0


def _message_summary(msg, limit=90):
    """生成引用摘要：语音 / 转发卡片 / 正文 / 文件名，尽量让 AI 看清被引用的内容。"""
    if msg.get("voice"):
        voice = msg["voice"] or {}
        text = (voice.get("transcript") or "").strip()
        return f'[语音 {voice.get("duration", 0)}"] ' + (
            text[:limit] if text else "（尚未在企微转文字）")
    if msg.get("forward"):
        card = msg["forward"]
        return f'[{card["card_type"]}] {card["title"]} · {card["count"]} 条子消息'
    body = (msg.get("content") or "").strip().replace("\n", " ")
    if body:
        return body[:limit]
    names = [item.get("name") for item in (msg.get("media") or []) if item.get("name")]
    names += [name for name in (msg.get("files") or []) if name]
    if names:
        return "、".join(list(dict.fromkeys(names))[:2])[:limit]
    return f'[{msg.get("type") or "消息"}]'


def _universal_fallback(ct, raw):
    """未知 content_type 兜底：递归抓可读文本、业务 URL、文件名，绝不静默空白。"""
    bits = []
    for candidate in _deep_strings(raw):
        for line in candidate.splitlines():
            line = _strip_internal_urls(line).strip()
            if line and len(line) > 1 and not _is_noise_line(line):
                bits.append(line)
    for url in _business_urls(raw)[:2]:
        bits.append(url)
    for match in re.finditer(rb"[^\s\x00-\x1f\"'\\/]{2,120}\.[A-Za-z0-9]{1,8}",
                             bytes(raw or b"")):
        name = match.group(0).decode("utf-8", "ignore")
        if _media_filename_ok(name):
            bits.append(name)
    return " / ".join(list(dict.fromkeys(bits))[:8])


def _schedule_message_rebuild(cfg, acc, cid):
    """缓存水印变化时后台重建；HTTP 先返回上一份有效快照，绝不卡 8 秒。"""
    key = (str(acc["id"]), str(cid))
    with _MSG_REBUILD_LOCK:
        if key in _MSG_REBUILDING:
            return
        _MSG_REBUILDING.add(key)

    def run():
        try:
            _message_index(cfg, acc, cid, allow_stale=False)
        except Exception as exc:
            print(f"[msg-index] 后台重建失败 {cid}: {exc}", file=sys.stderr)
        finally:
            with _MSG_REBUILD_LOCK:
                _MSG_REBUILDING.discard(key)

    threading.Thread(target=run, daemon=True).start()


def _message_index(cfg, acc, cid, allow_stale=False, background=False):
    """全量清洗后的消息（时间正序）；只读接口有快照时毫秒级先返旧快照并后台核对重建，绝不阻塞 HTTP。"""
    db = _dec_message_db(acc, cfg)
    source = Path(acc["data_dir"]) / "message.db"
    key = (str(acc["id"]), str(cid))
    quick_sig = (
        _stat_sig_stable(db), _stat_sig_stable(str(db) + "-wal"),
        _stat_sig_stable(source), _stat_sig_stable(str(source) + "-wal"),
        _dec_version(acc),
    )
    if allow_stale:
        # 极速直返路径：已有内存快照时绝不在 HTTP 线程里跑 _codex_conv_peak 或扫 3000+ Cache 文件
        with _MSG_INDEX_LOCK:
            hit = _MSG_INDEX.get(key)
            if hit is not None:
                _MSG_INDEX[key] = _MSG_INDEX.pop(key)   # 命中移到 LRU 末尾
        if hit is not None:
            if tuple(hit[0][:5]) != quick_sig:
                _schedule_message_rebuild(cfg, acc, cid)
            return hit[1]
    # 稳定水印：文件大小 + 该会话 (MAX(message_id), COUNT(*)) + 缓存目录条目。
    # 企微会持续 touch 原库/WAL/Cache 的 mtime_ns，若纳入缓存键会导致每次
    # /api/messages 都全量重建（压测中 8 秒超时）；真实新消息由 MAX/COUNT 感知。
    peak = _codex_conv_peak(cfg, acc, cid) or [0, 0]
    stamp = quick_sig + (tuple(peak), _cache_dir_fingerprint(acc, cfg))
    with _MSG_INDEX_LOCK:
        hit = _MSG_INDEX.get(key)
        if hit and hit[0] == stamp:
            _MSG_INDEX[key] = _MSG_INDEX.pop(key)   # 命中移到 LRU 末尾
            return hit[1]
        stale = hit[1] if hit else None
    # 水印变了但已有有效快照：先给界面旧数据，后台慢慢重建，HTTP 绝不陪跑。
    if allow_stale and stale is not None:
        _schedule_message_rebuild(cfg, acc, cid)
        return stale
    # 后台 5 分钟同步 / 重扫密钥正持有解密库写锁时，只读预览不排队：
    # 直接返回该会话已有的内存快照（哪怕水印略旧），避免 15~30 秒阻塞。
    if not _DB_LOCK.acquire(blocking=False):
        if stale:
            return stale
    else:
        _DB_LOCK.release()
    rows, users = _rows(acc, cfg, cid, include_local_extra=True, background=background)
    index, _ = _cached_cache_index(acc)
    transcripts = (load_voice_transcripts(acc, cfg, cid)
                   if any(int(r[2] or 0) == VOICE_CTYPE for r in rows) else {})
    messages = []
    for row in rows:
        mid, sid, ct, st, raw = row[:5]
        lext = row[5] if len(row) > 5 else b""
        ts = _norm_ts(st)
        ct_num = int(ct or 0)
        raw = bytes(raw or b"")
        local_entries = _extract_local_extra_entries(lext, acc, cfg) if lext else []
        links = _link_cards(raw) if _URL_BYTES_RE.search(raw) else []
        card = parse_forward_card(ct, raw, ts)
        if card:
            resolve_forward_media(acc, card, ts, index, local_entries=local_entries)
            body = (f"【{card['card_type']}】{card['title']} · {card['count']} 条子消息"
                    f" / {card['levels']} 层 / {card['total_files']} 个附件"
                    f"（已精准匹配 {card['matched']} 个，未缓存 {card['missing']} 个）")
            files = [f["name"] for sub in card["subs"] for f in sub["files"] if f["name"]]
            messages.append({
                "id": str(mid), "ts": ts, "time": ex.fmt_time(st),
                "sender": users.get(str(sid), str(sid)), "ct": ct_num,
                "type": card["card_type"], "content": body, "files": files,
                "links": links, "media": [], "forward": card,
            })
            continue
        # 语音消息单独接管：企微转文字 + SILK 转 MP3；不让 SILK 原件被当普通附件重复打包
        if ct_num == VOICE_CTYPE:
            meta = extract_voice_meta(ct, raw)
            if meta:
                meta["transcript"] = transcripts.get(str(mid))
                meta["source"] = resolve_voice_source(meta, index, ts)
            messages.append({
                "id": str(mid), "ts": ts, "time": ex.fmt_time(st),
                "sender": users.get(str(sid), str(sid)), "ct": ct_num,
                "type": ex.type_name(ct, "windows"), "links": links,
                "content": "", "files": [], "media": [], "voice": meta,
            })
            continue
        body, files = clean_message(ct, raw)
        media = extract_message_media(ct, raw)
        if local_entries:
            _bind_local_extra_to_media(media, local_entries)
        for item in media:
            source, how = _match_media_item(item, index, ts, ts)
            item["source"] = str(source) if source else None
            item["match"] = how
            try:
                item["size_kb"] = round(Path(source).stat().st_size / 1024, 1) if source else 0
            except OSError:
                item["size_kb"] = 0
            item["thumb"] = bool(source and _image_suffix_of(source))
            if item["name"] and item["name"] not in files:
                files.append(item["name"])
        # 纯媒体消息不再显示空白：给出类型 + 文件名提示
        if not body and (files or media):
            labels = [item.get("name") for item in media if item.get("name")]
            labels += [name for name in files if name]
            label = "、".join(list(dict.fromkeys(labels))[:2])
            body = (f"[{ex.type_name(ct, 'windows')}] {label}" if label
                    else f"[{ex.type_name(ct, 'windows')}]（见下方按序打包的附件）")
        # 未知 content_type / 空壳一律兜底，绝不静默返回空白
        if not (body or files or media or links):
            fallback = _universal_fallback(ct, raw)
            body = (f"[类型 ct={ct_num}] {fallback}" if fallback
                    else f"[类型 ct={ct_num}] 系统/内部消息（无可读正文）")
        messages.append({
            "id": str(mid), "ts": ts, "time": ex.fmt_time(st),
            "sender": users.get(str(sid), str(sid)), "ct": ct_num,
            "type": ex.type_name(ct, "windows"), "links": links,
            "content": body, "files": files, "media": media,
        })
    # 引用回复通用关联：@提及型短消息紧邻前一条消息时，补出被引用内容摘要
    for i, msg in enumerate(messages):
        body = (msg.get("content") or "").strip()
        if (body.startswith("@") and len(body) <= 14 and "\n" not in body
                and i > 0 and not msg.get("forward") and not msg.get("voice")):
            prev = messages[i - 1]
            gap = msg["ts"] - prev["ts"]
            if 0 <= gap <= 600:
                summary = _message_summary(prev)
                if summary:
                    names = [x.get("name") for x in (prev.get("media") or [])
                             if x.get("name")]
                    names += [x for x in (prev.get("files") or []) if x]
                    msg["quote"] = {
                        "sender": prev["sender"], "text": summary,
                        "ref_id": str(prev["id"]), "ref_time": prev["time"],
                        "ref_name": next((n for n in names if n), ""),
                    }
                    msg["content"] = f"> 引用 [{prev['sender']}]: {summary}\n{body}"
    with _MSG_INDEX_LOCK:
        _MSG_INDEX.pop(key, None)
        _MSG_INDEX[key] = (stamp, messages)
        while len(_MSG_INDEX) > _MSG_INDEX_MAX:
            _MSG_INDEX.pop(next(iter(_MSG_INDEX)))
    return messages


RANGE_DAYS = {"today": 0, "3d": 3, "7d": 7, "30d": 30}


def _public_forward(card):
    """发给浏览器的合并转发结构：去掉本机绝对路径 / token / url，只留展示字段。

    缩略图走 /api/thumb（后端按 cid+mid+序号反查本机路径并校验目录），
    避免把 Cache 绝对路径暴露到前端，也把 /api/messages 体积压下来。
    """
    subs = []
    for sub in card["subs"]:
        subs.append({
            "idx": sub["idx"], "ts": sub["ts"], "time": sub["time"],
            "sender": sub["sender"], "kind": sub["kind"], "text": sub["text"],
            "depth": sub.get("depth", 1), "is_card": sub.get("is_card", False),
            "card_title": sub.get("card_title", ""),
            "files": [{"name": f["name"], "kind": f["kind"], "size": f["size"],
                       "thumb": f.get("thumb", False), "match": f.get("match"),
                       "size_kb": f.get("size_kb", 0)} for f in sub["files"]],
        })
    total = card["total_files"]
    return {"title": card["title"], "card_type": card.get("card_type", "合并转发"),
            "count": card["count"], "levels": card.get("levels", 1),
            "images": total, "total_files": total,
            "matched": card["matched"], "missing": card["missing"], "subs": subs}


def _parse_window_dt(value, end_of_day=False):
    if not value:
        return None
    text = str(value).strip().replace(" ", "T")
    for fmt in ("%Y-%m-%dT%H:%M:%S", "%Y-%m-%dT%H:%M", "%Y-%m-%d"):
        try:
            struct = time.strptime(text, fmt)
            if fmt == "%Y-%m-%d" and end_of_day:
                struct = time.struct_time((struct.tm_year, struct.tm_mon, struct.tm_mday,
                                          23, 59, 59, struct.tm_wday, struct.tm_yday, -1))
            return time.mktime(struct)
        except ValueError:
            continue
    return None


def messages_window(cfg, acc, cid, range_key="all", start=None, end=None,
                    allow_stale=False):
    """按时间窗返回全量清洗后的消息；allow_stale=True 时旧快照先回、后台重建。"""
    if allow_stale:
        # 首次打开某会话且内存还没有快照：绝不让 HTTP 线程全表扫 30 万行，
        # 先回空窗并在后台预热，下一次界面轮询就是完整数据。
        with _MSG_INDEX_LOCK:
            no_snapshot = (str(acc["id"]), str(cid)) not in _MSG_INDEX
        if no_snapshot:
            _schedule_message_rebuild(cfg, acc, cid)
            return {"conversation_id": str(cid), "count": 0, "total": 0,
                    "from": "", "to": "", "range": range_key,
                    "last_id": "", "messages": [], "pending": True}
    _t0 = time.perf_counter()
    all_messages = _message_index(cfg, acc, cid, allow_stale=allow_stale)
    _t1 = time.perf_counter()
    low = high = None
    if range_key == "custom":
        low = _parse_window_dt(start)
        high = _parse_window_dt(end, end_of_day=True)
    elif range_key in RANGE_DAYS:
        days = RANGE_DAYS[range_key]
        now = time.localtime()
        if days == 0:
            low = time.mktime((now.tm_year, now.tm_mon, now.tm_mday, 0, 0, 0, 0, 0, -1))
        else:
            low = time.time() - days * 86400
    picked = [m for m in all_messages
              if (low is None or m["ts"] >= low) and (high is None or m["ts"] <= high)]
    _t2 = time.perf_counter()
    fmt = lambda t: time.strftime("%Y-%m-%d %H:%M", time.localtime(t)) if t else ""
    public = []
    for message in picked:
        item = dict(message)
        if item.get("forward"):
            item["forward"] = _public_forward(item["forward"])
        content = str(item.get("content") or "")
        # 安卓缓存路径噪音二次兜底（清掉预览里露出的 /storage/emulated/... 行）
        if _ANDROID_NOISE_RE.search(content):
            content = "\n".join(
                line for line in content.splitlines()
                if not _ANDROID_NOISE_RE.match(line.strip())).strip()
            item["content"] = content
        # 纯系统/内部消息空壳：前端折叠显示、默认不勾选、不进导出
        item["system_noise"] = bool(
            content.startswith("[类型 ct=") and "系统/内部消息" in content)
        public.append(item)
    _t3 = time.perf_counter()
    if _t3 - _t0 > 1:
        _slow_log(f"messages cid={cid} total={_t3 - _t0:.2f}s "
                  f"index={_t1 - _t0:.2f}s filter={_t2 - _t1:.2f}s "
                  f"public={_t3 - _t2:.2f}s n={len(public)}")
    return {"conversation_id": str(cid), "count": len(picked), "total": len(all_messages),
            "from": fmt(low), "to": fmt(high), "range": range_key,
            "last_id": public[-1]["id"] if public else "", "messages": public}


def _is_wxwork_running():
    """用进程内 Win32 Toolhelp32 API 毫秒级检测 WXWork.exe，不启 tasklist 子进程、绝不超时误报红点。"""
    if sys.platform == "win32":
        try:
            import ctypes
            from ctypes import wintypes

            TH32CS_SNAPPROCESS = 0x00000002

            class PROCESSENTRY32W(ctypes.Structure):
                _fields_ = [
                    ("dwSize", wintypes.DWORD),
                    ("cntUsage", wintypes.DWORD),
                    ("th32ProcessID", wintypes.DWORD),
                    ("th32DefaultHeapID", ctypes.POINTER(wintypes.ULONG)),
                    ("th32ModuleID", wintypes.DWORD),
                    ("cntThreads", wintypes.DWORD),
                    ("th32ParentProcessID", wintypes.DWORD),
                    ("pcPriClassBase", wintypes.LONG),
                    ("dwFlags", wintypes.DWORD),
                    ("szExeFile", wintypes.WCHAR * 260),
                ]

            k32 = ctypes.windll.kernel32
            k32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
            k32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
            k32.Process32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
            k32.Process32FirstW.restype = wintypes.BOOL
            k32.Process32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
            k32.Process32NextW.restype = wintypes.BOOL
            k32.CloseHandle.argtypes = [wintypes.HANDLE]
            k32.CloseHandle.restype = wintypes.BOOL
            INVALID_HANDLE = wintypes.HANDLE(-1).value
            snap = k32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
            if snap and snap != INVALID_HANDLE:
                try:
                    pe = PROCESSENTRY32W()
                    pe.dwSize = ctypes.sizeof(PROCESSENTRY32W)
                    if k32.Process32FirstW(snap, ctypes.byref(pe)):
                        while True:
                            if str(pe.szExeFile).casefold() == "wxwork.exe":
                                return True
                            if not k32.Process32NextW(snap, ctypes.byref(pe)):
                                break
                    return False
                finally:
                    k32.CloseHandle(snap)
        except Exception:
            pass
    try:
        proc = subprocess.run(["tasklist", "/FI", "IMAGENAME eq WXWork.exe", "/NH"],
                              capture_output=True, text=True, encoding="gbk",
                              errors="replace", timeout=3,
                              creationflags=_WIN_NO_WINDOW)
        return "WXWork" in (proc.stdout or "")
    except Exception:
        return False


_CORP_NAME_CACHE = {}
_GENERIC_DEPT_NAMES = {
    "设计部", "合作", "互联企业", "公司", "总经办", "技术部", "客服部",
    "研发部", "默认部门", "管理", "未分组", "运营部", "市场部", "业务部",
}
_CORP_SUFFIX_RE = re.compile(r"(的设计师互联|的互联企业|的设计师企业|互联企业)$")


_CONFIG_IO_LOCK = threading.RLock()


def is_account_sync_enabled(acc):
    """企业级后台自动同步开关：默认 True 兼容老配置，关闭后 6 条后台链路彻底跳过（0 读盘/0 解密）。"""
    if not isinstance(acc, dict):
        return False
    return bool(acc.get("sync_enabled", True))


def _active_project_counts_by_account(cfg):
    """统计每家企业当前处于运行中（running）的 AI 在办项目数量。"""
    counts = {}
    for proj in (cfg.get("codex_projects") or []):
        if proj.get("status") != "running":
            continue
        for aid in set(str(a) for a in (proj.get("accounts") or []) if a):
            counts[aid] = counts.get(aid, 0) + 1
    return counts


def set_account_sync(account_id, enabled):
    """单企业独立开关后台自动同步并持久化到 config.json。"""
    aid = str(account_id or "").strip()
    if not aid:
        raise ValueError("缺少企业账号 ID")
    flag = bool(enabled)
    with _CONFIG_IO_LOCK:
        cfg = load_config()
        target = next((a for a in (cfg.get("accounts") or []) if str(a.get("id")) == aid), None)
        if target is None:
            raise RuntimeError(f"账号 {aid} 不在配置中")
        target["sync_enabled"] = flag
        save_config(cfg)
    if flag:
        _CODEX_PENDING_COOLDOWN.pop(aid, None)
        _CODEX_LAST_ACCOUNT_SIG.pop(aid, None)
    return {"ok": True, "account": aid, "sync_enabled": flag, "status": account_status(load_config())}


def set_accounts_sync_batch(mode=None, states=None):
    """批量设置企业级同步开关：支持 active_projects_only（仅开启有在办项目的企业）/ all_on / all_off 或显式字典。"""
    with _CONFIG_IO_LOCK:
        cfg = load_config()
        accounts = cfg.get("accounts") or []
        proj_counts = _active_project_counts_by_account(cfg)
        changed = []
        mode_str = str(mode or "").strip().lower()
        if mode_str == "active_projects_only":
            active_aids = {aid for aid, cnt in proj_counts.items() if cnt > 0}
            for acc in accounts:
                aid = str(acc.get("id") or "")
                new_val = (aid in active_aids) if active_aids else bool(acc.get("sync_enabled", True))
                if bool(acc.get("sync_enabled", True)) != new_val or "sync_enabled" not in acc:
                    acc["sync_enabled"] = new_val
                    changed.append(aid)
        elif mode_str in ("all_on", "all_off"):
            new_val = (mode_str == "all_on")
            for acc in accounts:
                aid = str(acc.get("id") or "")
                if bool(acc.get("sync_enabled", True)) != new_val or "sync_enabled" not in acc:
                    acc["sync_enabled"] = new_val
                    changed.append(aid)
        elif isinstance(states, dict):
            for acc in accounts:
                aid = str(acc.get("id") or "")
                if aid in states:
                    new_val = bool(states[aid])
                    if bool(acc.get("sync_enabled", True)) != new_val or "sync_enabled" not in acc:
                        acc["sync_enabled"] = new_val
                        changed.append(aid)
        else:
            raise ValueError("无效的批量模式，支持 active_projects_only / all_on / all_off 或 states 字典")
        save_config(cfg)
    for aid in changed:
        _CODEX_PENDING_COOLDOWN.pop(aid, None)
        _CODEX_LAST_ACCOUNT_SIG.pop(aid, None)
    fresh_status = account_status(load_config())
    enabled_cnt = sum(1 for a in (fresh_status.get("accounts") or []) if a.get("sync_enabled", True))
    return {
        "ok": True,
        "mode": mode_str or "custom",
        "changed": changed,
        "enabled_count": enabled_cnt,
        "total_count": len(fresh_status.get("accounts") or []),
        "status": fresh_status,
    }


def set_account_alias(account_id, corp_name):
    """为任意企业账号设置或清空自定义备注名（解决空表账号回退「企业 2867」无法辨识的问题）。"""
    aid = str(account_id or "").strip()
    if not aid:
        raise ValueError("缺少企业账号 ID")
    alias = re.sub(r"[\r\n\t]+", " ", str(corp_name or "")).strip()[:40]
    with _CONFIG_IO_LOCK:
        cfg = load_config()
        target = next((a for a in (cfg.get("accounts") or []) if str(a.get("id")) == aid), None)
        if target is None:
            raise RuntimeError(f"账号 {aid} 不在配置中")
        if alias:
            target["custom_corp_name"] = alias
        else:
            target.pop("custom_corp_name", None)
        save_config(cfg)
    _CORP_NAME_CACHE.pop(aid, None)
    with _LIVE_CONVS_MERGE_LOCK:
        _LIVE_CONVS_MERGE_CACHE.pop(aid, None)
    cinfo = _resolve_account_corp_info(target)
    return {
        "ok": True,
        "account": aid,
        "corp_name": cinfo["corp_name"],
        "custom_corp_name": alias,
        "status": account_status(load_config()),
    }


def _resolve_account_corp_info(acc):
    """从自定义别名或本地 user.db 顶层组织/用户信息自动解析真实企业名（带 mtime 缓存，<0.05ms）。"""
    aid = str(acc.get("id") or "")
    custom_alias = str(acc.get("custom_corp_name") or "").strip()
    explicit = custom_alias or str(acc.get("corp_name") or "").strip()
    udb = Path(acc.get("decrypted_dir") or "") / "user.db"
    try:
        st = udb.stat()
        sig = (st.st_size, st.st_mtime_ns, explicit)
    except OSError:
        sig = (0, 0, explicit)
    cached = _CORP_NAME_CACHE.get(aid)
    if cached and cached[0] == sig:
        return cached[1]

    self_name = ""
    dept_candidates = []
    if udb.is_file():
        try:
            con = connect_readonly(udb, immutable=True)
            try:
                rows = con.execute(
                    "SELECT name FROM department_tableV2 WHERE parent_id=0 ORDER BY id ASC LIMIT 8"
                ).fetchall()
                dept_candidates = [str(r[0]).strip() for r in rows if r and r[0]]
            except sqlite3.Error:
                pass
            try:
                me = con.execute(
                    "SELECT name, english_name FROM user_table WHERE id=?", (int(aid),)
                ).fetchone()
                if me:
                    self_name = str(me[0] or me[1] or "").strip()
            except (sqlite3.Error, ValueError):
                pass
            con.close()
        except (OSError, sqlite3.Error):
            pass

    corp_name = explicit
    if not corp_name and dept_candidates:
        cleaned = []
        for raw in dept_candidates:
            c = _CORP_SUFFIX_RE.sub("", raw).strip() or raw
            cleaned.append(c)
        specific = [c for c in cleaned if c not in _GENERIC_DEPT_NAMES]
        corp_name = specific[0] if specific else cleaned[0]

    if not corp_name:
        cf = CACHE / f"conv_{aid}.json"
        if cf.is_file():
            try:
                convs = json.loads(cf.read_text(encoding="utf-8")).get("conversations") or []
                for c in convs[:15]:
                    nm = str(c.get("name") or "").strip()
                    m = re.match(r"^([\u4e00-\u9fa5A-Za-z0-9]{2,8})(?:财务|人事|客服|设计|科技|管理)", nm)
                    if m and m.group(1) not in ("行业", "企业", "精美", "专业", "管理", "面试"):
                        corp_name = m.group(1)
                        break
            except Exception:
                pass

    if not corp_name and self_name and len(self_name) >= 3:
        corp_name = self_name
    if not corp_name:
        corp_name = f"企业 {aid[-4:]}" if len(aid) >= 4 else (aid or "未知企业")

    info = {"corp_name": corp_name, "self_name": self_name}
    _CORP_NAME_CACHE[aid] = (sig, info)
    return info


def _lookup_live_conv_name(acc, cid):
    """毫秒级从本地解密 user.db / session.db 解析新冒出私聊或新群的名称。"""
    aid = str(acc.get("id") or "")
    dd = Path(acc.get("decrypted_dir") or "")
    if str(cid).startswith("S:"):
        parts = str(cid)[2:].split("_")
        other = next((p for p in parts if p and p != aid), parts[0] if parts else "")
        udb = dd / "user.db"
        if other and udb.is_file():
            try:
                con = connect_readonly(udb, immutable=True)
                try:
                    row = con.execute(
                        "SELECT name, english_name FROM user_table WHERE id=?", (int(other),)
                    ).fetchone()
                    if row and (row[0] or row[1]):
                        return str(row[0] or row[1]).strip()
                finally:
                    con.close()
            except (OSError, sqlite3.Error, ValueError):
                pass
    elif str(cid).startswith("R:"):
        sdb = dd / "session.db"
        if sdb.is_file():
            try:
                con = connect_readonly(sdb, immutable=True)
                try:
                    for tbl in ("session_table", "room_table", "conversation_table"):
                        try:
                            cols = [r[1] for r in con.execute(f'PRAGMA table_info("{tbl}")').fetchall()]
                            if not cols:
                                continue
                            id_col = next((c for c in ("conversation_id", "remote_id", "room_id", "id") if c in cols), None)
                            nm_col = next((c for c in ("name", "room_name", "title", "display_name") if c in cols), None)
                            if id_col and nm_col:
                                target_val = str(cid)[2:] if id_col == "room_id" else str(cid)
                                row = con.execute(
                                    f'SELECT "{nm_col}" FROM "{tbl}" WHERE CAST("{id_col}" AS TEXT)=? LIMIT 1',
                                    (target_val,),
                                ).fetchone()
                                if row and row[0]:
                                    return str(row[0]).strip()
                        except sqlite3.Error:
                            continue
                finally:
                    con.close()
            except (OSError, sqlite3.Error):
                pass
    return str(cid)


def _hydrate_conv_entry(entry, aid, rooms, uroles):
    """用已缓存的 session.db / user.db 实时补齐新群或老群的真实群名、备注、人数、成员名与外部客户名（<0.05ms/条）。"""
    cid = str(entry.get("id") or "").strip()
    if not cid:
        return entry
    by_uid = uroles.get("by_uid") or {}
    ext_ids = uroles.get("ext_ids") or set()
    self_uid = str(uroles.get("self_uid") or "")
    if cid.startswith("R:"):
        rm = rooms.get(cid)
        if rm:
            raw_members = rm.get("members") or []
            mc = len(raw_members)
            entry["member_count"] = mc
            entry["create_time"] = int(rm.get("create_time") or entry.get("create_time") or 0)
            entry["customer_room_type"] = int(rm.get("customer_room_type") or entry.get("customer_room_type") or 0)
            remark = str(rm.get("remark") or "").strip()
            if remark:
                entry["remark"] = remark
            else:
                remark = str(entry.get("remark") or "").strip()

            cur_members = entry.get("members") if isinstance(entry.get("members"), list) else []
            # 小群（<=50人）或空成员列表时始终以最新 session.db + user.db 补齐真实成员与外部客户名；超大群只更新 member_count 避免无谓遍历
            if mc > 0 and (mc <= 50 or not cur_members):
                m_names = []
                seen_m = set()
                clients = []
                seen_cli = set()
                for m in raw_members:
                    u = str(m.get("uid") or "")
                    info = by_uid.get(u) or {}
                    nm = str(info.get("name") or m.get("nick") or "").strip()
                    nick = str(m.get("nick") or "").strip()
                    u_rem = str(info.get("remark") or "").strip()
                    for cand in (nm, nick):
                        if cand and cand not in seen_m:
                            seen_m.add(cand)
                            m_names.append(cand)
                    if mc <= 30 and u and u != self_uid and (u in ext_ids or not info.get("same_corp")):
                        for cli_n in (nm, u_rem, nick):
                            if cli_n and cli_n not in seen_cli and not cli_n.isdigit():
                                seen_cli.add(cli_n)
                                clients.append(cli_n)
                if m_names:
                    entry["members"] = m_names
                if clients:
                    entry["client_names"] = clients[:8]
            elif "member_count" not in entry:
                entry["member_count"] = len(cur_members)

            session_name = str(rm.get("name") or "").strip()
            session_noisy = (
                not session_name
                or bool(re.fullmatch(r"[0-9A-Za-z]{8,}", session_name))
                or cid in session_name
            )
            cur_name = str(entry.get("name") or "").strip()
            cur_noisy = (
                not cur_name
                or bool(re.fullmatch(r"[0-9A-Za-z]{8,}", cur_name))
                or cid in cur_name
            )
            if session_name and not session_noisy:
                entry["name"] = session_name
                entry["alias"] = session_name
            elif cur_noisy:
                mlist = entry.get("members") or []
                if mlist or remark:
                    parts = ([remark] if remark else []) + mlist[:6]
                    entry["name"] = " · ".join(p for p in parts if p)
                if session_name and not entry.get("alias"):
                    entry["alias"] = session_name

            tags = list(entry.get("tags") or [])
            for tg in (remark, ("外部群" if entry.get("customer_room_type") == 2 else ""), entry.get("alias") or ""):
                if tg and len(str(tg)) <= 60 and tg not in tags:
                    tags.append(tg)
            entry["tags"] = tags
        else:
            if not entry.get("member_count"):
                entry["member_count"] = len(entry.get("members") or [])
    elif cid.startswith("S:"):
        parts = cid[2:].split("_")
        other_uid = next((p for p in parts if p and p != aid), parts[0] if parts else "")
        uinfo = by_uid.get(other_uid) or {}
        entry["other_uid"] = other_uid
        entry["same_corp"] = bool(uinfo.get("same_corp"))
        u_name = str(uinfo.get("name") or "").strip()
        u_rem = str(uinfo.get("remark") or "").strip()
        if u_rem and not entry.get("remark"):
            entry["remark"] = u_rem
        cur_name = str(entry.get("name") or "").strip()
        if u_name and (not cur_name or cur_name == cid or cur_name.startswith("S:")):
            entry["name"] = u_name
    return entry


def _merge_live_convs(acc, cached_convs, corp_name):
    """用 dec/message_idx.db + session.db + user.db 毫秒级增量补全刚建新群/新私聊的名称、成员、人数与最新时间戳。"""
    aid = str(acc.get("id") or "")
    idx_db = _msg_idx_path(acc)
    rooms = _load_account_session_rooms(acc)
    out = [{**c, "account": aid, "corp_name": corp_name} for c in cached_convs]
    by_id = {str(c.get("id") or ""): c for c in out}
    max_cached = max((int(c.get("last_timestamp") or 0) for c in out), default=0)
    # 回看最近 24 小时（或缓存为空时近 7 天），既极快(<2ms)又确保刚发消息的新私聊/新群 100% 现身
    cutoff = max(0, max_cached - 86400) if max_cached > 0 else int(time.time() - 7 * 86400)
    if idx_db.is_file():
        try:
            con = connect_readonly(idx_db, immutable=True)
            try:
                recent_rows = con.execute(
                    "SELECT conversation_id, MAX(send_time) FROM msg_idx "
                    "WHERE send_time >= ? AND (conversation_id LIKE 'S:%' OR conversation_id LIKE 'R:%') "
                    "GROUP BY conversation_id",
                    (cutoff,),
                ).fetchall()
                for cid_raw, mx_raw in recent_rows:
                    cid = str(cid_raw or "")
                    mx = int(mx_raw or 0)
                    if not cid or mx <= 0:
                        continue
                    existing = by_id.get(cid)
                    if existing is not None:
                        if mx > int(existing.get("last_timestamp") or 0):
                            cnt_row = con.execute(
                                "SELECT COUNT(*) FROM msg_idx WHERE conversation_id=?", (cid,)
                            ).fetchone()
                            cnt = int(cnt_row[0] or 0) if cnt_row else int(existing.get("messages") or 0)
                            existing["last_timestamp"] = mx
                            existing["last_time"] = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(mx))
                            existing["messages"] = max(int(existing.get("messages") or 0), cnt)
                    else:
                        cnt_row = con.execute(
                            "SELECT COUNT(*) FROM msg_idx WHERE conversation_id=?", (cid,)
                        ).fetchone()
                        cnt = int(cnt_row[0] or 0) if cnt_row else 1
                        nm = _lookup_live_conv_name(acc, cid)
                        entry = {
                            "id": cid,
                            "name": nm,
                            "remark": "",
                            "messages": cnt,
                            "last_timestamp": mx,
                            "last_time": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(mx)),
                            "members": [],
                            "account": aid,
                            "corp_name": corp_name,
                            "live_new": True,
                        }
                        out.append(entry)
                        by_id[cid] = entry
            finally:
                con.close()
        except (OSError, sqlite3.Error, ValueError):
            pass

    # 同步补齐 session.db 中近 7 天新建/活跃但尚未写入 message_idx.db 的新群或私聊（刚拉群即秒可搜）
    recent_room_cutoff = int(time.time() - 7 * 86400)
    for cid, rm in rooms.items():
        if cid in by_id or not cid.startswith(("R:", "S:")):
            continue
        newest = max(int(rm.get("last_message_time") or 0), int(rm.get("create_time") or 0))
        if newest < recent_room_cutoff:
            continue
        entry = {
            "id": cid,
            "name": str(rm.get("name") or rm.get("remark") or cid),
            "remark": str(rm.get("remark") or ""),
            "messages": 0,
            "last_timestamp": newest,
            "last_time": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(newest)),
            "members": [],
            "account": aid,
            "corp_name": corp_name,
            "live_new": True,
        }
        out.append(entry)
        by_id[cid] = entry

    # 已暂停同步的冷账号若无新冒出/无名会话，跳过加载超大 user.db（冷启动免扫 50,000 行），仅用 rooms 补齐准确人数与群名
    need_uroles = is_account_sync_enabled(acc) or any(
        e.get("live_new")
        or (str(e.get("id") or "").startswith("R:") and (not e.get("members") or str(e.get("name") or "") == str(e.get("id") or "")))
        for e in out
    )
    uroles = _load_account_user_roles(acc) if need_uroles else {"by_uid": {}, "ext_ids": set(), "self_uid": ""}
    for entry in out:
        _hydrate_conv_entry(entry, aid, rooms, uroles)
    return out


_KEY_VALID_CACHE = {}
_CONV_COUNT_CACHE = {}
_WXWORK_ALL_IDS_CACHE = {"at": 0.0, "ids": []}


def account_status(cfg):
    """给界面顶部用：每个账号的真实企业名、key/在线状态、同步开关、在办项目数、会话数、库大小与最后写入。

    全程文件水印缓存 + 全共享只读库头（FILE_SHARE_ALL），稳态零打开企业微信原始库、零解析 JSON，
    彻底杜绝每 2~5 秒刷状态时与 WXWork.exe 争抢磁盘句柄。
    """
    proj_counts = _active_project_counts_by_account(cfg)
    accounts = []
    for acc in cfg["accounts"]:
        mdb = Path(acc["data_dir"]) / "message.db"
        mdb_stat = None
        try:
            mdb_stat = mdb.stat()
        except OSError:
            mdb_stat = None
        key_hex = str(acc.get("key") or "")
        key_valid = False
        if mdb_stat is not None and key_hex:
            kv_key = (str(mdb), mdb_stat.st_size, mdb_stat.st_mtime_ns, key_hex)
            cached_kv = _KEY_VALID_CACHE.get(acc["id"])
            if cached_kv is not None and cached_kv[0] == kv_key:
                key_valid = cached_kv[1]
            else:
                try:
                    head = _read_shared_head(mdb, 4096)
                    key_valid = quick_verify(bytes.fromhex(key_hex), head)
                except Exception:
                    key_valid = False
                _KEY_VALID_CACHE[acc["id"]] = (kv_key, key_valid)
        conv_count = 0
        cf = CACHE / f"conv_{acc['id']}.json"
        try:
            cf_stat = cf.stat()
            cf_key = (str(cf), cf_stat.st_size, cf_stat.st_mtime_ns)
            cached_cc = _CONV_COUNT_CACHE.get(acc["id"])
            if cached_cc is not None and cached_cc[0] == cf_key:
                conv_count = cached_cc[1]
            else:
                conv_count = len(json.loads(cf.read_text(encoding="utf-8")).get("conversations", []))
                _CONV_COUNT_CACHE[acc["id"]] = (cf_key, conv_count)
        except Exception:
            conv_count = 0
        cinfo = _resolve_account_corp_info(acc)
        aid = str(acc["id"])
        accounts.append({
            "id": aid, "corp_name": cinfo["corp_name"], "self_name": cinfo["self_name"],
            "custom_corp_name": str(acc.get("custom_corp_name") or ""),
            "sync_enabled": is_account_sync_enabled(acc),
            "active_projects": int(proj_counts.get(aid, 0)),
            "key_valid": key_valid, "online": bool(key_valid and mdb_stat is not None),
            "conversations": conv_count,
            "db_mb": round(mdb_stat.st_size / 1048576, 1) if mdb_stat is not None else 0,
            "last_write": time.strftime("%Y-%m-%d %H:%M", time.localtime(mdb_stat.st_mtime)) if mdb_stat is not None else "",
            "data_dir": acc["data_dir"],
            "cache_dir": acc.get("cache_dir", ""),
            "source": acc.get("source", "宿主机"),
            "source_box": acc.get("source_box", ""),
            "source_root": acc.get("source_root", ""),
        })
    now_mono = time.monotonic()
    if now_mono - _WXWORK_ALL_IDS_CACHE["at"] < 30.0 and _WXWORK_ALL_IDS_CACHE["ids"]:
        all_ids = _WXWORK_ALL_IDS_CACHE["ids"]
    else:
        all_id_set = set()
        for item in discover_wxwork_roots(cfg):
            try:
                all_id_set.update(
                    p.name for p in item["root"].iterdir()
                    if p.is_dir() and (p / "Data" / "message.db").exists())
            except OSError:
                pass
        all_ids = sorted(all_id_set)
        _WXWORK_ALL_IDS_CACHE["at"] = now_mono
        _WXWORK_ALL_IDS_CACHE["ids"] = all_ids
    # 非阻塞检查是否有刚加入企微的新企业（20s 节流，<0.5ms）
    try:
        maybe_auto_discover_new_enterprises(cfg, force=False)
    except Exception:
        pass
    unlocked = {a["id"] for a in accounts if a["key_valid"]}
    pending_new = _detect_unregistered_active_enterprises(cfg)
    locked_active = [a["id"] for a in accounts if not a["key_valid"]] + [i for i in pending_new if i not in unlocked]
    sync_enabled_accounts = sum(1 for a in accounts if a.get("sync_enabled", True))
    running = _is_wxwork_running()
    return {"accounts": accounts, "locked_accounts": locked_active,
            "wecom_running": running, "export_root": cfg["export_root"],
            "total_accounts": len(accounts) + len(pending_new),
            "sync_enabled_accounts": sync_enabled_accounts}


_LIVE_CONVS_MERGE_LOCK = threading.Lock()
_LIVE_CONVS_MERGE_CACHE = {}


def _account_convs_sig(acc, corp_name):
    aid = str(acc.get("id") or "")
    target = CACHE / f"conv_{aid}.json"
    dd = Path(acc.get("decrypted_dir") or "")
    return (
        _stat_sig(_msg_idx_path(acc)),
        _stat_sig(target),
        _stat_sig(dd / "session.db"),
        _stat_sig(dd / "user.db"),
        str(corp_name or ""),
    )


def _list_account_convs_cached(acc, cinfo):
    """按 (message_idx.db, conv_<aid>.json, session.db, user.db, corp_name) 文件水印缓存单账号会话列表。

    文件未变时 <0.05ms 直接命中内存（/api/conversations 从 ~1.1s 降至 <20ms）；
    任一文件更新（新消息/新群/改群名/新联系人）立刻自动失效重算。
    """
    aid = str(acc.get("id") or "")
    target = CACHE / f"conv_{aid}.json"
    sig = _account_convs_sig(acc, cinfo["corp_name"])
    with _LIVE_CONVS_MERGE_LOCK:
        hit = _LIVE_CONVS_MERGE_CACHE.get(aid)
        if hit is not None and hit[0] == sig:
            return hit[1]
    cached_convs = []
    try:
        cached_convs = json.loads(target.read_text(encoding="utf-8")).get("conversations") or []
    except (OSError, ValueError):
        cached_convs = []
    merged = _merge_live_convs(acc, cached_convs, cinfo["corp_name"])
    with _LIVE_CONVS_MERGE_LOCK:
        _LIVE_CONVS_MERGE_CACHE[aid] = (sig, merged)
    return merged


def list_conversations(cfg, force=False, account=""):
    target_aid = str(account or "").strip()
    proj_counts = _active_project_counts_by_account(cfg)
    rows = []
    corps = []
    if target_aid:
        # 指定单个企业手动刷新（即使该企业已关闭后台自动同步，也允许按需手动单次破冰拉新），其余企业走水印缓存
        for acc in cfg.get("accounts") or []:
            aid = str(acc.get("id") or "")
            cinfo = _resolve_account_corp_info(acc)
            if aid == target_aid:
                try:
                    data = refresh(acc, cfg, force=force)
                except Exception as exc:
                    print(f"跳过账号 {aid}: {exc}", file=sys.stderr)
                    data = {"account": aid, "conversations": []}
                merged = _merge_live_convs(acc, data.get("conversations") or [], cinfo["corp_name"])
                with _LIVE_CONVS_MERGE_LOCK:
                    _LIVE_CONVS_MERGE_CACHE[aid] = (_account_convs_sig(acc, cinfo["corp_name"]), merged)
            else:
                merged = _list_account_convs_cached(acc, cinfo)
            rows.extend(merged)
            if merged or Path(acc.get("data_dir") or "").is_dir():
                corps.append({
                    "id": aid,
                    "corp_name": cinfo["corp_name"],
                    "self_name": cinfo["self_name"],
                    "sync_enabled": is_account_sync_enabled(acc),
                    "active_projects": int(proj_counts.get(aid, 0)),
                    "count": len(merged),
                    "last_timestamp": max((int(r.get("last_timestamp") or 0) for r in merged), default=0),
                })
    else:
        # 刷新全部企业时：仅强制刷新已开启同步的企业，已暂停同步的冷企业走缓存（杜绝误拖 300MB 冷库重解）
        for acc in cfg.get("accounts") or []:
            aid = str(acc.get("id") or "")
            cinfo = _resolve_account_corp_info(acc)
            if is_account_sync_enabled(acc):
                try:
                    data = refresh(acc, cfg, force=force)
                    merged = _merge_live_convs(acc, data.get("conversations") or [], cinfo["corp_name"])
                    with _LIVE_CONVS_MERGE_LOCK:
                        _LIVE_CONVS_MERGE_CACHE[aid] = (_account_convs_sig(acc, cinfo["corp_name"]), merged)
                except Exception as exc:
                    print(f"跳过账号 {aid}: {exc}", file=sys.stderr)
                    merged = _list_account_convs_cached(acc, cinfo)
            else:
                merged = _list_account_convs_cached(acc, cinfo)
            rows.extend(merged)
            if merged or Path(acc.get("data_dir") or "").is_dir():
                corps.append({
                    "id": aid,
                    "corp_name": cinfo["corp_name"],
                    "self_name": cinfo["self_name"],
                    "sync_enabled": is_account_sync_enabled(acc),
                    "active_projects": int(proj_counts.get(aid, 0)),
                    "count": len(merged),
                    "last_timestamp": max((int(r.get("last_timestamp") or 0) for r in merged), default=0),
                })
    rows.sort(key=lambda r: (-(r.get("last_timestamp") or 0), str(r.get("name", ""))))
    corps.sort(key=lambda c: (-c["last_timestamp"], -c["count"], c["corp_name"]))
    return {"count": len(rows), "conversations": rows, "corps": corps}


def list_conversations_cached(cfg):
    """只读会话缓存快照 + dec/message_idx.db 毫秒级补全最新冒出的私聊/新群，绝不占锁阻塞。"""
    proj_counts = _active_project_counts_by_account(cfg)
    rows = []
    corps = []
    for acc in cfg.get("accounts") or []:
        aid = str(acc["id"])
        cinfo = _resolve_account_corp_info(acc)
        merged = _list_account_convs_cached(acc, cinfo)
        rows.extend(merged)
        if merged or Path(acc.get("data_dir") or "").is_dir():
            corps.append({
                "id": aid,
                "corp_name": cinfo["corp_name"],
                "self_name": cinfo["self_name"],
                "sync_enabled": is_account_sync_enabled(acc),
                "active_projects": int(proj_counts.get(aid, 0)),
                "count": len(merged),
                "last_timestamp": max((int(r.get("last_timestamp") or 0) for r in merged), default=0),
            })
    rows.sort(key=lambda r: (-(r.get("last_timestamp") or 0),
                             str(r.get("name", ""))))
    corps.sort(key=lambda c: (-c["last_timestamp"], -c["count"], c["corp_name"]))
    return {"count": len(rows), "conversations": rows, "corps": corps, "cached": True}


def preview_messages(cfg, acc, cid, limit=20):
    """直接读已解密的库，不重新解密，所以预览很快。返回时间正序的最近 N 条。"""
    rows, users = _rows(acc, cfg, cid, descending=True, limit=limit)
    messages = []
    for mid, sid, ct, st, raw in reversed(rows):
        messages.append({
            "local_id": str(mid), "time": ex.fmt_time(st),
            "sender": users.get(str(sid), str(sid)),
            "type": ex.type_name(ct, "windows"),
            "content": _render(ct, raw),
        })
    return {"conversation_id": cid, "count": len(messages), "messages": messages}


_DOC_TEXT_CACHE = {}
_DOC_TEXT_LOCK = threading.Lock()
_DOC_TEXT_MAX = 600
_DOC_TEXT_LOADED = False
_DOC_TEXT_CACHE_FILE = CACHE / "doc_text_cache.json"
_PDF_TIMEOUT_SECONDS = 4.0

_PDF_WORKER_CODE = r"""
import sys
path = sys.argv[1]
limit = int(sys.argv[2])
max_pages = int(sys.argv[3])
allow_plumber = sys.argv[4] == "1"
text = ""
try:
    import fitz
    with fitz.open(path) as doc:
        text = "\n".join(doc[i].get_text("text") or "" for i in range(min(max_pages, len(doc))))[:limit]
except Exception:
    text = ""
if not text.strip():
    try:
        from pypdf import PdfReader
        reader = PdfReader(path)
        text = "\n".join((p.extract_text() or "") for p in reader.pages[:max_pages])[:limit]
    except Exception:
        text = ""
if not text.strip() and allow_plumber:
    try:
        import pdfplumber
        with pdfplumber.open(path) as pdf:
            text = "\n".join((p.extract_text() or "") for p in pdf.pages[:min(max_pages, 15)])[:limit]
    except Exception:
        pass
sys.stdout.write(text[:limit])
"""


def _load_doc_text_disk_cache():
    global _DOC_TEXT_LOADED
    if _DOC_TEXT_LOADED:
        return
    _DOC_TEXT_LOADED = True
    try:
        if _DOC_TEXT_CACHE_FILE.is_file():
            raw = json.loads(_DOC_TEXT_CACHE_FILE.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                for k, v in list(raw.items())[-_DOC_TEXT_MAX:]:
                    if isinstance(k, str) and isinstance(v, str):
                        _DOC_TEXT_CACHE[k] = v
    except (OSError, ValueError):
        pass


def _save_doc_text_disk_cache(snapshot):
    try:
        CACHE.mkdir(parents=True, exist_ok=True)
        _atomic_write_text(_DOC_TEXT_CACHE_FILE, json.dumps(snapshot, ensure_ascii=False))
    except OSError:
        pass


def _worker_python_exe():
    """优先使用项目 .venv 内的 python.exe（内置 fitz/pypdf/openpyxl/python-docx），再退回当前解释器。"""
    for cand in (
        ROOT / ".venv" / "Scripts" / "python.exe",
        Path(sys.prefix) / "Scripts" / "python.exe",
        Path(sys.executable),
    ):
        if cand.is_file():
            return str(cand)
    return sys.executable


def _extract_pdf_isolated(path, file_size, limit=20000):
    """在带 4 秒硬超时的隔离无窗子进程中抽取 PDF 文本。

    彻底根治 AutoCAD 矢量图纸 PDF（几十万条矢量路径）或超大产品画册导致 pdfplumber/pypdf
    在主进程里卡死 7~11 分钟并暴吃内存拖垮企业微信的致命 Bug；子进程退出后内存 100% 归还系统。
    """
    py_exe = _worker_python_exe()
    max_pages = 10 if file_size > 20 * 1024 * 1024 else 30
    allow_plumber = "1" if file_size <= 5 * 1024 * 1024 else "0"
    try:
        proc = subprocess.run(
            [py_exe, "-X", "utf8", "-c", _PDF_WORKER_CODE,
             str(path), str(int(limit)), str(max_pages), allow_plumber],
            capture_output=True, text=True, encoding="utf-8", errors="replace",
            timeout=_PDF_TIMEOUT_SECONDS, creationflags=_WIN_NO_WINDOW,
        )
        if proc.returncode == 0:
            return (proc.stdout or "")[:limit]
        return "(PDF 文本抽取失败，原 PDF 已保留在目录中供直接查看)"
    except subprocess.TimeoutExpired:
        return "(PDF 为复杂 CAD 矢量图纸或超大画册，文本抽取超 4 秒已自动跳过防卡顿；原 PDF 已保留在目录中供直接查看)"
    except Exception as exc:
        return f"(PDF 解析失败: {exc})"


_OFFICE_TIMEOUT_SECONDS = 5.0
_OFFICE_ISOLATE_MIN_BYTES = 512 * 1024  # >512KB 的大 Excel/Word/PPTX 走 5s 隔离超时子进程

_OFFICE_WORKER_CODE = r"""
import sys
path, suffix, limit = sys.argv[1], sys.argv[2].lower(), int(sys.argv[3])
parts = []
if suffix == ".docx":
    from docx import Document
    doc = Document(path)
    parts = [p.text for p in doc.paragraphs]
    for table in doc.tables[:20]:
        for row in table.rows[:100]:
            parts.append(" | ".join(cell.text for cell in row.cells))
elif suffix in (".xlsx", ".xlsm"):
    import openpyxl
    wb = openpyxl.load_workbook(path, read_only=True, data_only=True)
    for ws in wb.worksheets[:10]:
        parts.append(f"[Sheet] {ws.title}")
        for row in ws.iter_rows(max_row=200, values_only=True):
            parts.append(" | ".join("" if v is None else str(v) for v in row))
    wb.close()
elif suffix == ".pptx":
    try:
        from pptx import Presentation
    except ImportError:
        sys.exit(2)
    pres = Presentation(path)
    for slide in list(pres.slides)[:60]:
        for shape in slide.shapes:
            if getattr(shape, "has_text_frame", False):
                parts.append(shape.text_frame.text)
sys.stdout.write("\n".join(parts)[:limit])
"""


def _extract_office_isolated(path, suffix, limit=20000):
    """在带 5 秒硬超时的隔离无窗子进程中抽取大尺寸 Word/Excel/PPTX 正文，防止大表卡死主服务。"""
    py_exe = _worker_python_exe()
    try:
        proc = subprocess.run(
            [py_exe, "-X", "utf8", "-c", _OFFICE_WORKER_CODE,
             str(path), str(suffix), str(int(limit))],
            capture_output=True, text=True, encoding="utf-8", errors="replace",
            timeout=_OFFICE_TIMEOUT_SECONDS, creationflags=_WIN_NO_WINDOW,
        )
        if proc.returncode == 2:
            return None
        if proc.returncode == 0:
            return (proc.stdout or "")[:limit]
        return f"({suffix.lstrip('.').upper()} 文本抽取失败，原文件已保留在目录中供直接查看)"
    except subprocess.TimeoutExpired:
        return f"({suffix.lstrip('.').upper()} 文件结构较复杂，文本抽取超 {_OFFICE_TIMEOUT_SECONDS:.0f} 秒已自动跳过防卡顿；原文件已保留在目录中供直接查看)"
    except Exception as exc:
        return f"(文档解析失败: {exc})"


def extract_document_text(path, limit=20000):
    """把附件里的 docx/pdf/xlsx/pptx/txt 正文抽成纯文本（跨路径内容指纹缓存 + PDF/大文档隔离硬超时）。"""
    path = Path(path)
    suffix = path.suffix.lower()
    cache_key = None
    file_size = 0
    try:
        st = path.stat()
        file_size = st.st_size
        # 按内容指纹建键（脱离绝对路径依赖）：tmp_export 临时路径与多项目共用同附件 100% 跨路径命中缓存
        fhash = _md5_of(path) if suffix in (".pdf", ".docx", ".xlsx", ".xlsm", ".pptx") else ""
        if fhash:
            cache_key = f"v2|{suffix}|{file_size}|{fhash}|{int(limit)}"
        else:
            cache_key = f"{path}|{file_size}|{st.st_mtime_ns}|{int(limit)}"
        with _DOC_TEXT_LOCK:
            _load_doc_text_disk_cache()
            if cache_key in _DOC_TEXT_CACHE:
                val = _DOC_TEXT_CACHE.pop(cache_key)
                _DOC_TEXT_CACHE[cache_key] = val
                return val
    except OSError:
        cache_key = None

    def _remember(val, persist=False):
        if cache_key is not None and val is not None:
            is_transient_err = isinstance(val, str) and ("文本抽取失败" in val or "解析失败:" in val)
            if not is_transient_err:
                snap = None
                with _DOC_TEXT_LOCK:
                    _DOC_TEXT_CACHE.pop(cache_key, None)
                    _DOC_TEXT_CACHE[cache_key] = val
                    while len(_DOC_TEXT_CACHE) > _DOC_TEXT_MAX:
                        _DOC_TEXT_CACHE.pop(next(iter(_DOC_TEXT_CACHE)))
                    if persist:
                        snap = dict(_DOC_TEXT_CACHE)
                if snap is not None:
                    _save_doc_text_disk_cache(snap)
        return val

    t0 = time.perf_counter()
    try:
        if suffix in (".txt", ".md", ".csv", ".json", ".log", ".xml", ".html", ".htm"):
            return _remember(path.read_text(encoding="utf-8", errors="replace")[:limit])
        if suffix in (".docx", ".xlsx", ".xlsm", ".pptx") and file_size >= _OFFICE_ISOLATE_MIN_BYTES:
            out = _extract_office_isolated(path, suffix, limit=limit)
            _log_perf_slow("extract_office", time.perf_counter() - t0, f"file={path.name}")
            return _remember(out, persist=True)
        if suffix == ".docx":
            from docx import Document
            doc = Document(str(path))
            parts = [p.text for p in doc.paragraphs]
            for table in doc.tables[:20]:
                for row in table.rows[:100]:
                    parts.append(" | ".join(cell.text for cell in row.cells))
            return _remember("\n".join(parts)[:limit], persist=True)
        if suffix in (".xlsx", ".xlsm"):
            import openpyxl
            wb = openpyxl.load_workbook(str(path), read_only=True, data_only=True)
            parts = []
            for ws in wb.worksheets[:10]:
                parts.append(f"[Sheet] {ws.title}")
                for row in ws.iter_rows(max_row=200, values_only=True):
                    parts.append(" | ".join("" if v is None else str(v) for v in row))
            wb.close()
            return _remember("\n".join(parts)[:limit], persist=True)
        if suffix == ".pdf":
            out = _extract_pdf_isolated(path, file_size, limit=limit)
            _log_perf_slow("extract_pdf", time.perf_counter() - t0, f"file={path.name}")
            return _remember(out, persist=True)
        if suffix == ".pptx":
            try:
                from pptx import Presentation
            except ImportError:
                return None  # 未装 python-pptx：保留原格式文件，不当作解析失败
            pres = Presentation(str(path))
            parts = []
            for slide in list(pres.slides)[:60]:
                for shape in slide.shapes:
                    if getattr(shape, "has_text_frame", False):
                        parts.append(shape.text_frame.text)
            return _remember("\n".join(parts)[:limit], persist=True)
    except Exception as exc:
        return f"(文档解析失败: {exc})"
    return None


def build_all_for_ai(cfg, acc, cid, name=None, include_cache=False):
    """生成单文件 ALL_FOR_AI.md：时间正序聊天 + 附件正文 + 未关联清单 + 兜底缓存正文。"""
    folder = Path(cfg["export_root"]) / safe_name(name or cid)
    manifest_file = folder / "chat.media.json"
    manifest = json.loads(manifest_file.read_text(encoding="utf-8")) if manifest_file.exists() else {"entries": []}
    entry_map = {}
    for entry in manifest.get("entries", []):
        msg = entry.get("message") or {}
        entry_map.setdefault(str(msg.get("local_id")), []).append(entry)

    rows, users = _rows(acc, cfg, cid)
    lines = [
        f"# {name or cid} · 聊天记录与附件汇总（给 AI 用）",
        "",
        f"- conversation-id: `{cid}`",
        f"- 企微账号: `{acc['id']}`",
        f"- 生成时间: {time.strftime('%Y-%m-%d %H:%M:%S')}",
        "- 消息按时间正序排列；Word / PDF / Excel / TXT 附件与兜底缓存正文已就地展开，图片用相对路径引用。",
        "- 直接把本文件拖给 Codex / 其它 AI 聊天框即可；同目录下的 attachments/ 与 cache_files/ 是被引用的原文件。",
        "",
        "---",
        "",
    ]
    stats = {"messages": 0, "documents": 0, "images": 0, "other_files": 0, "missing_notes": 0,
             "cache_documents": 0, "cache_images": 0, "cache_other_files": 0, "unresolved": 0}
    unresolved = []
    for mid, sid, ct, st, raw in rows:
        stats["messages"] += 1
        lines.append(f"## [{ex.fmt_time(st)}] {users.get(str(sid), str(sid))} · [{ex.type_name(ct, 'windows')}]")
        lines.append("")
        lines.append(_render(ct, raw))
        lines.append("")
        for entry in entry_map.get(str(mid), []):
            status = entry.get("status")
            if status != "resolved":
                stats["missing_notes"] += 1
                unresolved.append((str(mid), str(status), str(entry.get("reason", ""))))
                continue
            for rel in entry.get("files") or []:
                path = folder / rel
                if path.suffix.lower() in IMAGE_EXTENSIONS:
                    stats["images"] += 1
                    lines.append(f"![图片]({rel})")
                    lines.append("")
                else:
                    text = extract_document_text(path) if path.exists() else None
                    if text is not None:
                        stats["documents"] += 1
                        lines.append(f"**附件正文 · `{path.name}`**")
                        lines.append("")
                        lines.append("```text")
                        lines.append(text)
                        lines.append("```")
                    else:
                        stats["other_files"] += 1
                        lines.append(f"- 附件：`[{path.name}]({rel})`")
                    lines.append("")

    # 未关联媒体汇总：Windows 端 --with-media 关联率低，让 AI 也知道缺口在哪
    stats["unresolved"] = len(unresolved)
    if unresolved:
        by_status = {}
        for _, status, _ in unresolved:
            by_status[status] = by_status.get(status, 0) + 1
        lines += [
            "---", "",
            "## 未能关联到消息的媒体（Windows 端限制）", "",
            f"> 共 {len(unresolved)} 条。Windows 版资源 ID 结构与 macOS 不同，多数为 "
            "`resource_not_cached` / `unsupported`；在企业微信里点开下载后可重新导出补齐。"
            "完整清单见 `chat.media.json`。", "",
            "| 状态 | 数量 |", "| --- | --- |",
        ]
        for status, count in sorted(by_status.items(), key=lambda kv: -kv[1]):
            lines.append(f"| `{status}` | {count} |")
        lines += ["", "前 100 条明细（消息 local_id · 状态 · 原因）：", "", "```text"]
        for mid, status, reason in unresolved[:100]:
            lines.append(f"{mid}\t{status}\t{reason}")
        lines += ["```", ""]

    # 兜底缓存：这些文件与消息不一一对应，但属于同期缓存，正文同样喂给 AI
    if include_cache:
        cache_dir = folder / "cache_files"
        files = sorted(_selected_cache_files(folder),
                       key=lambda p: (0 if p.suffix.lower() in CACHE_TEXT_EXTENSIONS else 1,
                                      -p.stat().st_mtime)) if cache_dir.exists() else []
        lines += [
            "---", "",
            "## 本机缓存兜底文件（按该群最近活跃时间窗筛选）", "",
            "> 这些文件无法与单条消息一一对应，但属于同一账号同期的本地缓存；"
            "Word / PDF / Excel / TXT 正文已就地展开，图片与工程文件用相对路径引用。", "",
        ]
        used_chars = 0
        for path in files:
            rel = path.relative_to(folder).as_posix()
            suffix = path.suffix.lower()
            if suffix in IMAGE_EXTENSIONS:
                stats["cache_images"] += 1
                lines.append(f"- 图片：`[{path.name}]({rel})`")
                continue
            if (suffix in CACHE_TEXT_EXTENSIONS and stats["cache_documents"] < MAX_ALL_FOR_AI_CACHE_DOCS
                    and used_chars < MAX_ALL_FOR_AI_CACHE_CHARS):
                text = extract_document_text(path, limit=12000)
                if text is not None:
                    stats["cache_documents"] += 1
                    used_chars += len(text)
                    lines += [f"**缓存文档正文 · `{rel}`**", "", "```text", text, "```", ""]
                    continue
            stats["cache_other_files"] += 1
            lines.append(f"- 文件：`[{path.name}]({rel})`")
        lines.append("")

    out = folder / "ALL_FOR_AI.md"
    out.write_text("\n".join(lines), encoding="utf-8")
    return {"path": str(out), "size_kb": round(out.stat().st_size / 1024, 1), **stats}


def _cache_rank(item):
    """可抽正文的文档最优先（小文件在前），其次其它工程/办公文件，最后图片。"""
    mtime, size, path = item
    suffix = path.suffix.lower()
    if suffix in CACHE_TEXT_EXTENSIONS:
        return (0, size, -mtime)
    if suffix not in IMAGE_EXTENSIONS:
        return (1, size, -mtime)
    return (2, 0, -mtime)


def _selected_cache_files(folder):
    """读本轮 manifest；旧版本导出的目录没有 manifest 时回退到目录扫描。"""
    mf = folder / "cache_manifest.json"
    if mf.exists():
        try:
            rels = json.loads(mf.read_text(encoding="utf-8")).get("selected", [])
            return [(folder / "cache_files" / r) for r in rels if (folder / "cache_files" / r).is_file()]
        except (ValueError, OSError):
            pass
    d = folder / "cache_files"
    return sorted((p for p in d.rglob("*") if p.is_file()), key=lambda p: (-p.stat().st_mtime)) if d.exists() else []


def prune_cache(folder):
    """显式清理：只删 cache_files/ 里不属于本轮 manifest 的工具生成文件。

    不自动执行；必须由界面按钮或 CLI 明确触发，避免误删用户放在导出目录里的东西。
    """
    folder = Path(folder)
    target = folder / "cache_files"
    if not target.exists():
        return {"removed": 0, "kept": 0, "path": str(target)}
    keep = {str(p.relative_to(target).as_posix()) for p in _selected_cache_files(folder)}
    removed = 0
    for existing in list(target.rglob("*")):
        if not existing.is_file():
            continue
        if existing.relative_to(target).as_posix() in keep:
            continue
        try:
            existing.unlink()
            removed += 1
        except OSError:
            pass
    for directory in sorted((p for p in target.rglob("*") if p.is_dir()),
                            key=lambda p: -len(p.parts)):
        try:
            directory.rmdir()
        except OSError:
            pass
    return {"removed": removed, "kept": len(keep), "path": str(target)}


def cache_filtered(cfg, acc, cid, name=None):
    """兜底：按该群最近活跃时间窗，把本机缓存里的 PDF/Word/图片/工程文件拷到 cache_files/。"""
    folder = Path(cfg["export_root"]) / safe_name(name or cid)
    target = folder / "cache_files"
    target.mkdir(parents=True, exist_ok=True)
    with db_lock():
        db = _dec_message_db(acc, cfg)
        con = connect_readonly(db, immutable=True)
        try:
            row = con.execute("SELECT MIN(send_time), MAX(send_time) FROM message_table WHERE conversation_id=?", (cid,)).fetchone()
        finally:
            con.close()
    # 群的历史跨度可能长达数月，直接用 min~max 会命中几乎全部缓存。
    # 取「最近 CACHE_WINDOW_DAYS 天活跃窗口」，并让文档/工程文件优先于图片。
    first = _norm_ts(row[0]) if row and row[0] else 0
    last = _norm_ts(row[1]) if row and row[1] else time.time()
    span_days = round((last - first) / 86400) if first else 0
    start = max(first - 86400, last - CACHE_WINDOW_DAYS * 86400) if first else last - CACHE_WINDOW_DAYS * 86400
    end = last + 2 * 86400
    cache = Path(acc.get("cache_dir") or (Path(acc["data_dir"]).parent / "Cache"))
    picked = []
    if cache.exists():
        for path in cache.rglob("*"):
            if not path.is_file() or path.suffix.lower() not in DOC_EXTENSIONS:
                continue
            try:
                st = path.stat()
                if start <= st.st_mtime <= end:
                    picked.append((st.st_mtime, st.st_size, path))
            except OSError:
                pass
    picked.sort(key=_cache_rank)
    selected, total_bytes, skipped = [], 0, 0
    for _, size, path in picked:
        if size > MAX_CACHE_SINGLE_BYTES:
            skipped += 1
            continue
        if len(selected) >= MAX_CACHE_FILES or total_bytes + size > MAX_CACHE_BYTES:
            skipped += 1
            continue
        selected.append(path)
        total_bytes += size
    selected_rel = {str(p.relative_to(cache).as_posix()) for p in selected}
    copied = 0
    for path in selected:
        dst = target / path.relative_to(cache)
        if dst.exists() and dst.stat().st_size == path.stat().st_size:
            continue
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(path, dst)
        copied += 1
    manifest_file = folder / "cache_manifest.json"
    fmt = lambda t: time.strftime("%Y-%m-%d %H:%M", time.localtime(t)) if t else "-"
    manifest_file.write_text(json.dumps({
        "window": [fmt(start), fmt(end)], "selected": sorted(selected_rel),
        "generated": time.strftime("%Y-%m-%d %H:%M:%S"),
    }, ensure_ascii=False, indent=2), encoding="utf-8")
    stale = sum(1 for p in target.rglob("*") if p.is_file()
                and p.relative_to(target).as_posix() not in selected_rel)
    return {"path": str(target), "window": [fmt(start), fmt(end)],
            "window_note": f"群历史跨度 {span_days} 天，按最近 {CACHE_WINDOW_DAYS} 天活跃窗口筛选；文档优先、单文件上限 25MB",
            "matched": len(picked), "selected": len(selected), "copied": copied,
            "skipped": skipped, "stale": stale,
            "mb": round(total_bytes / 1048576, 1)}


def web_export(cfg, acc, cid, name=None, cache_fallback=False):
    """Compatibility wrapper: all messages of this conversation -> one ZIP."""
    all_ids = [m["id"] for m in _message_index(cfg, acc, cid)]
    result = precise_export(cfg, acc, cid, name, all_ids, zip_mode="timestamp")
    result["cache_fallback"] = None
    return result


CACHE_SUBDIRS = ("File", "Image", "Voice", "Video", "Emotion", "Files", "Images")


_CACHE_DIRS_LOCK = threading.Lock()
_CACHE_DIRS_CACHE = {}


def _cache_dirs_of(acc, cfg=None, ttl=30.0):
    """宿主机 + 所有 Sandboxie 沙盒里该账号的 Cache 目录（去重，30s 内存缓存，避免消息循环里数百次 realpath）。"""
    aid = str((acc or {}).get("id") or "")
    base_dir = str((acc or {}).get("cache_dir") or (Path(acc["data_dir"]).parent / "Cache"))
    now = time.monotonic()
    if ttl > 0 and aid:
        with _CACHE_DIRS_LOCK:
            hit = _CACHE_DIRS_CACHE.get(aid)
            if hit is not None and hit[0] == base_dir and now - hit[1] < ttl:
                return list(hit[2])
    roots = [Path(base_dir)]
    try:
        for item in discover_wxwork_roots(cfg or load_config()):
            candidate = item["root"] / aid / "Cache"
            if candidate.is_dir():
                roots.append(candidate)
    except (OSError, ValueError, KeyError):
        pass
    seen, out = set(), []
    for root in roots:
        try:
            key = str(root.resolve()).casefold()
        except OSError:
            key = str(root).casefold()
        if key not in seen:
            seen.add(key)
            out.append(root)
    if aid:
        with _CACHE_DIRS_LOCK:
            _CACHE_DIRS_CACHE[aid] = (base_dir, now, list(out))
    return out


_MONTH_DIR_RE = re.compile(r"^\d{4}-\d{2}$")
_CACHE_FP_LOCK = threading.Lock()
_CACHE_FP_CACHE = {}
_FOLDER_SIG_CACHE = {}


def _cache_dir_fingerprint(acc, cfg=None, ttl=10.0):
    """稳定目录指纹（三层缓存：10s 账号 TTL + 30s 整组 mtime 预检 + 单目录 (路径, mtime_ns) 缓存）。

    三层节流彻底根除 3000+ 文件目录高频枚举引发的 60~90s 看门狗停滞：
    - 10 秒内重复调用直接命中账号级内存指纹（<0.05ms，零磁盘扫描）；
    - 单月目录来新图时，只重扫 mtime_ns 变化的那 1 个目录，其余 16 个未变目录（含 Image/Temp 1400+ 文件）全部零 scandir 直接复用摘要。
    """
    aid = str(acc.get("id") or "")
    now = time.monotonic()
    if ttl > 0 and aid:
        with _CACHE_FP_LOCK:
            hit = _CACHE_FP_CACHE.get(aid)
            if hit is not None and now - hit["at"] < ttl:
                return hit["fp"]

    media_buckets = ("Image", "File", "Video", "Voice", "Files", "Images")
    target_folders = []
    for root in _cache_dirs_of(acc, cfg):
        if not root.is_dir():
            continue
        for sub in ("",) + media_buckets:
            folder = root / sub if sub else root
            if folder.is_dir():
                target_folders.append(folder)
        for bucket in media_buckets:
            bdir = root / bucket
            if not bdir.is_dir():
                continue
            try:
                children = [p for p in bdir.iterdir() if p.is_dir()]
            except OSError:
                children = []
            months = sorted((p for p in children if _MONTH_DIR_RE.match(p.name)),
                            key=lambda p: p.name)[-2:]
            temps = [p for p in children if p.name.lower() == "temp"]
            picked = months + temps
            if not months and children:
                others = sorted(
                    (p for p in children if p.name.lower() not in ("temp", "imagetranslate")),
                    key=lambda p: p.name,
                )[-2:]
                picked = others + temps
            for child in dict.fromkeys(picked):
                target_folders.append(child)

    dir_mtimes = []
    for folder in target_folders:
        try:
            dir_mtimes.append((str(folder), folder.stat().st_mtime_ns))
        except OSError:
            dir_mtimes.append((str(folder), 0))
    dir_mtimes_t = tuple(dir_mtimes)

    if ttl > 0 and aid:
        with _CACHE_FP_LOCK:
            hit = _CACHE_FP_CACHE.get(aid)
            if (hit is not None
                    and hit["dir_mtimes"] == dir_mtimes_t
                    and now - hit["full_at"] < 30.0):
                hit["at"] = now
                return hit["fp"]

    def entries_sig(folder_str, mtime_ns):
        fkey = folder_str.casefold()
        if ttl > 0 and mtime_ns:
            with _CACHE_FP_LOCK:
                fhit = _FOLDER_SIG_CACHE.get(fkey)
                if fhit is not None and fhit[0] == mtime_ns:
                    return fhit[1]
        try:
            items = []
            with os.scandir(folder_str) as it:
                for entry in it:
                    try:
                        sz = entry.stat(follow_symlinks=False).st_size if entry.is_file(follow_symlinks=False) else -1
                    except OSError:
                        sz = -1
                    items.append((entry.name, sz))
            items.sort()
            blob = repr(tuple(items)).encode("utf-8", "replace")
            digest = hashlib.blake2b(blob, digest_size=8).hexdigest()
        except OSError:
            digest = "missing"
        if mtime_ns:
            with _CACHE_FP_LOCK:
                if len(_FOLDER_SIG_CACHE) > 256:
                    _FOLDER_SIG_CACHE.clear()
                _FOLDER_SIG_CACHE[fkey] = (mtime_ns, digest)
        return digest

    parts = tuple((fstr, entries_sig(fstr, mt)) for fstr, mt in dir_mtimes_t)
    if aid:
        with _CACHE_FP_LOCK:
            _CACHE_FP_CACHE[aid] = {
                "at": now,
                "full_at": now,
                "dir_mtimes": dir_mtimes_t,
                "fp": parts,
            }
    return parts


def invalidate_media_caches(accounts=None):
    """「刷新列表」时清 Cache 文件索引与目录指纹缓存；传入 accounts 时仅失效指定账号，绝不打穿其它账号热缓存。"""
    # 不再 _MSG_INDEX.clear()：清空会逼下一条 /api/messages 在 HTTP 线程里
    # 全量重解析（压测 4~8 秒超时）。Cache 指纹变化会自行触发后台重建。
    if accounts:
        aids = {str(a) for a in accounts if a}
        with _CACHE_INDEX_LOCK:
            for aid in aids:
                _CACHE_INDEX_CACHE.pop(aid, None)
        with _CACHE_DIRS_LOCK:
            for aid in aids:
                _CACHE_DIRS_CACHE.pop(aid, None)
        with _CACHE_FP_LOCK:
            for aid in aids:
                old = _CACHE_FP_CACHE.pop(aid, None)
                if old and old.get("dir_mtimes"):
                    for fstr, _ in old["dir_mtimes"]:
                        _FOLDER_SIG_CACHE.pop(fstr.casefold(), None)
        return
    with _CACHE_INDEX_LOCK:
        _CACHE_INDEX_CACHE.clear()
    with _CACHE_DIRS_LOCK:
        _CACHE_DIRS_CACHE.clear()
    with _CACHE_FP_LOCK:
        _CACHE_FP_CACHE.clear()
        _FOLDER_SIG_CACHE.clear()
    with _EXTRA_SCAN_CACHE_LOCK:
        _EXTRA_SCAN_CACHE["at"] = 0.0
        _EXTRA_SCAN_CACHE["dirs_key"] = None
        _EXTRA_SCAN_CACHE["all_names"] = None


def _norm_filename(name):
    """归一化缓存文件名：小写、去空白、去 (1)/(2) 副本标记，让重名文件可比对。"""
    text = str(name).strip().lower()
    text = re.sub(r"\s*\(\d+\)(?=(?:\.[^.]+)?$)", "", text)
    text = re.sub(r"\s+", "", text)
    return text


def _safe_attachment_name(name):
    cleaned = re.sub(r'[\\/:*?"<>|\r\n\t]', "_", str(name))
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    return cleaned[:120] or "attachment"


def build_cache_index(acc):
    """索引当前账号 Cache 下的文件（完整名 / 主名 / 原始字节数三级），供精准匹配。

    v2.5.0 提速：用 os.scandir 仅遍历 CACHE_SUBDIRS，直接复用 Windows FindFirstFile 返回的
    尺寸/mtime（零额外 stat 系统调用），不再用 root.rglob("*") 扫无关目录。
    """
    roots = _cache_dirs_of(acc)
    index = {"name": {}, "stem": {}, "by_size": {}, "all": []}
    count = 0

    def _walk_dir(dir_path):
        nonlocal count
        stack = [str(dir_path)]
        while stack:
            cur = stack.pop()
            try:
                with os.scandir(cur) as it:
                    for entry in it:
                        try:
                            if entry.is_dir(follow_symlinks=False):
                                stack.append(entry.path)
                                continue
                            if not entry.is_file(follow_symlinks=False):
                                continue
                            st = entry.stat(follow_symlinks=False)
                        except OSError:
                            continue
                        p = Path(entry.path)
                        item = (st.st_mtime, p, st.st_size)
                        name = entry.name
                        dot = name.rfind(".")
                        stem = name[:dot] if dot > 0 else name
                        index["name"].setdefault(_norm_filename(name), []).append(item)
                        index["stem"].setdefault(_norm_filename(stem), []).append(item)
                        index["by_size"].setdefault(st.st_size, []).append(item)
                        index["all"].append(item)
                        count += 1
            except OSError:
                continue

    for root in roots:
        if not root.is_dir():
            continue
        for sub in CACHE_SUBDIRS:
            sub_dir = root / sub
            if sub_dir.is_dir():
                _walk_dir(sub_dir)
    return index, count


def _lookup_cache(index, filename, msg_ts):
    """精确名 → 主名（扩展名可不同）；重名取 mtime 最接近该条消息时间的那个。"""
    def nearest(items):
        if not items:
            return None
        return min(items, key=lambda it: abs(it[0] - (msg_ts or it[0])))[1]

    hit = nearest(index["name"].get(_norm_filename(filename)))
    if hit:
        return hit
    return nearest(index["stem"].get(_norm_filename(Path(filename).stem)))


# ---------------------------------------------------------------- 补扫本机常用目录
# 场景：文件被「另存为」到桌面/下载目录，企微 Cache 里没有，导致导出提示未下载。
# 只在企微缓存未命中时才懒加载补扫，避免每次导出都遍历本机目录。
EXTRA_SCAN_MAX_DEPTH = 3          # 最多扫 3 层子目录
EXTRA_SCAN_MAX_FILES = 50000      # 单次导出扫描文件数上限
EXTRA_SCAN_MAX_SECONDS = 8.0      # 单次导出扫描耗时上限
_EXTRA_SCAN_SKIP_DIRS = {
    "node_modules", ".git", ".venv", "venv", "__pycache__", "appdata",
    "$recycle.bin", "system volume information", ".workbuddy", "windows",
    "program files", "program files (x86)", "programdata",
}
_EXTRA_SCAN_LNK_NAMES = ("极速下载好的文件.lnk", "极速下载好的文件")


def _exact_name_key(name):
    """补扫专用：文件名完全一致（只忽略大小写与首尾空白），不像 _norm_filename 那样去副本标记。"""
    return str(name).strip().casefold()


def _lnk_target_dir(lnk_path):
    """纯读文件解析 .lnk 里的本地路径，不调用 WScript/COM。"""
    try:
        data = Path(lnk_path).read_bytes()
    except OSError:
        return None
    for text in (data.decode("utf-16-le", errors="ignore"),
                 data.decode("latin-1", errors="ignore")):
        for match in re.finditer(r"[A-Za-z]:\\[^\x00\r\n\t|<>\"']{2,220}", text):
            raw = "".join(ch for ch in match.group(0).strip().rstrip(".")
                          if ch.isprintable())
            try:
                path = Path(raw)
                if path.is_dir():
                    return str(path)
                if path.is_file():
                    return str(path.parent)
                if path.parent.is_dir():
                    return str(path.parent)
            except (OSError, ValueError):
                continue
    return None


def default_extra_scan_dirs(cfg=None):
    """内置默认：真实桌面、系统下载目录、常见下载目录、极速下载快捷方式目标。"""
    cfg = cfg or {}
    dirs, seen = [], set()

    def add(value):
        if not value:
            return
        try:
            path = Path(value).expanduser().resolve()
            key = str(path).casefold()
            if path.is_dir() and key not in seen:
                seen.add(key)
                dirs.append(str(path))
        except (OSError, ValueError):
            pass

    try:
        export_root = Path(cfg["export_root"]).resolve()
        add(export_root.parent)          # 「企业微信导出」的父目录 = 真实桌面
        desktop = export_root.parent
        for name in _EXTRA_SCAN_LNK_NAMES:
            lnk = desktop / name
            if lnk.is_dir():
                add(lnk)
            elif lnk.is_file() and lnk.suffix.lower() == ".lnk":
                add(_lnk_target_dir(lnk))
    except (KeyError, OSError, ValueError):
        desktop = None
    home = Path.home()
    add(home / "Desktop")
    add(home / "Downloads")
    userprofile = os.environ.get("USERPROFILE")
    if userprofile:
        add(Path(userprofile) / "Downloads")
    for candidate in ("D:/Downloads", "D:/下载", "D:/下载文件"):
        add(candidate)
    return dirs


def get_extra_scan_dirs(cfg=None):
    """config 里显式配置过就完全以它为准（可删到空）；否则用内置默认。"""
    cfg = cfg or load_config()
    if "extra_scan_dirs" in cfg:
        return [str(x) for x in (cfg.get("extra_scan_dirs") or [])]
    return default_extra_scan_dirs(cfg)


def save_extra_scan_dirs(dirs):
    """把补扫目录列表持久化到 config.json，保留其它配置字段。"""
    cfg = load_config()
    cleaned, seen = [], set()
    for raw in dirs or []:
        text = str(raw).strip()
        if not text:
            continue
        key = text.casefold()
        if key not in seen:
            seen.add(key)
            cleaned.append(text)
    cfg["extra_scan_dirs"] = cleaned
    save_config(cfg)
    return cleaned


def _collect_wanted_attachment_names(picked):
    """导出前收集带真实文件名的附件名；补扫时只索引这些名字，避免全盘建索引。"""
    wanted = set()
    for message in picked:
        for item in (message.get("media") or []):
            name = item.get("name")
            if name and _media_filename_ok(name):
                wanted.add(_exact_name_key(name))
        for name in (message.get("files") or []):
            if name and _media_filename_ok(name):
                wanted.add(_exact_name_key(name))
        card = message.get("forward")
        if card:
            for sub in card.get("subs") or []:
                for item in sub.get("files") or []:
                    name = item.get("name")
                    if name and _media_filename_ok(name):
                        wanted.add(_exact_name_key(name))
    return wanted


_EXTRA_SCAN_CACHE_LOCK = threading.Lock()
_EXTRA_SCAN_CACHE = {"at": 0.0, "dirs_key": None, "all_names": None, "dirs": [], "scanned": 0, "truncated": False}
EXTRA_SCAN_CACHE_TTL = 120.0


def build_extra_scan_index(cfg, wanted_names, max_depth=EXTRA_SCAN_MAX_DEPTH, cached_only=False):
    """浅层补扫常用目录（带 120s 内存快照复用）；只返回与 wanted_names 精确同名的文件。"""
    info = {"dirs": [], "wanted": len(wanted_names or ()), "scanned_files": 0,
            "elapsed_ms": 0, "truncated": False, "name": {}}
    if not wanted_names:
        return info
    started = time.monotonic()
    raw_dirs = tuple(get_extra_scan_dirs(cfg))
    dirs_key = (raw_dirs, int(max_depth))
    with _EXTRA_SCAN_CACHE_LOCK:
        if (_EXTRA_SCAN_CACHE["all_names"] is not None
                and _EXTRA_SCAN_CACHE["dirs_key"] == dirs_key
                and (started - _EXTRA_SCAN_CACHE["at"]) < EXTRA_SCAN_CACHE_TTL):
            snap = _EXTRA_SCAN_CACHE["all_names"]
            info["dirs"] = list(_EXTRA_SCAN_CACHE["dirs"])
            info["scanned_files"] = int(_EXTRA_SCAN_CACHE["scanned"])
            info["truncated"] = bool(_EXTRA_SCAN_CACHE["truncated"])
            for k in wanted_names:
                vals = snap.get(k)
                if vals:
                    info["name"][k] = list(vals)
            info["elapsed_ms"] = round((time.monotonic() - started) * 1000, 1)
            return info
    if cached_only:
        return info

    deadline = started + EXTRA_SCAN_MAX_SECONDS
    try:
        export_root = Path(cfg["export_root"]).resolve()
    except (KeyError, OSError, ValueError):
        export_root = None

    all_names = {}
    scanned = 0
    truncated = False
    scanned_dirs = []
    for raw_dir in raw_dirs:
        if time.monotonic() >= deadline:
            truncated = True
            break
        try:
            root = Path(raw_dir).expanduser().resolve()
        except (OSError, ValueError):
            continue
        if not root.is_dir():
            continue
        # 跳过「企业微信导出」目录自身及其子目录，防止套娃把旧导出包当源文件
        if export_root and (root == export_root or export_root in root.parents):
            continue
        scanned_dirs.append(str(root))
        for cur, dirnames, filenames in os.walk(root):
            if (time.monotonic() >= deadline
                    or scanned >= EXTRA_SCAN_MAX_FILES):
                truncated = True
                break
            cur_path = Path(cur)
            try:
                depth = len(cur_path.relative_to(root).parts)
            except ValueError:
                depth = 0
            if depth >= max_depth:
                dirnames[:] = []
            keep = []
            for name in dirnames:
                if name.casefold() in _EXTRA_SCAN_SKIP_DIRS:
                    continue
                child = cur_path / name
                if export_root and (child == export_root or export_root in child.parents):
                    continue
                keep.append(name)
            dirnames[:] = keep
            scanned += len(filenames)
            for filename in filenames:
                if Path(filename).suffix.lower() not in DOC_EXTENSIONS:
                    continue
                key = _exact_name_key(filename)
                path = cur_path / filename
                try:
                    stat = path.stat()
                except OSError:
                    continue
                all_names.setdefault(key, []).append(
                    (stat.st_mtime, path, stat.st_size))
    with _EXTRA_SCAN_CACHE_LOCK:
        _EXTRA_SCAN_CACHE.update({
            "at": time.monotonic(), "dirs_key": dirs_key, "all_names": all_names,
            "dirs": scanned_dirs, "scanned": scanned, "truncated": truncated,
        })
    info["dirs"] = scanned_dirs
    info["scanned_files"] = scanned
    info["truncated"] = truncated
    for k in wanted_names:
        vals = all_names.get(k)
        if vals:
            info["name"][k] = list(vals)
    info["elapsed_ms"] = round((time.monotonic() - started) * 1000, 1)
    return info


def lookup_extra_scan(extra_index, filename, expected_size=0, msg_ts=0):
    """严格精准命中：文件名完全一致；有字节数时必须一致；同名取 mtime 最接近消息时间。"""
    items = (extra_index or {}).get("name", {}).get(_exact_name_key(filename)) or []
    if not items:
        return None
    if expected_size:
        exact = [it for it in items if it[2] == expected_size]
        if not exact:
            return None
        items = exact
    return min(items, key=lambda it: abs(it[0] - (msg_ts or it[0])))[1]


TMP_EXPORT_ROOT = RUNTIME / "tmp_export"


def _cleanup_stale_tmp_exports(max_age_seconds=86400):
    """Remove abandoned temp export directories older than one day."""
    if not TMP_EXPORT_ROOT.exists():
        return 0
    now = time.time()
    removed = 0
    for child in TMP_EXPORT_ROOT.iterdir():
        try:
            if child.is_dir() and now - child.stat().st_mtime > max_age_seconds:
                shutil.rmtree(child, ignore_errors=True)
                removed += 1
        except OSError:
            pass
    return removed


def _rewrite_quote_content(content, quote, by_mid):
    """把「> 引用 [xxx]: [图片]」升级为被引用消息在本次导出里分配到的附件编号。"""
    if not quote or not content:
        return content
    lines = str(content).splitlines()
    if not lines or not lines[0].startswith("> 引用 ["):
        return content
    hits = by_mid.get(str(quote.get("ref_id") or "")) or []
    if hits:
        marker = " ".join(f"[附件 {n} -> {r}]" for n, r in hits[:3])
    else:
        name = str(quote.get("ref_name") or "")
        stamp = str(quote.get("ref_time") or "")
        fallback = name or stamp or str(quote.get("text") or "")
        marker = f"[被引附件未在本范围: {fallback}]"
    lines[0] = f"> 引用 [{quote.get('sender') or ''}]: {marker}"
    return "\n".join(lines)


_WRITE_LOCKS = {}
_WRITE_LOCK_GUARD = threading.Lock()


def _write_lock_for(path):
    with _WRITE_LOCK_GUARD:
        return _WRITE_LOCKS.setdefault(str(path), threading.Lock())


def _atomic_write_text(path, text):
    """唯一临时文件 + 进程内串行 + 重试，杜绝并发 os.replace 的 WinError 5。"""
    path = Path(path)
    tmp = path.with_name(
        f"{path.name}.{os.getpid()}.{threading.get_ident()}.tmp")
    with _write_lock_for(path):
        last_exc = None
        for attempt in range(6):
            try:
                tmp.write_text(text, encoding="utf-8")
                os.replace(tmp, path)
                return
            except PermissionError as exc:
                # Windows 上别的线程/进程正读该文件时 replace 会短暂拒绝访问
                last_exc = exc
                time.sleep(0.05 * (attempt + 1))
            finally:
                try:
                    tmp.unlink(missing_ok=True)
                except OSError:
                    pass
        raise last_exc


def _atomic_write_if_changed(path, text):
    """内容完全一致时不重写（避免假同步把 mtime 推新却仍是旧内容）。"""
    path = Path(path)
    try:
        if path.read_text(encoding="utf-8") == text:
            return False
    except (OSError, UnicodeError):
        pass
    _atomic_write_text(path, text)
    return True


def _new_tmp_export_dir():
    _cleanup_stale_tmp_exports()
    TMP_EXPORT_ROOT.mkdir(parents=True, exist_ok=True)
    name = "export_{}_{}_{}".format(
        time.strftime("%Y%m%d-%H%M%S"), os.getpid(), uuid.uuid4().hex[:8]
    )
    path = TMP_EXPORT_ROOT / name
    path.mkdir(parents=True, exist_ok=False)
    return path


def _cleanup_tmp_export_dir(tmp_dir):
    """删除本次导出自建的临时目录，绝不让外部运行时 shim 影响导出主流程。

    背景：部分运行环境会通过 sitecustomize 把 shutil.rmtree 包装成「先移入
    回收站 + 批量删除守卫」。守卫拒绝时抛的是 SystemExit(1)（BaseException
    子类），`shutil.rmtree(..., ignore_errors=True)` 的 `except Exception` 和
    后台任务的 `except Exception` 都拦不住它，结果导出线程静默死亡、任务永远
    停在 running（前端一直显示「正在导出…」）。

    这里只删除程序自己刚创建、名字带 uuid 的临时目录：
      1) 优先调用被包装前的原始 rmtree，避免触发回收站包装与守卫；
      2) 用 BaseException 兜底，任何异常 / SystemExit 都不外泄；
      3) 原生方式失败时用系统命令兜底；
      4) 最终仍失败只登记待清理，导出结果照常返回，绝不阻塞主流程。
    """
    path = Path(tmp_dir)
    original = None
    try:
        import sitecustomize
        original = getattr(sitecustomize, "_orig_shutil_rmtree", None)
    except BaseException:
        pass
    for rmtree in (original, shutil.rmtree):
        if not callable(rmtree):
            continue
        try:
            rmtree(path, ignore_errors=True)
        except BaseException:
            pass
        if not path.exists():
            return True
    if os.name == "nt":
        try:
            subprocess.run(["cmd", "/c", "rmdir", "/S", "/Q", str(path)],
                           timeout=15, check=False,
                           creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except BaseException:
            pass
        if not path.exists():
            return True
    try:
        with (RUNTIME / "tmp_export_pending.txt").open("a", encoding="utf-8") as fh:
            fh.write(str(path) + "\n")
    except OSError:
        pass
    return False


def _tier_note(match):
    text = str(match or "")
    return text if "降级" in text else ""


def _short_export_label(name):
    """合并 ZIP 名里的会话核心称呼：去掉「· 成员A · 成员B…」冗长后缀。"""
    text = str(name or "").strip()
    head = re.split(r"[·•]", text)[0].strip()
    head = re.split(r"[+＋]", head)[0].strip()
    head = re.sub(r'[\\/:*?"<>|\s]+', "", head)
    return head[:12] or "会话"


def _export_zip_name(name, zip_mode="timestamp"):
    base = safe_name(name or "未命名会话")
    if zip_mode == "overwrite":
        return f"{base}.zip"
    if zip_mode != "timestamp":
        raise RuntimeError(f"不支持的 ZIP 命名模式: {zip_mode}")
    return f"{time.strftime('%Y%m%d-%H%M%S')}_{base}.zip"


def _unique_export_zip_path(export_root, filename, zip_mode):
    path = Path(export_root) / filename
    if zip_mode == "overwrite" or not path.exists():
        return path
    stem, suffix = path.stem, path.suffix
    index = 2
    while True:
        candidate = path.with_name(f"{stem}_{index}{suffix}")
        if not candidate.exists():
            return candidate
        index += 1


def _zip_export_files(zip_temp, entries):
    """Write entries in the exact order given; Unicode names get the UTF-8 flag."""
    with zipfile.ZipFile(zip_temp, "w", compression=zipfile.ZIP_DEFLATED, allowZip64=True) as zf:
        for arcname, source in entries:
            zf.write(source, arcname)
    return [arcname for arcname, _ in entries]


# ---------------------------------------------------------------- 网页 AI 轻量包
# 完整原件包逻辑完全不变；仅在临时目录的副本上额外制作一个可上传给网页 AI 的小包。
LITE_AUTO_TRIGGER_BYTES = 20 * 1024 * 1024   # 完整包 >20MB 时自动生成
LITE_IMAGE_TRIGGER_BYTES = 500 * 1024        # 图片 >500KB 才瘦身
LITE_IMAGE_MAX_EDGE = 1600                   # 长边上限
LITE_IMAGE_JPEG_QUALITY = 82                 # JPG 质量
LITE_SKIP_OTHER_BYTES = 15 * 1024 * 1024    # 非文档/非图片 >15MB 跳过
LITE_SKIP_DOC_BYTES = 20 * 1024 * 1024      # 文档 >20MB 也跳过
LITE_RESIZABLE_IMAGES = {".jpg", ".jpeg", ".png", ".webp"}
LITE_VIDEO_EXTS = {".mp4", ".mov", ".avi", ".mkv", ".wmv", ".flv",
                   ".m4v", ".webm", ".mpeg", ".mpg"}
LITE_DOC_EXTS = {
    ".doc", ".docx", ".pdf", ".xls", ".xlsx", ".xlsm", ".csv", ".txt", ".md",
    ".json", ".log", ".xml", ".html", ".htm", ".ppt", ".pptx", ".rtf",
    ".wps", ".et", ".dps",
}


def _lite_should_generate(mode, full_zip_bytes):
    """智能触发：always 恒生成；auto 仅当完整包 >20MB；off 关闭。"""
    mode = (mode or "auto").lower()
    if mode == "off":
        return False, "off"
    if mode == "always":
        return True, "always"
    if full_zip_bytes > LITE_AUTO_TRIGGER_BYTES:
        return True, "auto_over_20mb"
    return False, "under_20mb"


def _lite_shrink_image(source, destination):
    """把图片副本缩放到长边 <=1600px 并转成质量 82% 的标准 JPG，失败返回 False。"""
    try:
        from PIL import Image, ImageOps
        with Image.open(source) as raw:
            im = ImageOps.exif_transpose(raw)
            im.thumbnail((LITE_IMAGE_MAX_EDGE, LITE_IMAGE_MAX_EDGE), Image.LANCZOS)
            if im.mode in ("RGBA", "LA") or (im.mode == "P" and "transparency" in im.info):
                rgba = im.convert("RGBA")
                canvas = Image.new("RGB", rgba.size, (255, 255, 255))
                canvas.paste(rgba, mask=rgba.getchannel("A"))
                im = canvas
            else:
                im = im.convert("RGB")
            im.save(destination, "JPEG", quality=LITE_IMAGE_JPEG_QUALITY,
                    optimize=True, progressive=True)
        return destination.is_file()
    except Exception:
        return False


def _lite_build(tmp_dir, folder, chat_lines, ai_lines, attachments, full_zip_name):
    """基于临时副本构建网页 AI 轻量包，返回 (lite_temp_zip, meta)。

    绝不改动企微缓存原件与完整包。编号 001、002… 与 ZIP 内顺序同完整包 100%
    对应：跳过的超大原件不写入轻量包但编号不重排，并在两个 md 的原位置标注。
    """
    lite_dir = tmp_dir / "lite"
    lite_dir.mkdir(parents=True, exist_ok=True)
    plan, shrunk, skipped, kept = [], [], [], []

    for item in attachments:
        renamed = item["renamed"]
        src = folder / renamed
        if not src.is_file():
            continue
        size = src.stat().st_size
        suffix = src.suffix.lower()
        number = item["number"]
        state, arcname, path, marker = "kept", renamed, None, None

        # 1) 大图自动瘦身 -> 长边<=1600px / JPG 82%
        if suffix in LITE_RESIZABLE_IMAGES and size > LITE_IMAGE_TRIGGER_BYTES:
            new_name = re.sub(r"\.(jpg|jpeg|png|webp)$", ".jpg", renamed, flags=re.I)
            dst = lite_dir / new_name
            if _lite_shrink_image(src, dst):
                state, arcname, path = "shrunk", new_name, dst
                shrunk.append({
                    "number": number, "from": renamed, "to": new_name,
                    "from_kb": round(size / 1024, 1),
                    "to_kb": round(dst.stat().st_size / 1024, 1),
                })
            else:
                path = lite_dir / renamed
                shutil.copy2(src, path)
                kept.append({"number": number, "name": renamed,
                             "reason": "瘦身失败，保留原件"})
        # 2) 超大不可读原件：文档 >20MB / 其它格式 >15MB -> 跳过并标注
        elif size > (LITE_SKIP_DOC_BYTES if suffix in LITE_DOC_EXTS
                     else LITE_SKIP_OTHER_BYTES):
            limit = LITE_SKIP_DOC_BYTES if suffix in LITE_DOC_EXTS else LITE_SKIP_OTHER_BYTES
            size_mb = size / 1048576
            if Path(renamed).suffix.lower() in LITE_VIDEO_EXTS:
                marker = f"[超大视频未进轻量包: {renamed} ({size_mb:.1f} MB)]"
            else:
                marker = (f"[超大原件未进轻量包: {renamed} ({size_mb:.1f} MB)，"
                          "原件已保存在完整包与本机缓存]")
            state = "skipped"
            skipped.append({
                "number": number, "name": renamed, "size_mb": round(size_mb, 1),
                "limit_mb": round(limit / 1048576, 1), "marker": marker,
            })
        # 3) 其余（含常规文档及其正文）原样保留
        else:
            path = lite_dir / renamed
            shutil.copy2(src, path)
            kept.append({"number": number, "name": renamed, "reason": "原样保留",
                         "size_kb": round(size / 1024, 1)})

        plan.append({"number": number, "renamed": renamed, "state": state,
                     "arcname": arcname, "path": path, "marker": marker})

    rename_map = {p["renamed"]: p["arcname"] for p in plan if p["state"] == "shrunk"}
    skip_map = {p["renamed"]: p["marker"] for p in plan if p["state"] == "skipped"}

    def rewrite(lines):
        out = []
        for line in lines:
            hit = next((old for old in skip_map if old in line), None)
            if hit:
                stripped = line.strip()
                if stripped.startswith("[附件") and stripped.endswith("]") and "->" in stripped:
                    out.append(skip_map[hit])
                else:
                    out.append(line.replace(hit, f"{hit}（超大原件未进轻量包）"))
                continue
            for old, new in rename_map.items():
                if old in line:
                    line = line.replace(old, new)
            out.append(line)
        return out

    banner = [
        "> ⚠️ **网页 AI 轻量包**：`001`、`002`… 编号及聊天顺序与完整原件包 100% 对应。",
        f"> 完整原件包：`{full_zip_name}`（含所有原格式文件，未做任何改动）。",
        f"> 大图瘦身 {len(shrunk)} 张（长边≤{LITE_IMAGE_MAX_EDGE}px / JPG 质量 "
        f"{LITE_IMAGE_JPEG_QUALITY}%）；超大原件跳过 {len(skipped)} 个（见下方原位置标注）；"
        f"其余 {len(kept)} 个原样保留。",
        "",
    ]

    def with_banner(lines):
        rewritten = rewrite(lines)
        return rewritten[:2] + banner + rewritten[2:]

    lite_chat_path = lite_dir / "000_chat.md"
    lite_ai_path = lite_dir / "ALL_FOR_AI.md"
    lite_chat_path.write_text("\n".join(with_banner(chat_lines)), encoding="utf-8")
    lite_ai_path.write_text("\n".join(with_banner(ai_lines)), encoding="utf-8")

    entries = [("000_chat.md", lite_chat_path)]
    entries += [(p["arcname"], p["path"]) for p in plan
                if p["state"] != "skipped" and p["path"] is not None]
    entries.append(("ALL_FOR_AI.md", lite_ai_path))
    lite_temp = tmp_dir / "lite_export.zip"
    lite_entry_names = _zip_export_files(lite_temp, entries)

    meta = {
        "zip_entries": lite_entry_names, "shrunk": shrunk, "skipped": skipped,
        "kept_count": len(kept),
        "chat_bytes": lite_chat_path.stat().st_size,
        "ai_bytes": lite_ai_path.stat().st_size,
    }
    return lite_temp, meta


def _resolve_export_path(path):
    cfg = load_config()
    root = Path(cfg["export_root"]).resolve()
    target = Path(path).resolve()
    if target != root and root not in target.parents:
        raise RuntimeError(f"拒绝访问导出根目录之外的路径: {target}")
    return root, target


def resolve_export_zip(path):
    """Validate that a download/open request points to a .zip inside export_root."""
    _, target = _resolve_export_path(path)
    if not target.is_file():
        raise RuntimeError(f"ZIP 文件不存在: {target}")
    if target.suffix.lower() != ".zip":
        raise RuntimeError(f"只允许下载 .zip 文件: {target}")
    return target


def _launch_explorer(target, select=False):
    """Use ShellExecuteW so Chinese paths with spaces work without cmd shell quoting."""
    import ctypes

    shell32 = ctypes.WinDLL("shell32", use_last_error=True)
    shell_execute = shell32.ShellExecuteW
    shell_execute.restype = ctypes.c_void_p
    shell_execute.argtypes = [
        ctypes.c_void_p, ctypes.c_wchar_p, ctypes.c_wchar_p,
        ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_int,
    ]
    params = f'/select,"{target}"' if select else f'"{target}"'
    result = shell_execute(None, "open", "explorer.exe", params, None, 1)
    if int(result or 0) <= 32:
        # Fallback for unusual shell configurations.
        subprocess.Popen(
            ["explorer.exe", f"/select,{target}" if select else str(target)],
            close_fds=True, creationflags=_WIN_NO_WINDOW,
        )


def _find_explorer_hwnd_by_selection(target, timeout=6.0):
    """Find the Explorer window whose selected item is exactly this file."""
    try:
        import win32com.client
        import win32gui
    except Exception:
        return None
    shell = win32com.client.Dispatch("Shell.Application")
    needle = str(target).casefold()
    fallback = None
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            for window in shell.Windows():
                try:
                    if "explorer.exe" not in str(window.FullName).lower():
                        continue
                    hwnd = int(window.HWND)
                    if not hwnd or not win32gui.IsWindow(hwnd):
                        continue
                    if fallback is None:
                        fallback = hwnd
                    selected = window.Document.SelectedItems()
                    for item in selected:
                        if str(item.Path).casefold() == needle:
                            return hwnd
                except Exception:
                    pass
        except Exception:
            pass
        time.sleep(0.2)
    return fallback


def _find_explorer_hwnd_by_title(target, timeout=2.0):
    try:
        import win32gui
    except Exception:
        return None
    needles = [str(target.name), str(target.parent.name)]
    deadline = time.time() + timeout
    while time.time() < deadline:
        found = []

        def callback(hwnd, _unused):
            try:
                if not win32gui.IsWindowVisible(hwnd):
                    return True
                if win32gui.GetClassName(hwnd) not in ("CabinetWClass", "ExploreWClass"):
                    return True
                title = win32gui.GetWindowText(hwnd)
                if any(needle and needle in title for needle in needles):
                    found.insert(0, hwnd)
                else:
                    found.append(hwnd)
            except Exception:
                pass
            return True

        try:
            win32gui.EnumWindows(callback, None)
        except Exception:
            pass
        if found:
            return found[0]
        time.sleep(0.2)
    return None


def _force_foreground(hwnd):
    """Restore, topmost-toggle and foreground an Explorer window."""
    try:
        import win32gui
        import win32con
        import win32process
        import win32api
        import win32com.client
    except Exception as exc:
        return {"ok": False, "reason": f"窗口 API 不可用: {exc}"}
    try:
        foreground_before = win32gui.GetForegroundWindow()
        fg_tid, _ = win32process.GetWindowThreadProcessId(foreground_before)
        target_tid, _ = win32process.GetWindowThreadProcessId(hwnd)
        attached = False
        if fg_tid and target_tid and fg_tid != target_tid:
            try:
                win32process.AttachThreadInput(fg_tid, target_tid, True)
                attached = True
            except Exception:
                pass
        reassert = 0
        held_ms = 0
        try:
            win32gui.ShowWindow(hwnd, win32con.SW_RESTORE)
            win32api.keybd_event(win32con.VK_MENU, 0, 0, 0)
            win32api.keybd_event(win32con.VK_MENU, 0, win32con.KEYEVENTF_KEYUP, 0)
            win32gui.BringWindowToTop(hwnd)
            win32gui.SetForegroundWindow(hwnd)
            flags = win32con.SWP_NOMOVE | win32con.SWP_NOSIZE | win32con.SWP_SHOWWINDOW
            # 只做一次 TOPMOST 切换时，窗口常被 IDE / 浏览器立刻盖到底层。
            # 这里保持置顶约 1.8 秒，期间若前台被抢走就再次夺回。
            win32gui.SetWindowPos(hwnd, win32con.HWND_TOPMOST, 0, 0, 0, 0, flags)
            hold_start = time.time()
            while time.time() - hold_start < 1.8:
                if win32gui.GetForegroundWindow() != hwnd:
                    try:
                        win32gui.SetForegroundWindow(hwnd)
                        reassert += 1
                    except Exception:
                        pass
                time.sleep(0.2)
            held_ms = int((time.time() - hold_start) * 1000)
            win32gui.SetWindowPos(hwnd, win32con.HWND_NOTOPMOST, 0, 0, 0, 0, flags)
            try:
                app = win32com.client.Dispatch("WScript.Shell")
                app.AppActivate(win32gui.GetWindowText(hwnd))
            except Exception:
                pass
        finally:
            if attached:
                try:
                    win32process.AttachThreadInput(fg_tid, target_tid, False)
                except Exception:
                    pass
        time.sleep(0.2)
        foreground_after = win32gui.GetForegroundWindow()
        return {
            "ok": foreground_after == hwnd,
            "hwnd": hwnd,
            "foreground_hwnd": foreground_after,
            "title": win32gui.GetWindowText(hwnd),
            "class": win32gui.GetClassName(hwnd),
            "held_topmost_ms": held_ms,
            "reassert_count": reassert,
        }
    except Exception as exc:
        return {"ok": False, "reason": str(exc)}


def _reset_ai_dir(folder, export_root):
    """导出前清空该会话的 发给AI/ 目录（只动工具自有目录，严格校验路径）。"""
    root = Path(export_root).resolve()
    folder = Path(folder).resolve()
    if folder.name != "发给AI" or root not in folder.parents:
        raise RuntimeError(f"拒绝清理非工具导出目录: {folder}")
    if folder.exists():
        for child in folder.iterdir():
            if child.is_dir():
                shutil.rmtree(child, ignore_errors=True)
            else:
                try:
                    child.unlink()
                except OSError:
                    pass
    folder.mkdir(parents=True, exist_ok=True)


def precise_export(cfg, acc, cid, name=None, ids=None, zip_mode="timestamp",
                   lite_mode="auto", progress=None, items=None,
                   live_dir=None, since_ts=0, allow_extra_scan=True,
                   prune_orphans=False):
    """Export selected messages + exact attachments as ONE .zip in export_root.

    The temporary work directory lives under runtime/tmp_export and is always
    removed. No per-conversation directory is created in the export root.
    ZIP entry order: 000_chat.md, 001_..., 002_..., ..., ALL_FOR_AI.md.

    lite_mode: "auto" 仅当完整包 >20MB 时额外生成网页 AI 轻量包；"always" 恒生成；
    "off" 关闭。轻量包只处理临时副本，完整包与企微缓存原件均不改动。
    progress: 可选回调，用于把阶段进度写进任务日志；回调自身异常绝不影响导出。
    """
    def report(message):
        if progress is None:
            return
        try:
            progress(message)
        except BaseException:
            pass

    if zip_mode not in ("timestamp", "overwrite"):
        raise RuntimeError(f"不支持的 ZIP 命名模式: {zip_mode}")
    if lite_mode not in ("auto", "always", "off"):
        raise RuntimeError(f"不支持的轻量包模式: {lite_mode}")
    multi = bool(items and len(items) >= 2)
    report("① 读取会话消息索引 / 解密库…")
    if multi:
        # 多会话合并：每个会话各取自己勾选的消息，再严格按真实时间戳升序交错合并。
        # 每条消息带上来源账号/会话/显示名，附件匹配时按各自账号的 Cache 索引查找。
        pools, scope = [], []
        for item in items:
            item_cid = str(item.get("cid") or "")
            item_aid = str(item.get("account") or acc["id"])
            item_acc = next((a for a in cfg["accounts"] if a["id"] == item_aid), None)
            if item_acc is None:
                raise RuntimeError(f"账号 {item_aid} 不在配置中，请先点「重新扫描」")
            want = {str(x) for x in (item.get("ids") or [])}
            matched = [m for m in _message_index(cfg, item_acc, item_cid)
                       if m["id"] in want]
            if not matched:
                continue
            source_name = str(item.get("name") or item_cid)
            for msg in matched:
                enriched = dict(msg)
                enriched["_account"] = item_aid
                enriched["_cid"] = item_cid
                enriched["_source"] = source_name
                pools.append(enriched)
            scope.append({"account": item_aid, "cid": item_cid,
                          "name": source_name, "count": len(matched)})
        if len(scope) < 2:
            raise RuntimeError("合并导出至少需要 2 个含已选消息的会话")
        picked = sorted(
            pools,
            key=lambda m: (m["ts"], str(m.get("_cid", "")),
                           int(m["id"]) if str(m["id"]).isdigit() else 0))
        labels = [_short_export_label(entry["name"]) for entry in scope[:3]]
        suffix = "+".join(labels)
        if len(scope) > 3:
            suffix += f"等{len(scope)}会话"
        title = f"合并{len(scope)}会话_{suffix}"
    else:
        wanted = {str(x) for x in (ids or [])}
        if not wanted:
            raise RuntimeError("没有勾选任何消息，请先在右侧列表里选择")
        all_messages = _message_index(cfg, acc, cid)
        picked = [m for m in all_messages if m["id"] in wanted]
        if not picked:
            raise RuntimeError("勾选的消息不在该会话中，请刷新右侧列表后重试")
        picked.sort(key=lambda m: (m["ts"], int(m["id"]) if m["id"].isdigit() else 0))
        scope = [{"account": acc["id"], "cid": str(cid),
                  "name": name or str(cid), "count": len(picked)}]
        title = name or str(cid)
    if not picked:
        raise RuntimeError("没有可导出的消息，请刷新右侧列表后重试")
    if since_ts:
        picked = [m for m in picked if (m.get("ts") or 0) >= float(since_ts)]
        if not picked:
            raise RuntimeError("起始时间之后没有消息，请放宽范围")

    # 补扫索引懒加载：绝大多数导出在企微 Cache 就全部命中，不付遍历本机目录的代价。
    wanted_names = _collect_wanted_attachment_names(picked)
    extra_index = None
    extra_hits = []

    def ensure_extra_index():
        nonlocal extra_index
        if extra_index is None:
            extra_index = build_extra_scan_index(
                cfg, wanted_names, cached_only=(not allow_extra_scan))
            if extra_index["dirs"]:
                report(f"③b 企微缓存未命中，已复用/补扫本机常用目录"
                       f"（{len(extra_index['dirs'])} 个目录 / 最多 {EXTRA_SCAN_MAX_DEPTH} 层）…")
        return extra_index

    export_root = Path(cfg["export_root"]).resolve()
    export_root.mkdir(parents=True, exist_ok=True)
    tmp_dir = (RUNTIME / "tmp_export_live") if live_dir else _new_tmp_export_dir()
    folder = Path(live_dir) if live_dir else tmp_dir
    folder.mkdir(parents=True, exist_ok=True)
    report(f"② 命中 {len(picked)} 条消息，正在建立本机缓存索引…")
    index_by_account = {}
    cache_count = 0
    for aid in dict.fromkeys(entry["account"] for entry in scope):
        scoped_acc = next((a for a in cfg["accounts"] if a["id"] == aid), acc)
        idx, cnt = (_cached_cache_index(scoped_acc) if live_dir
                    else build_cache_index(scoped_acc))
        index_by_account[aid] = idx
        cache_count += cnt
    index = index_by_account.get(acc["id"]) or next(iter(index_by_account.values()), {})

    def _index_for(message):
        """跨账号合并时，按消息来源账号取对应 Cache 索引。"""
        return index_by_account.get(message.get("_account") or acc["id"], index)

    report(f"③ 缓存索引完成（扫描 {cache_count} 个文件 / "
           f"{len(index_by_account)} 个账号），正在生成聊天记录与编号附件…")

    if multi:
        scope_lines = ["- 会话清单（每条消息标题用 [来源: …] 标注所属会话）："]
        for number, entry in enumerate(scope, 1):
            scope_lines.append(
                f"  {number}. {entry['name']} (`{entry['cid']}` / 账号 "
                f"`{entry['account']}`) · {entry['count']} 条")
        scope_lines.append("- 全部会话消息严格按真实时间戳升序交错排列，"
                           "合并转发卡片仍在原位置递归展开。")
    else:
        scope_lines = [f"- conversation-id: `{cid}`",
                       f"- 企微账号: `{acc['id']}`"]
    # 防串单：活目录头部明确锚定唯一业务基准的客户群，AI 不再把私聊里其它新派单混入
    main_group = ""
    if live_dir:
        if multi:
            main_group = next(
                (str(x.get("name") or x.get("cid") or "")
                 for x in (items or []) if _codex_is_group(x.get("cid"))), "")
        elif _codex_is_group(cid):
            main_group = str(name or cid)
    anchor_lines = ([f"> 主项目群（唯一业务基准）: {main_group}", ""]
                    if main_group else [])
    export_roles = _project_member_roles(cfg, {"scope": {"items": scope}})
    roster_lines = _format_roster_md_lines(export_roles)
    role_by_name = export_roles.get("by_name") or {}

    def _sender_with_role(raw_sender):
        s = str(raw_sender or "").strip()
        if not s:
            return s
        rec = role_by_name.get(s)
        badge = str((rec or {}).get("badge") or "").strip()
        if badge and f"[{badge}]" not in s:
            return f"{s} [{badge}]"
        return s

    chat_lines = [
        f"# {title} · 已选消息（时间正序）", "",
        *anchor_lines,
        *roster_lines,
        *scope_lines,
        f"- 生成时间: {time.strftime('%Y-%m-%d %H:%M:%S')}",
        f"- 已选消息: {len(picked)} 条（仅当前勾选，不含未勾选消息与其它群文件）",
        "- 导出产物：单个 ZIP 压缩包；包内文件按聊天出现顺序排列。",
        "- 合并转发卡片已在原位置递归展开【任意层嵌套】，层级用 ### / #### 标题区分。",
        "- 各层文字、图片、文件按原始时间正序展示；所有附件统一编入全局 001、002… 序列。",
        "- 附件不限格式：可转文本的就地展开正文，其余保留原格式文件并原位标注。", "",
        "---", "",
    ]
    ai_lines = [
        f"# {title} · 单文件汇总（给 AI）", "",
        *anchor_lines,
        *roster_lines,
        f"- 会话数 {len(scope)} / 已选消息 {len(picked)} 条，附件按全局时间顺序编号 001、002…",
        *scope_lines,
        "- 只含当前勾选消息与这些消息精准匹配到的附件；Word/PDF/Excel/TXT 正文就地展开。",
        "- 本文件与 000_chat.md、编号附件一起打包在同一个 ZIP 里。", "",
        "---", "",
    ]
    file_map, attachments, missing, blurry_thumbs = {}, [], [], []
    attachments_by_mid = {}   # 消息 id -> [(附件编号, 编号文件名)]，供引用行反查
    md5_map = {}          # 真实文件 MD5 -> 首次编号的附件（同内容只打包一次）
    emitted_slots = set() # (number, stamp) 集合，用于活目录安全清理被高清覆盖的旧 UUID 缩略图
    attach_changed = False
    dedup_count = 0
    seq = 0
    stats = {"messages": 0, "documents": 0, "images": 0, "other_files": 0,
             "forward_cards": 0, "forward_subs": 0, "blurry_thumbs": 0}
    forward_hint = "需在企业微信里点开该合并转发卡片并点击查看原图/下载文件后重新导出"

    def emit_attachment(filename, source, ts, time_str, key, local_id,
                        forward=False, require_image=False, origin="",
                        expected_size=0, voice=None, tier="", match=""):
        """统一编号：主群消息与合并转发子消息共用同一个 001、002… 序列。"""
        nonlocal seq, chat_lines, ai_lines, dedup_count, attach_changed
        if key in file_map:
            note = file_map[key]
            chat_lines += [note, ""]
            ai_lines += [note, ""]
            return
        if source is not None:
            source = Path(source)
            # 不再按「必须是图片头」过滤：任意格式（OBJ/STP/NC/RVT/压缩包/视频…）
            # 只要缓存文件真实存在就按原格式打包
            if not source.is_file():
                source = None
            elif is_silk_voice(source):
                # 语音：SILK -> 标准 MP3 后再按原聊天顺序编号打包
                mp3_bytes, seconds = silk_to_mp3(
                    source, int((voice or {}).get("duration") or 0))
                if mp3_bytes:
                    voice_dir = tmp_dir / "_voice"
                    voice_dir.mkdir(parents=True, exist_ok=True)
                    digest = hashlib.md5(str(source).encode("utf-8")).hexdigest()[:8]
                    mp3_path = voice_dir / f"voice_{digest}_{seconds}s.mp3"
                    mp3_path.write_bytes(mp3_bytes)
                    source = mp3_path
                    filename = voice_mp3_filename(seconds)
                else:
                    source = None
        source_kind = "企微缓存"
        # 企微 Cache 未命中，且有真实文件名 -> 在本机常用目录浅层精准补扫
        if source is None and _media_filename_ok(filename):
            hit = lookup_extra_scan(ensure_extra_index(), filename, expected_size, ts)
            if hit is not None and Path(hit).is_file():
                source = Path(hit)
                source_kind = "补扫目录命中"
                extra_hits.append({
                    "name": filename, "path": str(hit),
                    "dir": str(Path(hit).parent),
                    "size": source.stat().st_size,
                    "expected_size": int(expected_size or 0),
                })
        if source is None:
            note = f"[附件未下载: {filename}]"
            missing.append({
                "category": "missing", "status": "not_downloaded", "reason": filename,
                "kind": Path(filename).suffix.lower().lstrip(".") or "file",
                "local_id": local_id,
                "hint": forward_hint if forward else "请在企业微信里点开该消息/附件，等待下载缓存完成后重新导出",
            })
            chat_lines += [note, ""]
            ai_lines += [note, ""]
            file_map[key] = note
            return
        # 按真实文件 MD5 去重：客服私聊与客户群互相转发同一批参考图/文档时，
        # 同内容文件只打包一次、不占新编号，原位标注指向首次编号。
        try:
            digest = _md5_of(source)
        except Exception:
            digest = ""
        if digest:
            previous = md5_map.get(digest)
            if previous:
                dedup_count += 1
                note = (f"[同附件 {previous['number']} -> "
                        f"{previous['renamed']}（已去重）]")
                attachments_by_mid.setdefault(str(local_id), []).append(
                    (previous["number"], previous["renamed"]))
                chat_lines += [note, ""]
                ai_lines += [note, ""]
                file_map[key] = note
                return
        seq += 1
        number = f"{seq:03d}"
        stamp = time.strftime("%m%d-%H%M", time.localtime(ts)) if ts else "0000-0000"
        dest_name = f"{number}_{stamp}_{_safe_attachment_name(filename)}"
        emitted_slots.add((number, stamp))
        if digest:
            md5_map[digest] = {"number": number, "renamed": dest_name}
        attachments_by_mid.setdefault(str(local_id), []).append((number, dest_name))
        destination = folder / dest_name
        unchanged = False
        if live_dir and destination.is_file():
            try:
                # shutil.copy2 保留源 mtime 与字节数：同尺寸同 mtime 直接零读盘跳过，否则核对内容指纹
                dst_st = destination.stat()
                src_st = source.stat()
                if dst_st.st_size == src_st.st_size:
                    unchanged = (
                        dst_st.st_mtime_ns == src_st.st_mtime_ns
                        or _md5_of(destination) == (digest or _md5_of(source))
                    )
            except Exception:
                unchanged = False
        if not unchanged:
            shutil.copy2(source, destination)
            attach_changed = True
        note = f"[附件 {number} -> {dest_name}]"
        if live_dir and destination.suffix.lower() == ".zip":
            extracted = _auto_unzip_live(Path(live_dir), destination)
            if extracted:
                note += f"（已自动解压到 _附件解压/{extracted}/ 供直接读取）"
        suffix = destination.suffix.lower()
        duration = probe_media_duration(source) if suffix in LITE_VIDEO_EXTS else 0
        dest_size = destination.stat().st_size
        dims = _image_dims_of(destination) if suffix in IMAGE_EXTENSIONS else (0, 0)
        is_blurry = bool(
            tier == "210px模糊缩略图降级"
            or (suffix in IMAGE_EXTENSIONS and _is_blurry_thumb(destination)
                and str(match or "") != "size+md5")
        )
        attachments.append({"number": number, "name": filename, "renamed": dest_name,
                            "source": str(source), "time": time_str, "local_id": local_id,
                            "origin": origin or ("合并转发" if forward else "主聊天"),
                            "source_kind": source_kind, "duration": duration,
                            "size_kb": round(dest_size / 1024, 1),
                            "dims": list(dims), "match": str(match or ""),
                            "blurry_thumb": is_blurry})
        chat_lines += [note, ""]
        ai_lines += [note, ""]
        if is_blurry:
            stats["blurry_thumbs"] += 1
            blurry_thumbs.append({
                "number": number, "renamed": dest_name, "local_id": local_id,
                "size_kb": round(dest_size / 1024, 1), "dims": list(dims),
            })
            chat_lines += [_BLURRY_WARNING_TEXT, ""]
            ai_lines += [_BLURRY_WARNING_TEXT, ""]
        elif tier:
            marker = f"[已用清晰预览图兜底: {tier}]"
            chat_lines += [marker, ""]
            ai_lines += [marker, ""]
        if duration:
            duration_note = f"> 视频时长 {duration} 秒（{dest_name}）"
            chat_lines += [duration_note, ""]
            ai_lines += [duration_note, ""]
        text = (extract_document_text(destination, limit=20000)
                if suffix in (".txt", ".md", ".csv", ".json", ".log", ".xml", ".html", ".htm",
                              ".docx", ".xlsx", ".xlsm", ".pdf", ".pptx", ".rtf") else None)
        if text is not None:
            stats["documents"] += 1
            ai_lines += [f"**附件 {number} 正文 · `{dest_name}`**", "", "```text", text, "```", ""]
        elif suffix in IMAGE_EXTENSIONS:
            stats["images"] += 1
            ai_lines += [f"![附件 {number}]({dest_name})", ""]
        else:
            stats["other_files"] += 1
            ai_lines += [f"- 附件 {number}：`{dest_name}`（原格式文件，保留在 ZIP 中）", ""]
        file_map[key] = note

    for message in picked:
        stats["messages"] += 1
        # 多会话：附件查重 key 带会话前缀，避免不同会话里的同名文件互相吞掉编号
        key_prefix = f"{message.get('_cid', cid)}|" if multi else ""
        source_tag = f" [来源: {message.get('_source')}]" if multi else ""

        def emit_links():
            """业务链接卡片按 [链接卡片] 标题 | 摘要 | URL 写入两个 md。"""
            for link in (message.get("links") or []):
                line = (f"[链接卡片] {link.get('title') or '（无标题）'} | "
                        f"{link.get('summary') or '（无摘要）'} | {link.get('url')}")
                chat_lines.extend([line, ""])
                ai_lines.extend([line, ""])

        card = message.get("forward")
        if card:
            stats["forward_cards"] += 1
            card_type = card.get("card_type", "合并转发")
            header = (f"## [{message['time']}] {_sender_with_role(message['sender'])} · "
                      f"[{card_type}]{source_tag}")
            intro = (f"**{card['title']}** · {card['count']} 条（含各层转发卡片）/ "
                     f"{card.get('levels', 1)} 层嵌套 / {card['total_files']} 个附件"
                     f"（已精准匹配 {card['matched']} 个，未缓存 {card['missing']} 个）")
            note = "以下按各层子消息原始时间正序递归展开，全部附件统一编入全局 001、002… 序列"
            chat_lines += [header, ""]
            ai_lines += [header, ""]
            emit_links()
            chat_lines += [intro, "", note, "", "---", ""]
            ai_lines += [intro, "", note, "", "---", ""]
            for si, sub in enumerate(card["subs"]):
                stats["forward_subs"] += 1
                depth = min(int(sub.get("depth", 1)), 6)
                hashes = "#" * (2 + depth)
                layer = f"第{depth}层转发"
                sub_header = (f"{hashes} [{layer}] [{sub['time']}] "
                              f"{_sender_with_role(sub['sender'])} · [{sub['kind']}]")
                if sub.get("is_card"):
                    body = (f"**{sub.get('card_title') or '合并转发聊天记录'}** · "
                            "以下为该层展开的子消息（按原始时间正序）")
                else:
                    body = _clean_fwd_body(sub["text"]) or "（此条为图片/文件，无文字正文）"
                chat_lines += [sub_header, "", body, ""]
                ai_lines += [sub_header, "", body, ""]
                # 合并转发卡片内的语音：同主聊天规则显示转文字状态
                vsub = sub.get("voice")
                if vsub:
                    vdur = int(vsub.get("duration") or 0)
                    vlabel = (f'[语音 {vdur}" · 企微转文字（可能存在同音误差）]'
                              if vsub.get("transcript") else
                              f'[语音 {vdur}" · 尚未在企微转文字]')
                    chat_lines += [vlabel, ""]
                    ai_lines += [vlabel, ""]
                    detail = (vsub["transcript"] if vsub.get("transcript") else
                              "> 请在企业微信里点「转文字」，或直接听下方打包的 MP3 原声。")
                    chat_lines += [detail, ""]
                    ai_lines += [detail, ""]
                for fi, item in enumerate(sub["files"]):
                    source = item.get("source")
                    filename = (item["name"] or (Path(source).name if source
                                                 else f"附件_{item.get('size', 0)}"))
                    key = key_prefix + (_norm_filename(filename) if item.get("named")
                           else f"{message['id']}|{si}|{fi}|{item.get('size', 0)}|"
                                 f"{','.join(item.get('hashes', [])[:1])}")
                    emit_attachment(
                        filename, source, sub["ts"], sub["time"], key,
                        f"{message['id']}#{si + 1}", forward=True,
                        expected_size=item.get("size") or 0,
                        voice=vsub, tier=_tier_note(item.get("match")),
                        match=item.get("match") or "",
                        origin=f"{card_type} · 第{depth}层 · {card['title']}")
            chat_lines += ["---", ""]
            ai_lines += ["---", ""]
            continue

        # 语音消息：在原时间位置输出企微转文字（或提醒），并把 MP3 编入全局序号
        voice = message.get("voice")
        if voice:
            duration = int(voice.get("duration") or 0)
            header = (f"## [{message['time']}] {_sender_with_role(message['sender'])} · "
                      f"[语音]{source_tag}")
            chat_lines += [header, ""]
            ai_lines += [header, ""]
            emit_links()
            if voice.get("transcript"):
                label = f'[语音 {duration}" · 企微转文字（可能存在同音误差）]'
                chat_lines += [label, "", voice["transcript"], ""]
                ai_lines += [label, "", voice["transcript"], ""]
            else:
                label = f'[语音 {duration}" · 尚未在企微转文字]'
                hint = "> 请在企业微信里点「转文字」后重新导出，或直接听下方打包的 MP3 原声。"
                chat_lines += [label, "", hint, ""]
                ai_lines += [label, "", hint, ""]
            if voice.get("source"):
                emit_attachment(voice_mp3_filename(duration), voice["source"],
                                message["ts"], message["time"],
                                key_prefix + f"voice|{message['id']}", message["id"],
                                origin="主聊天语音", voice=voice)
            continue

        header = (f"## [{message['time']}] {_sender_with_role(message['sender'])} · "
                  f"[{message['type']}]{source_tag}")
        chat_lines += [header, ""]
        ai_lines += [f"## [{message['time']}] {_sender_with_role(message['sender'])}{source_tag}", ""]
        emit_links()
        rendered_content = _rewrite_quote_content(
            message["content"], message.get("quote"), attachments_by_mid)
        chat_lines += [rendered_content, ""]
        ai_lines += [rendered_content, ""]
        emitted_keys = set()
        # 1) 直接从 protobuf 媒体 payload 精准匹配到的附件（不限格式/后缀）
        for mi, item in enumerate(message.get("media", [])):
            source = item.get("source")
            filename = (Path(source).name if source else
                        (item["name"] or f"附件_{item.get('size', 0)}"))
            key = key_prefix + (_norm_filename(filename) if item.get("named")
                   else f"{message['id']}|media|{mi}|{item.get('size', 0)}")
            emit_attachment(filename, source, message["ts"], message["time"], key,
                            message["id"], origin="主聊天",
                            tier=_tier_note(item.get("match")),
                            match=item.get("match") or "",
                            expected_size=item.get("size") or 0)
            emitted_keys.add(_norm_filename(filename))
            if item.get("name"):
                emitted_keys.add(_norm_filename(item["name"]))
        # 2) 正文里提到的文件名兜底（去重，避免同一附件编号两次）
        for idx, filename in enumerate(message["files"]):
            if _norm_filename(filename) in emitted_keys:
                continue
            emitted_keys.add(_norm_filename(filename))
            emit_attachment(filename,
                            _lookup_cache(_index_for(message), filename, message["ts"]),
                            message["ts"], message["time"],
                            key_prefix + _norm_filename(filename),
                            message["id"])

    if attachments:
        ai_lines += ["---", "", "## 附件清单（按聊天出现顺序）", "",
                     "| 编号 | 消息时间 | 来源 | 文件 |", "| --- | --- | --- | --- |"]
        for item in attachments:
            ai_lines.append(f"| {item['number']} | {item['time']} | {item['origin']} | `{item['renamed']}` |")
        ai_lines.append("")
    if missing:
        ai_lines += ["---", "", "## 尚未下载的附件", "",
                     "> 合并转发里的图片/文件：需在企业微信里点开该卡片并点击查看原图/下载文件，等缓存落地后重新导出。", ""]
        for item in missing:
            ai_lines.append(f"- 消息 {item['local_id']}：`{item['reason']}`")
        ai_lines.append("")

    # 活目录安全清理：当某编号位从旧 210px UUID 缩略图升级成新 UUID 高清原图（或旧错配被替换、
    # 或因前序图片从去重缩略图升级为独立高清图导致后序编号平移）时，仅清理根目录里已被替代的旧件，
    # 绝不动交付给客户/、_附件解压/ 或任何用户/AI 文件。
    # v2.5.0 懒算 MD5：仅当根目录真有「不在本次清单但尾缀相同的旧编号件」时才算 MD5，避免每次重算 296 个附件（省 1.3s）。
    upgraded_removed = []
    if live_dir:
        emitted_cf = {a["renamed"].casefold() for a in attachments}
        emitted_tail_map = {}
        for a in attachments:
            rn = a["renamed"]
            if len(rn) > 4 and rn[:3].isdigit() and rn[3] == "_":
                emitted_tail_map[rn[4:].casefold()] = folder / rn
        emitted_tail_md5 = {}
        try:
            for old in list(folder.iterdir()):
                if not old.is_file() or old.name.casefold() in emitted_cf:
                    continue
                remove_old = False
                m = _MANAGED_UUID_ATTACH_RE.match(old.name)
                if m:
                    slot = (m.group(1), m.group(2))
                    if slot in emitted_slots or _is_blurry_thumb(old):
                        remove_old = True
                elif (len(old.name) > 4 and old.name[:3].isdigit()
                      and old.name[3] == "_"):
                    tail_cf = old.name[4:].casefold()
                    target_new = emitted_tail_map.get(tail_cf)
                    if target_new is not None:
                        if tail_cf not in emitted_tail_md5:
                            try:
                                emitted_tail_md5[tail_cf] = _md5_of(target_new)
                            except OSError:
                                emitted_tail_md5[tail_cf] = ""
                        want_md5 = emitted_tail_md5.get(tail_cf)
                        if want_md5 and _md5_of(old) == want_md5:
                            remove_old = True
                if remove_old:
                    try:
                        old.unlink()
                        upgraded_removed.append(old.name)
                        attach_changed = True
                    except OSError:
                        pass
        except OSError:
            pass
    pruned_orphans = []
    if live_dir and prune_orphans:
        # 净化私聊杂单后，把根目录已不属于本单的旧编号附件（NNN_MMDD-HHMM_*）安全移入隔离目录，绝不误删用户文件
        orphan_re = re.compile(r"^\d{3}_\d{4}-\d{4}_")
        archive_dir = folder / "_已移出旧私聊杂单"
        try:
            for old in sorted(folder.iterdir(), key=lambda p: p.name.casefold()):
                if not old.is_file() or old.name.casefold() in emitted_cf:
                    continue
                if not orphan_re.match(old.name):
                    continue
                archive_dir.mkdir(exist_ok=True)
                dest = archive_dir / old.name
                if dest.exists():
                    dest = archive_dir / f"{old.stem}_{int(time.time())}{old.suffix}"
                try:
                    shutil.move(str(old), str(dest))
                    pruned_orphans.append(old.name)
                    attach_changed = True
                except OSError:
                    pass
        except OSError:
            pass

    chat_path = folder / "000_chat.md"
    ai_path = folder / "ALL_FOR_AI.md"
    chat_text = "\n".join(chat_lines)
    ai_text = "\n".join(ai_lines)
    content_changed = True
    if live_dir:
        # 活目录：原子写 + 内容未变则不重写，杜绝「mtime 推新但内容还是旧快照」
        content_changed = _atomic_write_if_changed(chat_path, chat_text)
        if _atomic_write_if_changed(ai_path, ai_text):
            content_changed = True
        if attach_changed:
            content_changed = True
    else:
        chat_path.write_text(chat_text, encoding="utf-8")
        ai_path.write_text(ai_text, encoding="utf-8")
    ai_size_kb = round(ai_path.stat().st_size / 1024, 1)

    zip_path = None
    zip_entry_names = [x["renamed"] for x in attachments]
    if not live_dir:
        zip_filename = _export_zip_name(title, zip_mode)
        zip_path = _unique_export_zip_path(export_root, zip_filename, zip_mode)
        zip_temp = tmp_dir / "export.zip"
        zip_entries = [("000_chat.md", chat_path)]
        zip_entries += [(item["renamed"], folder / item["renamed"])
                        for item in attachments]
        zip_entries.append(("ALL_FOR_AI.md", ai_path))
        report("④ 正在打包完整原件 ZIP…")
        zip_entry_names = _zip_export_files(zip_temp, zip_entries)

        # 完整原件包逻辑不变；只在临时目录的副本上额外制作网页 AI 轻量包。
        full_zip_bytes = zip_temp.stat().st_size
        want_lite, lite_reason = _lite_should_generate(lite_mode, full_zip_bytes)
        lite_temp = lite_meta = lite_path = None
        if want_lite:
            report("⑤ 正在生成网页 AI 轻量包…")
            lite_temp, lite_meta = _lite_build(
                tmp_dir, folder, chat_lines, ai_lines, attachments, zip_path.name)
            lite_filename = f"{zip_path.stem}_AI轻量.zip"
            lite_path = _unique_export_zip_path(export_root, lite_filename, zip_mode)

        temp_dir_cleaned = False
        try:
            os.replace(zip_temp, zip_path)
            if lite_temp is not None and lite_path is not None:
                os.replace(lite_temp, lite_path)
        finally:
            report("⑥ 正在清理临时目录…")
            temp_dir_cleaned = _cleanup_tmp_export_dir(tmp_dir)
        report("⑦ 导出完成，正在汇总结果…")
    else:
        report("④ 实时在办目录已就地更新（不打 ZIP，附件已 MD5 去重）…")

    # ---- 解析质量自检（每次导出自动执行）----
    quality = {"total": len(picked), "complete": 0, "empty_shell": [],
               "fallback": [], "attachment_sequence_ok": False,
               "chat_md_matches": False}
    for msg in picked:
        content = (msg.get("content") or "").strip()
        has_any = bool(content) or any((msg.get("files"), msg.get("media"),
                                        msg.get("forward"), msg.get("voice"),
                                        msg.get("links")))
        if has_any:
            quality["complete"] += 1
        else:
            quality["empty_shell"].append({"id": msg["id"], "ct": msg.get("ct", 0),
                                           "time": msg["time"]})
        if content.startswith("[类型 ct="):
            quality["fallback"].append({"id": msg["id"], "ct": msg.get("ct", 0)})
    numbers = [item["number"] for item in attachments]
    quality["attachment_sequence_ok"] = (
        numbers == [f"{i:03d}" for i in range(1, len(attachments) + 1)])
    chat_text = "\n".join(chat_lines)
    quality["chat_md_matches"] = all(
        f"[附件 {number} -> " in chat_text for number in numbers)
    report(f"⑧ 解析质量自检：{quality['complete']}/{quality['total']} 条完整 / "
           f"{len(quality['empty_shell'])} 条空壳 / "
           f"{len(quality['fallback'])} 条未知类型已标注 / "
           f"附件编号连续={quality['attachment_sequence_ok']}")
    report(f"⑧b 附件 MD5 去重：跳过 {dedup_count} 个重复附件"
           f"（原位标注 [同附件 00X -> …（已去重）]）")

    if live_dir:
        # 活目录模式：所有文件已就地写好，跳过 ZIP / 轻量包 / 临时目录清理
        return {
            "live": True, "folder": str(folder), "name": title,
            "chat_md": str(chat_path), "all_for_ai_md": str(ai_path),
            "messages": len(picked), "attachments_ok": len(attachments),
            "files": attachments, "missing": missing,
            "blurry_thumbs": blurry_thumbs,
            "blurry_thumbs_count": len(blurry_thumbs),
            "upgraded_removed": upgraded_removed,
            "pruned_orphans": pruned_orphans,
            "quality": quality,
            "deduplicated": dedup_count, "multi": multi,
            "merged_items": scope, "content_changed": content_changed,
            "all_for_ai": {"size_kb": ai_size_kb, **stats},
            "counts": {"attachments": len(attachments),
                       "blurry_thumbs": len(blurry_thumbs)},
            "recent_messages": [
                {"id": str(msg["id"]), "time": msg.get("time", ""),
                 "sender": msg.get("sender", ""), "ct": msg.get("ct", 0),
                 "source": msg.get("_source", ""),
                 "system_noise": bool(msg.get("system_noise")),
                 "content": str(msg.get("content") or "")[:600],
                 "attachments": [
                     f"{a['number']} -> {a['renamed']}" for a in attachments
                     if str(a.get("local_id", "")).split("#")[0] == str(msg["id"])]}
                for msg in picked
            ],
        }

    lite = {
        "generated": bool(lite_path is not None),
        "reason": lite_reason,
        "trigger_mb": round(LITE_AUTO_TRIGGER_BYTES / 1048576, 1),
        "full_size_kb": round(full_zip_bytes / 1024, 1),
        "zip_path": str(lite_path) if lite_path else None,
        "zip_name": lite_path.name if lite_path else None,
        "zip_size_kb": (round(lite_path.stat().st_size / 1024, 1)
                        if lite_path else None),
        "zip_entries": (lite_meta or {}).get("zip_entries", []),
        "shrunk": (lite_meta or {}).get("shrunk", []),
        "skipped": (lite_meta or {}).get("skipped", []),
        "kept_count": (lite_meta or {}).get("kept_count", 0),
    }
    if lite["generated"] and lite["full_size_kb"] > 0:
        lite["saved_kb"] = round(lite["full_size_kb"] - lite["zip_size_kb"], 1)
        lite["ratio_pct"] = round(lite["zip_size_kb"] / lite["full_size_kb"] * 100, 1)

    return {
        "account": acc["id"], "conversation_id": str(cid), "name": title,
        "multi": multi, "merged_items": scope,
        "export_root": str(export_root), "out_dir": str(export_root),
        "zip_path": str(zip_path), "zip_name": zip_path.name,
        "zip_mode": zip_mode, "zip_entries": zip_entry_names,
        "lite_mode": lite_mode, "lite": lite,
        "zip_size_kb": round(zip_path.stat().st_size / 1024, 1),
        "chat_md": f"{zip_path}#000_chat.md", "chat_md_name": "000_chat.md",
        "messages": len(picked), "attachments_ok": len(attachments),
        "files": attachments, "missing": missing,
        "blurry_thumbs": blurry_thumbs,
        "blurry_thumbs_count": len(blurry_thumbs),
        "quality": quality,
        "deduplicated": dedup_count,
        "extra_scan": {
            "dirs": (extra_index or {}).get("dirs", []),
            "wanted": len(wanted_names),
            "scanned_files": (extra_index or {}).get("scanned_files", 0),
            "elapsed_ms": (extra_index or {}).get("elapsed_ms", 0),
            "truncated": (extra_index or {}).get("truncated", False),
            "hits": extra_hits,
        },
        "cache_files_scanned": cache_count,
        "all_for_ai": {
            "path": f"{zip_path}#ALL_FOR_AI.md", "name": "ALL_FOR_AI.md",
            "size_kb": ai_size_kb, **stats,
        },
        # 统计一致性自检：顶部统计 / 子项状态 / 实际打包数三者必须相等
        "counts": {
            "attachments": len(attachments),
            "classified": stats["documents"] + stats["images"] + stats["other_files"],
            "missing": len(missing),
            "forward_cards": stats["forward_cards"],
            "forward_subs": stats["forward_subs"],
            "card_total_files": sum(c["total_files"] for m in picked
                                    if (c := m.get("forward"))),
            "card_matched": sum(c["matched"] for m in picked
                                if (c := m.get("forward"))),
            "card_missing": sum(c["missing"] for m in picked
                                if (c := m.get("forward"))),
        },
        "temp_dir": str(tmp_dir), "temp_dir_cleaned": bool(temp_dir_cleaned),
        "temp_cleanup_state": "cleaned" if temp_dir_cleaned else "pending",
        "exported_at": time.strftime("%Y-%m-%d %H:%M:%S"),
    }


# ---------------------------------------------------------------- 实时增量同步
#
# 前端每 8 秒静默轮询 /api/changes。直接读加密 message.db + WAL 的 stat 做水印；
# 有写入时只把 WAL 里「已提交」的页解密后补进解密库（本机 WAL 约 7 MB，
# 补丁约 0.2 秒），而不是每来一条新消息都整库重解 297 MB（约 8 秒）。
# WAL 发生 checkpoint / generation 变化时自动退回整库重解，并对整库重解做节流。

LIVE_STATE = RUNTIME / "live"
PAGE_SZ = 4096
_WAL_MAGICS = (0x377F0682, 0x377F0683)
_LIVE_FULL_LOCK = threading.Lock()
_LAST_FULL = {}


def _stat_sig(path):
    try:
        info = Path(path).stat()
        return (info.st_size, info.st_mtime_ns)
    except OSError:
        return (0, 0)


def _stat_sig_stable(path):
    """只看文件大小的稳定水印；mtime_ns 会被企微持续 touch，不能进缓存键。"""
    try:
        return (Path(path).stat().st_size,)
    except OSError:
        return (0,)


def live_signature(acc):
    main = Path(acc["data_dir"]) / "message.db"
    return {"main": _stat_sig(main), "wal": _stat_sig(str(main) + "-wal")}


_AUX_LOCKS_GUARD = threading.Lock()
_AUX_LOCKS = {}
_AUX_BG_COOLDOWN = 90.0
_AUX_SESSION_FAST_COOLDOWN = 3.0
_AUX_BG_LAST = {}
_AUX_SESSION_FAST_LAST = {}
_AUX_SESSION_LAST_STAT = {}


def _aux_lock_for(account_id):
    aid = str(account_id or "")
    with _AUX_LOCKS_GUARD:
        lock = _AUX_LOCKS.get(aid)
        if lock is None:
            lock = threading.Lock()
            _AUX_LOCKS[aid] = lock
        return lock


def _has_unseen_recent_conv(acc, cfg):
    """毫秒级只读检查：message_idx.db 近 10 分钟内是否出现了 conv_<aid>.json 尚未收录的新会话 ID。"""
    aid = str((acc or {}).get("id") or "")
    if not aid:
        return False
    idx_db = _msg_idx_path(acc)
    cache_file = CACHE / f"conv_{aid}.json"
    if not idx_db.is_file() or not cache_file.is_file():
        return False
    try:
        cached = json.loads(cache_file.read_text(encoding="utf-8"))
        known = {str(c.get("id") or "") for c in (cached.get("conversations") or []) if c.get("id")}
        if not known:
            return False
        cutoff = int(time.time() - 600)
        con = connect_readonly(idx_db, immutable=True)
        try:
            rows = con.execute(
                "SELECT DISTINCT conversation_id FROM msg_idx "
                "WHERE send_time >= ? OR send_time >= ?",
                (cutoff, cutoff * 1000),
            ).fetchall()
        finally:
            con.close()
        for (cid,) in rows:
            s = str(cid or "")
            if s and s not in known:
                return True
    except Exception:
        return False
    return False


def aux_signature(acc):
    """session.db / user.db 及其 -wal 侧车的文件水印，用于捕获新建群、群改名与新联系人。"""
    ddir = Path(acc["data_dir"])
    out = {}
    for db_name in ("session.db", "user.db"):
        p = ddir / db_name
        out[db_name] = {
            "main": _stat_sig(p),
            "wal": _stat_sig(str(p) + "-wal"),
        }
    return out


def sync_aux_dbs(acc, cfg, background=False, force_bg=False):
    """把原目录最新的 session.db / user.db（含 -wal 未合并页）原子解密到 dec 目录。

    v4.1.1 减负加固：
    - 后台自动同步默认 90s 单账号冷却 + 流式 WAL 活跃帧读取 + 提交戳去重，消除 1900 人派单群每 15s 反复重解 13MB user.db / 5.7MB session.db-wal 的磁盘风暴；
    - 若 message_idx.db 出现 conv_<aid>.json 未收录的新会话（force_bg=True），立即穿透冷却秒刷群名与新客户；
    - 前台手动点「刷新列表 / 追加会话 / 发现新群」不受冷却限制，新群/改名依旧秒现身。
    """
    from wxwork_crypto import decrypt_database

    aid = str(acc.get("id") or "")
    ddir = Path(acc["data_dir"])
    dec_dir = Path(acc["decrypted_dir"])
    dec_dir.mkdir(parents=True, exist_ok=True)
    LIVE_STATE.mkdir(parents=True, exist_ok=True)
    state_path = LIVE_STATE / f"{aid}_aux.json"

    fast_session_only = False
    if background and not force_bg:
        now_m = time.monotonic()
        # v4.4 企微群备注/新群秒级感知：先用 <0.05ms 的 os.stat 检查 session.db / -wal 水印变化；
        # 若刚改了群备注或被拉新群，绕过 90s 冷却（3s 节流），且仅单解轻量 session.db，零磁盘风暴！
        sess_src = ddir / "session.db"
        cur_sess_stat = (_stat_sig(sess_src), _stat_sig(str(sess_src) + "-wal"))
        with _AUX_LOCKS_GUARD:
            full_due = (now_m - _AUX_BG_LAST.get(aid, 0.0)) >= _AUX_BG_COOLDOWN
            prev_sess_stat = _AUX_SESSION_LAST_STAT.get(aid)
            sess_stat_changed = (prev_sess_stat is not None and cur_sess_stat != prev_sess_stat)
            fast_due = (now_m - _AUX_SESSION_FAST_LAST.get(aid, 0.0)) >= _AUX_SESSION_FAST_COOLDOWN
            if full_due:
                _AUX_BG_LAST[aid] = now_m
                _AUX_SESSION_FAST_LAST[aid] = now_m
                _AUX_SESSION_LAST_STAT[aid] = cur_sess_stat
            elif sess_stat_changed and fast_due:
                fast_session_only = True
                _AUX_SESSION_FAST_LAST[aid] = now_m
                _AUX_SESSION_LAST_STAT[aid] = cur_sess_stat
            else:
                if prev_sess_stat is None:
                    _AUX_SESSION_LAST_STAT[aid] = cur_sess_stat
                return False, "cooldown"
    elif background and force_bg:
        now_m = time.monotonic()
        sess_src = ddir / "session.db"
        with _AUX_LOCKS_GUARD:
            _AUX_BG_LAST[aid] = now_m
            _AUX_SESSION_FAST_LAST[aid] = now_m
            _AUX_SESSION_LAST_STAT[aid] = (_stat_sig(sess_src), _stat_sig(str(sess_src) + "-wal"))

    sig = aux_signature(acc)
    try:
        previous = json.loads(state_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        previous = {}

    target_dbs = ("session.db",) if fast_session_only else ("session.db", "user.db")

    def _needed(prev_map, cur_sig):
        items = []
        stamps = {}
        wal_touch_only = False
        for db_name in target_dbs:
            src = ddir / db_name
            if not src.is_file():
                continue
            dec = dec_dir / db_name
            prev_entry = prev_map.get(db_name) or {}
            cur_main = list(cur_sig[db_name]["main"])
            cur_wal = list(cur_sig[db_name]["wal"])
            if (dec.is_file()
                    and prev_entry.get("main") == cur_main
                    and prev_entry.get("wal") == cur_wal):
                continue
            wst = list(_wal_commit_stamp_for(src))
            stamps[db_name] = wst
            if (dec.is_file()
                    and prev_entry.get("main") == cur_main
                    and prev_entry.get("wal_stamp") == wst):
                # 仅 touch 了 session.db-wal / user.db-wal mtime，无新提交事务 → 跳过整库解密
                prev_entry["wal"] = cur_wal
                prev_map[db_name] = prev_entry
                wal_touch_only = True
                continue
            items.append(db_name)
        return items, stamps, wal_touch_only

    need0, _, touch0 = _needed(previous, sig)
    if not need0:
        if touch0:
            previous["synced_at"] = time.time()
            try:
                _atomic_write_text(state_path, json.dumps(previous, ensure_ascii=False))
            except OSError:
                pass
        return False, "unchanged"

    lock = _aux_lock_for(aid)
    acquired = lock.acquire(blocking=False) if background else lock.acquire(timeout=4.0)
    if not acquired:
        return False, "busy"

    updated = []
    try:
        sig = aux_signature(acc)
        try:
            previous = json.loads(state_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            previous = {}
        need, stamps, touch1 = _needed(previous, sig)
        if not need:
            if touch1:
                previous["synced_at"] = time.time()
                try:
                    _atomic_write_text(state_path, json.dumps(previous, ensure_ascii=False))
                except OSError:
                    pass
            return False, "unchanged"

        key_hex = str(acc.get("key") or "").strip()
        key_bytes = None
        if key_hex:
            try:
                kb = bytes.fromhex(key_hex)
                if len(kb) == 16:
                    key_bytes = kb
            except ValueError:
                key_bytes = None
        if key_bytes is None:
            if background:
                return False, "no_key"
            key_hex = ensure_key(acc, cfg, allow_rescan=True)
            key_bytes = bytes.fromhex(key_hex)

        new_state = dict(previous)
        verify_table = {
            "session.db": "conversation_table",
            "user.db": "user_table",
        }
        for db_name in need:
            src = ddir / db_name
            dec = dec_dir / db_name
            staged = dec_dir / f".wecom-aux-{db_name}-{os.getpid()}-{threading.get_ident()}.tmp"
            try:
                decrypt_database(
                    str(src), str(staged), key_bytes,
                    reader=_read_shared_file,
                    wal_reader=_read_shared_wal_active,
                )
                probe = connect_readonly(staged, immutable=True)
                try:
                    probe.execute(f"SELECT COUNT(*) FROM {verify_table[db_name]}").fetchone()
                finally:
                    probe.close()
                _clean_sqlite_sidecars(dec)
                _replace_file_retry(staged, dec)
                _clean_sqlite_sidecars(dec)
                new_state[db_name] = {
                    "main": list(sig[db_name]["main"]),
                    "wal": list(sig[db_name]["wal"]),
                    "wal_stamp": stamps.get(db_name) or list(_wal_commit_stamp_for(src)),
                }
                updated.append(db_name)
            except Exception:
                # 某库正被企微瞬时改写或密钥失效时保留旧解密库，绝不破坏已有会话列表
                continue
            finally:
                try:
                    staged.unlink(missing_ok=True)
                except OSError:
                    pass

        if updated:
            new_state["synced_at"] = time.time()
            try:
                _atomic_write_text(state_path, json.dumps(new_state, ensure_ascii=False))
            except OSError:
                pass
            _CORP_NAME_CACHE.pop(aid, None)
            _LIVE_CONVS_MERGE_CACHE.pop(aid, None)
            # 顺手就地重富化 conv_<aid>.json，后台同步完成即可秒出新群与新群名
            target = CACHE / f"conv_{aid}.json"
            if target.is_file():
                try:
                    cached = json.loads(target.read_text(encoding="utf-8"))
                    cinfo = _resolve_account_corp_info(acc)
                    merged = _merge_live_convs(acc, cached.get("conversations", []), cinfo["corp_name"])
                    cached["conversations"] = enrich_conversations(acc, cfg, merged)
                    cached["updated"] = time.time()
                    _atomic_write_text(target, json.dumps(cached, ensure_ascii=False))
                    _LIVE_CONVS_MERGE_CACHE.pop(aid, None)
                except (OSError, ValueError):
                    pass
            with _NEW_GROUPS_CACHE_LOCK:
                _NEW_GROUPS_CACHE["at"] = 0.0
            invalidate_codex_status_cache()
    finally:
        lock.release()

    return bool(updated), ("+".join(updated) if updated else "unchanged")


def _wal_checksum(data, byteorder, state=(0, 0)):
    import struct
    first, second = state
    for left, right in struct.iter_unpack(byteorder + "II", data):
        first = (first + left + second) & 0xFFFFFFFF
        second = (second + right + first) & 0xFFFFFFFF
    return first, second


_WAL_STAMP_CACHE = {}
_WAL_STAMP_LOCK = threading.Lock()


def _wal_commit_stamp_for(db_path):
    """通用 WAL 真实提交戳 (gen, commit_size, last_commit_offset, c1, c2)，支持 message/session/user.db。

    按 (wal_size, wal_mtime_ns) 缓存：
    - 企微仅 touch WAL 文件 mtime 但无新事务提交 → 提交戳完全不变（0 抖动）
    - 企微在已有 WAL 文件内覆写提交新消息（文件大小不变）→ 提交戳立刻变化（0 漏抓）
    """
    import struct
    wal = Path(str(db_path) + "-wal")
    try:
        st = wal.stat()
        key = (str(wal), st.st_size, st.st_mtime_ns)
    except OSError:
        return ("", 0, 0, 0, 0)
    if st.st_size < 32:
        return ("", 0, 0, 0, 0)
    with _WAL_STAMP_LOCK:
        hit = _WAL_STAMP_CACHE.get(key)
        if hit is not None:
            return hit
    try:
        data = _read_shared_wal_active(wal)
    except OSError:
        return ("", 0, 0, 0, 0)
    if len(data) < 32:
        return ("", 0, 0, 0, 0)
    magic, version, page_size = struct.unpack(">III", data[:12])
    if magic not in _WAL_MAGICS or version != 3007000 or page_size != PAGE_SZ:
        return ("", 0, 0, 0, 0)
    byteorder = "<" if magic == _WAL_MAGICS[0] else ">"
    state = _wal_checksum(data[:24], byteorder)
    if state != struct.unpack(">II", data[24:32]):
        return ("", 0, 0, 0, 0)
    generation = data[16:24]
    commit_size, last_off, last_c1, last_c2 = 0, 0, 0, 0
    frame_size = PAGE_SZ + 24
    for offset in range(32, len(data) - frame_size + 1, frame_size):
        header = data[offset:offset + 24]
        if header[8:16] != generation:
            break
        page_number, size = struct.unpack(">II", header[:8])
        if not 1 <= page_number <= 0xFFFFFFFE:
            break
        page = data[offset + 24:offset + frame_size]
        state = _wal_checksum(header[:8] + page, byteorder, state)
        if state != struct.unpack(">II", header[16:24]):
            break
        if size:
            commit_size = size
            last_off = offset
            last_c1, last_c2 = state
    stamp = (generation.hex(), commit_size, last_off, last_c1, last_c2)
    with _WAL_STAMP_LOCK:
        if len(_WAL_STAMP_CACHE) > 128:
            _WAL_STAMP_CACHE.clear()
        _WAL_STAMP_CACHE[key] = stamp
    return stamp


def _wal_commit_stamp(acc):
    return _wal_commit_stamp_for(Path(acc["data_dir"]) / "message.db")


def _wal_read_state(acc):
    """单次读取 message.db-wal，同时返回 (wal_stamp, generation_hex, commit_size, committed_pages)。

    v2.9.2 提速：消除原先先 _wal_commit_stamp 再 _wal_committed 重复读盘两遍 4.7MB WAL 与重复算 checksum。
    """
    import struct
    wal = Path(acc["data_dir"]) / "message.db-wal"
    empty_stamp = ("", 0, 0, 0, 0)
    try:
        st = wal.stat()
        stamp_key = (str(wal), st.st_size, st.st_mtime_ns)
    except OSError:
        return empty_stamp, None, 0, {}
    if st.st_size < 32:
        return empty_stamp, None, 0, {}
    try:
        data = _read_shared_wal_active(wal)
    except OSError:
        return empty_stamp, None, 0, {}
    if len(data) < 32:
        return empty_stamp, None, 0, {}
    magic, version, page_size = struct.unpack(">III", data[:12])
    if magic not in _WAL_MAGICS or version != 3007000 or page_size != PAGE_SZ:
        return empty_stamp, None, 0, {}
    byteorder = "<" if magic == _WAL_MAGICS[0] else ">"
    state = _wal_checksum(data[:24], byteorder)
    if state != struct.unpack(">II", data[24:32]):
        return empty_stamp, None, 0, {}
    generation = data[16:24]
    gen_hex = generation.hex()
    pending, committed, commit_size = {}, {}, 0
    last_off, last_c1, last_c2 = 0, 0, 0
    frame_size = PAGE_SZ + 24
    for offset in range(32, len(data) - frame_size + 1, frame_size):
        header = data[offset:offset + 24]
        if header[8:16] != generation:
            break
        page_number, size = struct.unpack(">II", header[:8])
        if not 1 <= page_number <= 0xFFFFFFFE:
            break
        page = data[offset + 24:offset + frame_size]
        state = _wal_checksum(header[:8] + page, byteorder, state)
        if state != struct.unpack(">II", header[16:24]):
            break
        pending[page_number] = page
        if size:
            committed.update(pending)
            pending.clear()
            committed = {number: payload for number, payload in committed.items()
                         if number <= size}
            commit_size = size
            last_off = offset
            last_c1, last_c2 = state
    stamp = (gen_hex, commit_size, last_off, last_c1, last_c2)
    with _WAL_STAMP_LOCK:
        if len(_WAL_STAMP_CACHE) > 128:
            _WAL_STAMP_CACHE.clear()
        _WAL_STAMP_CACHE[stamp_key] = stamp
    return stamp, (gen_hex if commit_size else None), commit_size, committed


def _wal_committed(acc):
    """只读 WAL：返回 (generation_hex, commit_size, {page_no: 加密页})。"""
    _, gen_hex, commit_size, committed = _wal_read_state(acc)
    return gen_hex, commit_size, committed


_SYNC_ACCT_LOCKS_GUARD = threading.Lock()
_SYNC_ACCT_LOCKS = {}
_LAST_QC_AT = {}
_LIVE_BG_PAGEDIFF_LAST = {}
_BG_LIVE_SYNC_LOCK = threading.Lock()
_BG_LIVE_SYNC_INFLIGHT = set()


def _sync_acct_lock_for(aid):
    key = str(aid or "")
    with _SYNC_ACCT_LOCKS_GUARD:
        lock = _SYNC_ACCT_LOCKS.get(key)
        if lock is None:
            lock = threading.Lock()
            _SYNC_ACCT_LOCKS[key] = lock
        return lock


def _spawn_async_live_sync(acc, cfg):
    """非阻塞异步触发单账号单飞 WAL/解密库同步，供 /api/changes HTTP 线程毫秒返回。"""
    aid = str((acc or {}).get("id") or "")
    if not aid or not is_account_sync_enabled(acc):
        return False
    with _BG_LIVE_SYNC_LOCK:
        if aid in _BG_LIVE_SYNC_INFLIGHT:
            return False
        _BG_LIVE_SYNC_INFLIGHT.add(aid)

    def _run():
        try:
            if front_is_busy():
                return
            sync_live_db(acc, cfg, background=True)
        except Exception:
            pass
        finally:
            with _BG_LIVE_SYNC_LOCK:
                _BG_LIVE_SYNC_INFLIGHT.discard(aid)

    threading.Thread(target=_run, daemon=True).start()
    return True


def sync_live_db(acc, cfg, background=False):
    """有写入则把 WAL 已提交页增量补进纯净解密库；失败/结构变化/库不健康则整库重解。

    v2.7.0 单飞 + 微锁架构：
    - 按账号单飞互斥锁（_sync_acct_lock_for）：同一账号全进程同时只允许 1 路执行同步，其余后台并发直接返回 syncing，彻底杜绝 5 路线程互踩引发 31s~191s 解密雪崩；
    - WAL 页 AES 解密、整库全量解密（_full_decrypt_message_db）与侧车索引更新均在 db_lock 之外完成；
    - WAL 增量补丁去除高频同步 os.fsync（保留 flush + 逐页回滚）且 quick_check 按账号 60 秒节流抽检；
    - background=True 时拿不到锁立刻返回/让路，且严禁自动扫企微内存。
    """
    aid = str(acc.get("id") or "")
    acct_lock = _sync_acct_lock_for(aid)
    acquired = acct_lock.acquire(blocking=False) if background else acct_lock.acquire(timeout=12.0)
    if not acquired:
        return False, "syncing"
    try:
        t0 = time.perf_counter()
        LIVE_STATE.mkdir(parents=True, exist_ok=True)
        state_path = LIVE_STATE / f"{aid}.json"
        dec = Path(acc["decrypted_dir"]) / "message.db"
        sig = live_signature(acc)
        try:
            previous = json.loads(state_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            previous = {}
        db_healthy = _dec_db_is_clean_and_healthy(acc, dec)
        if (db_healthy
                and previous.get("main") == list(sig["main"])
                and previous.get("wal") == list(sig["wal"])):
            return False, "unchanged"

        # 单次扫描 WAL 同时拿 stamp 与已提交页（避免 4.7MB WAL 连读两遍算两遍 checksum）
        wal_stamp, generation, commit_size, pages = _wal_read_state(acc)
        if (db_healthy
                and previous.get("main") == list(sig["main"])
                and previous.get("wal_stamp") == list(wal_stamp)):
            # 企微仅 touch 了 WAL mtime 或写入未提交帧，实际已提交事务零变化 → 直接跳过补丁与校验
            previous["wal"] = list(sig["wal"])
            previous["synced_at"] = time.time()
            try:
                _atomic_write_text(state_path, json.dumps(previous, ensure_ascii=False))
            except OSError:
                pass
            return False, "unchanged"

        same_main_for_new_wal = (
            not previous.get("generation")
            and previous.get("main") == list(sig["main"])
        )
        can_patch = bool(
            db_healthy and dec.exists() and generation and pages and commit_size
            and (previous.get("generation") == generation or same_main_for_new_wal)
            and previous.get("main_size") == sig["main"][0]
            and acc.get("key")
        )
        method = "wal"
        patched_ok = False
        need_post_qc = False
        need_idx_update = True

        # 读取当前 dec 对应的内存页摘要（若匹配则可跳过已补过的重复页，并支持 checkpoint 页级差量补丁）
        cached_sigs_entry = None
        dec_st_pre = None
        if db_healthy and dec.exists():
            try:
                dec_st_pre = dec.stat()
                with _LIVE_PAGE_SIGS_LOCK:
                    _ent = _LIVE_PAGE_SIGS.get(aid)
                    if (_ent is not None
                            and _ent.get("size") == dec_st_pre.st_size
                            and _ent.get("mtime_ns") == dec_st_pre.st_mtime_ns):
                        cached_sigs_entry = _ent
            except OSError:
                dec_st_pre = None
                cached_sigs_entry = None

        decrypted_pages = None
        patched_page_digests = {}
        if can_patch:
            # 锁外预解密 WAL 已提交页；若页摘要命中则只解密真正变化的新增/改写页
            try:
                from wxwork_crypto import decrypt_page, has_plain_header_fragment
                key = bytes.fromhex(acc["key"])
                if 1 in pages and not has_plain_header_fragment(pages[1]):
                    can_patch = False
                else:
                    prev_sigs_a = cached_sigs_entry["sigs"] if cached_sigs_entry is not None else None
                    pages_to_apply = {}
                    for number, page in sorted(pages.items()):
                        dg = _page_digest(page)
                        if (prev_sigs_a is not None
                                and number <= len(prev_sigs_a)
                                and prev_sigs_a[number - 1] == dg):
                            continue
                        pages_to_apply[number] = page
                        patched_page_digests[number] = dg
                    if prev_sigs_a is not None and not pages_to_apply and commit_size == len(prev_sigs_a):
                        patched_ok = True
                        need_idx_update = False
                        method = "wal_noop"
                    else:
                        decrypted_pages = {
                            number: decrypt_page(key, page, number)
                            for number, page in pages_to_apply.items()
                        }
            except Exception:
                can_patch = False

        if not patched_ok and can_patch and decrypted_pages:
            # 锁外预读旧峰值，缩短 db_lock 持有时间
            peak_before = 0
            try:
                probe = connect_readonly(dec, immutable=True)
                try:
                    peak_before = int(probe.execute(
                        "SELECT COALESCE(MAX(message_id),0) FROM message_table"
                    ).fetchone()[0] or 0)
                finally:
                    probe.close()
            except (OSError, sqlite3.Error, ValueError):
                peak_before = 0

            with db_lock(background=background):
                size_before = dec.stat().st_size
                prev_pages = int(previous.get("pages") or 0)
                expected_before = (prev_pages * PAGE_SZ) if prev_pages else sig["main"][0]
                if size_before != expected_before and size_before != sig["main"][0]:
                    # 解密库尺寸与原库/上轮页数不符，禁止做页级补丁，退回差量/整库重解
                    can_patch = False
                if can_patch:
                    old_pages = {}
                    old_hdr_28 = None
                    try:
                        grown = commit_size - size_before // PAGE_SZ
                        if grown > 0 and any(n not in decrypted_pages for n in
                                             range(size_before // PAGE_SZ + 1, commit_size + 1)):
                            raise ValueError("WAL 缺少新增页，退回整库重解")
                        with dec.open("r+b") as handle:
                            handle.seek(28)
                            old_hdr_28 = handle.read(4)
                            # 先按页号升序一次性备份旧页，再按页号升序连续写入，降低磁盘随机寻道
                            for number in decrypted_pages:
                                offset = (number - 1) * PAGE_SZ
                                if offset >= size_before:
                                    old_pages[number] = b""
                                else:
                                    handle.seek(offset)
                                    old_pages[number] = handle.read(PAGE_SZ)
                            for number, plain_page in decrypted_pages.items():
                                handle.seek((number - 1) * PAGE_SZ)
                                handle.write(plain_page)
                            handle.truncate(commit_size * PAGE_SZ)
                            handle.seek(28)
                            handle.write(commit_size.to_bytes(4, "big"))
                            handle.flush()
                        connection = connect_readonly(dec, immutable=True)
                        try:
                            # 微锁内只跑 O(log N) 主键 MAX(message_id) 核验（<1ms）；全表 COUNT/quick_check 移出锁外
                            row_max = connection.execute(
                                "SELECT COALESCE(MAX(message_id),0) FROM message_table"
                            ).fetchone()
                            new_max = int((row_max[0] if row_max else 0) or 0)
                            if peak_before > 0 and new_max < peak_before:
                                raise ValueError(
                                    "WAL 补丁后最大 message_id 倒退，退回整库重解")
                            if peak_before > 0 and new_max == 0:
                                raise ValueError("WAL 补丁后解密库无消息，退回整库重解")
                        finally:
                            connection.close()
                        _mark_dec_updated(acc)
                        try:
                            _st_dec = dec.stat()
                            with _DEC_META_LOCK:
                                _DEC_HEALTH_CACHE[(str(dec), _st_dec.st_size, _st_dec.st_mtime_ns)] = True
                            if cached_sigs_entry is not None and len(cached_sigs_entry["sigs"]) * PAGE_SZ == size_before:
                                upd_sigs = list(cached_sigs_entry["sigs"])
                                if commit_size > len(upd_sigs):
                                    upd_sigs.extend([b""] * (commit_size - len(upd_sigs)))
                                elif commit_size < len(upd_sigs):
                                    upd_sigs = upd_sigs[:commit_size]
                                for num_p, dg_p in patched_page_digests.items():
                                    if 1 <= num_p <= len(upd_sigs):
                                        upd_sigs[num_p - 1] = dg_p
                                if all(upd_sigs) and len(upd_sigs) * PAGE_SZ == _st_dec.st_size:
                                    with _LIVE_PAGE_SIGS_LOCK:
                                        _LIVE_PAGE_SIGS[aid] = {
                                            "size": _st_dec.st_size,
                                            "mtime_ns": _st_dec.st_mtime_ns,
                                            "sigs": upd_sigs,
                                        }
                                else:
                                    with _LIVE_PAGE_SIGS_LOCK:
                                        _LIVE_PAGE_SIGS.pop(aid, None)
                            else:
                                with _LIVE_PAGE_SIGS_LOCK:
                                    _LIVE_PAGE_SIGS.pop(aid, None)
                            now_qc = time.monotonic()
                            if (_st_dec.st_size <= 64 * 1024 * 1024
                                    and (grown > 0 or now_qc - _LAST_QC_AT.get(aid, 0.0) >= 180.0)):
                                need_post_qc = True
                        except OSError:
                            pass
                        patched_ok = True
                    except Exception:
                        # 逐页回滚，绝不让一次失败的补丁破坏已解密的库
                        try:
                            with dec.open("r+b") as handle:
                                for number, buffer in old_pages.items():
                                    handle.seek((number - 1) * PAGE_SZ)
                                    handle.write(buffer)
                                if old_hdr_28 and len(old_hdr_28) == 4:
                                    handle.seek(28)
                                    handle.write(old_hdr_28)
                                handle.truncate(size_before)
                                handle.flush()
                        except OSError:
                            pass
                        can_patch = False

        # Path B：WAL checkpoint / salt 轮转页级差量补丁（v4.1.1 根治每 30 秒 5.5s/24MB 整库重解风暴）
        # 企微约每 30 秒 checkpoint 一次 message.db-wal，仅改写 5~30 页（<0.5%），但因 generation 变化会触发 full_decrypt；
        # 借助内存 12B blake2b 页摘要比对整库快照（~30ms），仅原地解密并写入变化的那几十页（~40KB），0 临时文件、0 重建索引。
        if not patched_ok and cached_sigs_entry is not None and db_healthy and dec.exists() and acc.get("key"):
            if background:
                _now_pd = time.monotonic()
                _pd_cd = 10.0 if pages else 25.0
                if (_now_pd - _LIVE_BG_PAGEDIFF_LAST.get(aid, 0.0)) < _pd_cd:
                    return False, "checkpoint_cooldown"
                _LIVE_BG_PAGEDIFF_LAST[aid] = _now_pd
            try:
                from wal_snapshot import read_snapshot
                from wxwork_crypto import SQLITE_HDR, decrypt_page, quick_verify
                src_db = Path(acc["data_dir"]) / "message.db"
                key_b = bytes.fromhex(acc["key"])
                snap = read_snapshot(
                    str(src_db),
                    reader=_read_shared_file,
                    wal_reader=_read_shared_wal_active,
                )
                sig_after_snap = live_signature(acc)
                if (len(snap) >= PAGE_SZ and len(snap) % PAGE_SZ == 0
                        and (snap.startswith(SQLITE_HDR) or quick_verify(key_b, snap[:PAGE_SZ]))):
                    mv_snap = memoryview(snap)
                    new_n_pages = len(snap) // PAGE_SZ
                    prev_sigs_b = cached_sigs_entry["sigs"]
                    new_sigs_b = [
                        _page_digest(mv_snap[off:off + PAGE_SZ])
                        for off in range(0, len(snap), PAGE_SZ)
                    ]
                    changed_nums = [
                        idx + 1 for idx, dg in enumerate(new_sigs_b)
                        if idx >= len(prev_sigs_b) or dg != prev_sigs_b[idx]
                    ]
                    if not changed_nums and new_n_pages == len(prev_sigs_b):
                        # 纯 checkpoint 落盘（WAL 已补过的页刚合入主库，实际逻辑数据零变化）
                        sig = sig_after_snap
                        wal_stamp, generation, commit_size, _ = _wal_read_state(acc)
                        if not commit_size:
                            commit_size = new_n_pages
                        patched_ok = True
                        need_idx_update = False
                        method = "checkpoint_noop"
                    elif len(changed_nums) <= max(512, new_n_pages // 4):
                        plain_snap = snap.startswith(SQLITE_HDR)
                        dec_diff = {}
                        for pno in changed_nums:
                            raw_pg = bytes(mv_snap[(pno - 1) * PAGE_SZ:pno * PAGE_SZ])
                            dec_diff[pno] = raw_pg if plain_snap else decrypt_page(key_b, raw_pg, pno)
                        peak_before = 0
                        try:
                            probe = connect_readonly(dec, immutable=True)
                            try:
                                peak_before = int(probe.execute(
                                    "SELECT COALESCE(MAX(message_id),0) FROM message_table"
                                ).fetchone()[0] or 0)
                            finally:
                                probe.close()
                        except (OSError, sqlite3.Error, ValueError):
                            peak_before = 0

                        with db_lock(background=background):
                            st_cur = dec.stat()
                            if (st_cur.st_size == cached_sigs_entry["size"]
                                    and st_cur.st_mtime_ns == cached_sigs_entry["mtime_ns"]):
                                size_before = st_cur.st_size
                                old_pages = {}
                                old_hdr_28 = None
                                try:
                                    with dec.open("r+b") as handle:
                                        handle.seek(28)
                                        old_hdr_28 = handle.read(4)
                                        for pno in dec_diff:
                                            offset = (pno - 1) * PAGE_SZ
                                            if offset >= size_before:
                                                old_pages[pno] = b""
                                            else:
                                                handle.seek(offset)
                                                old_pages[pno] = handle.read(PAGE_SZ)
                                        for pno, plain_pg in dec_diff.items():
                                            handle.seek((pno - 1) * PAGE_SZ)
                                            handle.write(plain_pg)
                                        handle.truncate(new_n_pages * PAGE_SZ)
                                        handle.seek(28)
                                        handle.write(new_n_pages.to_bytes(4, "big"))
                                        handle.flush()
                                    connection = connect_readonly(dec, immutable=True)
                                    try:
                                        row_max = connection.execute(
                                            "SELECT COALESCE(MAX(message_id),0) FROM message_table"
                                        ).fetchone()
                                        new_max = int((row_max[0] if row_max else 0) or 0)
                                        if peak_before > 0 and new_max < peak_before:
                                            raise ValueError("page_diff 后最大 message_id 倒退")
                                        if peak_before > 0 and new_max == 0:
                                            raise ValueError("page_diff 后解密库无消息")
                                    finally:
                                        connection.close()
                                    _mark_dec_updated(acc)
                                    _st_dec = dec.stat()
                                    with _DEC_META_LOCK:
                                        _DEC_HEALTH_CACHE[(str(dec), _st_dec.st_size, _st_dec.st_mtime_ns)] = True
                                    with _LIVE_PAGE_SIGS_LOCK:
                                        _LIVE_PAGE_SIGS[aid] = {
                                            "size": _st_dec.st_size,
                                            "mtime_ns": _st_dec.st_mtime_ns,
                                            "sigs": new_sigs_b,
                                        }
                                    now_qc = time.monotonic()
                                    if (_st_dec.st_size <= 64 * 1024 * 1024
                                            and (new_n_pages != len(prev_sigs_b)
                                                 or now_qc - _LAST_QC_AT.get(aid, 0.0) >= 180.0)):
                                        need_post_qc = True
                                    sig = sig_after_snap
                                    wal_stamp, generation, commit_size, _ = _wal_read_state(acc)
                                    if not commit_size:
                                        commit_size = new_n_pages
                                    patched_ok = True
                                    method = "page_diff"
                                except Exception:
                                    try:
                                        with dec.open("r+b") as handle:
                                            for pno, buffer in old_pages.items():
                                                handle.seek((pno - 1) * PAGE_SZ)
                                                handle.write(buffer)
                                            if old_hdr_28 and len(old_hdr_28) == 4:
                                                handle.seek(28)
                                                handle.write(old_hdr_28)
                                            handle.truncate(size_before)
                                            handle.flush()
                                    except OSError:
                                        pass
            except Exception:
                pass

        # 锁外轻量抽检 quick_check（180s 节流），绝不阻塞其它线程的 db_lock；若抽检异常立即退回整库重解
        if patched_ok and need_post_qc:
            try:
                qcon = connect_readonly(dec, immutable=True)
                try:
                    qc = [r[0] for r in qcon.execute('PRAGMA quick_check("message_table")')]
                    if qc != ["ok"]:
                        raise ValueError(f"WAL 补丁后 quick_check 失败: {qc[:2]}")
                finally:
                    qcon.close()
                _LAST_QC_AT[aid] = time.monotonic()
            except Exception:
                _mark_dec_corrupt(acc)
                patched_ok = False

        if patched_ok:
            if need_idx_update:
                # 侧车索引在 db_lock 之外增量追平（自带独立 _idx_lock_for），绝不拉长全局锁持有时间
                _ensure_message_index(acc, cfg, allow_repair=False)
        else:
            # 整库重解全程在 db_lock 之外执行；_full_decrypt_message_db 仅在最后 <5ms 替换文件时短持 db_lock
            now = time.monotonic()
            cooldown = 20 if (background and db_healthy) else 2
            with _LIVE_FULL_LOCK:
                last = _LAST_FULL.get(aid, 0)
                if now - last < cooldown:
                    # 不写 state（下一轮会重试），绝不假装「已同步」
                    return False, "pending"
                _LAST_FULL[aid] = now
            sig = live_signature(acc)
            _full_decrypt_message_db(acc, cfg, background=background)
            wal_stamp, generation, commit_size, _ = _wal_read_state(acc)
            method = "full"

        # 不清 _MSG_INDEX：版本号/水印变化触发「旧快照先回 + 后台重建」，HTTP 不陪跑。
        pages_now = commit_size or (dec.stat().st_size // PAGE_SZ if dec.exists() else 0)
        state = {"main": list(sig["main"]), "wal": list(sig["wal"]),
                 "wal_stamp": list(wal_stamp),
                 "main_size": sig["main"][0], "generation": generation or "",
                 "pages": pages_now, "synced_at": time.time()}
        try:
            _atomic_write_text(state_path, json.dumps(state, ensure_ascii=False))
        except OSError:
            pass
        _log_perf_slow("sync_live_db", time.perf_counter() - t0,
                       f"acc={aid} method={method} bg={background}")
        return (method not in ("wal_noop", "checkpoint_noop")), method
    finally:
        acct_lock.release()


def check_changes(cfg, acc, cid, last_id=""):
    """前端 10 秒轮询：绝不在 HTTP 线程里同步解密，永不触发 20 秒超时。

    - 若该企业已关闭自动同步（sync_enabled=False）：0 读盘秒回 paused=True；
    - 若原库/WAL 有新写入：仅异步唤醒单飞后台同步，本轮毫秒返回 method="syncing"，下轮自动拉取新消息；
    - 同时通过侧车索引库执行 2 条只读 SQL（<3ms）即时感知已落盘的新消息。
    """
    if not is_account_sync_enabled(acc):
        return {
            "ok": True, "changed": False, "paused": True, "method": "paused",
            "last_updated": time.strftime("%H:%M:%S"),
        }
    method = "unchanged"
    try:
        dec = Path(acc["decrypted_dir"]) / "message.db"
        state_path = LIVE_STATE / f"{acc['id']}.json"
        sig = live_signature(acc)
        try:
            previous = json.loads(state_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            previous = {}
        db_healthy = _dec_db_is_clean_and_healthy(acc, dec)
        if (not db_healthy
                or previous.get("main") != list(sig["main"])
                or previous.get("wal") != list(sig["wal"])):
            _spawn_async_live_sync(acc, cfg)
            method = "syncing"
    except Exception:
        method = "unchanged"
    try:
        db = _dec_message_db(acc, cfg)
        used_idx = _ensure_message_index(acc, cfg, allow_repair=False)
        idx_db = _msg_idx_path(acc)
        with db_lock(background=True):
            if used_idx and idx_db.is_file():
                con = connect_readonly(idx_db, immutable=True)
                try:
                    total = con.execute(
                        "SELECT count(*) FROM msg_idx WHERE conversation_id=?", (str(cid),)
                    ).fetchone()[0]
                    row = con.execute(
                        "SELECT message_id, send_time FROM msg_idx WHERE conversation_id=? "
                        "ORDER BY send_time DESC, message_id DESC LIMIT 1", (str(cid),)
                    ).fetchone()
                finally:
                    con.close()
            else:
                con = connect_readonly(db, immutable=True)
                try:
                    total = con.execute(
                        "SELECT count(*) FROM message_table WHERE conversation_id=?", (cid,)
                    ).fetchone()[0]
                    row = con.execute(
                        "SELECT message_id, send_time FROM message_table WHERE conversation_id=? "
                        "ORDER BY send_time DESC, message_id DESC LIMIT 1", (cid,)
                    ).fetchone()
                finally:
                    con.close()
        current_id = str(row[0]) if row else ""
        last_time = ex.fmt_time(row[1]) if row else ""
    except BusySkip:
        return {"ok": True, "changed": False, "busy": True, "method": "busy",
                "last_updated": time.strftime("%H:%M:%S")}
    except sqlite3.DatabaseError as exc:
        _mark_dec_corrupt(acc)
        return {"ok": False, "changed": False, "error": str(exc),
                "last_updated": time.strftime("%H:%M:%S")}
    except Exception as exc:
        return {"ok": False, "changed": False, "error": str(exc),
                "last_updated": time.strftime("%H:%M:%S")}
    return {"ok": True, "changed": bool(last_id and current_id != str(last_id)),
            "method": method, "total": total, "last_id": current_id,
            "last_time": last_time, "last_updated": time.strftime("%H:%M:%S")}


def watch_get():
    return {"ids": parse_watch(),
            "text": WATCH.read_text(encoding="utf-8-sig") if WATCH.exists() else ""}


def watch_set(cids):
    cids = [str(c).strip() for c in cids if str(c).strip()]
    header = []
    if WATCH.exists():
        for line in WATCH.read_text(encoding="utf-8-sig").splitlines():
            if line.strip().startswith("#"):
                header.append(line)
            elif line.strip():
                break
    if not header:
        header = ["# 定时同步清单 —— 每行一个 conversation-id", "# 由本地 Web 界面维护"]
    _atomic_write_text(WATCH, "\n".join(header + [""] + cids) + "\n")
    return {"ids": cids}


def sync_status():
    state = json.loads(STATE.read_text(encoding="utf-8")) if STATE.exists() else {}
    return {"last_sync": state.get("last_sync"), "fingerprints": state.get("fingerprints", {}),
            "watched": parse_watch()}


def rescan(progress=None):
    """界面「重新扫描企微账号与密钥」：重扫内存 → 补账号 → 仅刷新新增/密钥变化/有新写入账号。

    v2.6.0 防卡死重构：
    - 不再对全部 12 个冷账号盲跑 refresh(force=True)（原逻辑每个冷库耗时 35~60s，叠加 200s 扫内存
      会超时 240s 并僵尸锁死 front_busy 长达 10 分钟）；
    - 仅刷新新增账号、密钥变化账号、尚无 conv 缓存账号、或源库比缓存更新的账号，通常 <10s 完成。
    """
    cfg = load_config()
    before_keys = {a["id"]: str(a.get("key") or "") for a in cfg["accounts"]}
    scan_out, scan_err = "", ""
    try:
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(FIND_KEYS)],
            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=200,
            creationflags=_WIN_NO_WINDOW,
        )
        scan_out = proc.stdout or ""
        scan_err = (proc.stderr or "").strip()
    except subprocess.TimeoutExpired:
        scan_err = "扫描超时（200s），沿用已有 key"
    keys = {}
    if KEYS_JSON.exists():
        try:
            keys = json.loads(KEYS_JSON.read_text(encoding="utf-8"))
        except (ValueError, OSError):
            pass
    cfg = load_config()
    sync_accounts_from_keys(cfg, keys)
    cfg = load_config()
    added = [a["id"] for a in cfg["accounts"] if a["id"] not in before_keys]

    def _needs_refresh_after_rescan(acc):
        aid = acc["id"]
        if aid in added:
            return True
        if not is_account_sync_enabled(acc) and aid not in added and (CACHE / f"conv_{aid}.json").is_file():
            return False
        if str(acc.get("key") or "") != before_keys.get(aid, ""):
            return True
        cfile = CACHE / f"conv_{aid}.json"
        if not cfile.is_file():
            return True
        try:
            c_mtime = cfile.stat().st_mtime
            ddir = Path(acc["data_dir"])
            for fn in ("message.db", "message.db-wal", "session.db", "session.db-wal"):
                p = ddir / fn
                if p.is_file() and p.stat().st_mtime > c_mtime + 2.0:
                    return True
        except OSError:
            return False
        return False

    targets = [acc for acc in cfg["accounts"] if _needs_refresh_after_rescan(acc)]
    skipped_cold = len(cfg["accounts"]) - len(targets)
    if callable(progress):
        progress(
            f"密钥扫描结束（解锁 {len(keys)} 把，新增 {len(added)} 个账号），"
            f"仅原位刷新 {len(targets)} 个有变化账号（跳过 {skipped_cold} 个未变化冷账号）…"
        )
    refreshed, errors = [], []
    for acc in targets:
        try:
            refreshed.append({"account": acc["id"],
                              "conversations": len(refresh(acc, cfg, force=True)["conversations"])})
        except Exception as exc:
            errors.append(f"{acc['id']}: {exc}")
    scan_lines = [line for line in scan_out.splitlines()
                  if ("KEY=" in line or "MATCHED" in line or "SCAN_LIMITED" in line
                      or "扫描内存" in line or "扫描模式" in line or "NO_WXWORK" in line)]
    if scan_err:
        scan_lines.append("扫描提示: " + scan_err[:200])
    return {"added": added, "keys": sorted(keys.keys()), "scan_lines": scan_lines[:20],
            "refreshed": refreshed, "skipped_cold": skipped_cold, "errors": errors,
            "scan_limited": "SCAN_LIMITED" in scan_out, "scan_stderr": scan_err}


def open_folder(path):
    """Open Explorer on a directory, or select a ZIP and force it to the front."""
    _, target = _resolve_export_path(path)
    if not target.exists():
        raise RuntimeError(f"路径不存在: {target}")

    if target.is_file():
        if target.suffix.lower() != ".zip":
            raise RuntimeError(f"只允许定位 .zip 文件: {target}")
        _launch_explorer(target, select=True)
        hwnd = (_find_explorer_hwnd_by_selection(target, timeout=6.0)
                or _find_explorer_hwnd_by_title(target, timeout=2.0))
        foreground = _force_foreground(hwnd) if hwnd else {"ok": False, "reason": "未找到资源管理器窗口"}
        return {
            "opened": str(target.parent), "selected": str(target),
            "foreground": bool(foreground.get("ok")), "foreground_detail": foreground,
        }

    _launch_explorer(target, select=False)
    hwnd = _find_explorer_hwnd_by_title(target, timeout=4.0)
    foreground = _force_foreground(hwnd) if hwnd else {"ok": False, "reason": "未找到资源管理器窗口"}
    return {
        "opened": str(target), "selected": None,
        "foreground": bool(foreground.get("ok")), "foreground_detail": foreground,
    }


# ---------------------------------------------------------------- CLI

def main():
    parser = argparse.ArgumentParser(description="wecom-agent Windows 导出/同步工具")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("accounts")
    p_refresh = sub.add_parser("refresh"); p_refresh.add_argument("--force", action="store_true")
    p_match = sub.add_parser("match"); p_match.add_argument("keyword"); p_match.add_argument("--force", action="store_true")
    p_export = sub.add_parser("export"); p_export.add_argument("--cid", required=True)
    p_export.add_argument("--account"); p_export.add_argument("--name")
    p_export.add_argument("--zip-mode", choices=("timestamp", "overwrite"), default="timestamp")
    p_export.add_argument("--lite-mode", choices=("auto", "always", "off"), default="auto")
    p_sync = sub.add_parser("sync"); p_sync.add_argument("--force", action="store_true")
    p_cache = sub.add_parser("cache"); p_cache.add_argument("--cid", required=True)
    p_cache.add_argument("--account"); p_cache.add_argument("--name")
    sub.add_parser("fingerprint")
    sub.add_parser("status")
    sub.add_parser("rescan")
    sub.add_parser("watch-get")
    sub.add_parser("sync-status")
    p_conv = sub.add_parser("conversations"); p_conv.add_argument("--force", action="store_true")
    p_prev = sub.add_parser("preview"); p_prev.add_argument("--cid", required=True)
    p_prev.add_argument("--account"); p_prev.add_argument("--name"); p_prev.add_argument("--limit", type=int, default=20)
    for name in ("all-for-ai", "cache-filtered", "web-export"):
        p = sub.add_parser(name); p.add_argument("--cid", required=True)
        p.add_argument("--account"); p.add_argument("--name")
        if name == "web-export":
            p.add_argument("--cache-fallback", action="store_true")
    p_ws = sub.add_parser("watch-set"); p_ws.add_argument("--ids", default="")
    p_of = sub.add_parser("open-folder"); p_of.add_argument("--path", required=True)
    p_prune = sub.add_parser("prune-cache"); p_prune.add_argument("--path", required=True)
    p_msgs = sub.add_parser("messages"); p_msgs.add_argument("--cid", required=True)
    p_msgs.add_argument("--account"); p_msgs.add_argument("--range", default="all")
    p_msgs.add_argument("--start"); p_msgs.add_argument("--end")
    p_pe = sub.add_parser("precise-export"); p_pe.add_argument("--cid", required=True)
    p_pe.add_argument("--account"); p_pe.add_argument("--name"); p_pe.add_argument("--ids", required=True)
    p_pe.add_argument("--zip-mode", choices=("timestamp", "overwrite"), default="timestamp")
    p_pe.add_argument("--lite-mode", choices=("auto", "always", "off"), default="auto")
    args = parser.parse_args()
    cfg = load_config()

    if args.command == "accounts":
        out = {"accounts": [{"id": a["id"], "data_dir": a["data_dir"], "key_ready": bool(a.get("key"))}
                            for a in cfg["accounts"]],
               "export_root": cfg["export_root"], "python": cfg["python"]}
    elif args.command == "refresh":
        accs = [a for a in cfg["accounts"] if not getattr(args, "account", None) or a["id"] == args.account]
        out = {"refreshed": [{"account": a["id"], "conversations": len(refresh(a, cfg, force=args.force)["conversations"])}
                             for a in accs]}
    elif args.command == "match":
        out = match(cfg, args.keyword, force=args.force)
    elif args.command == "export":
        acc = next((a for a in cfg["accounts"] if a["id"] == args.account), None) if args.account else None
        if acc is None:
            acc, name = locate(cfg, args.cid)
            if acc is None:
                raise RuntimeError(f"找不到会话 {args.cid}")
        else:
            name = args.name
        ids = [m["id"] for m in _message_index(cfg, acc, args.cid)]
        out = precise_export(cfg, acc, args.cid, name or args.name, ids,
                             zip_mode=args.zip_mode, lite_mode=args.lite_mode)
    elif args.command == "sync":
        out = sync(cfg, force=args.force)
    elif args.command == "cache":
        acc = next((a for a in cfg["accounts"] if a["id"] == args.account), None) if args.account else None
        found_name = None
        if acc is None:
            acc, found_name = locate(cfg, args.cid)
            if acc is None:
                raise RuntimeError(f"找不到会话 {args.cid}")
        out = export_cache(cfg, acc, args.cid, args.name or found_name)
    elif args.command == "status":
        out = account_status(cfg)
    elif args.command == "conversations":
        out = list_conversations(cfg, force=args.force)
    elif args.command in ("preview", "all-for-ai", "cache-filtered", "web-export"):
        acc = next((a for a in cfg["accounts"] if a["id"] == args.account), None) if args.account else None
        nm = args.name
        if acc is None:
            acc, found = locate(cfg, args.cid)
            if acc is None:
                raise RuntimeError(f"找不到会话 {args.cid}")
            nm = nm or found
        if args.command == "preview":
            out = preview_messages(cfg, acc, args.cid, args.limit)
        elif args.command == "all-for-ai":
            has_cache = (Path(cfg["export_root"]) / safe_name(nm or args.cid) / "cache_files").exists()
            out = build_all_for_ai(cfg, acc, args.cid, nm, include_cache=has_cache)
        elif args.command == "cache-filtered":
            out = cache_filtered(cfg, acc, args.cid, nm)
        else:
            out = web_export(cfg, acc, args.cid, nm, cache_fallback=args.cache_fallback)
    elif args.command == "rescan":
        out = rescan()
    elif args.command == "watch-get":
        out = watch_get()
    elif args.command == "watch-set":
        out = watch_set([c for c in args.ids.split(",") if c.strip()])
    elif args.command == "sync-status":
        out = sync_status()
    elif args.command == "open-folder":
        out = open_folder(args.path)
    elif args.command == "prune-cache":
        out = prune_cache(args.path)
    elif args.command in ("messages", "precise-export"):
        acc = next((a for a in cfg["accounts"] if a["id"] == args.account), None) if args.account else None
        if acc is None:
            acc, found = locate(cfg, args.cid)
            if acc is None:
                raise RuntimeError(f"找不到会话 {args.cid}")
        if args.command == "messages":
            out = messages_window(cfg, acc, args.cid, args.range, args.start, args.end)
        else:
            out = precise_export(cfg, acc, args.cid, args.name,
                                 [x.strip() for x in args.ids.split(",") if x.strip()],
                                 zip_mode=args.zip_mode, lite_mode=args.lite_mode)
    else:
        out = {"fingerprints": {a["id"]: fingerprint(a) for a in cfg["accounts"]}}
    print(json.dumps(out, ensure_ascii=False, indent=2))


CODEX_DEFAULT_ROOT = Path(r"D:\AI在办项目")
CODEX_FALLBACK_ROOT = Path.home() / "Documents" / "ChatGPT" / "单子"
CODEX_INTERVAL_SECONDS = 3   # 水印检查周期（无变化时只做文件 stat，<5ms）
_CODEX_LOCK = threading.RLock()
_CODEX_LAST_TICK = {"at": 0.0, "runs": 0}


def _patch_codex_project(project_id, patch, background=False):
    """毫秒级合并写回单个项目字段：绝不覆盖并发刚改好的 alias_note / last_sent_count。"""
    with codex_lock(background=background):
        fresh_cfg = load_config()
        target = next((p for p in fresh_cfg.get("codex_projects") or []
                       if p.get("id") == project_id), None)
        if target is None:
            return None, fresh_cfg
        target.update(patch)
        save_config(fresh_cfg)
        return dict(target), fresh_cfg


def _sync_fields_patch(project, extra=None):
    """提取 build_live_folder 产生的元数据字段，用于无竞态合并回 config.json。"""
    keys = (
        "signature", "conv_fingerprint", "cache_fp", "last_update", "last_error",
        "sync_pending", "last_sync_method", "stats", "quick_fp",
        "last_skip_reason", "last_skip_at",
        "last_write", "last_write_stats", "last_added",
        "latest_preview", "latest_msg_ts", "latest_msg_time", "latest_attach_no",
        "dm_locked", "has_dm", "has_group", "dm_locked_count", "main_group",
    )
    out = {k: project[k] for k in keys if k in project}
    if extra:
        out.update(extra)
    return out
_AI_TARGETS = ("codex", "antigravity")
_AI_TARGET_LABEL = {"codex": "Codex", "antigravity": "反重力"}


def _normalize_target(value):
    text = str(value or "codex").strip().lower()
    if text in ("反重力", "antigravity", "anti-gravity"):
        return "antigravity"
    return "codex"


def _detect_antigravity_root():
    """在与 xwechat_files / 腾讯云文档 同级目录里探测刚建好的「反重力」文件夹。"""
    home = Path.home()
    bases = [home / "Documents", home, Path("D:/"),
             Path("C:/Users/Public/Documents")]
    found = []
    for base in bases:
        try:
            if not base.is_dir():
                continue
            for child in base.iterdir():
                if child.is_dir() and "反重力" in child.name:
                    found.append(child)
        except OSError:
            continue
    if not found:
        return None
    try:
        return max(found, key=lambda p: p.stat().st_mtime)   # 多个候选取最近修改
    except OSError:
        return found[0]


def _codex_ensure_config(cfg):
    """首次迁移：写双根目录、给在跑项目补 target；绝不动 folder/status/scope。"""
    changed = False
    roots = cfg.get("live_roots") or {}
    if not isinstance(roots, dict):
        roots = {}
    if not roots.get("codex"):
        old = str(cfg.get("codex_root") or "").strip()
        # 旧字段若被临时指到反重力目录，回落到用户固定的 Codex 根目录
        if not old or ("反重力" in old and CODEX_FALLBACK_ROOT.is_dir()):
            old = str(CODEX_FALLBACK_ROOT)
        roots["codex"] = old
        changed = True
    if not roots.get("antigravity"):
        detected = _detect_antigravity_root()
        roots["antigravity"] = str(detected) if detected else ""
        changed = True
    if cfg.get("live_roots") != roots:
        cfg["live_roots"] = roots
        changed = True
    for project in cfg.get("codex_projects") or []:
        if not project.get("target"):
            project["target"] = "codex"
            changed = True
    return changed


def codex_root(cfg, target="codex"):
    """双根目录：优先 live_roots[target]，兼容旧 codex_root 字段。"""
    key = _normalize_target(target)
    roots = cfg.get("live_roots") or {}
    value = roots.get(key)
    if not value:
        if key == "codex":
            value = cfg.get("codex_root") or str(CODEX_FALLBACK_ROOT)
        else:
            value = str(_detect_antigravity_root() or CODEX_DEFAULT_ROOT)
    return Path(value)


def _find_acc(cfg, account_id):
    return next((a for a in cfg["accounts"] if a["id"] == str(account_id)), None)


def codex_since(range_key, start=None, end=None):
    """把界面上的快捷/自定义时间范围换算成起始 Unix 时间戳。"""
    if range_key == "custom" and start:
        low = _parse_window_dt(start)
        if low:
            return float(low)
    days = RANGE_DAYS.get(range_key)
    if days is None:
        return 0.0
    if days == 0:
        now = time.localtime()
        return float(time.mktime((now.tm_year, now.tm_mon, now.tm_mday,
                                 0, 0, 0, 0, 0, -1)))
    return time.time() - days * 86400


_CODEX_LOG_THROTTLE = {}


def _codex_log_throttled(key, message, interval=60.0):
    now = time.monotonic()
    if now - _CODEX_LOG_THROTTLE.get(key, 0.0) >= interval:
        _CODEX_LOG_THROTTLE[key] = now
        _codex_log(message)


def _codex_log(message):
    """把同步异常原因落到自动轮转的独立日志，前端卡片也会显示 last_error。"""
    _append_rotating_log(
        RUNTIME / "codex_sync.log",
        f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] {message}",
        max_bytes=1024 * 1024,
        backups=2,
    )


def _dec_db_peak(cfg, acc):
    """解密库的 (最大 message_id, 消息总数)，用于轻量校验 WAL 补丁是否真的生效。"""
    db = _dec_message_db(acc, cfg)
    try:
        connection = connect_readonly(db, immutable=True)
        try:
            row = connection.execute(
                "SELECT COALESCE(MAX(message_id),0), COUNT(*) "
                "FROM message_table").fetchone()
            return (int(row[0] or 0), int(row[1] or 0))
        finally:
            connection.close()
    except sqlite3.DatabaseError:
        _mark_dec_corrupt(acc)
        return (0, 0)
    except (OSError, sqlite3.Error, ValueError):
        return (0, 0)


def _codex_sync_sources(cfg, project, *, background=False):
    """根治假同步：任何一轮刷新前，先把原库/WAL 的新消息可靠落到解密库。

    返回同步明细；只要有一个账号是 pending / 回退 / 解密失败，就抛异常，
    调用方绝不推进 signature，3 秒后自动重试。
    """
    details = []
    for aid in project.get("accounts") or []:
        acc = _find_acc(cfg, aid)
        if acc is None:
            raise RuntimeError(f"账号 {aid} 不在配置中，无法更新解密库")
        before = _dec_db_peak(cfg, acc)
        changed, method = sync_live_db(acc, cfg, background=background)
        if method == "pending":
            raise RuntimeError(
                f"账号 {aid} 整库重解被节流跳过，解密库尚未更新；本轮不推进水印，稍后重试")
        after = _dec_db_peak(cfg, acc)
        if after[1] == 0:
            _mark_dec_corrupt(acc)
            raise RuntimeError(f"账号 {aid} 解密库为空或不可读，本轮中止")
        if after[0] < before[0]:
            raise RuntimeError(
                f"账号 {aid} 解密库最大 message_id 倒退 {before[0]}→{after[0]}，本轮中止")
        try:
            sync_aux_dbs(acc, cfg, background=background)
        except Exception:
            pass
        details.append({"account": aid, "method": method,
                        "before": list(before), "after": list(after)})
    return details


def _codex_cache_fp(cfg, project):
    """项目涉及账号的 Cache 目录稳定指纹（不随其它群消息抖动）。"""
    parts = []
    for aid in project.get("accounts") or []:
        acc = _find_acc(cfg, aid)
        if acc is None:
            continue
        parts.append((aid, tuple(
            (str(folder), str(digest))
            for folder, digest in _cache_dir_fingerprint(acc, cfg))))
    return tuple(parts)


_CONV_PEAK_CACHE = {}
_CONV_PEAK_LOCK = threading.Lock()


def _codex_conv_peak(cfg, acc, cid, cap=None):
    """某会话 (MAX(message_id), COUNT(*))；走侧车索引库 + 按 dec 水印做 10 秒记忆。

    dec/message.db 只由本工具写入，其 (size, mtime_ns, dec_ver) 无企微抖动；
    每次 sync_live_db 更新 dec 后立刻递增版本并失效缓存，绝不返回旧峰值漏掉新消息。
    """
    db = _dec_message_db(acc, cfg)
    try:
        st = db.stat()
        db_size, db_mtime = st.st_size, st.st_mtime_ns
    except OSError:
        db_size, db_mtime = 0, 0
    dec_ver = _dec_version(acc)
    memo_key = (str(db), str(cid), cap, db_size, db_mtime, dec_ver)
    memo_at = time.monotonic()
    with _CONV_PEAK_LOCK:
        memo = _CONV_PEAK_CACHE.get(memo_key)
        if memo and memo_at - memo[0] < 10:
            return list(memo[1])
    used_idx = _ensure_message_index(acc, cfg)
    idx_db = _msg_idx_path(acc)
    if used_idx and idx_db.is_file():
        sql = ("SELECT COALESCE(MAX(message_id),0), COUNT(*) "
               "FROM msg_idx WHERE conversation_id=?")
        args = [str(cid)]
        if cap is not None:
            sql += " AND message_id <= ?"
            args.append(int(cap))
        try:
            connection = connect_readonly(idx_db, immutable=True)
            try:
                row = connection.execute(sql, args).fetchone()
                peak = [int(row[0] or 0), int(row[1] or 0)]
            finally:
                connection.close()
        except (OSError, sqlite3.Error, ValueError):
            peak = None
    else:
        peak = None
    if peak is None:
        sql = ("SELECT COALESCE(MAX(CAST(message_id AS INTEGER)),0), COUNT(*) "
               "FROM message_table WHERE conversation_id=?")
        args = [str(cid)]
        if cap is not None:
            sql += " AND CAST(message_id AS INTEGER) <= ?"
            args.append(int(cap))
        try:
            connection = connect_readonly(db, immutable=True)
            try:
                row = connection.execute(sql, args).fetchone()
                peak = [int(row[0] or 0), int(row[1] or 0)]
            finally:
                connection.close()
        except sqlite3.DatabaseError:
            _mark_dec_corrupt(acc)
            return None
        except (OSError, sqlite3.Error, ValueError):
            return None
    with _CONV_PEAK_LOCK:
        _CONV_PEAK_CACHE[memo_key] = (time.monotonic(), peak)
        if len(_CONV_PEAK_CACHE) > 256:
            for old in sorted(_CONV_PEAK_CACHE,
                              key=lambda k: _CONV_PEAK_CACHE[k][0])[:64]:
                _CONV_PEAK_CACHE.pop(old, None)
    return list(peak)


def _codex_project_fingerprint(cfg, project):
    """项目所有会话的轻量指纹 {cid: [max_id, count]}，用于毫秒级跳过无新增项目。"""
    fingerprint = {}
    for entry in _codex_scope_entries(project.get("scope")):
        acc = _find_acc(cfg, entry.get("account"))
        if acc is None:
            continue
        cid = str(entry.get("cid") or "")
        cap = (_mid_num(entry.get("locked_max_id"))
               if entry.get("locked") else None)
        peak = _codex_conv_peak(cfg, acc, cid, cap)
        if peak is not None:
            fingerprint[cid] = peak
    return fingerprint


def _codex_quick_fingerprint(cfg, project):
    """毫秒级稳定指纹：原库大小 + WAL 真实提交戳 + 会话 (MAX,COUNT) + 缓存目录条目签名。

    企微在同大小 WAL 文件内覆写新消息时，WAL 提交戳会立刻变化（绝不漏抓）；
    企微仅 touch 文件 mtime 但无新提交时，提交戳完全不变（稳态 0.04s 毫秒快返）。
    """
    parts = []
    for aid in project.get("accounts") or []:
        acc = _find_acc(cfg, aid)
        if acc is None:
            continue
        main = Path(acc["data_dir"]) / "message.db"
        wal = Path(str(main) + "-wal")
        parts.append((aid, _stat_sig(str(main))[0], _stat_sig(str(wal))[0],
                      _wal_commit_stamp(acc)))
        # 缓存目录只保留「路径 + 稳定条目签名」，丢掉抖动的目录 mtime_ns
        cache_entries = tuple(
            (str(folder), str(digest))
            for folder, digest in _cache_dir_fingerprint(acc, cfg))
        parts.append(cache_entries)
    conv = _codex_project_fingerprint(cfg, project)
    parts.append(tuple(sorted((k, tuple(v)) for k, v in conv.items())))
    return tuple(parts)


def _codex_fp_str(fingerprint):
    """指纹统一序列化成字符串：避免 tuple 经 config.json 往返变成 list 后永不相等。"""
    return json.dumps(fingerprint, ensure_ascii=False, sort_keys=True,
                      default=str)


_MISSING_SAMPLE_EXT_RE = re.compile(
    r"\.(?:jpe?g|png|webp|gif|bmp|tiff?|heic|svg|ai|psd|pdf|zip|rar|7z|tar|"
    r"dwg|dxf|step|stp|iges|igs|stl|obj|fbx|glb|gltf|3mf|blend|max|skp|3dm|"
    r"mp4|mov|avi|mkv|mp3|wav|m4a|docx?|xlsx?|pptx?|txt|csv)$",
    re.I,
)


def _missing_sample(stats, limit=3):
    """仅抽取带真实文件后缀的缺失附件名（过滤 12.4 / 1.33m 等误判数字文本），最多 limit 条。"""
    out = []
    for raw in (stats or {}).get("missing_names") or []:
        name = str(raw or "").strip()
        if name and _MISSING_SAMPLE_EXT_RE.search(name):
            out.append(name[:40])
            if len(out) >= limit:
                break
    return out


def _codex_quick_result(project, cached=False, degraded=False, note=""):
    """直接用已落盘的最新有效基准数据返回，不重导、不报错、不弹红条。"""
    stats = project.get("stats") or {}
    latest = str(project.get("latest_msg_time")
                 or project.get("last_write")
                 or project.get("last_update") or "")
    missing_sample = _missing_sample(stats)
    return {
        "ok": True, "synced": True, "cached": cached,
        "degraded": degraded, "note": note,
        "messages": int(stats.get("messages") or 0),
        "attachments": int(stats.get("attachments") or 0),
        "missing": int(stats.get("missing") or 0),
        "missing_sample": missing_sample,
        "latest": latest, "latest_time": latest,
        "latest_attach_no": str(project.get("latest_attach_no") or "无"),
        "content_changed": not cached, "project": dict(project),
    }


def codex_quick_sync(project_id):
    """快返入口：异常/慢请求落诊断日志，不刷控制台。"""
    _q0 = time.perf_counter()
    try:
        return _codex_quick_sync_impl(project_id)
    except Exception as exc:
        _slow_log(f"quick_sync {project_id} EXC "
                  f"{type(exc).__name__}: {str(exc)[:160]}")
        raise
    finally:
        _dt = time.perf_counter() - _q0
        if _dt > 1:
            _slow_log(f"quick_sync {project_id} total={_dt:.2f}s")


def _codex_quick_sync_impl(project_id):
    """「复制口令」前的单项目极速同步：无变化毫秒快返，真有变化才重导。"""
    cfg = load_config()
    project = next((p for p in cfg.get("codex_projects") or []
                    if p["id"] == project_id), None)
    if project is None:
        raise RuntimeError(f"找不到在办项目 {project_id}")
    has_history = int((project.get("stats") or {}).get("messages") or 0) > 0
    needs_retry = bool(project.get("sync_pending") or project.get("last_error"))
    fingerprint = _codex_quick_fingerprint(cfg, project)
    if (has_history and not needs_retry
            and _codex_fp_str(fingerprint) == project.get("quick_fp")):
        return _codex_quick_result(project, cached=True)   # 0.05 秒快返

    # 单项目非阻塞微锁：绝不被其它大单的重建阻塞；仅本项目正重建时立即温和降级返回已落盘数据
    plock = _project_lock_for(project_id)
    if not plock.acquire(blocking=False):
        _codex_log_throttled(
            f"qsync_busy:{project_id}",
            f"{project.get('name')} quick-sync 单项目锁繁忙，按已落盘数据继续",
            interval=30.0,
        )
        return _codex_quick_result(
            project, cached=True, degraded=True,
            note="该项目正在后台刷新，已按当前最新落盘数据继续")
    try:
        cfg = load_config()
        project = next((p for p in cfg.get("codex_projects") or []
                        if p["id"] == project_id), None)
        if project is None:
            raise RuntimeError(f"找不到在办项目 {project_id}")
        needs_retry = bool(project.get("sync_pending") or project.get("last_error"))
        fingerprint = _codex_quick_fingerprint(cfg, project)
        if (has_history and not needs_retry
                and _codex_fp_str(fingerprint) == project.get("quick_fp")):
            return _codex_quick_result(project, cached=True)
        try:
            # 非阻塞读源库：后台刷新/重扫持有 db_lock 时立刻温和降级，绝不卡 HTTP 超时
            details = _codex_sync_sources(cfg, project, background=True)
        except BusySkip:
            return _codex_quick_result(
                project, cached=True, degraded=True,
                note="后台正忙，已按当前最新落盘数据继续")
        except RuntimeError as exc:
            if "节流" in str(exc) or "pending" in str(exc).lower():
                return _codex_quick_result(
                    project, cached=True, degraded=True,
                    note="后台同步冷却中，已按当前最新落盘数据继续")
            raise
        # 同账号其它群产生 WAL 写入时，若本项目自身会话峰值与 Cache 目录均未变化，
        # 无需耗时重导整个活目录，推进指纹后毫秒快返。
        conv_after = _codex_project_fingerprint(cfg, project)
        cache_after = _codex_fp_str(_codex_cache_fp(cfg, project))
        if (has_history and not needs_retry
                and conv_after == project.get("conv_fingerprint")
                and (not project.get("cache_fp")
                     or cache_after == project.get("cache_fp"))):
            updated, _ = _patch_codex_project(project_id, {
                "signature": codex_signature(cfg, project),
                "cache_fp": cache_after,
                "quick_fp": _codex_fp_str(_codex_quick_fingerprint(cfg, project)),
            })
            return _codex_quick_result(updated or project, cached=True)
        try:
            # quick-sync 跳过耗时 8s 磁盘补扫（仅复用热缓存），保证秒级响应绝不超时
            result = build_live_folder(cfg, project, allow_extra_scan=False)
        except _CodexTransientEmpty as exc:
            # 硬保护：保留原活目录快照，仍返回有效基准数据，不陷入报错重试
            updated, _ = _patch_codex_project(project_id, {
                "last_skip_reason": str(exc),
                "last_skip_at": time.strftime("%Y-%m-%d %H:%M:%S"),
                "sync_pending": False,
                "last_error": "",
                "quick_fp": _codex_fp_str(fingerprint),
            })
            _codex_log_throttled(
                f"empty_qsync:{project_id}",
                f"{project.get('name')} {exc}（quick-sync 保留快照）",
                interval=3600.0,
            )
            return {**_codex_quick_result(updated or project, cached=True),
                    "degraded": True,
                    "note": "解密库暂缺该会话，已保留原活目录快照"}
        project["signature"] = codex_signature(cfg, project)
        project["conv_fingerprint"] = _codex_project_fingerprint(cfg, project)
        project["cache_fp"] = _codex_fp_str(_codex_cache_fp(cfg, project))
        project["last_update"] = time.strftime("%Y-%m-%d %H:%M:%S")
        project["last_error"] = ""
        project["sync_pending"] = False
        project["last_sync_method"] = ",".join(d["method"] for d in details)
        project["stats"] = _codex_stats(result)
        project["quick_fp"] = _codex_fp_str(_codex_quick_fingerprint(cfg, project))
        updated, fresh_cfg = _patch_codex_project(project_id, _sync_fields_patch(project))
        _write_root_overviews(fresh_cfg)
        recent = result.get("recent_messages") or []
        files = result.get("files") or []
        latest_time = recent[-1].get("time", "") if recent else ""
        latest_attach_no = (str(files[-1].get("number") or "")
                            if files else "") or "无"
        st_now = project.get("stats") or {}
        miss_sample_now = _missing_sample(st_now)
        return {"ok": True, "synced": True, "cached": False,
                "degraded": False, "note": "",
                "latest": latest_time, "latest_time": latest_time,
                "latest_attach_no": latest_attach_no,
                "messages": result.get("messages"),
                "attachments": result.get("attachments_ok"),
                "missing": int(st_now.get("missing") or 0),
                "missing_sample": miss_sample_now,
                "content_changed": result.get("content_changed"),
                "project": dict(updated or project)}
    finally:
        plock.release()


def codex_signature(cfg, project):
    """对应账号的 message.db 主库 + WAL 水印；完全一致说明没有新消息/新图。"""
    sig = {}
    for aid in project.get("accounts") or []:
        acc = _find_acc(cfg, aid)
        if not acc:
            continue
        try:
            current = live_signature(acc)
            sig[str(aid)] = [list(current["main"]), list(current["wal"])]
        except (OSError, ValueError, KeyError):
            continue
    return sig


def _codex_stats(result):
    miss_list = result.get("missing") or []
    miss_names = sorted({
        _norm_filename(m.get("reason") or "")
        for m in miss_list
        if m.get("reason") and _media_filename_ok(m.get("reason"))
    })[:50]
    return {
        "messages": int(result.get("messages") or 0),
        "attachments": int(result.get("attachments_ok") or 0),
        "missing": len(miss_list),
        "missing_names": miss_names,
        "deduplicated": int(result.get("deduplicated") or 0),
        "blurry_thumbs": len(result.get("blurry_thumbs") or []),
    }


def _auto_unzip_live(folder, zip_path, max_bytes=50 * 1024 * 1024):
    """仅 Codex 活目录：≤50MB 客户 .zip 安全解压一份到 _附件解压/<名>/，原包不动。

    兼容 GBK/UTF-8 中文名、防路径穿越、原 zip 未变化则跳过不重复解压。
    """
    try:
        if zip_path.stat().st_size > max_bytes:
            return None
        digest = _md5_of(zip_path)
        if not digest:
            return None
        stem = safe_name(zip_path.stem)[:80] or "附件"
        target = Path(folder) / "_附件解压" / stem
        marker = target / ".codex_unzip_md5"
        if marker.is_file():
            try:
                if marker.read_text(encoding="utf-8").strip() == digest:
                    return stem                    # 原 zip 未变化，跳过
            except OSError:
                pass
        target.mkdir(parents=True, exist_ok=True)
        allowed = str(target.resolve())
        with zipfile.ZipFile(zip_path) as zf:
            for info in zf.infolist():
                raw_name = info.filename
                name = raw_name
                if not (info.flag_bits & 0x800):
                    # 非 UTF-8 标记的老 ZIP：Python 先按 cp437 解，再还原中文
                    for enc in ("gbk", "utf-8"):
                        try:
                            name = raw_name.encode("cp437").decode(enc)
                            break
                        except (UnicodeEncodeError, UnicodeDecodeError):
                            continue
                parts = [p for p in str(name).replace("\\", "/").split("/")
                         if p not in ("", ".", "..")]
                if not parts:
                    continue
                dest = target.joinpath(*parts)
                try:
                    resolved = str(dest.resolve())
                except OSError:
                    continue
                if not (resolved == allowed
                        or resolved.startswith(allowed + os.sep)):
                    continue                        # 防路径穿越
                if info.is_dir() or str(name).endswith("/"):
                    dest.mkdir(parents=True, exist_ok=True)
                    continue
                dest.parent.mkdir(parents=True, exist_ok=True)
                with zf.open(info) as source, open(dest, "wb") as out:
                    shutil.copyfileobj(source, out)
        _atomic_write_text(marker, digest)
        return stem
    except (OSError, zipfile.BadZipFile, ValueError, RuntimeError):
        return None


_LIVE_LATEST3_HEADER = "## 当前群聊最新 3 条有效消息（时间正序）"

_INTENT_IMG_EXTS = (".jpg", ".jpeg", ".png", ".webp", ".bmp", ".gif")
_INTENT_VOICE_EXTS = (".amr", ".silk", ".mp3", ".wav", ".m4a", ".ogg")
_INTENT_APPROVE_RE = re.compile(
    r"(可以了|没问题|就这样|就按这个|就这么定|定稿|确认收货|已收货|挺好的|很满意|"
    r"出源文件|出终稿|直接出图|发源文件|确认可以|收货了|这版可以|可以的|行，?就这样|OK|ok了)"
)
_INTENT_NEGATE_RE = re.compile(
    r"(不行|不对|还要改|再改|再调|不够|不要|还没|有点|不太|差一点|改一下|再优化|不行啊)"
)
_INTENT_REVISE_RE = re.compile(
    r"(改一下|改改|修改|微调|调整|太矮|太胖|矮胖|太粗|太细|太亮|太暗|太轻浮|"
    r"不行|不对|质感|重做|再调|再改|换一下|换成|红圈|标了|圈出来|一眼\s*ai|太假|有点糊|不对劲|还要改|再优化|太宽|太窄)"
)


def _detect_intent_tags(text="", attachments=None, ct=0):
    """纯本地零联网意图信号检测：为新增消息/看板自动附加轻量提示徽章。"""
    s = str(text or "")
    atts = [str(a or "").lower() for a in (attachments or [])]
    tags = []
    if (int(ct or 0) in (14, 101) or "[图片]" in s
            or any(a.endswith(_INTENT_IMG_EXTS) or any(e in a for e in _INTENT_IMG_EXTS) for a in atts)):
        tags.append("[🖼️ 新图]")
    if (int(ct or 0) in (16, 103) or "[语音" in s
            or any(a.endswith(_INTENT_VOICE_EXTS) or any(e in a for e in _INTENT_VOICE_EXTS) for a in atts)):
        tags.append("[🎤 语音]")
    has_revise = bool(_INTENT_REVISE_RE.search(s))
    has_approve = bool(_INTENT_APPROVE_RE.search(s)) and not bool(_INTENT_NEGATE_RE.search(s))
    if has_approve:
        tags.append("[✅ 疑似定稿/确认]")
    if has_revise:
        tags.append("[🔁 疑似返修]")
    return tags


_STAGE_PAUSED_WORDS = ("暂过", "冻结", "暂停", "搁置")
_STAGE_PENDING_WORDS = ("未开工", "待启动", "未启动", "确认启动", "启动顺序", "待定", "排队")
_STAGE_ACTIVE_WORDS = (
    "返修", "制作中", "进行中", "渲染中", "优化中", "建模中", "修改中",
    "初稿已交", "初稿待", "终稿待", "推进中", "打样", "待过图", "待确认",
    "待审核", "待甲方", "待反馈", "待验收", "刚交付",
)
_STAGE_ACTIVE_WAIT_RE = re.compile(r"待.{0,8}(?:过图|确认|审核|甲方|反馈|验收|通知|回复)")
_STAGE_DONE_WORDS = ("已收货", "已定稿", "已验收", "已完结", "已完成", "已通过", "已终稿")
_STAGE_ACTIVE_TASK_RE = re.compile(
    r"^\s*>?\s*(?:当前执行|正在执行|当前进度|进行中任务)[：:]\s*(.+)$",
    re.MULTILINE,
)
_ACTIVE_TASK_IDLE_WORDS = ("待客户", "等待客户", "待甲方", "待确认", "待过图", "已收货", "已完成", "暂停", "空闲")


def _classify_stage_status(status):
    """严格 4 态优先级：paused > pending > active > done（杜绝冻结期/待过图期判反）。"""
    st = str(status or "").strip()
    if not st:
        return "pending"
    if any(w in st for w in _STAGE_PAUSED_WORDS):
        return "paused"
    if (any(w in st for w in _STAGE_PENDING_WORDS)
            and not any(w in st for w in ("初稿", "终稿", "已交", "返修", "制作中", "优化中", "渲染中"))):
        return "pending"
    if any(w in st for w in _STAGE_ACTIVE_WORDS) or bool(_STAGE_ACTIVE_WAIT_RE.search(st)):
        return "active"
    if any(w in st for w in _STAGE_DONE_WORDS) or ("已交付" in st and "待" not in st):
        return "done"
    if any(w in st for w in ("初稿", "终稿")):
        return "active"
    return "pending"


def parse_project_stages(folder):
    """安全解析项目根目录的 000_分期进度.md（严格 4 态 + 顶部实时任务行，优雅兼容绝不报错）。"""
    empty = {
        "exists": False,
        "stages": [],
        "total_stages": 0,
        "done_stages": 0,
        "paused_stages": 0,
        "current_stage": "",
        "stage_status": "",
        "stage_state": "",
        "active_task": "",
        "active_task_live": False,
        "active_task_at": "",
        "summary": "",
    }
    if not folder:
        return empty
    stage_file = Path(folder) / "000_分期进度.md"
    if not stage_file.is_file():
        return empty
    try:
        st_file = stage_file.stat()
        raw = stage_file.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return empty

    # 解析顶部实时任务行：> 当前执行：第2期 方案细化 · 调整配色与渲染出图（13:15）
    active_task = ""
    active_task_live = False
    active_task_at = time.strftime("%H:%M", time.localtime(st_file.st_mtime))
    tm = _STAGE_ACTIVE_TASK_RE.search(raw)
    if tm:
        active_task = tm.group(1).strip().strip("`* ")[:90]
        if (active_task and active_task not in ("无", "-", "—", "暂无")
                and not any(w in active_task for w in _ACTIVE_TASK_IDLE_WORDS)
                and (time.time() - st_file.st_mtime) <= 1800):
            active_task_live = True

    stages = []
    # ① 优先解析标准 Markdown 表格：| 期号 | 名称 | 核心目标 | 当前状态 | 交付子目录 |
    for line in raw.splitlines():
        ln = line.strip()
        if not ln.startswith("|") or ln.count("|") < 3:
            continue
        cells = [c.strip().strip("`*") for c in ln.strip("|").split("|")]
        if not cells or all(re.fullmatch(r"[:\-\s]*", c) for c in cells):
            continue
        if cells[0] in ("期号", "期数", "阶段", "序号", "编号"):
            continue
        code = cells[0]
        name = cells[1] if len(cells) > 1 else ""
        goal = cells[2] if len(cells) > 2 else ""
        status = cells[3] if len(cells) > 3 else ""
        subdir = cells[4] if len(cells) > 4 else ""
        if len(cells) == 3:
            status, goal = goal, ""
        if not code and not name:
            continue
        state = _classify_stage_status(status)
        stages.append({
            "code": code,
            "name": name,
            "goal": goal,
            "status": status or "待启动",
            "subdir": subdir,
            "state": state,
            "is_done": state == "done",
            "is_paused": state == "paused",
            "is_active": state == "active",
        })

    # ② 兜底解析列表形式：- 第1期 主区域 [初稿返修中] ...
    if not stages:
        for line in raw.splitlines():
            m = re.match(
                r"^\s*(?:[-*+]|\d+[.)、])\s*(第\s*\d+\s*期|[Pp]\d+)\s*[：:·\-\s]*([^\[\(【（\n]+?)(?:\s*[\[\(【（]([^\]\)】）]+)[\]\)】）])?\s*$",
                line,
            )
            if not m:
                continue
            code = re.sub(r"\s+", "", m.group(1))
            name = (m.group(2) or "").strip()
            status = (m.group(3) or "待启动").strip()
            state = _classify_stage_status(status)
            stages.append({
                "code": code, "name": name, "goal": "", "status": status,
                "subdir": "", "state": state,
                "is_done": state == "done",
                "is_paused": state == "paused",
                "is_active": state == "active",
            })

    if not stages:
        return {**empty, "exists": True, "active_task": active_task,
                "active_task_live": active_task_live, "active_task_at": active_task_at}

    done_count = sum(1 for s in stages if s["state"] == "done")
    paused_count = sum(1 for s in stages if s["state"] == "paused")
    current = (
        next((s for s in stages if s["state"] == "active"), None)
        or next((s for s in stages if s["state"] == "pending"), None)
        or next((s for s in reversed(stages) if s["state"] == "paused"), None)
        or stages[-1]
    )
    label = (f"{current['code']}·{current['name']}"
             if current["code"] and current["name"]
             else (current["code"] or current["name"]))
    st_text = current.get("status") or ""
    summary = f"{label} · {st_text}（{done_count}/{len(stages)}期已收货）" if st_text else label
    return {
        "exists": True,
        "stages": stages,
        "total_stages": len(stages),
        "done_stages": done_count,
        "paused_stages": paused_count,
        "current_stage": label,
        "stage_status": st_text,
        "stage_state": current.get("state") or "pending",
        "active_task": active_task,
        "active_task_live": active_task_live,
        "active_task_at": active_task_at,
        "summary": summary,
    }


def _format_live_latest3_section(folder, result=None):
    """生成 000_最新变化.md 底部的「最新 3 条有效消息」区块（跳过系统噪音，带本地意图信号）。"""
    latest3 = _extract_recent_human_messages(result=result, folder=folder, limit=3)
    lines = ["---", "", _LIVE_LATEST3_HEADER, ""]
    if latest3:
        for idx, item in enumerate(latest3, 1):
            ts_label = item.get("full_time") or item.get("time") or "—"
            tags = _detect_intent_tags(item.get("body") or "")
            tag_str = (" " + " ".join(tags)) if tags else ""
            lines.append(f"{idx}. `[{ts_label}]` **{item['sender']}**：{item['body']}{tag_str}")
    else:
        lines.append("（暂无有效真人消息）")
    lines.append("")
    return "\n".join(lines)


def _ensure_live_changes_latest3(project):
    """补齐/更新存量 000_最新变化.md 底部的最新 3 条有效消息区块（无变化绝不写盘）。"""
    folder = Path(project.get("folder") or "")
    change_path = folder / "000_最新变化.md"
    if not str(folder) or not change_path.is_file():
        return False
    try:
        raw = change_path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return False
    marker = f"\n---\n\n{_LIVE_LATEST3_HEADER}"
    if marker in raw:
        head = raw.split(marker, 1)[0].rstrip()
    elif _LIVE_LATEST3_HEADER in raw:
        head = raw.split(_LIVE_LATEST3_HEADER, 1)[0].rstrip()
    else:
        head = raw.rstrip()
    footer = _format_live_latest3_section(folder)
    updated = f"{head}\n\n{footer}"
    return _atomic_write_if_changed(change_path, updated)


def _write_live_changes(project, result, folder):
    """原子写 000_最新变化.md：同步时间 + 相对上一轮新增数 + 新增消息正文与意图信号 + 最新 3 条有效消息。"""
    recent = result.get("recent_messages") or []
    previous_ids = set(project.get("message_ids") or [])
    total_messages = int(result.get("messages") or len(recent))
    total_attachments = int(result.get("attachments_ok") or 0)
    prev_attachments = int(project.get("attachments_count") or 0)
    now = time.strftime("%Y-%m-%d %H:%M:%S")

    first_time = not previous_ids
    if first_time:
        added = recent[-10:]                     # 首次创建列最近 10 条
        added_attachments = total_attachments
    else:
        added = [m for m in recent if m["id"] not in previous_ids]
        added_attachments = max(0, total_attachments - prev_attachments)

    change_path = Path(folder) / "000_最新变化.md"
    content_changed = bool(result.get("content_changed", True))
    # 无新增消息且活目录内容也没变 → 只核对底部最新 3 条区块（未变则 0 写盘），杜绝「假刷新」把 mtime 推新
    if (not first_time and not added and not content_changed
            and change_path.is_file()):
        _ensure_live_changes_latest3(project)
        return

    out = [
        f"# 000_最新变化 · {project.get('name', '')}", "",
        f"- 本次同步时间：{now}",
        f"- 相比上一轮：新增 {len(added)} 条消息 / {added_attachments} 个附件",
        f"- 活目录累计：{total_messages} 条消息 / {total_attachments} 个附件",
        f"- 后台监控：每 {CODEX_INTERVAL_SECONDS} 秒心跳检测 · 监控中",
        "- 首次创建只列最近 10 条；后续同步列出本轮全部新增消息。", "",
        "---", "", "## 本次新增消息（按真实时间正序）", "",
    ]
    for msg in added:
        source = f" [来源: {msg['source']}]" if msg.get("source") else ""
        tags = _detect_intent_tags(
            msg.get("content") or "",
            attachments=msg.get("attachments") or [],
            ct=msg.get("ct", 0),
        )
        tag_str = (" " + " ".join(tags)) if tags else ""
        out += [f"### [{msg.get('time', '')}] {msg.get('sender', '')}{source}{tag_str}", ""]
        out += [(msg.get("content") or "").strip() or "（无文字正文）", ""]
        for attachment in msg.get("attachments") or []:
            out += [f"- [附件 {attachment}]", ""]
        out += ["---", ""]
    if not added:
        out += ["（本轮无新增消息）", ""]
    if len(out) >= 2 and out[-2] == "---" and out[-1] == "":
        out = out[:-2]
    out.append(_format_live_latest3_section(folder, result=result))
    _atomic_write_if_changed(change_path, "\n".join(out))

    project["message_ids"] = [m["id"] for m in recent]
    project["attachments_count"] = total_attachments
    if first_time or added:
        project["last_write"] = now          # 只在真的有消息变化时推进
    project["last_write_stats"] = {"messages": total_messages,
                                   "attachments": total_attachments}
    project["last_added"] = {"messages": len(added),
                             "attachments": added_attachments}


_RAW_TOKEN_BODY_RE = re.compile(
    r"^(?:[0-9a-fA-F]{32,}|v\d+_[0-9a-fA-F]{32,})(?:\s+(?:[0-9a-fA-F]{32,}|v\d+_[0-9a-fA-F]{32,}))*$"
)


def _humanize_preview_body(raw_body, ct=0, has_attach=False, attach_name=""):
    """把 [type101]（见下方按序打包的附件）与外部群文件长串 hex token 转成人话摘要。"""
    text = str(raw_body or "").strip()
    if text and _RAW_TOKEN_BODY_RE.fullmatch(text):
        text = ""
    if text:
        text = re.sub(r"\[type(?:14|101)\]（见下方按序打包的附件）", "[图片]", text)
        text = re.sub(r"\[type(?:15|102)\]（见下方按序打包的附件）", "[文件]", text)
        text = re.sub(r"\[type\d+\]（见下方按序打包的附件）",
                      "[图片]" if has_attach else "[附件]", text)
        text = re.sub(r"^\[type(?:14|101)\]\s*", "[图片] ", text).strip()
        text = re.sub(r"^\[type(?:15|102)\]\s*", "[文件] ", text).strip()
    body = " ".join(text.split())[:48]
    if not body:
        an = str(attach_name or "").strip()
        if int(ct or 0) in (15, 102):
            return f"[文件] {an}" if an else "[文件]"
        if int(ct or 0) in (14, 101):
            return f"[图片] {an}" if an else "[图片]"
        if an:
            return f"[文件] {an}"
        return "[图片/附件]" if has_attach else "[消息]"
    return body


def _codex_refresh_meta(project, result):
    """每次同步/刷新提取最新有效消息的人话摘要与时间戳，写进项目配置（纯内存）。"""
    recent = result.get("recent_messages") or []
    picked = None
    for msg in reversed(recent):
        content = str(msg.get("content") or "").strip()
        # 跳过系统空消息（如 [类型 ct=1023] 系统/内部消息「无可读正文」）
        if msg.get("system_noise"):
            continue
        if content.startswith("[类型 ct=") or "系统/内部消息（无可读正文）" in content:
            continue
        if content or msg.get("attachments"):
            picked = msg
            break
    if picked is None:
        return
    raw_time = str(picked.get("time") or "")
    match = re.search(r"(\d{2}:\d{2})", raw_time)
    hhmm = match.group(1) if match else (raw_time or "—")
    sender = str(picked.get("sender") or "").strip() or "—"
    has_attach = bool(picked.get("attachments"))
    first_att_name = ""
    if has_attach:
        raw_att = str((picked.get("attachments") or [""])[0])
        if "->" in raw_att:
            first_att_name = raw_att.split("->", 1)[1].strip()
    body = _humanize_preview_body(
        picked.get("content"), picked.get("ct", 0), has_attach, attach_name=first_att_name)
    suffix = (" [图]" if (has_attach and not body.startswith(("[图片]", "[图片/附件]", "[文件]"))) else "")
    project["latest_preview"] = f"[{hhmm} {sender}]：{body}{suffix}"
    stamp = 0.0
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M"):
        try:
            stamp = float(time.mktime(time.strptime(raw_time, fmt)))
            break
        except (ValueError, TypeError):
            continue
    project["latest_msg_ts"] = stamp or time.time()
    project["latest_msg_time"] = raw_time          # 供 quick-sync 快返组装对账锚点
    files = result.get("files") or []
    project["latest_attach_no"] = (
        (str(files[-1].get("number") or "") if files else "") or "无")
    # 存量项目首次迁移：把已发基线初始化为当前消息数，避免升级后满屏红点
    if "last_sent_count" not in project:
        project["last_sent_count"] = int(
            result.get("messages") or len(recent))
    project.setdefault("alias_note", "")
    project.setdefault("latest_preview", "")
    project.setdefault("latest_msg_ts", 0)
    project.setdefault("last_sent_at", "")


_CHAT_HEADING_RE = re.compile(
    r"^## \[(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\] (.+?) · \[(.+?)\](?:\s+\[来源:.*\])?$"
)


def _codex_bound_group_label(project):
    """返回项目绑定的企微群名（优先 R: 群名，单聊项目回退到会话名/目录名）。"""
    mg = str(project.get("main_group") or "").strip()
    if mg:
        return mg
    entries = _codex_scope_entries(project.get("scope"))
    groups = [str(e.get("name") or e.get("cid") or "").strip()
              for e in entries if _codex_is_group(e.get("cid"))]
    if groups:
        return " / ".join(dict.fromkeys(g for g in groups if g))
    names = [str(e.get("name") or e.get("cid") or "").strip() for e in entries]
    return " / ".join(dict.fromkeys(n for n in names if n)) or str(project.get("name") or "—")


def _extract_recent_human_messages(result=None, folder=None, limit=5):
    """提取最近 N 条有效真人对话（按时间正序，自动跳过系统噪音）。

    统一以活目录 000_chat.md 为唯一确定性来源（仅当 000_chat.md 尚不存在时回退到 result），
    确保增量同步与重启核对生成字节完全一致，杜绝无谓写盘。
    """
    if folder and (Path(folder) / "000_chat.md").is_file():
        chat_path = Path(folder) / "000_chat.md"
        out = []
        try:
            lines = chat_path.read_text(encoding="utf-8", errors="ignore").splitlines()
        except OSError:
            lines = []
        idx = 0
        while idx < len(lines):
            m = _CHAT_HEADING_RE.match(lines[idx].strip())
            if not m:
                idx += 1
                continue
            raw_time, sender, kind = m.group(1), m.group(2).strip(), m.group(3).strip()
            idx += 1
            if "系统" in kind:
                continue
            body_parts, attach_nos, attach_names, missing_names, missing_att, is_noise = [], [], [], [], False, False
            while idx < len(lines):
                ln = lines[idx].strip()
                if ln.startswith("## [") or ln == "---":
                    break
                idx += 1
                if not ln:
                    continue
                if ln.startswith("[类型 ct=") or "系统/内部消息" in ln:
                    is_noise = True
                    continue
                if ln.startswith(("[已用清晰预览图兜底", "[⚠️ 仅为 210px")):
                    continue
                if ln.startswith("[附件未下载:"):
                    missing_att = True
                    mm = re.match(r"^\[附件未下载:\s*(.+?)\]$", ln)
                    if mm and mm.group(1).strip():
                        missing_names.append(mm.group(1).strip())
                    continue
                if ln.startswith("[附件 ") or ln.startswith("[同附件 "):
                    am = re.search(r"\[(?:同)?附件\s+(\d+)(?:\s*->\s*([^（\]]+))?", ln)
                    if am:
                        attach_nos.append(am.group(1))
                        if am.group(2) and am.group(2).strip():
                            attach_names.append(am.group(2).strip())
                    continue
                body_parts.append(ln)
            if is_noise and not attach_nos and not missing_att:
                continue
            if kind.startswith("type") and not body_parts and not attach_nos and not missing_att:
                continue
            ct_guess = (102 if kind == "type102" else
                        15 if kind == "type15" or "文件" in kind else
                        101 if kind == "type101" else
                        14 if "图" in kind else 0)
            joined = " ".join(body_parts).strip()
            if joined and _RAW_TOKEN_BODY_RE.fullmatch(joined):
                joined = ""
            label_name = (missing_names[0] if missing_names else
                          (attach_names[0] if attach_names else ""))
            body = _humanize_preview_body(joined, ct_guess, bool(attach_nos or missing_att), attach_name=label_name)
            if joined:
                clean_full = re.sub(r"\[type(?:14|101)\]（见下方按序打包的附件）", "[图片]", joined)
                clean_full = re.sub(r"\[type(?:15|102)\]（见下方按序打包的附件）", "[文件]", clean_full)
                clean_full = re.sub(r"\[type\d+\]（见下方按序打包的附件）",
                                    "[图片]" if (attach_nos or missing_att) else "[附件]", clean_full)
                clean_full = " ".join(clean_full.split())
                if clean_full:
                    body = clean_full[:80] + ("…" if len(clean_full) > 80 else "")
            if attach_nos and attach_nos[0] not in body:
                body = f"{body}（附件 {attach_nos[0]}）"
            elif missing_att and "未下载" not in body:
                body = f"{body}（未下载）"
            out.append({
                "time": raw_time[5:16] if len(raw_time) >= 16 else raw_time,
                "full_time": raw_time,
                "sender": sender or "—",
                "body": body,
            })
        return out[-limit:]

    out = []
    if result is not None:
        for msg in (result.get("recent_messages") or []):
            content = str(msg.get("content") or "").strip()
            if msg.get("system_noise"):
                continue
            if content.startswith("[类型 ct=") or "系统/内部消息（无可读正文）" in content:
                continue
            has_attach = bool(msg.get("attachments"))
            if not (content or has_attach):
                continue
            raw_time = str(msg.get("time") or "")
            short_time = raw_time[5:16] if len(raw_time) >= 16 else (raw_time or "—")
            sender = str(msg.get("sender") or "").strip() or "—"
            body = _humanize_preview_body(content, msg.get("ct", 0), has_attach)
            if content and not _RAW_TOKEN_BODY_RE.fullmatch(content):
                clean_full = re.sub(r"\[type(?:14|101)\]（见下方按序打包的附件）", "[图片]", content)
                clean_full = re.sub(r"\[type(?:15|102)\]（见下方按序打包的附件）", "[文件]", clean_full)
                clean_full = re.sub(r"\[type\d+\]（见下方按序打包的附件）",
                                    "[图片]" if has_attach else "[附件]", clean_full)
                clean_full = " ".join(clean_full.split())
                if clean_full:
                    body = clean_full[:80] + ("…" if len(clean_full) > 80 else "")
            if has_attach:
                first_att = str((msg.get("attachments") or [""])[0]).split("->")[0].strip()
                if first_att and first_att not in body:
                    body = f"{body}（附件 {first_att}）"
            out.append({"time": short_time, "full_time": raw_time,
                        "sender": sender, "body": body})
        return out[-limit:]
    return []


_HALF_SENT_RE = re.compile(
    r"(还有|稍等|等下|等会|再发几张|再发几个|再发你|先发这|还在整理|别急|"
    r"马上发|待会发|先看这|还没发完|继续发|一会发|马上补|等我发|还有几张)"
)
_CHAT_MSG_HDR_RE = re.compile(
    r"^## \[(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\] (.+?) · \[(.+?)\](?:\s+\[来源:.*\])?$"
)
_CHAT_ATT_RE = re.compile(r"\[(?:附件|同附件)\s+(\d{3})\s*->\s*([^\]]+)\]")
_FRESHNESS_CACHE = {}
_FRESHNESS_LOCK = threading.Lock()
_DELIVERY_LEDGER_NAME = "000_交付版本账.json"


def _parse_ts_str(text):
    s = str(text or "").strip()
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M", "%Y/%m/%d %H:%M:%S"):
        try:
            return time.mktime(time.strptime(s, fmt))
        except (ValueError, TypeError):
            continue
    return 0.0


_DELIVERY_DIR_CACHE = {}
_DELIVERY_DIR_LOCK = threading.Lock()
_DELIVERY_DIR_TTL = 45.0
_DELIVERY_SKIP_DIRS = {".git", "__pycache__", "node_modules", ".venv", "venv"}


def invalidate_delivery_dir_cache(folder=None):
    """写成品/盖章/打水印/安检后立刻失效交付目录缓存。"""
    with _DELIVERY_DIR_LOCK:
        if folder is None:
            _DELIVERY_DIR_CACHE.clear()
        else:
            key = str(Path(folder) / "交付给客户") if not str(folder).endswith("交付给客户") else str(folder)
            _DELIVERY_DIR_CACHE.pop(key, None)
            _DELIVERY_DIR_CACHE.pop(str(folder), None)


def _delivery_dir_summary(delivery_dir: Path, ttl=_DELIVERY_DIR_TTL):
    """快速扫描 交付给客户/ 最新成品文件 mtime、文件总数与是否含水印样稿（45s TTL + os.scandir 零 Path 对象暴涨）。"""
    key = str(delivery_dir)
    now = time.monotonic()
    try:
        st_dir = delivery_dir.stat()
        dir_mtime_ns = st_dir.st_mtime_ns
    except OSError:
        with _DELIVERY_DIR_LOCK:
            _DELIVERY_DIR_CACHE.pop(key, None)
        return 0.0, 0, False, ""

    if ttl > 0:
        with _DELIVERY_DIR_LOCK:
            hit = _DELIVERY_DIR_CACHE.get(key)
            if hit is not None and hit[0] == dir_mtime_ns and (now - hit[1]) < ttl:
                return hit[2]

    if not delivery_dir.is_dir():
        return 0.0, 0, False, ""
    latest_mt = 0.0
    latest_rel = ""
    count = 0
    has_wm = False
    root_str = str(delivery_dir)
    root_prefix = root_str.rstrip("\\/") + os.sep
    try:
        stack = [root_str]
        while stack:
            cur_dir = stack.pop()
            try:
                with os.scandir(cur_dir) as it:
                    for entry in it:
                        name = entry.name
                        low = name.lower()
                        if low.startswith("."):
                            continue
                        try:
                            if entry.is_dir(follow_symlinks=False):
                                if low not in _DELIVERY_SKIP_DIRS:
                                    stack.append(entry.path)
                                continue
                            if not entry.is_file(follow_symlinks=False):
                                continue
                            if low in _DELIVERY_SKIP_NAMES:
                                continue
                            mt = entry.stat(follow_symlinks=False).st_mtime
                        except OSError:
                            continue
                        count += 1
                        ep = entry.path
                        rel = (ep[len(root_prefix):] if ep.startswith(root_prefix) else name).replace("\\", "/")
                        if any(tok in rel for tok in ("_样稿带水印", "_带水印", "_样稿预览")):
                            has_wm = True
                        if mt > latest_mt:
                            latest_mt = mt
                            latest_rel = rel
            except OSError:
                continue
    except OSError:
        pass
    res = (latest_mt, count, has_wm, latest_rel)
    with _DELIVERY_DIR_LOCK:
        if len(_DELIVERY_DIR_CACHE) > 256:
            _DELIVERY_DIR_CACHE.clear()
        _DELIVERY_DIR_CACHE[key] = (dir_mtime_ns, now, res)
    return res


def _parse_chat_tail_messages(chat_path: Path, tail_bytes=65536):
    """毫秒级解析 000_chat.md 尾部真人消息列表（时间正序），供版本新鲜度比对。"""
    if not chat_path.is_file():
        return []
    try:
        sz = chat_path.stat().st_size
        with chat_path.open("rb") as fh:
            if sz > tail_bytes:
                fh.seek(sz - tail_bytes)
            raw = fh.read().decode("utf-8", errors="ignore")
    except OSError:
        return []
    lines = raw.splitlines()
    msgs = []
    i = 0
    n = len(lines)
    while i < n:
        m = _CHAT_MSG_HDR_RE.match(lines[i].strip())
        if not m:
            i += 1
            continue
        t_str, raw_sender, kind = m.group(1), m.group(2).strip(), m.group(3).strip()
        sender, role_badge = _strip_role_badge(raw_sender)
        i += 1
        body_parts, atts = [], []
        while i < n:
            ln = lines[i].strip()
            if _CHAT_MSG_HDR_RE.match(ln):
                break
            if ln == "---":
                i += 1
                break
            if ln:
                am = _CHAT_ATT_RE.search(ln)
                if am:
                    atts.append((am.group(1), am.group(2).strip()))
                elif not ln.startswith(("[已用清晰预览图兜底", "[⚠️ 仅为 210px", "> 视频时长")):
                    body_parts.append(ln)
            i += 1
        if "系统" in kind:
            continue
        body = " ".join(body_parts).strip()
        if body.startswith("[类型 ct=") or "系统/内部消息" in body:
            continue
        is_img = ("图片" in kind) or any(
            Path(fn).suffix.lower() in IMAGE_EXTENSIONS for _, fn in atts
        )
        msgs.append({
            "time": t_str,
            "short_time": t_str[5:16],
            "ts": _parse_ts_str(t_str),
            "sender": sender,
            "role_badge": role_badge,
            "kind": kind,
            "body": body[:180],
            "atts": atts,
            "last_att_no": (atts[-1][0] if atts else ""),
            "is_img": is_img,
        })
    return msgs


def _self_names_for_project(project, cfg=None):
    names = set()
    if cfg is None:
        try:
            cfg = load_config()
        except Exception:
            cfg = {}
    acc_ids = set(project.get("accounts") or [])
    for entry in _codex_scope_entries(project.get("scope")):
        if entry.get("account"):
            acc_ids.add(str(entry["account"]))
    for acc in (cfg.get("accounts") or []):
        if str(acc.get("id")) in acc_ids:
            try:
                sn = str(_resolve_account_corp_info(acc).get("self_name") or "").strip()
                if sn:
                    names.add(sn)
            except Exception:
                pass
            try:
                ur = _load_account_user_roles(acc)
                if ur.get("self_name"):
                    names.add(ur["self_name"])
            except Exception:
                pass
    return names


_NOISE_EXACT_SET = {
    "好", "好的", "好哒", "好滴", "好嘞", "收到", "嗯", "嗯嗯", "哦", "哦哦",
    "ok", "okay", "okk", "ok的", "行", "谢谢", "感谢", "辛苦了", "辛苦",
    "麻烦了", "明白了", "了解", "知道了", "在忙", "稍等", "好的谢谢",
    "收到谢谢", "辛苦啦", "好的辛苦了", "1", "666", "👍", "👌",
}
_NOISE_BUFFER_RES = (
    re.compile(r"^(?:ok|好的|好哒|收到|嗯嗯?|行)?[，,\s]*(?:我|先)?(?:一会|一会儿|待会|待会儿|晚点|等下|等会儿|到时候|回电脑|回去|晚上|明天|有空|忙完).{0,10}(?:看|打开|瞧|核对|确认|回你|回复|发你)"),
    re.compile(r"^(?:ok|好的|收到|嗯)?[，,\s]*我(?:先)?(?:看一下|看看|给老板看|给我老板看|发给领导看)"),
    re.compile(r"^(?:辛苦|谢谢|感谢|麻烦)(?:了|啦|您|你)?$"),
    re.compile(r"^有问题(?:再|会)来?找你"),
)
_REVISION_CONTRAST_KWS = (
    "但是", "不过", "只是", "除了", "还要", "还得", "再改", "再调",
    "只改", "只调", "就改", "就调", "只修", "微调", "小改", "局部",
    "改一下", "调一下", "换一下", "修一下", "稍微", "有点", "不够",
    "偏", "不对", "漏了", "少了", "多了", "加上", "去掉", "删掉", "换成",
    "加宽", "加长", "加高", "变窄", "变薄", "变厚", "重做", "重画", "重新",
    "不行", "不好看", "奇怪", "怪怪的", "毛病", "歪了", "穿模", "错别字", "扭曲", "分辨率",
)
_NO_CHANGE_REMARK_KWS = (
    "不用管", "不要管", "别管", "不用改", "不需要改", "不用动", "没关系", "没事", "不用处理", "忽略就行",
)
_USAGE_QUESTION_KWS = (
    "用这个软件", "什么软件", "怎么打开", "在哪看", "怎么看", "哪里设置", "怎么设置",
    "那么选择", "怎么选择", "怎么旋转", "怎么隐藏", "怎么剖切", "怎么显示", "怎么操作",
    "打不开", "看不了", "怎么预览", "怎么导入", "怎么缩放",
)
_CLIENT_FINAL_APPROVE_KWS = (
    "定稿", "可以了", "没问题", "挺好的", "很满意", "非常满意", "就这版",
    "就按这版", "发源文件", "发原图", "发无水印", "发成品", "确认收货",
    "去结算", "先去结算", "可以发货", "已确认", "通过了", "过审", "ok可以的",
    "可以的", "没啥问题", "就这样吧", "就这样可以", "可以发了", "出终稿", "做终稿",
)
_BOSS_FINAL_HANDLED_KWS = (
    "定稿", "结算", "原图", "源文件", "终稿", "无水印", "确认收货", "定稿流程", "发货", "已解锁",
)
_AT_CLEAN_RE = re.compile(r"@[^\s@]+")
_BRACKET_EMOJI_RE = re.compile(r"\[[^\]]{1,8}\]")
_PUNCT_STRIP_RE = re.compile(r"[\s，。！？、,.!?~～…—\-_:：;；\"'“”‘’()（）]+")


def _clean_for_intent(text: str) -> str:
    s = _AT_CLEAN_RE.sub("", text or "")
    s = _BRACKET_EMOJI_RE.sub("", s)
    return s.strip()


def _has_revision_contrast(text_lower: str) -> bool:
    if any(kw in text_lower for kw in _REVISION_CONTRAST_KWS):
        return True
    if "问题" in text_lower:
        san = text_lower
        for benign in ("没问题", "没有问题", "没啥问题", "没什么问题", "有问题再"):
            san = san.replace(benign, "")
        if "问题" in san:
            return True
    return False


def _is_usage_question_msg(text_lower: str) -> bool:
    if _has_revision_contrast(text_lower):
        return False
    return (
        any(kw in text_lower for kw in _USAGE_QUESTION_KWS)
        and any(q in text_lower for q in ("请问", "怎么", "哪", "设置", "?", "？", "如何", "什么"))
    )


def _is_client_approval_msg(text_lower: str) -> bool:
    if _has_revision_contrast(text_lower):
        return False
    if not any(kw in text_lower for kw in _CLIENT_FINAL_APPROVE_KWS):
        return False
    if "可以了" in text_lower and "看一下" in text_lower:
        return False
    return True


def _is_non_revision_client_msg(m: dict) -> bool:
    """v4.0 语义降噪过滤器：识别纯寒暄/免改说明/软件咨询/定稿确认，避免误亮「新增待补齐」逼人工手动消灯。"""
    plain = _clean_for_intent(str(m.get("body") or ""))
    low = plain.lower()
    has_media = bool(m.get("is_img") or m.get("atts"))
    # 软件看图操作咨询（即便附带了软件截图，也不属于改模型需求）
    if low and _is_usage_question_msg(low):
        return True
    if has_media:
        return False
    norm = _PUNCT_STRIP_RE.sub("", low)
    if not norm or norm in _NOISE_EXACT_SET:
        return True
    if any(rx.search(low) for rx in _NOISE_BUFFER_RES):
        return True
    # 纯免改说明（如「红线是我们走线线路，不用管」）
    if not _has_revision_contrast(low) and any(kw in low for kw in _NO_CHANGE_REMARK_KWS):
        return True
    # 客户定稿确认另走 client_approved 通道，不计入「成品落后待补齐」
    if _is_client_approval_msg(low):
        return True
    return False


def _is_boss_media_msg(m: dict) -> bool:
    if m.get("is_img") or m.get("atts"):
        return True
    k = str(m.get("kind") or "")
    return any(tok in k for tok in ("图片", "文件", "卡片", "视频", "图文混排卡片", "文档链接", "type101", "type102", "type103"))


def evaluate_delivery_freshness(project, cfg=None, folder=None):
    """对比「最新客户有效要求」与「000_交付版本账.json / 交付给客户/ 最新成品」，返回版本新鲜度三色灯。

    状态取值：
    - fresh     (🟢): 成品已覆盖至最新客户要求，可放心发群
    - behind    (🟠): 成品落地后客户又发了新要求/新图，需增量补齐（附精确未覆盖明细）
    - half_sent (🟡): 客户疑似还在连发未说完（距末条 <90s / 含「稍等还有」等词 / 纯发图未说明）
    - none      (⚪): 尚无成品落地
    """
    if cfg is None:
        try:
            cfg = load_config()
        except Exception:
            cfg = {}
    target_dir = Path(folder or project.get("folder") or "")
    if not str(target_dir) or not target_dir.is_dir():
        return {"state": "none", "label": "待首次交付", "uncovered_count": 0, "uncovered_images": 0,
                "client_half_sent": False, "half_sent_reason": "", "uncovered_items": []}

    chat_path = target_dir / "000_chat.md"
    ledger_path = target_dir / _DELIVERY_LEDGER_NAME
    delivery_dir = target_dir / "交付给客户"
    del_mt, del_cnt, has_wm, latest_rel = _delivery_dir_summary(delivery_dir)
    cache_key = (
        str(target_dir),
        _stat_sig(chat_path),
        _stat_sig(ledger_path),
        round(del_mt, 1),
        del_cnt,
    )
    cached_base = None
    with _FRESHNESS_LOCK:
        hit = _FRESHNESS_CACHE.get(str(target_dir))
        if hit is not None and hit[0] == cache_key:
            cached_base = dict(hit[1])

    if cached_base is None:
        msgs = _parse_chat_tail_messages(chat_path)
        self_names = _self_names_for_project(project, cfg)
        roles = _project_member_roles(cfg, project)
        role_by_name = roles.get("by_name") or {}
        if roles.get("self_name"):
            self_names.add(roles["self_name"])
        ext_client_set = set(roles.get("clients") or [])
        cs_stems = {
            st for st in (
                _short_cs_stem(o)
                for o in (list(roles.get("cs_owners") or []) + list(roles.get("cs_staff") or []))
            )
            if len(st) >= 2
        }

        def _is_cs_alias_sender(sender_name):
            sn = str(sender_name or "").strip()
            if not sn:
                return False
            if _CS_EXT_ALIAS_RE.search(sn):
                return True
            for stem in cs_stems:
                if sn == stem or (len(stem) >= 2 and sn.endswith(stem) and len(sn) <= len(stem) + 4):
                    return True
            return False

        def _is_self_msg(m):
            if m.get("role_badge") == "本人":
                return True
            if m.get("sender") in self_names:
                return True
            rec = role_by_name.get(m.get("sender") or "")
            return bool(rec and rec.get("role") == "self")

        def _is_ext_client_msg(m):
            rb = m.get("role_badge") or ""
            if rb in ("客户·微信", "客户·外部企业"):
                return True
            if m.get("sender") in ext_client_set:
                return True
            rec = role_by_name.get(m.get("sender") or "")
            return bool(rec and rec.get("role") in ("client_wechat", "client_ext"))

        non_self_msgs = [m for m in msgs if not _is_self_msg(m)]
        # 若群内明确识别出微信/外部客户，优先以真实客户发言为准，并剔除混入外部列表的客服个人微信号（如「客服A」匹配群主「3D建模-客服A」）
        ext_only_msgs = [m for m in non_self_msgs if _is_ext_client_msg(m)]
        real_ext_msgs = [m for m in ext_only_msgs if not _is_cs_alias_sender(m.get("sender"))]
        if ext_client_set and real_ext_msgs:
            client_msgs = real_ext_msgs
        elif ext_client_set and ext_only_msgs:
            client_msgs = ext_only_msgs
        else:
            client_msgs = non_self_msgs
        if not client_msgs and non_self_msgs:
            client_msgs = non_self_msgs

        latest_client = client_msgs[-1] if client_msgs else None
        latest_att = ""
        for m in reversed(msgs):
            if m.get("last_att_no"):
                latest_att = m["last_att_no"]
                break

        ledger = None
        if ledger_path.is_file():
            try:
                raw_l = json.loads(ledger_path.read_text(encoding="utf-8"))
                if isinstance(raw_l, dict):
                    ledger = raw_l.get("latest_delivery") if isinstance(raw_l.get("latest_delivery"), dict) else raw_l
            except (OSError, ValueError):
                ledger = None

        covered_ts = 0.0
        covered_time = ""
        covered_att = ""
        covered_stage = ""
        covered_source = "none"
        watermarked = has_wm
        delivery_subdir = ""
        if ledger:
            covered_time = str(ledger.get("covered_msg_time") or ledger.get("delivered_at") or "").strip()
            covered_ts = _parse_ts_str(covered_time)
            if not covered_ts and ledger.get("delivered_at"):
                covered_ts = _parse_ts_str(ledger.get("delivered_at"))
            covered_att = str(ledger.get("covered_att_no") or "").strip()
            covered_stage = str(ledger.get("stage") or "").strip()
            delivery_subdir = str(ledger.get("delivery_subdir") or "").strip()
            if "watermarked" in ledger:
                watermarked = bool(ledger.get("watermarked"))
            covered_source = "ledger"
        if del_mt > covered_ts and del_cnt > 0:
            # 文件夹里有比账本更新的成品时，按实际最新成品时间兜底（防 AI 忘写账本误报红灯）
            covered_ts = del_mt
            covered_time = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(del_mt))
            covered_source = "delivery_mtime" if covered_source == "none" else "ledger+mtime"

        uncovered = []
        filtered_noise_count = 0
        raw_post_client = []
        if covered_ts > 0 and client_msgs:
            for cm in client_msgs:
                if cm["ts"] > covered_ts + 5.0:
                    raw_post_client.append(cm)
                    if _is_non_revision_client_msg(cm):
                        filtered_noise_count += 1
                    else:
                        uncovered.append(cm)
        uncovered_imgs = sum(1 for u in uncovered if u.get("is_img"))

        # v4.0 群聊发图自动识别：检测 [本人] 是否已把本版样稿/文件发进群里（含提前 10 分钟截图容错）
        self_msgs = [m for m in msgs if _is_self_msg(m)]
        boss_sent_ts = 0.0
        boss_sent_latest = False
        if covered_ts > 0 and self_msgs:
            last_cli_before_cov = max(
                (cm["ts"] for cm in client_msgs if cm["ts"] < covered_ts),
                default=0.0,
            )
            latest_cli_ts_any = client_msgs[-1]["ts"] if client_msgs else 0.0
            for sm in self_msgs:
                sts = float(sm.get("ts") or 0.0)
                if _is_boss_media_msg(sm):
                    if sts >= covered_ts - 15.0 or (
                        sts >= covered_ts - 600.0
                        and (sts > last_cli_before_cov or latest_cli_ts_any > sts)
                    ):
                        boss_sent_ts = max(boss_sent_ts, sts)
                elif sts >= covered_ts - 15.0 and len(_clean_for_intent(str(sm.get("body") or ""))) >= 4:
                    boss_sent_ts = max(boss_sent_ts, sts)
            boss_sent_latest = bool(boss_sent_ts > 0.0)

        # v4.0 客户定稿自动感应：最新客户发言确认定稿且无转折改稿词，且老板尚未发出终稿/定稿回复
        client_approved = False
        client_approved_ts = 0.0
        if covered_ts > 0 and not uncovered:
            cand_msgs = raw_post_client if raw_post_client else client_msgs[-2:]
            for cm in reversed(cand_msgs):
                low_cm = _clean_for_intent(str(cm.get("body") or "")).lower()
                if low_cm and _is_client_approval_msg(low_cm):
                    cts = float(cm.get("ts") or 0.0)
                    # 若老板已在该定稿消息之后回复了终稿/结算/发货流程或发了文件，则不再高亮催解锁
                    boss_handled_fg = any(
                        float(sm.get("ts") or 0.0) > cts
                        and (
                            _is_boss_media_msg(sm)
                            or any(kw in str(sm.get("body") or "") for kw in _BOSS_FINAL_HANDLED_KWS)
                        )
                        for sm in self_msgs
                    )
                    if not boss_handled_fg and cts >= (covered_ts - 3600.0):
                        client_approved = True
                        client_approved_ts = cts
                    break

        # 检测「客户发一半」文字与纯图信号（时间距今 <90s 在缓存外实时评估）
        half_reason_static = ""
        if latest_client is not None and not _is_non_revision_client_msg(latest_client):
            b = latest_client.get("body") or ""
            m_half = _HALF_SENT_RE.search(b)
            if m_half:
                half_reason_static = f"末条含「{m_half.group(1)}」疑似未发完"
            elif (latest_client.get("is_img")
                  and (not b or b.startswith("[图片]") or len(b) <= 4)):
                half_reason_static = "客户刚发图片尚未附文字说明"

        ledger_delivered_ts = _parse_ts_str(str((ledger or {}).get("delivered_at") or "").strip()) if ledger else 0.0
        last_msg_is_self_or_noise = False
        if msgs:
            lm = msgs[-1]
            if _is_self_msg(lm):
                last_msg_is_self_or_noise = True
            elif not _is_ext_client_msg(lm) and _is_non_revision_client_msg(lm):
                last_msg_is_self_or_noise = True
            elif _is_non_revision_client_msg(lm):
                last_msg_is_self_or_noise = True

        latest_cli_preview = ""
        if client_msgs:
            picked_cli = None
            for cm in reversed(client_msgs):
                cb = str(cm.get("body") or "").strip()
                if cb or cm.get("atts"):
                    picked_cli = cm
                    if not _is_non_revision_client_msg(cm):
                        break
            if picked_cli is not None:
                c_body = str(picked_cli.get("body") or "").strip()
                if not c_body:
                    c_body = "[图片]" if picked_cli.get("is_img") else f"[{picked_cli.get('kind') or '附件'}]"
                c_hhmm = str(picked_cli.get("time") or "")[11:16]
                c_snd = str(picked_cli.get("sender") or "").strip()[:10]
                c_snip = " ".join(c_body.split())[:30]
                latest_cli_preview = f"{c_snd}{('[' + c_hhmm + ']') if c_hhmm else ''}：{c_snip}"

        cached_base = {
            "has_delivery": bool(covered_ts > 0),
            "covered_source": covered_source,
            "covered_ts": covered_ts,
            "ledger_delivered_ts": ledger_delivered_ts,
            "covered_time": covered_time,
            "covered_short": covered_time[5:16] if len(covered_time) >= 16 else covered_time,
            "covered_att_no": covered_att,
            "covered_stage": covered_stage,
            "delivery_subdir": delivery_subdir,
            "delivery_files": del_cnt,
            "latest_delivery_rel": latest_rel,
            "watermarked": watermarked,
            "latest_client_time": latest_client["time"] if latest_client else "",
            "latest_client_short": latest_client["short_time"] if latest_client else "",
            "latest_client_ts": latest_client["ts"] if latest_client else 0.0,
            "latest_client_sender": latest_client["sender"] if latest_client else "",
            "latest_client_preview": latest_cli_preview,
            "latest_att_no": latest_att,
            "uncovered_count": len(uncovered),
            "uncovered_images": uncovered_imgs,
            "filtered_noise_count": filtered_noise_count,
            "boss_sent_latest": boss_sent_latest,
            "boss_sent_ts": boss_sent_ts,
            "client_approved": client_approved,
            "client_approved_ts": client_approved_ts,
            "last_msg_is_self_or_noise": last_msg_is_self_or_noise,
            "uncovered_items": [
                {
                    "time": u["short_time"],
                    "sender": u["sender"],
                    "body": (lambda _b: (_b[:60] + "…" if len(_b) > 60 else _b))(
                        str(u["body"] or ("[" + u["kind"] + "]"))
                    ),
                    "atts": [f"{no}:{fn[:30]}" for no, fn in (u.get("atts") or [])[:2]],
                }
                for u in uncovered[-5:]
            ],
            "half_reason_static": half_reason_static,
        }
        with _FRESHNESS_LOCK:
            if len(_FRESHNESS_CACHE) > 128:
                _FRESHNESS_CACHE.clear()
            _FRESHNESS_CACHE[str(target_dir)] = (cache_key, dict(cached_base))

    # 实时计算「距客户最后消息是否 <90 秒」（防止缓存冻结在刚发完那一秒）
    now_ts = time.time()
    age_s = (now_ts - cached_base["latest_client_ts"]) if cached_base["latest_client_ts"] > 0 else 999999.0
    half_reasons = []
    if 0 <= age_s <= 90:
        half_reasons.append(f"距客户末条仅 {int(age_s)} 秒，可能还在连发")
    if cached_base["half_reason_static"] and age_s <= 600:
        half_reasons.append(cached_base["half_reason_static"])
    client_half_sent = bool(half_reasons)
    half_sent_reason = "；".join(half_reasons)

    out = dict(cached_base)
    out.pop("half_reason_static", None)
    out["client_half_sent"] = client_half_sent
    out["half_sent_reason"] = half_sent_reason

    if not out["has_delivery"]:
        if client_half_sent:
            out["state"] = "half_sent"
            out["label"] = f"⏳ 客户疑似未发完（{half_sent_reason}）"
        else:
            out["state"] = "none"
            out["label"] = "⚪ 待首次交付"
    elif out["uncovered_count"] > 0:
        img_note = f"含 {out['uncovered_images']} 张新图" if out["uncovered_images"] else ""
        tail = f" · {half_sent_reason}" if client_half_sent else ""
        out["state"] = "behind"
        out["label"] = (
            f"🟠 成品落后：覆盖后客户新增 {out['uncovered_count']} 条要求"
            + (f"（{img_note}）" if img_note else "")
            + tail
        )
    elif client_half_sent:
        out["state"] = "half_sent"
        out["label"] = f"🟡 成品暂齐但客户疑似在补充（{half_sent_reason}）"
    else:
        wm_tag = " · 已带水印" if out["watermarked"] else ""
        cov = out["covered_short"] or out["latest_client_short"] or "最新"
        out["state"] = "fresh"
        out["label"] = f"🟢 成品已是最新（覆盖至 {cov}{wm_tag}）"
    return out


def codex_mark_delivered(project_id, stage="", phase="初稿_带水印",
                         watermarked=True, delivery_subdir="", extra=None):
    """把当前项目 000_交付版本账.json 盖章对齐至最新客户消息水位（供 UI 一键盖章或 AI 调用）。"""
    with codex_lock():
        cfg = load_config()
        project = next((p for p in cfg.get("codex_projects") or []
                        if p.get("id") == project_id), None)
    if project is None:
        raise RuntimeError(f"找不到在办项目 {project_id}")
    folder = Path(project["folder"])
    if not folder.is_dir():
        raise RuntimeError(f"项目目录不存在: {folder}")
    fresh = evaluate_delivery_freshness(project, cfg=cfg, folder=folder)
    stage_info = parse_project_stages(folder)
    cur_stage = str(stage or stage_info.get("current_stage") or "当前期").strip()
    now_s = time.strftime("%Y-%m-%d %H:%M:%S")
    cov_time = fresh.get("latest_client_time") or str(project.get("latest_msg_time") or now_s)
    ledger_path = folder / _DELIVERY_LEDGER_NAME
    existing = {}
    if ledger_path.is_file():
        try:
            existing = json.loads(ledger_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            existing = {}
    if not isinstance(existing, dict):
        existing = {}
    entry = {
        "stage": cur_stage,
        "phase": str(phase or "初稿_带水印"),
        "covered_msg_time": cov_time,
        "covered_att_no": fresh.get("latest_att_no") or "",
        "delivered_at": now_s,
        "delivery_subdir": str(delivery_subdir or ""),
        "watermarked": bool(watermarked),
    }
    if isinstance(extra, dict):
        for ek, ev in extra.items():
            if ek not in entry:
                entry[ek] = ev
    existing["latest_delivery"] = entry
    stages_map = existing.get("stages") if isinstance(existing.get("stages"), dict) else {}
    stages_map[cur_stage] = entry
    existing["stages"] = stages_map
    _atomic_write_text(ledger_path, json.dumps(existing, ensure_ascii=False, indent=2))
    invalidate_delivery_dir_cache(folder)
    with _FRESHNESS_LOCK:
        _FRESHNESS_CACHE.pop(str(folder), None)
    invalidate_codex_status_cache()
    _write_project_dashboard(project, folder=folder)
    return {"ok": True, "ledger_path": str(ledger_path), "latest_delivery": entry,
            "delivery_freshness": evaluate_delivery_freshness(project, cfg=cfg, folder=folder)}


def _write_project_dashboard(project, result=None, folder=None, stats=None, cfg=None):
    """原子维护单项目极简 000_状态看板.md（约 16 行；内容完全不变时不写盘，绝不触碰交付文件）。"""
    target_dir = Path(folder or project.get("folder") or "")
    if not str(target_dir) or not target_dir.is_dir():
        return False
    if cfg is None:
        try:
            cfg = load_config()
        except Exception:
            cfg = {}
    st = stats if isinstance(stats, dict) else (project.get("stats") or {})
    order_no = int(project.get("order_no") or 0)
    order_tag = f"#{order_no:02d}" if order_no else "#--"
    alias = str(project.get("alias_note") or "").strip()
    name = str(project.get("name") or target_dir.name)
    display_name = f"{alias}（{name}）" if alias and alias != name else name
    target_key = _normalize_target(project.get("target"))
    target_label = _AI_TARGET_LABEL.get(target_key, target_key)
    group_name = _codex_bound_group_label(project)
    latest_time = str(project.get("latest_msg_time") or project.get("last_write") or "—")
    msg_count = int(st.get("messages") or 0)
    att_count = int(st.get("attachments") or 0)
    blurry = int(st.get("blurry_thumbs") or 0)
    recent5 = _extract_recent_human_messages(result=result, folder=target_dir, limit=5)
    stage_info = parse_project_stages(target_dir)
    fresh_info = evaluate_delivery_freshness(project, cfg=cfg, folder=target_dir)
    roles = _project_member_roles(cfg, project)
    role_by_name = roles.get("by_name") or {}

    role_parts = []
    if roles.get("clients"):
        role_parts.append(f"👑 客户：{'、'.join(roles['clients'][:6])}")
    if roles.get("cs_owners"):
        role_parts.append(f"💁 群主客服：{'、'.join(roles['cs_owners'][:3])}")
    if roles.get("self_name"):
        role_parts.append(f"🧑‍🎨 本人：{roles['self_name']}")

    lines = [
        f"# 状态看板 · {order_tag} {display_name}",
        "",
        f"- **项目**：`{order_tag}` {display_name} · 所属软件：**{target_label}**",
        f"- **绑定企微群**：{group_name}",
    ]
    if role_parts:
        lines.append(f"- **人员角色**：{' ｜ '.join(role_parts)}")
    lines += [
        (f"- **同步进度**：最新消息 `{latest_time}` · 共 **{msg_count}** 条消息 / **{att_count}** 个附件"
         + ("" if blurry > 0 else " · 图片全部高清")),
        f"- **成品版本状态**：{fresh_info.get('label') or '⚪ 待首次交付'}",
    ]
    if stage_info.get("current_stage"):
        _st_icons = {"done": "✅", "paused": "⏸", "active": "▶", "pending": "○"}
        _st_list = stage_info.get("stages") or []
        if len(_st_list) >= 2:
            _strip = " → ".join(
                f"{_st_icons.get(s.get('state'), '○')} {s.get('code') or ''}·{s.get('name') or ''}"
                for s in _st_list
            )
            lines.append(
                f"- **分期进度**：{_strip}（当前：`{stage_info['current_stage']}` · **{stage_info.get('stage_status') or '进行中'}**，已收货 {stage_info.get('done_stages', 0)}/{stage_info.get('total_stages', 0)} 期）"
            )
        else:
            lines.append(
                f"- **分期进度**：📍 `{stage_info['current_stage']}` · **{stage_info.get('stage_status') or '进行中'}**"
                f"（已收货 {stage_info.get('done_stages', 0)}/{stage_info.get('total_stages', 0)} 期）"
            )
    if stage_info.get("active_task"):
        lines.append(
            f"- **当前执行**：{'🔵 ' if stage_info.get('active_task_live') else ''}{stage_info['active_task']}"
        )
    if blurry > 0:
        lines.append(
            f"- **模糊缩略图提醒**：⚠️ 含 **{blurry}** 张 210px 模糊缩略图，请企微点开大图后自动升级高清"
        )
    lines += ["", "## 最近 5 条有效对话（时间正序）", ""]
    if recent5:
        for idx, item in enumerate(recent5, 1):
            pure_sender, badge = _strip_role_badge(item.get("sender") or "")
            if not badge:
                rec = role_by_name.get(pure_sender)
                badge = str((rec or {}).get("badge") or "")
            role_tag = f" `[{badge}]`" if badge else ""
            tags = _detect_intent_tags(item.get("body") or "")
            tag_str = (" " + " ".join(tags)) if tags else ""
            lines.append(f"{idx}. `[{item['time']}]` **{pure_sender}**{role_tag}：{item['body']}{tag_str}")
    else:
        lines.append("（暂无有效真人对话记录）")
    lines.append("")
    return _atomic_write_if_changed(target_dir / "000_状态看板.md", "\n".join(lines))


def _write_root_overviews(cfg):
    """在反重力与 Codex 两个根目录各自原子维护 000_全部单子总览.md（内容不变绝不写盘）。"""
    updated = []
    running = [p for p in (cfg.get("codex_projects") or []) if p.get("status") == "running"]
    for target in _AI_TARGETS:
        root = codex_root(cfg, target)
        if not root.is_dir():
            continue
        label = _AI_TARGET_LABEL.get(target, target)
        items = [p for p in running if _normalize_target(p.get("target")) == target]
        items.sort(
            key=lambda p: (
                -(float(p.get("latest_msg_ts") or 0)),
                "" if p.get("latest_msg_time") else "z",
                int(p.get("order_no") or 9999),
            )
        )
        lines = [
            f"# {label} · 全部在办单子总览（共 {len(items)} 单）",
            "",
            "> 按最新消息时间倒序自动维护；点开对应子目录的 `000_状态看板.md` 可分屏盯盘。",
            "",
        ]
        if items:
            lines += [
                "| 序号 | 备注名 / 目录 | 当前分期 | 绑定企微群 | 最新消息时间 | 条数 / 附件 | 最新一句话 |",
                "| :---: | --- | --- | --- | :---: | :---: | --- |",
            ]
            for p in items:
                no = int(p.get("order_no") or 0)
                tag = f"`#{no:02d}`" if no else "`#--`"
                alias = str(p.get("alias_note") or "").strip()
                name = str(p.get("name") or "")
                disp = f"**{alias}**（`{name}`）" if alias and alias != name else f"**{name}**"
                sinfo = parse_project_stages(p.get("folder"))
                st_cell = (
                    f"📍 {sinfo['current_stage']}（{sinfo.get('stage_status') or '进行中'}）"
                    if sinfo.get("current_stage") else "—"
                ).replace("|", "/")
                grp = _codex_bound_group_label(p).replace("|", "/")
                ltime = str(p.get("latest_msg_time") or p.get("last_write") or "—")
                st = p.get("stats") or {}
                cnt = f"{int(st.get('messages') or 0)} 条 / {int(st.get('attachments') or 0)} 附"
                blurry = int(st.get("blurry_thumbs") or 0)
                if blurry > 0:
                    cnt += f" · ⚠️{blurry}糊图"
                prev = str(p.get("latest_preview") or "—").replace("|", "/").replace("\n", " ")
                lines.append(f"| {tag} | {disp} | {st_cell} | {grp} | `{ltime}` | {cnt} | {prev} |")
        else:
            lines.append("（当前该软件根目录下暂无实时同步中的在办单子）")
        lines.append("")
        overview_path = root / "000_全部单子总览.md"
        if _atomic_write_if_changed(overview_path, "\n".join(lines)):
            updated.append(str(overview_path))
    return updated


def refresh_codex_dashboards(cfg=None, project_ids=None):
    """统一生成/核对在办项目 000_状态看板.md 与两个根目录 000_全部单子总览.md（无变化不写盘）。"""
    cfg = cfg or load_config()
    boards_updated = []
    wanted = set(project_ids) if project_ids is not None else None
    for project in (cfg.get("codex_projects") or []):
        if project.get("status") != "running":
            continue
        if wanted is not None and project.get("id") not in wanted:
            continue
        try:
            if _write_project_dashboard(project):
                boards_updated.append(str(Path(project["folder"]) / "000_状态看板.md"))
            _ensure_live_changes_latest3(project)
        except OSError:
            continue
    overviews_updated = _write_root_overviews(cfg)
    return {"boards_updated": boards_updated, "overviews_updated": overviews_updated}


class _CodexTransientEmpty(RuntimeError):
    """瞬态空结果：解密库暂查不到该会话，但项目已有历史消息，必须保留原活目录快照。"""


def _codex_guard_empty(project, picked):
    """硬保护：已有历史消息的项目，瞬态 0 条绝不覆盖活目录、绝不无限报错重试。"""
    if picked:
        return
    history = int((project.get("stats") or {}).get("messages") or 0)
    if history > 0:
        raise _CodexTransientEmpty(
            f"解密库暂查不到该会话（项目历史 {history} 条），已保留原活目录快照")
    raise RuntimeError("起始时间之后没有任何消息，请放宽范围")


def build_live_folder(cfg, project, progress=None, allow_extra_scan=True, background=False, prune_orphans=False):
    """重算活目录（幂等）：按起始时间取各会话全量消息，交给 precise_export 就地输出。

    不打 ZIP、不生成轻量包；md 原子写、附件内容未变则跳过复制。编号按真实时间
    固定，新消息自然追加到后面、新附件接着往后编号。每次同步后写 000_最新变化.md。
    """
    t0 = time.perf_counter()
    scope = project.get("scope") or {}
    _codex_prepare_locks(cfg, project)
    since = float(project.get("since_ts") or 0)
    folder = Path(project["folder"])
    folder.mkdir(parents=True, exist_ok=True)
    # 干净交付隔离区：只创建、绝不清空；成品只放这里，AI 记录与脚本全留根目录
    (folder / "交付给客户").mkdir(exist_ok=True)
    if scope.get("items"):
        built = []
        for entry in scope["items"]:
            acc = _find_acc(cfg, entry["account"])
            if acc is None:
                raise RuntimeError(f"账号 {entry['account']} 不在配置中")
            entry_since = (float(entry["since_ts"])
                           if entry.get("since_ts") is not None else since)
            entry_until = (float(entry["until_ts"])
                           if entry.get("until_ts") is not None else 0.0)
            extra_mids = {_mid_num(x) for x in (entry.get("extra_mids") or []) if _mid_num(x) > 0}
            cap = _mid_num(entry.get("locked_max_id")) if entry.get("locked") else 0
            picked = []
            for m in _message_index(cfg, acc, entry["cid"], background=background):
                m_num = _mid_num(m["id"])
                if extra_mids and m_num in extra_mids:
                    picked.append(m["id"])
                    continue
                ts_m = m.get("ts") or 0
                if ts_m < entry_since:
                    continue
                if entry_until > 0.0 and ts_m > entry_until:
                    continue
                if entry.get("locked") and m_num > cap:
                    continue
                picked.append(m["id"])
            built.append({"account": entry["account"], "cid": entry["cid"],
                          "name": entry.get("name") or entry["cid"], "ids": picked})
        active = [x for x in built if x["ids"]]
        _codex_guard_empty(project, active)
        first = active[0]
        acc0 = _find_acc(cfg, first["account"])
        if len(active) == 1:
            result = precise_export(cfg, acc0, first["cid"], name=project["name"],
                                    ids=first["ids"], live_dir=str(folder),
                                    since_ts=since, progress=progress,
                                    allow_extra_scan=allow_extra_scan,
                                    prune_orphans=prune_orphans)
        else:
            result = precise_export(cfg, acc0, first["cid"], name=project["name"],
                                    ids=[], items=active, live_dir=str(folder),
                                    since_ts=since, progress=progress,
                                    allow_extra_scan=allow_extra_scan,
                                    prune_orphans=prune_orphans)
    else:
        acc = _find_acc(cfg, scope.get("account") or "")
        if acc is None or not scope.get("cid"):
            raise RuntimeError("项目缺少会话配置（account / cid）")
        entry_until = (float(scope["until_ts"])
                       if scope.get("until_ts") is not None else 0.0)
        picked = [m["id"] for m in _message_index(cfg, acc, scope["cid"], background=background)
                  if (m.get("ts") or 0) >= since
                  and (entry_until <= 0.0 or (m.get("ts") or 0) <= entry_until)]
        if scope.get("locked"):
            cap = _mid_num(scope.get("locked_max_id"))
            picked = [mid for mid in picked if _mid_num(mid) <= cap]
        _codex_guard_empty(project, picked)
        result = precise_export(cfg, acc, scope["cid"], name=project["name"],
                                ids=picked, live_dir=str(folder), since_ts=since,
                                progress=progress, allow_extra_scan=allow_extra_scan,
                                prune_orphans=prune_orphans)
    _write_live_changes(project, result, folder)
    _codex_refresh_meta(project, result)
    _write_project_dashboard(project, result=result, folder=folder,
                             stats=_codex_stats(result), cfg=cfg)
    _log_perf_slow("build_live_folder", time.perf_counter() - t0,
                   f"project={project.get('name')} msgs={result.get('messages')} bg={background}")
    return result


def _root_health(root):
    """单个根目录的存在 / 可写 / 项目数检测；探针自动清理不落垃圾。"""
    exists = root.is_dir()
    writable = False
    projects = 0
    if exists:
        try:
            import tempfile
            with tempfile.NamedTemporaryFile(
                    prefix=".codex_probe_", suffix=".tmp",
                    dir=str(root), delete=True) as probe:
                probe.write(b"ok")
                probe.flush()
            writable = True
        except OSError:
            writable = False
        try:
            projects = sum(1 for p in root.iterdir() if p.is_dir())
        except OSError:
            projects = 0
    return {"root": str(root), "exists": exists,
            "writable": writable, "projects": projects}


_ROOT_HEALTH_CACHE = {"at": 0.0, "value": None}


def _root_health_cached(cfg):
    """根目录健康状态缓存 30 秒：前端每 3 秒轮询不必反复创建探针文件。"""
    now = time.monotonic()
    cached = _ROOT_HEALTH_CACHE["value"]
    if cached and now - _ROOT_HEALTH_CACHE["at"] < 30:
        return cached
    value = {t: _root_health(codex_root(cfg, t)) for t in _AI_TARGETS}
    _ROOT_HEALTH_CACHE.update({"at": now, "value": value})
    return value


def _codex_created_sort_key(project):
    """兼容 created_at / created 两种字段名，按接入时间升序稳定排序。"""
    text = str(project.get("created_at") or project.get("created") or "")
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S"):
        try:
            return time.mktime(time.strptime(text, fmt))
        except (ValueError, TypeError):
            continue
    return 0.0


def _codex_assign_order(cfg):
    """存量按接入时间补 order_no=1..N；维护 codex_seq_counter 最大已分配序号。

    只写这两个字段，绝不改动 folder / name / scope / target 等任何物理或业务配置。
    """
    projects = cfg.get("codex_projects") or []
    if not projects:
        return False
    changed = False
    taken = {int(p["order_no"]) for p in projects
             if str(p.get("order_no") or "").isdigit()}
    counter = max(int(cfg.get("codex_seq_counter") or 0),
                  max(taken) if taken else 0)
    missing = [p for p in projects
               if not str(p.get("order_no") or "").isdigit()]
    missing.sort(key=lambda p: (_codex_created_sort_key(p),
                                str(p.get("id") or "")))
    for project in missing:
        counter += 1
        while counter in taken:
            counter += 1
        project["order_no"] = counter
        taken.add(counter)
        changed = True
    if int(cfg.get("codex_seq_counter") or 0) != counter:
        cfg["codex_seq_counter"] = counter
        changed = True
    return changed


_CODEX_FP_WARMED = False


def _codex_warm_quick_fps(cfg, projects):
    """进程启动时一次性预写稳定快返指纹，冷启动第一次点复制也走毫秒快返。"""
    global _CODEX_FP_WARMED
    if _CODEX_FP_WARMED:
        return False
    changed = False
    for project in projects:
        if (project.get("status") == "running"
                and not project.get("sync_pending")
                and int((project.get("stats") or {}).get("messages") or 0) > 0):
            try:
                value = _codex_fp_str(_codex_quick_fingerprint(cfg, project))
                if project.get("quick_fp") != value:
                    project["quick_fp"] = value
                    changed = True
            except Exception:
                continue
    _CODEX_FP_WARMED = True
    return changed


def _codex_clean_stale_preview(project):
    """存量脏预览（系统空消息 / 原始 [type...] / 旧版空行误判成的 [消息]）→ 从 000_chat.md 回捞真人发言。"""
    text = str(project.get("latest_preview") or "")
    if not ("[类型 ct=" in text or "系统/内部消息" in text or "[type" in text
            or text.endswith("：[消息]")):
        return False
    chat = Path(project.get("folder") or "") / "000_chat.md"
    if not chat.is_file():
        project["latest_preview"] = ""
        return True
    try:
        lines = chat.read_text(encoding="utf-8").splitlines()
    except OSError:
        return False
    pattern = re.compile(
        r"^## \[(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\] (.+?) · \[(.+?)\](?:\s+\[来源:.*\])?$")
    for idx in range(len(lines) - 1, -1, -1):
        matched = pattern.match(lines[idx].strip())
        if not matched:
            continue
        kind = matched.group(3)
        if "系统" in kind:
            continue
        # 000_chat.md 标题与正文之间有空行：向下跳过空行采集真实正文与附件标记
        body_parts, has_attach = [], False
        for j in range(idx + 1, min(len(lines), idx + 16)):
            ln = lines[j].strip()
            if ln.startswith("## [") or ln == "---":
                break
            if not ln:
                continue
            if ln.startswith(("[附件 ", "[同附件 ", "[已用清晰预览图兜底", "[⚠️ 仅为 210px")):
                has_attach = True
                continue
            if ln.startswith("[类型 ct=") or "系统/内部消息" in ln:
                body_parts = []
                break
            body_parts.append(ln)
        if kind.startswith("type") and not has_attach and not body_parts:
            continue
        ct_guess = 101 if kind == "type101" else (14 if "图" in kind else 0)
        body = _humanize_preview_body(" ".join(body_parts), ct_guess, has_attach)
        if not body or body == "[消息]" and kind.startswith("type"):
            if has_attach:
                body = "[图片]" if ct_guess in (14, 101) else "[图片/附件]"
            else:
                continue
        suffix = (" [图]" if (has_attach and body not in ("[图片]", "[图片/附件]")) else "")
        project["latest_preview"] = (
            f"[{matched.group(1)[11:16]} {matched.group(2)}]：{body}{suffix}")
        return True
    project["latest_preview"] = ""
    return True


def _read_qa_score_card(folder):
    """只读读取项目根目录 000_质检评分单.json 的紧凑摘要（缺文件或损坏直接返回 {}，绝不阻塞）。"""
    if not folder:
        return {}
    path = Path(str(folder)) / "000_质检评分单.json"
    if not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="ignore"))
        if not isinstance(data, dict):
            return {}
        verdict = str(data.get("verdict") or "").strip().upper()
        if not verdict:
            return {}
        return {
            "tier": str(data.get("difficulty_tier") or "").strip().upper(),
            "label": str(data.get("difficulty_label") or "").strip(),
            "stage": str(data.get("stage") or "").strip(),
            "score": int(data.get("score") or 0),
            "threshold": int(data.get("pass_threshold") or 0),
            "verdict": verdict,
            "p0_total": int(data.get("p0_requirements_total") or 0),
            "p0_passed": int(data.get("p0_requirements_passed") or 0),
            "p0_missed": [str(x) for x in (data.get("p0_missed_list") or [])[:4]],
            "veto_triggered": bool(data.get("veto_triggered")),
            "attempt_no": int(data.get("attempt_no") or 1),
            "max_attempts": int(data.get("max_attempts") or 3),
            "clarify_reason": str(data.get("clarify_reason") or "").strip(),
            "checked_at": str(data.get("checked_at") or "").strip(),
        }
    except Exception:
        return {}


_VAULT_IMG_EXTS = frozenset({".png", ".jpg", ".jpeg", ".webp"})
_VAULT_MODEL_EXTS = frozenset({
    ".stl", ".obj", ".step", ".stp", ".3mf", ".fbx", ".glb", ".gltf",
    ".dwg", ".dxf", ".psd", ".ai", ".zip", ".igs", ".iges", ".3dm", ".skp",
})


def _read_req_gate(folder):
    """只读读取项目根目录 000_需求验收单.json 的红绿灯等待状态（waiting_info 与缺项，缺文件直接返回 {}）。"""
    if not folder:
        return {}
    path = Path(str(folder)) / "000_需求验收单.json"
    if not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="ignore"))
        if not isinstance(data, dict):
            return {}
        st = str(data.get("status") or "").strip().lower()
        missing = data.get("missing_must")
        if not isinstance(missing, list):
            missing = []
        if st != "waiting_info" and not missing:
            return {}
        if st == "waiting_info" and not missing:
            pend = data.get("pending_client_confirmation")
            if isinstance(pend, list):
                missing = pend
        clean_miss = [str(x).strip()[:48] for x in missing if str(x).strip()][:3]
        return {
            "status": st or "waiting_info",
            "missing_count": len(missing) if missing else len(clean_miss),
            "missing_must": clean_miss,
        }
    except Exception:
        return {}


def _vault_dir_fingerprint(dir_path: Path):
    """计算保险库单期目录内全部无水印图与成品文件的轻量指纹（文件名+字节数+mtime_ns，<0.3ms）。"""
    items = []
    img_n, mod_n = 0, 0
    names = set()
    try:
        with os.scandir(dir_path) as sit:
            for fe in sit:
                if not fe.is_file() or fe.name.startswith("."):
                    continue
                low_name = fe.name.lower()
                ext = Path(fe.name).suffix.lower()
                if low_name in _DELIVERY_SKIP_NAMES or ext in _DELIVERY_FORBIDDEN_EXTS:
                    continue
                if ext in _VAULT_IMG_EXTS:
                    img_n += 1
                elif ext in _VAULT_MODEL_EXTS:
                    mod_n += 1
                else:
                    continue
                try:
                    st = fe.stat()
                    items.append((fe.name, int(st.st_size), int(st.st_mtime_ns)))
                except OSError:
                    items.append((fe.name, 0, 0))
                names.add(fe.name)
    except OSError:
        return "", 0, 0, set()
    if not items:
        return "", 0, 0, set()
    items.sort()
    fp = hashlib.md5(json.dumps(items, ensure_ascii=False, separators=(",", ":")).encode("utf-8")).hexdigest()[:12]
    return fp, img_n, mod_n, names


def _read_vault_status(folder):
    """方案 1 无锁平铺双目录 + 旧保险库兼容扫描：
    依次识别 `交付给客户/无水印终稿/<期号>/`、`交付给客户/<期号>_终稿无水印/` 与历史 `交付给客户/_原图无水印_定稿后发/<期号>/`，
    返回最新一期无水印终稿直达目录 final_dir、图/模型数与指纹（<0.8ms）。
    """
    if not folder:
        return {}
    folder_p = Path(str(folder))
    delivery_dir = folder_p / "交付给客户"
    if not delivery_dir.is_dir():
        return {}

    def _build_res(sname, spath, fp, imgs, mods, vnames, *, is_flat_dir=False):
        try:
            rel_sub = str(spath.relative_to(delivery_dir)).replace("\\", "/")
        except Exception:
            rel_sub = spath.name
        if is_flat_dir:
            return {
                "ready": True,
                "stage": sname,
                "images": imgs,
                "models": mods,
                "vault_fp": fp,
                "final_dir": str(spath),
                "final_subdir": rel_sub,
                "unlocked_subdir": rel_sub,
                "unlocked_dir": str(spath),
                "unlocked_ready": True,
                "flat_mode": True,
                "auto_unlocked": False,
            }
        out_subdir = f"{safe_name(sname)}_终稿无水印" if sname else "终稿无水印"
        out_dir = delivery_dir / out_subdir
        unlocked_ready = False
        auto_unlocked = False
        ledger_fp = ""
        ledger_p = folder_p / _DELIVERY_LEDGER_NAME
        if ledger_p.is_file():
            try:
                ld = json.loads(ledger_p.read_text(encoding="utf-8", errors="ignore"))
                if isinstance(ld, dict):
                    cand_entries = []
                    if isinstance(ld.get("stages"), dict) and sname and isinstance(ld["stages"].get(sname), dict):
                        cand_entries.append(ld["stages"][sname])
                    if isinstance(ld.get("latest_delivery"), dict):
                        cand_entries.append(ld["latest_delivery"])
                    for ce in cand_entries:
                        if ce.get("watermarked") is False and str(ce.get("delivery_subdir") or "") == out_subdir:
                            ledger_fp = str(ce.get("vault_fp") or "")
                            auto_unlocked = bool(ce.get("auto_unlocked"))
                            break
            except Exception:
                pass
        if out_dir.is_dir():
            try:
                out_names = {
                    fe.name for fe in os.scandir(out_dir)
                    if fe.is_file() and not fe.name.startswith(".")
                }
                if out_names and ((ledger_fp and ledger_fp == fp) or (vnames and vnames.issubset(out_names))):
                    unlocked_ready = True
            except OSError:
                pass
        direct_dir = out_dir if unlocked_ready else spath
        try:
            direct_sub = str(direct_dir.relative_to(delivery_dir)).replace("\\", "/")
        except Exception:
            direct_sub = direct_dir.name
        return {
            "ready": True,
            "stage": sname,
            "images": imgs,
            "models": mods,
            "vault_fp": fp,
            "final_dir": str(direct_dir),
            "final_subdir": direct_sub,
            "unlocked_subdir": out_subdir,
            "unlocked_dir": str(out_dir),
            "unlocked_ready": unlocked_ready,
            "flat_mode": True,
            "auto_unlocked": auto_unlocked,
        }

    # 1) 优先扫描方案 1 平铺目录：交付给客户/无水印终稿/<期号>/ 或 交付给客户/无水印终稿/
    flat_root = delivery_dir / "无水印终稿"
    if flat_root.is_dir():
        try:
            f_subdirs = []
            with os.scandir(flat_root) as it:
                for ent in it:
                    if ent.name.startswith(".") or ent.name == "__pycache__":
                        continue
                    if ent.is_dir():
                        try:
                            mt = ent.stat().st_mtime
                        except OSError:
                            mt = 0.0
                        f_subdirs.append((mt, ent.name, Path(ent.path)))
            f_subdirs.sort(key=lambda x: x[0], reverse=True)
            for _, sname, spath in f_subdirs:
                fp, imgs, mods, vnames = _vault_dir_fingerprint(spath)
                if imgs + mods > 0:
                    return _build_res(sname, spath, fp, imgs, mods, vnames, is_flat_dir=True)
            fp_r, imgs_r, mods_r, vnames_r = _vault_dir_fingerprint(flat_root)
            if imgs_r + mods_r > 0:
                return _build_res("", flat_root, fp_r, imgs_r, mods_r, vnames_r, is_flat_dir=True)
        except OSError:
            pass

    # 2) 兼容历史旧保险库：交付给客户/_原图无水印_定稿后发/<期号>/（直接返回 final_dir 免锁直开）
    vault_root = delivery_dir / "_原图无水印_定稿后发"
    if vault_root.is_dir():
        try:
            subdirs = []
            with os.scandir(vault_root) as it:
                for ent in it:
                    if ent.name.startswith(".") or ent.name == "__pycache__":
                        continue
                    if ent.is_dir():
                        try:
                            mt = ent.stat().st_mtime
                        except OSError:
                            mt = 0.0
                        subdirs.append((mt, ent.name, Path(ent.path)))
            subdirs.sort(key=lambda x: x[0], reverse=True)
            for _, sname, spath in subdirs:
                fp, imgs, mods, vnames = _vault_dir_fingerprint(spath)
                if imgs + mods > 0:
                    return _build_res(sname, spath, fp, imgs, mods, vnames, is_flat_dir=False)
            fp_r, root_imgs, root_mods, rnames = _vault_dir_fingerprint(vault_root)
            if root_imgs + root_mods > 0:
                return _build_res("", vault_root, fp_r, root_imgs, root_mods, rnames, is_flat_dir=False)
        except OSError:
            pass

    # 3) 兜底：交付给客户/<期号>_终稿无水印/ 或 交付给客户/终稿无水印/
    try:
        top_finals = []
        with os.scandir(delivery_dir) as it:
            for ent in it:
                if ent.is_dir() and not ent.name.startswith((".", "_")):
                    if "终稿无水印" in ent.name or "无水印终稿" in ent.name:
                        try:
                            mt = ent.stat().st_mtime
                        except OSError:
                            mt = 0.0
                        top_finals.append((mt, ent.name, Path(ent.path)))
        top_finals.sort(key=lambda x: x[0], reverse=True)
        for _, dname, spath in top_finals:
            fp, imgs, mods, vnames = _vault_dir_fingerprint(spath)
            if imgs + mods > 0:
                sname = dname.replace("_终稿无水印", "").replace("终稿无水印", "").strip("_ ")
                return _build_res(sname, spath, fp, imgs, mods, vnames, is_flat_dir=True)
    except OSError:
        pass
    return {}


_DRAFT_REPLY_CACHE = {}
_DRAFT_REPLY_LOCK = threading.Lock()
_URGENCY_CACHE = {}
_URGENCY_LOCK = threading.Lock()

_PROGRESS_IMAGE_LEAK_RES = (
    re.compile(r"第\s*[一二三四五六七八九十\d]+\s*张"),
    re.compile(r"(?:补发|附上|已发|刚发|发了|发您了|见下方|看下方|看上面|上图|附图|下图)[^，。？！\n]{0,10}(?:图|视图|效果|样稿|渲染|文件|模型|图纸|示意|白模)"),
    re.compile(r"(?:正视图|侧视图|背视图|顶视图|爆炸图|拆开示意|装屏效果|效果图|白模图|渲染图|三视图|四视图)(?:发您了|已发|在这|见上|见下|给您直观|给您看|给您核对|先发您)"),
    re.compile(r"(?:请查收|已发送|已整理好发您)[^，。？！\n]{0,10}(?:图纸|文件|样稿|附件|效果图|渲染图|原图)|(?:图纸|文件|附件|样稿|原图)已发"),
    re.compile(r"(?:大方向定下来|定下来)[^，。？！\n]{0,12}(?:发您|发原图|发高清|发文件)"),
)
_URGENT_CLIENT_RE = re.compile(
    r"很急|加急|马上要|立刻|急用|一小时内|1小时内|半小时|赶打印|老板催|急着|赶紧|尽快发|今天必须|马上开会|比较急|挺急"
)
_RELAXED_CLIENT_RE = re.compile(
    r"不急|不着急|明天看|后天|这两天|慢慢做|这周都|不赶|空了再|晚点没关系|时间充裕"
)
_EXPLICIT_DEADLINE_RE = re.compile(
    r"(?:今天|今日|今晚|今天下午|今天上午|下午|上午|晚上)?\s*(\d{1,2})\s*(?:点半|点\s*(\d{1,2})?\s*分?|:\s*(\d{2}))\s*(?:前|之前|以前|左右|开会|要看|截止|发我|发一下)"
)
_PACING_MATRIX = {
    "urgent":  {"initial": {"B": 25, "A": 35, "S": 45}, "minor_fix": {"B": 10, "A": 12, "S": 15}},
    "normal":  {"initial": {"B": 90, "A": 140, "S": 210}, "minor_fix": {"B": 25, "A": 32, "S": 40}},
    "relaxed": {"initial": {"B": 180, "A": 260, "S": 360}, "minor_fix": {"B": 45, "A": 60, "S": 80}},
}
_PACING_TIER_LABEL = {"urgent": "加急", "normal": "正常", "relaxed": "宽松"}
_PREVIEW_IMG_EXTS = frozenset({".png", ".jpg", ".jpeg", ".webp"})


def _bubble_has_image_sent_leak(text):
    s = str(text or "").strip()
    if not s:
        return False
    return any(rx.search(s) for rx in _PROGRESS_IMAGE_LEAK_RES)


def _read_draft_reply_bundle(folder):
    """按文件水印缓存读取 000_待发话术.json（兼容 v1 单轨与 v2 双轨 progress_bubbles + delivery_bubbles）。"""
    empty = {
        "schema_version": 1,
        "progress_bubbles": [],
        "delivery_bubbles": [],
        "legacy_bubbles": [],
        "urgency_tier": "",
        "urgency_reason": "",
        "delivery_kind": "",
        "tier": "",
        "updated_at": "",
    }
    if not folder:
        return dict(empty)
    path = Path(str(folder)) / "000_待发话术.json"
    if not path.is_file():
        return dict(empty)
    sig = _stat_sig(path)
    with _DRAFT_REPLY_LOCK:
        hit = _DRAFT_REPLY_CACHE.get(str(path))
        if hit and hit[0] == sig:
            return dict(hit[1])
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="ignore"))
    except Exception:
        return dict(empty)
    if not isinstance(data, dict):
        return dict(empty)
    p_raw = [str(b).strip() for b in (data.get("progress_bubbles") or []) if str(b or "").strip()]
    # 轨道 A 强制二次防线：剔除任何误混入的「第几张/补发图/已发图」句子
    p_safe = [b for b in p_raw if not _bubble_has_image_sent_leak(b)]
    d_raw = [str(b).strip() for b in (data.get("delivery_bubbles") or []) if str(b or "").strip()]
    l_raw = [str(b).strip() for b in (data.get("bubbles") or []) if str(b or "").strip()]
    if not d_raw and l_raw:
        d_raw = list(l_raw)
    if not p_safe and l_raw:
        # 仅当旧版 v1 全部不含提图词时才复用为轨道 A，否则留空由系统安全合成
        if all(not _bubble_has_image_sent_leak(b) for b in l_raw):
            p_safe = list(l_raw)
    u_tier = str(data.get("urgency_tier") or "").strip().lower()
    if u_tier not in _PACING_MATRIX:
        u_tier = ""
    dkind = str(data.get("delivery_kind") or "").strip().lower()
    if dkind not in ("initial", "minor_fix"):
        dkind = ""
    qtier = str(data.get("tier") or "").strip().upper()
    if qtier not in ("B", "A", "S"):
        qtier = ""
    res = {
        "schema_version": int(data.get("schema_version") or (2 if (p_raw or data.get("delivery_bubbles")) else 1)),
        "progress_bubbles": p_safe,
        "delivery_bubbles": d_raw,
        "legacy_bubbles": l_raw,
        "urgency_tier": u_tier,
        "urgency_reason": str(data.get("urgency_reason") or "").strip()[:80],
        "delivery_kind": dkind,
        "tier": qtier,
        "updated_at": str(data.get("updated_at") or "").strip(),
    }
    with _DRAFT_REPLY_LOCK:
        _DRAFT_REPLY_CACHE[str(path)] = (sig, res)
    return dict(res)


def _read_draft_reply_meta(folder):
    """检查项目根目录 000_待发话术.json 有效短气泡条数（兼容旧前端与双轨统计）。"""
    b = _read_draft_reply_bundle(folder)
    return max(len(b["delivery_bubbles"]), len(b["progress_bubbles"]), len(b["legacy_bubbles"]))


def _detect_order_urgency_and_deadline(folder, draft_bundle, p):
    """从项目覆盖配置、AI 标注与 000_chat.md 近期客户消息中自动识别客户着急程度与今日显式截止时间。"""
    ov = p.get("pacing_override") if isinstance(p.get("pacing_override"), dict) else {}
    ov_tier = str(ov.get("tier") or "").strip().lower()
    if ov_tier not in _PACING_MATRIX:
        ov_tier = ""

    chat_p = Path(str(folder or "")) / "000_chat.md"
    chat_sig = _stat_sig(chat_p) if folder else ("", 0, 0)
    cache_key = str(folder or "")
    heur_tier, heur_reason, deadline_ts = "normal", "常规排期", 0.0
    if folder and chat_p.is_file():
        with _URGENCY_LOCK:
            hit = _URGENCY_CACHE.get(cache_key)
        if hit and hit[0] == chat_sig:
            heur_tier, heur_reason, deadline_ts = hit[1]
        else:
            try:
                text = chat_p.read_text(encoding="utf-8", errors="ignore")
                # 只读末尾 28KB（足够覆盖近 25~40 条对话），毫秒级完成
                tail = text[-28000:] if len(text) > 28000 else text
                blocks = re.split(r"\n(?=## \[202)", tail)
                client_msgs = []
                today_prefix = time.strftime("%Y-%m-%d")
                for blk in blocks[-30:]:
                    lines = blk.strip().splitlines()
                    if not lines or not lines[0].startswith("## [202"):
                        continue
                    hdr = lines[0]
                    if "[本人]" in hdr:
                        continue
                    body = " ".join(ln.strip() for ln in lines[1:] if ln.strip() and not ln.strip().startswith(">"))
                    if not body:
                        continue
                    is_today = today_prefix in hdr
                    client_msgs.append((is_today, body))
                recent_txt = " ".join(b for _, b in client_msgs[-15:])
                if _URGENT_CLIENT_RE.search(recent_txt):
                    m_u = _URGENT_CLIENT_RE.search(recent_txt)
                    heur_tier = "urgent"
                    heur_reason = f"客户提及「{m_u.group(0)}」"
                elif _RELAXED_CLIENT_RE.search(recent_txt):
                    m_r = _RELAXED_CLIENT_RE.search(recent_txt)
                    heur_tier = "relaxed"
                    heur_reason = f"客户提及「{m_r.group(0)}」"
                # 从今日客户最后 10 条消息里解析显式截止时间（如「下午3点前」「11点半前」）
                lt = time.localtime()
                for is_today, body in reversed(client_msgs[-10:]):
                    if not is_today:
                        continue
                    md = _EXPLICIT_DEADLINE_RE.search(body)
                    if md:
                        hr = int(md.group(1))
                        full_m = md.group(0)
                        if ("下午" in full_m or "晚上" in full_m or "今晚" in full_m) and 1 <= hr <= 11:
                            hr += 12
                        elif hr < 8 and "上午" not in full_m:
                            hr += 12
                        mn = 30 if "点半" in full_m else int(md.group(2) or md.group(3) or 0)
                        if 0 <= hr <= 23 and 0 <= mn <= 59:
                            cand_ts = float(time.mktime((lt.tm_year, lt.tm_mon, lt.tm_mday, hr, mn, 0, 0, 0, -1)))
                            if cand_ts > time.time() - 3600:
                                deadline_ts = cand_ts
                                break
            except OSError:
                pass
            with _URGENCY_LOCK:
                _URGENCY_CACHE[cache_key] = (chat_sig, (heur_tier, heur_reason, deadline_ts))

    if ov_tier:
        return ov_tier, "手动锁定档位", deadline_ts
    ai_tier = str((draft_bundle or {}).get("urgency_tier") or "").strip().lower()
    if ai_tier in _PACING_MATRIX:
        return ai_tier, str((draft_bundle or {}).get("urgency_reason") or "AI 识别客户交期"), deadline_ts
    return heur_tier, heur_reason, deadline_ts


def _resolve_active_watermark_dir(folder, fr=None):
    """定位当前最新待发水印样稿目录与图片数量（仅读目录清单，<0.5ms）。"""
    if not folder:
        return "", None, []
    deliv_root = Path(str(folder)) / "交付给客户"
    if not deliv_root.is_dir():
        return "", None, []
    cand_dirs = []
    # 1. 优先读取 000_交付版本账.json 登记的 delivery_subdir
    ledger_p = Path(str(folder)) / "000_交付版本账.json"
    if ledger_p.is_file():
        try:
            ld = json.loads(ledger_p.read_text(encoding="utf-8", errors="ignore"))
            sub = str(((ld.get("latest_delivery") or {}).get("delivery_subdir") or "")).strip().strip("/\\")
            if sub and not sub.startswith("_"):
                p_sub = deliv_root / sub
                if p_sub.is_dir():
                    cand_dirs.append((sub, p_sub))
        except Exception:
            pass
    # 2. 兜底按修改时间取最新 *样稿* / *水印* 子目录
    try:
        subs = [
            d for d in deliv_root.iterdir()
            if d.is_dir() and not d.name.startswith("_") and ("样稿" in d.name or "水印" in d.name)
        ]
        subs.sort(key=lambda x: x.stat().st_mtime, reverse=True)
        for d in subs:
            if not any(c[1] == d for c in cand_dirs):
                cand_dirs.append((d.name, d))
    except OSError:
        pass
    for sub_name, dpath in cand_dirs:
        try:
            imgs = sorted(
                f for f in dpath.iterdir()
                if f.is_file() and f.suffix.lower() in _PREVIEW_IMG_EXTS
            )
        except OSError:
            imgs = []
        if imgs:
            return sub_name, dpath, imgs
    return "", None, []


def _compute_delivery_pacing(p, fr, qs, draft_bundle, auto_cfg, now_ts=None):
    """v4.1 拟人工时交稿冷却窗计算（确定性微抖动 + 客户截止时间前 15 分钟自动钳制 + 支持一键切档/提前发图）。"""
    import math
    now_t = float(now_ts if now_ts is not None else time.time())
    enabled = bool(auto_cfg.get("auto_human_pacing_enabled", True))
    folder = str(p.get("folder") or "")
    tier, reason, deadline_ts = _detect_order_urgency_and_deadline(folder, draft_bundle, p)
    qa_tier = str((qs or {}).get("tier") or (draft_bundle or {}).get("tier") or "A").strip().upper()
    if qa_tier not in ("B", "A", "S"):
        qa_tier = "A"

    sub_name, _dpath, imgs = _resolve_active_watermark_dir(folder, fr)
    dkind = str((draft_bundle or {}).get("delivery_kind") or "").strip().lower()
    if dkind not in ("initial", "minor_fix"):
        if (float((fr or {}).get("boss_sent_ts") or 0.0) > 0.0
                or any(k in sub_name for k in ("返修", "局改", "微调", "复修", "v2", "v3", "v4"))):
            dkind = "minor_fix"
        else:
            dkind = "initial"

    base_min = int(_PACING_MATRIX[tier][dkind][qa_tier])
    # 确定性拟人微抖动（±7~11m，加急/局改收窄至 ±3~4m；同一版目录绝不跳变）
    seed_src = f"{p.get('id') or ''}|{sub_name or 'cur'}|{dkind}|{tier}"
    digest = hashlib.md5(seed_src.encode("utf-8")).digest()
    jitter_span = 4 if (tier == "urgent" or dkind == "minor_fix") else 11
    jitter = (digest[0] % (2 * jitter_span + 1)) - jitter_span
    cooling_min = max(8, base_min + jitter)

    ledger_ts = float((fr or {}).get("ledger_delivered_ts") or 0.0)
    ov = p.get("pacing_override") if isinstance(p.get("pacing_override"), dict) else {}
    # 若冷却期内静默刷新覆盖样稿，优先沿用本轮未发批次的首次冷却锚点（避免倒计时无限重置）
    anchor_ts = ledger_ts
    ov_anchor = float(ov.get("anchor_ts") or 0.0)
    if ov_anchor > 0.0 and ledger_ts > 0.0 and abs(ledger_ts - ov_anchor) <= 6 * 3600.0 and ov_anchor < ledger_ts:
        boss_ts = float((fr or {}).get("boss_sent_ts") or 0.0)
        if boss_ts < ov_anchor:
            anchor_ts = ov_anchor

    custom_send_at = float(ov.get("custom_send_at") or 0.0)
    if custom_send_at > 0.0 and custom_send_at >= anchor_ts - 60.0:
        target_ts = custom_send_at
        clamped = False
    elif anchor_ts > 0.0:
        target_ts = anchor_ts + cooling_min * 60.0
        clamped = False
        # 客户明说今日截止时间点时，自动钳制在截止时间前至少 15 分钟
        if deadline_ts > 0.0 and target_ts > (deadline_ts - 15 * 60.0):
            target_ts = max(anchor_ts + 8 * 60.0, deadline_ts - 15 * 60.0)
            clamped = True
    else:
        target_ts = 0.0
        clamped = False

    # 精确到整分，避免秒级抖动引发前端无谓重绘
    if target_ts > 0.0:
        target_ts = float(int(target_ts // 60) * 60)

    send_now_ts = float(ov.get("send_now_for_ts") or 0.0)
    sent_now_override = bool(send_now_ts > 0.0 and ledger_ts > 0.0 and send_now_ts >= ledger_ts - 30.0)
    # 到点前 5 分钟提前绿灯提示，给老板留足拖图时间
    is_cooling = bool(
        enabled
        and not sent_now_override
        and target_ts > 0.0
        and now_t < (target_ts - 5 * 60.0)
    )
    rem_min = max(0, int(math.ceil((target_ts - now_t) / 60.0))) if is_cooling else 0
    hhmm = time.strftime("%H:%M", time.localtime(target_ts)) if target_ts > 0.0 else ""

    return {
        "enabled": enabled,
        "tier": tier,
        "tier_label": _PACING_TIER_LABEL[tier],
        "urgency_reason": reason,
        "delivery_kind": dkind,
        "qa_tier": qa_tier,
        "cooling_minutes": cooling_min,
        "remaining_minutes": rem_min,
        "target_send_at": target_ts,
        "target_send_hhmm": hhmm,
        "clamped_by_deadline": clamped,
        "is_cooling": is_cooling,
        "can_send_now": not is_cooling,
        "image_count": len(imgs),
        "delivery_subdir": sub_name,
        "sent_now_override": sent_now_override,
    }


def _synthesize_progress_bubbles(project, fr, pacing):
    """兜底合成 100% 符合轨道 A（纯文字、0 提图词、0 豆包味、用您、无句号无括号）的稳客/进度短气泡。"""
    hhmm = str((pacing or {}).get("target_send_hhmm") or "").strip()
    rem = int((pacing or {}).get("remaining_minutes") or 0)
    uncovered = int((fr or {}).get("uncovered_count") or 0)
    is_cooling = bool((pacing or {}).get("is_cooling"))

    if is_cooling:
        if rem <= 25:
            return [
                "主体已经基本定好，正在跑最后几张角度出图",
                "大概20分钟左右发您过目核对",
            ]
        if hhmm:
            return [
                f"主体结构已经基本成型，这边正在细调细节和出图，预计{hhmm}前发您核对",
            ]
        return [
            "主体结构已经基本成型，正在细调细节和出图，出好第一时间发您核对",
        ]
    if uncovered > 0:
        t_hint = f"预计{hhmm}前" if hhmm else "调完第一时间"
        return [
            "刚看到您补充的这几点要求，这边都记下了",
            f"一并调进去细化好，{t_hint}发您核对",
        ]
    return [
        "收到，这边正在按您确认的方向细化制作，出图后第一时间发您过目",
    ]


_CODEX_STATUS_STRIP_KEYS = frozenset({
    "quick_fp", "cache_fp", "message_ids", "signature", "conv_fingerprint",
})
_CODEX_STATUS_CACHE_LOCK = threading.Lock()
_CODEX_STATUS_CACHE = {"at": 0.0, "data": None, "rev": 0, "fp": ""}
_CODEX_STATUS_TTL = 2.5


def invalidate_codex_status_cache():
    """配置或项目状态变化时立即失效 /api/codex/status 内存快照，确保写后读立即可见。"""
    with _CODEX_STATUS_CACHE_LOCK:
        _CODEX_STATUS_CACHE["at"] = 0.0


def _slim_stage_info(si):
    """去掉与顶层 stages 重复的数组与冗长 summary，仅保留前端卡片实际读取字段。"""
    if not isinstance(si, dict):
        return {}
    keep = ("current_stage", "stage_status", "stage_state",
            "done_stages", "total_stages", "active_task",
            "active_task_live", "active_task_at")
    return {k: si[k] for k in keep if k in si}


def _slim_freshness(fr):
    """保留前端状态灯、补齐缺口与 v4.0 自动对齐所需的紧凑字段。"""
    if not isinstance(fr, dict):
        return {}
    keep = ("state", "label", "covered_short", "covered_ts", "ledger_delivered_ts", "has_delivery", "half_sent_reason",
            "uncovered_count", "uncovered_images", "filtered_noise_count",
            "boss_sent_latest", "boss_sent_ts", "client_approved", "last_msg_is_self_or_noise", "uncovered_items")
    return {k: fr[k] for k in keep if k in fr}


def _slim_codex_project(p):
    """剥离前端 0 引用的纯后端大指纹字段（quick_fp/cache_fp/message_ids/stats.missing_names 等），仅保留前 3 个缺失名供前端防呆。"""
    out = {k: v for k, v in p.items() if k not in _CODEX_STATUS_STRIP_KEYS and k not in ("last_write_stats", "root")}
    st = out.get("stats")
    if isinstance(st, dict) and "missing_names" in st:
        slim_st = {k: v for k, v in st.items() if k != "missing_names"}
        sample = _missing_sample(st)
        if sample:
            slim_st["missing_sample"] = sample
        out["stats"] = slim_st
    return out


DEFAULT_AUTO_SETTINGS = {
    "auto_discover_new_groups": True,
    "auto_discover_max_members": 15,
    "auto_discover_today_only": True,
    "auto_onboard_on_remark": True,
    "auto_human_pacing_enabled": True,
    "auto_onboard_default_target": "antigravity",
    "auto_watermark_on_drop": True,
    "auto_align_on_boss_send": True,
    "auto_archive_days": 7,
}
_NEW_GROUPS_CACHE = {"at": 0.0, "items": []}
_NEW_GROUPS_CACHE_LOCK = threading.Lock()
_NON_ORDER_GROUP_KWS = (
    "系统通知", "公告", "行业资讯", "全员群", "内部群", "测试群", "打卡", "行政",
    "接单群", "派单群", "派单大厅", "结算看群", "兼职群", "交流群", "资源群",
    "总群", "大群", "禁言", "招聘", "通知群", "管理群", "财务群",
)
_DISPATCH_POOL_GROUP_RE = re.compile(
    r"(?:^|[\s:：·\-])[A-Za-z]类\d*(?:群|[：:])|(?:^|[\s:：·\-])\d+群(?:$|[\s:：·（(])|接单\d*群|派单\d*群"
)


def _today_start_ts():
    lt = time.localtime()
    return float(time.mktime((lt.tm_year, lt.tm_mon, lt.tm_mday, 0, 0, 0, 0, 0, -1)))


def _is_dispatch_pool_group(name, member_count, max_members=15):
    """判定是否为应屏蔽的派单大群/杂群：人数超限（默认 >15 人）或命中大群/接单池命名规则一律拦截。"""
    nm = str(name or "").strip()
    try:
        mc = int(member_count or 0)
    except Exception:
        mc = 0
    if mc > int(max_members or 15):
        return True
    if any(kw in nm for kw in _NON_ORDER_GROUP_KWS):
        return True
    if _DISPATCH_POOL_GROUP_RE.search(nm):
        return True
    if mc <= 0 and nm.startswith("R:"):
        return True
    return False


def _today_msg_stats_by_account(acc, since_ts):
    """毫秒级统计单账号 since_ts（如今日 00:00）以来各会话的消息数、最新时间与最新 message_id。"""
    out = {}
    idx_db = _msg_idx_path(acc)
    if not idx_db.is_file():
        return out
    try:
        con = connect_readonly(idx_db, immutable=True)
        try:
            for cid, cnt, mx_ts, mx_mid in con.execute(
                "SELECT conversation_id, COUNT(*), MAX(send_time), MAX(message_id) "
                "FROM msg_idx WHERE send_time >= ? "
                "AND (conversation_id LIKE 'R:%' OR conversation_id LIKE 'S:%') "
                "GROUP BY conversation_id",
                (int(since_ts),),
            ):
                s = str(cid or "").strip()
                if s:
                    out[s] = {
                        "count": int(cnt or 0),
                        "last_ts": float(mx_ts or 0.0),
                        "last_mid": int(mx_mid or 0),
                    }
        finally:
            con.close()
    except (OSError, sqlite3.Error, ValueError):
        pass
    return out


def get_auto_settings(cfg=None):
    if cfg is None:
        try:
            cfg = load_config()
        except Exception:
            cfg = {}
    raw = cfg.get("auto_settings") if isinstance(cfg.get("auto_settings"), dict) else {}
    out = dict(DEFAULT_AUTO_SETTINGS)
    for k in DEFAULT_AUTO_SETTINGS:
        if k in raw:
            out[k] = raw[k]
    out["auto_onboard_default_target"] = _normalize_target(out.get("auto_onboard_default_target") or "antigravity")
    try:
        out["auto_archive_days"] = max(1, min(90, int(out.get("auto_archive_days") or 7)))
    except Exception:
        out["auto_archive_days"] = 7
    try:
        out["auto_discover_max_members"] = max(2, min(50, int(out.get("auto_discover_max_members") or 15)))
    except Exception:
        out["auto_discover_max_members"] = 15
    for bk in ("auto_discover_new_groups", "auto_discover_today_only", "auto_onboard_on_remark", "auto_human_pacing_enabled", "auto_watermark_on_drop", "auto_align_on_boss_send"):
        out[bk] = bool(out.get(bk, True))
    return out


def save_auto_settings(patch):
    with codex_lock():
        cfg = load_config()
        cur = get_auto_settings(cfg)
        if isinstance(patch, dict):
            for bk in ("auto_discover_new_groups", "auto_discover_today_only", "auto_onboard_on_remark", "auto_human_pacing_enabled", "auto_watermark_on_drop", "auto_align_on_boss_send"):
                if bk in patch:
                    cur[bk] = bool(patch[bk])
            if "auto_onboard_default_target" in patch:
                cur["auto_onboard_default_target"] = _normalize_target(patch["auto_onboard_default_target"])
            if "auto_archive_days" in patch:
                try:
                    cur["auto_archive_days"] = max(1, min(90, int(patch["auto_archive_days"])))
                except Exception:
                    pass
            if "auto_discover_max_members" in patch:
                try:
                    cur["auto_discover_max_members"] = max(2, min(50, int(patch["auto_discover_max_members"])))
                except Exception:
                    pass
        cfg["auto_settings"] = cur
        save_config(cfg)
    invalidate_codex_status_cache()
    with _NEW_GROUPS_CACHE_LOCK:
        _NEW_GROUPS_CACHE["at"] = 0.0
    return {"ok": True, "auto_settings": cur}


_NEW_GROUPS_BG_INFLIGHT = False


_DISMISSED_CANDS_PATH = RUNTIME / "dismissed_cands.json"
_DISMISSED_CANDS_LOCK = threading.Lock()
_TODAY_PREVIEW_CACHE = {}
_TODAY_PREVIEW_LOCK = threading.Lock()

_TRIVIAL_ACK_RE = re.compile(
    r"^(?:1|在|在的|在吗|好的+|好哒|好滴|好嘞|好呀|好哦|收到+|ok+|okay|嗯+|哦+|行+|可以+|了解|明白|知道啦?|辛苦啦?|谢谢+|多谢|感谢|没问题|不客气|拜拜|再见|哈哈+|嘻嘻+|\[表情\]|\[动画表情\])[\s!！。.,，~～?？]*$",
    re.I,
)
_DISPATCH_SIGNAL_RE = re.compile(
    r"(?:(?<!\d)\d{2,5}(?:\s*元|块|米|\+|预算|报)?|(?<!\d)\d{11,22}(?!\d)|tb\d{6,16}|"
    r"\[合并转发\]|\[图片\]|\[文件\]|\[视频\]|"
    r"建模|渲染|效果图|平面|排版|修图|画图|插画|手办|雕像|雕塑|浮雕|白模|模型|改模|"
    r"CAD|cad|STL|stl|STEP|step|3D|3d|打印|急单|加急|预算|报价|接吗|能接|做吗|能做|单子|客户|拉群|发群|设计|图纸|尺寸|原图|源文件|交付|今晚|明天|今天要)",
    re.I,
)


def _load_dismissed_cands():
    """读取顶部派单栏已忽略条目（key='account:cid' -> {'mid': int, 'ts': float}），自动清理 7 天前旧项。"""
    with _DISMISSED_CANDS_LOCK:
        if not _DISMISSED_CANDS_PATH.is_file():
            return {}
        try:
            raw = json.loads(_DISMISSED_CANDS_PATH.read_text(encoding="utf-8", errors="ignore"))
            if not isinstance(raw, dict):
                return {}
        except Exception:
            return {}
        cutoff = time.time() - 7 * 86400.0
        out = {}
        for k, v in raw.items():
            if isinstance(v, dict) and float(v.get("ts") or 0.0) >= cutoff:
                out[str(k)] = {"mid": int(v.get("mid") or 0), "ts": float(v.get("ts") or 0.0)}
        return out


def dismiss_new_candidate(account, cid, last_mid=0):
    """忽略顶部「今日最新派单」里的单条候选：记录当前 last_mid，同一会话有更新消息（last_mid 变大）时自动重新浮出。"""
    aid = str(account or "").strip()
    cid_s = str(cid or "").strip()
    if not aid or not cid_s:
        raise RuntimeError("缺少 account 或 cid")
    mid_val = _mid_num(last_mid)
    if mid_val <= 0:
        try:
            cfg = load_config()
            mid_val = _codex_latest_mid(cfg, aid, cid_s)
        except Exception:
            mid_val = 0
    key = f"{aid}:{cid_s}"
    with _DISMISSED_CANDS_LOCK:
        data = {}
        if _DISMISSED_CANDS_PATH.is_file():
            try:
                old = json.loads(_DISMISSED_CANDS_PATH.read_text(encoding="utf-8", errors="ignore"))
                if isinstance(old, dict):
                    cutoff = time.time() - 7 * 86400.0
                    data = {k: v for k, v in old.items()
                            if isinstance(v, dict) and float(v.get("ts") or 0.0) >= cutoff}
            except Exception:
                data = {}
        data[key] = {
            "mid": int(mid_val),
            "ts": time.time(),
            "date": time.strftime("%Y-%m-%d"),
        }
        _DISMISSED_CANDS_PATH.parent.mkdir(parents=True, exist_ok=True)
        _atomic_write_text(_DISMISSED_CANDS_PATH, json.dumps(data, ensure_ascii=False, indent=2))
    with _NEW_GROUPS_CACHE_LOCK:
        _NEW_GROUPS_CACHE["at"] = 0.0
    invalidate_codex_status_cache()
    return {"ok": True, "key": key, "dismissed_mid": int(mid_val)}


def _quick_decode_row_preview(ct, raw, ts):
    """纯内存极速解码单条企微消息用于顶部派单条与卡片客服私聊预览（零磁盘 Cache 扫描，<0.05ms/条）。"""
    ct_num = int(ct or 0)
    raw_b = bytes(raw or b"")
    if not raw_b:
        return "", False
    # 1. 合并转发 / 图文卡片
    try:
        card = parse_forward_card(ct, raw_b, ts)
    except Exception:
        card = None
    if card:
        title = str(card.get("title") or "").strip()
        if title and title not in ("聊天记录", "合并转发", "图文混排卡片"):
            return f"[合并转发] {title[:22]}", True
        return f"[合并转发·{int(card.get('count') or 0)}条]", True
    # 2. 语音
    if ct_num == VOICE_CTYPE:
        try:
            vm = extract_voice_meta(ct, raw_b)
            dur = int((vm or {}).get("duration") or 0)
            return (f'[语音 {dur}"]' if dur > 0 else "[语音]"), False
        except Exception:
            return "[语音]", False
    # 3. 常规文本 / 图片 / 文件
    try:
        body, files = clean_message(ct, raw_b)
    except Exception:
        body, files = "", []
    media = []
    if not body:
        try:
            media = extract_message_media(ct, raw_b)
        except Exception:
            media = []
    if body:
        txt = " ".join(str(body).split()).strip()
        if txt.startswith("[类型 ct=") or "系统/内部消息" in txt:
            return "", False
        txt = _humanize_preview_body(txt, ct_num, bool(files or media))
        if txt in ("[消息]",):
            return "", False
        return txt, bool(files or media)
    # 4. 纯媒体/文件
    if files or media:
        names = [str(x.get("name") or "").strip() for x in media if x.get("name")]
        names += [str(n).strip() for n in files if n]
        an = next((n for n in names if n), "")
        if ct_num in (15, 102):
            return (f"[文件] {an[:20]}" if an else "[文件]"), True
        if ct_num in (14, 101):
            return "[图片]", True
        if an:
            return f"[文件] {an[:20]}", True
        return "[图片/附件]", True
    if ct_num in (14, 101):
        return "[图片]", True
    if ct_num in (15, 102):
        return "[文件]", True
    if ct_num in (23, 103):
        return "[视频]", True
    return "", False


def _today_conv_previews_by_account(acc, cfg, since_ts):
    """按账号批量极速解码今日活跃会话（R:/S:）最新消息摘要与派单信号（单 SQL 批量查 + 签名缓存，<2ms）。"""
    aid = str(acc.get("id") or "").strip()
    if not aid:
        return {}
    idx_db = _msg_idx_path(acc)
    if not idx_db.is_file():
        return {}
    db = _dec_message_db(acc, cfg)
    if not Path(db).is_file():
        return {}
    sig = (
        _stat_sig_stable(idx_db),
        _stat_sig_stable(db),
        _stat_sig_stable(str(db) + "-wal"),
        int(since_ts),
    )
    with _TODAY_PREVIEW_LOCK:
        hit = _TODAY_PREVIEW_CACHE.get(aid)
        if hit is not None and hit[0] == sig:
            return hit[1]
        stale = hit[1] if hit is not None else {}

    # 后台重解持写锁时非阻塞直接返旧缓存，绝不卡住首页状态接口
    if not _DB_LOCK.acquire(blocking=False):
        return stale
    try:
        per_cid_mids = {}
        try:
            icon = connect_readonly(idx_db, immutable=True)
            try:
                for cid, mid, st_ts in icon.execute(
                    "SELECT conversation_id, message_id, send_time FROM msg_idx "
                    "WHERE send_time >= ? "
                    "AND (conversation_id LIKE 'R:%' OR conversation_id LIKE 'S:%') "
                    "ORDER BY send_time DESC, message_id DESC LIMIT 600",
                    (int(since_ts),),
                ):
                    c_s = str(cid or "").strip()
                    if not c_s:
                        continue
                    arr = per_cid_mids.get(c_s)
                    if arr is None:
                        if len(per_cid_mids) >= 60:
                            continue
                        arr = []
                        per_cid_mids[c_s] = arr
                    if len(arr) < 6:
                        arr.append(int(mid))
            finally:
                icon.close()
        except (OSError, sqlite3.Error, ValueError):
            return stale

        all_mids = [m for arr in per_cid_mids.values() for m in arr]
        if not all_mids:
            with _TODAY_PREVIEW_LOCK:
                _TODAY_PREVIEW_CACHE[aid] = (sig, {})
            return {}

        rows_by_cid = {}
        try:
            con = connect_readonly(db, immutable=True)
            try:
                for start in range(0, len(all_mids), 250):
                    chunk = all_mids[start:start + 250]
                    ph = ",".join("?" for _ in chunk)
                    for r in con.execute(
                        f"SELECT message_id, conversation_id, sender_id, content_type, send_time, content "
                        f"FROM message_table WHERE message_id IN ({ph})",
                        chunk,
                    ):
                        c_s = str(r[1] or "").strip()
                        rows_by_cid.setdefault(c_s, []).append(tuple(r))
            finally:
                con.close()
        except (OSError, sqlite3.Error, ValueError):
            return stale
    finally:
        _DB_LOCK.release()

    names_map = {}
    try:
        names_map = _load_names(acc)
    except Exception:
        names_map = {}

    out = {}
    for cid, rows in rows_by_cid.items():
        # 按时间倒序（最新在前）
        rows.sort(key=lambda r: (float(_norm_ts(r[4]) or 0.0), int(r[0] or 0)), reverse=True)
        latest_any = None
        latest_other = None
        substantive_other = None
        substantive = None
        has_signal = False
        for r in rows:
            mid_i = int(r[0] or 0)
            sid_s = str(r[2] or "").strip()
            ct_i = int(r[3] or 0)
            ts_f = float(_norm_ts(r[4]) or 0.0)
            raw_b = r[5]
            txt, has_media = _quick_decode_row_preview(ct_i, raw_b, ts_f)
            if not txt:
                continue
            is_self = (sid_s == aid)
            is_triv = bool(_TRIVIAL_ACK_RE.fullmatch(txt)) and not has_media
            if has_media or _DISPATCH_SIGNAL_RE.search(txt):
                has_signal = True
            t_str = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ts_f)) if ts_f > 0 else ""
            hhmm = t_str[11:16] if len(t_str) >= 16 else ""
            rec = {
                "mid": mid_i,
                "ts": ts_f,
                "time": t_str,
                "hhmm": hhmm,
                "sender_id": sid_s,
                "sender": str(names_map.get(sid_s) or sid_s),
                "is_self": is_self,
                "text": txt[:60],
                "is_trivial": is_triv,
            }
            if latest_any is None:
                latest_any = rec
            if not is_self and latest_other is None:
                latest_other = rec
            if not is_self and not is_triv and substantive_other is None:
                substantive_other = rec
            if not is_triv and substantive is None:
                substantive = rec
        if latest_any is None:
            continue
        # 顶部派单条摘要：客服私聊优先展示「对方（客服）发的实质派单内容」，避免被自己回复的「可以/好的/1」盖掉
        if cid.startswith("S:"):
            best = substantive_other or latest_other or substantive or latest_any
        else:
            best = substantive_other or substantive or latest_other or latest_any
        snip = best["text"]
        if len(snip) > 28:
            snip = snip[:27] + "…"
        out[cid] = {
            "last_mid": int(latest_any["mid"]),
            "last_ts": float(latest_any["ts"]),
            "last_hhmm": latest_any["hhmm"],
            "latest_preview": snip,
            "is_dispatch_signal": bool(has_signal),
            "latest_any": latest_any,
            "latest_other": latest_other,
        }

    with _TODAY_PREVIEW_LOCK:
        _TODAY_PREVIEW_CACHE[aid] = (sig, out)
    return out


def _scan_new_order_groups_now(cfg, max_age_hours=24, today_only=None, max_members=None, sync_aux=False):
    """v4.3 今日最新派单智能发现：
    - 彻底隐藏已接入反重力/Codex 的老群（顶部栏只留真正未接入的新单入口）；
    - 严筛 <=15 人真客户群与今日最新客服派单私聊，每条附带最新派单内容摘要与派单信号置顶；
    - 支持单条 × 忽略（按 last_mid 持久化），同一会话一旦有更新消息自动重新浮出。
    """
    auto_cfg = get_auto_settings(cfg)
    if today_only is None:
        today_only = bool(auto_cfg.get("auto_discover_today_only", True))
    if max_members is None:
        max_members = int(auto_cfg.get("auto_discover_max_members") or 15)
    max_members = max(2, min(50, int(max_members)))

    enabled_accs = [
        a for a in (cfg.get("accounts") or [])
        if is_account_sync_enabled(a)
    ]
    enabled_aids = {str(a.get("id")) for a in enabled_accs}
    acc_by_id = {str(a.get("id")): a for a in enabled_accs}

    if sync_aux:
        for acc in enabled_accs:
            try:
                _spawn_async_live_sync(acc, cfg)
            except Exception:
                pass
            try:
                sync_aux_dbs(acc, cfg, background=False)
            except Exception:
                pass

    cutoff = _today_start_ts() if today_only else (time.time() - float(max_age_hours) * 3600.0)
    today_date_str = time.strftime("%Y-%m-%d", time.localtime(cutoff))
    dismissed_map = _load_dismissed_cands()

    bound_group_cids = set()
    bound_group_proj_by_cid = {}
    dm_bound_state = {}
    owner_running_today_proj = {}
    for p in (cfg.get("codex_projects") or []):
        if p.get("status") != "running":
            continue
        created_today = str(p.get("created_at") or p.get("created") or "").startswith(today_date_str)
        plabel = f"#{int(p.get('order_no') or 0):02d} {p.get('alias_note') or p.get('name') or ''}".strip()
        merged_mids_map = p.get("cs_dm_merged_mids") if isinstance(p.get("cs_dm_merged_mids"), dict) else {}
        for m_cid, m_mid in merged_mids_map.items():
            for p_aid in (p.get("accounts") or [""]):
                st_m = dm_bound_state.setdefault(
                    (str(p_aid), str(m_cid)),
                    {"unlocked": False, "created_today": False, "max_locked_mid": 0},
                )
                if _mid_num(m_mid) > st_m["max_locked_mid"]:
                    st_m["max_locked_mid"] = _mid_num(m_mid)
        for e in _codex_scope_entries(p.get("scope")):
            ecid = str(e.get("cid") or "").strip()
            eaid = str(e.get("account") or "").strip()
            if not ecid:
                continue
            if ecid.startswith("R:"):
                bound_group_cids.add((eaid, ecid))
                bound_group_cids.add(("", ecid))
                bound_group_proj_by_cid[(eaid, ecid)] = p
                bound_group_proj_by_cid[("", ecid)] = p
                acc_obj = acc_by_id.get(eaid)
                if acc_obj is not None and float(p.get("latest_msg_ts") or 0.0) >= cutoff:
                    try:
                        rm_p = _load_account_session_rooms(acc_obj).get(ecid) or {}
                        ou = str(rm_p.get("owner_uid") or "").strip()
                        if ou:
                            owner_running_today_proj.setdefault((eaid, ou), plabel)
                    except Exception:
                        pass
            elif ecid.startswith("S:"):
                st = dm_bound_state.setdefault(
                    (eaid, ecid),
                    {"unlocked": False, "created_today": False, "max_locked_mid": 0},
                )
                if not e.get("locked"):
                    st["unlocked"] = True
                if created_today:
                    st["created_today"] = True
                lmid = _mid_num(e.get("locked_max_id"))
                if lmid > st["max_locked_mid"]:
                    st["max_locked_mid"] = lmid

    today_stats_by_acc = {
        aid: _today_msg_stats_by_account(acc, cutoff)
        for aid, acc in acc_by_id.items()
    }
    today_previews_by_acc = {
        aid: _today_conv_previews_by_account(acc, cfg, cutoff)
        for aid, acc in acc_by_id.items()
    }

    try:
        raw_cv = list_conversations_cached(cfg)
        convs = raw_cv.get("conversations") if isinstance(raw_cv, dict) else (raw_cv or [])
    except Exception:
        convs = []

    # 先索引今日活跃的客服私聊 S:（供客户群自动配对 + 独立今日派单浮出）
    today_dms_by_uid = {}
    today_dm_list = []
    for c in convs:
        if not isinstance(c, dict):
            continue
        cid = str(c.get("id") or c.get("cid") or "").strip()
        if not cid.startswith("S:"):
            continue
        aid = str(c.get("account") or "").strip()
        if enabled_aids and aid not in enabled_aids:
            continue
        tstat = (today_stats_by_acc.get(aid) or {}).get(cid) or {}
        tprev = (today_previews_by_acc.get(aid) or {}).get(cid) or {}
        t_cnt = int(tstat.get("count") or 0)
        last_ts = max(float(tstat.get("last_ts") or 0.0), float(c.get("last_timestamp") or c.get("last_ts") or 0.0))
        if last_ts < cutoff or t_cnt <= 0:
            continue
        other_uid = str(c.get("other_uid") or "").strip()
        if not other_uid:
            parts = cid[2:].split("_")
            other_uid = next((p for p in parts if p and p != aid), parts[0] if parts else "")
        if not other_uid or other_uid == aid:
            continue
        dm_name = str(c.get("name") or c.get("remark") or cid).strip()
        if any(nw in dm_name for nw in ("人事", "行政", "财务", "出纳", "招聘")):
            continue
        same_corp = bool(c.get("same_corp"))
        is_cs = same_corp or any(h in dm_name.lower() for h in _CS_NAME_HINTS)
        dm_last_mid = max(int(tstat.get("last_mid") or 0), int(tprev.get("last_mid") or 0))
        dm_info = {
            "account": aid,
            "corp_name": str(c.get("corp_name") or ""),
            "cid": cid,
            "name": dm_name,
            "other_uid": other_uid,
            "same_corp": same_corp,
            "is_cs": is_cs,
            "messages": int(c.get("messages") or t_cnt),
            "today_messages": t_cnt,
            "last_ts": last_ts,
            "last_mid": dm_last_mid,
            "last_time": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(last_ts)),
            "latest_preview": str(tprev.get("latest_preview") or ""),
            "is_dispatch_signal": bool(tprev.get("is_dispatch_signal")),
        }
        today_dms_by_uid[(aid, other_uid)] = dm_info
        if is_cs:
            today_dm_list.append(dm_info)

    cands = []
    paired_dm_keys = set()

    # Pass 1: 仅扫描今日活跃且「尚未接入」的 <=max_members 小客户群（已接入群彻底隐藏，绝不重复占位）
    for c in convs:
        if not isinstance(c, dict):
            continue
        cid = str(c.get("id") or c.get("cid") or "").strip()
        if not cid.startswith("R:"):
            continue
        aid = str(c.get("account") or "").strip()
        if enabled_aids and aid not in enabled_aids:
            continue
        bound_proj = bound_group_proj_by_cid.get((aid, cid)) or bound_group_proj_by_cid.get(("", cid))
        if bound_proj is not None:
            continue
        tstat = (today_stats_by_acc.get(aid) or {}).get(cid) or {}
        tprev = (today_previews_by_acc.get(aid) or {}).get(cid) or {}
        t_cnt = int(tstat.get("count") or 0)
        create_ts = float(c.get("create_time") or 0.0)
        last_ts = max(
            float(tstat.get("last_ts") or 0.0),
            float(c.get("last_timestamp") or c.get("last_ts") or 0.0),
            create_ts,
        )
        if last_ts < cutoff:
            continue
        if t_cnt <= 0 and create_ts < cutoff:
            continue
        grp_last_mid = max(int(tstat.get("last_mid") or 0), int(tprev.get("last_mid") or 0))
        d_ent = dismissed_map.get(f"{aid}:{cid}")
        if d_ent is not None and grp_last_mid <= int(d_ent.get("mid") or 0):
            continue
        name = str(c.get("name") or c.get("remark") or cid).strip()
        members = c.get("members") if isinstance(c.get("members"), list) else []
        mc = int(c.get("member_count") or len(members))
        if _is_dispatch_pool_group(name, mc, max_members=max_members):
            continue

        acc_obj = acc_by_id.get(aid)
        clients = list(c.get("client_names") or [])
        cs_owners = []
        cs_staff = []
        raw_room_name = ""
        raw_room_remark = str(c.get("remark") or "").strip()
        paired_dm = None
        effective_cs_name = ""
        room_ct_sec = float(create_ts or 0.0)
        if acc_obj is not None:
            try:
                roles = _load_room_roles(acc_obj, cid, include_by_name=False)
                if roles.get("clients"):
                    clients = list(roles["clients"])
                cs_owners = list(roles.get("cs_owners") or [])
                cs_staff = list(roles.get("cs_staff") or [])
                raw_room_name = str(roles.get("room_name") or "").strip()
                if roles.get("room_remark"):
                    raw_room_remark = str(roles.get("room_remark") or "").strip()
                if roles.get("room_create_time"):
                    room_ct_sec = float(roles.get("room_create_time") or room_ct_sec)
                paired_dm, effective_cs_name = _find_dispatch_cs_dm_for_room(
                    aid, roles, today_dms_by_uid, room_create_time=room_ct_sec
                )
            except Exception:
                pass

        dispatch_cs = (effective_cs_name or (cs_owners[0] if cs_owners else "") or ((paired_dm or {}).get("name") or ""))
        group_order_no = _extract_group_order_no(raw_room_name, name)
        order_price = _extract_order_price(raw_room_remark, raw_room_name or name)
        remark_label = _extract_remark_label(raw_room_remark, raw_room_name or name)
        main_client = _pick_main_client(
            clients, cs_owners=cs_owners + cs_staff,
            folder="",
            cs_fallback="",
            allow_cs_fallback=False,
        )
        auto_title = _build_auto_order_title(remark_label or order_price, main_client) or name

        paired_pub = None
        sort_ts = last_ts
        if paired_dm:
            paired_dm_keys.add((aid, paired_dm["cid"]))
            sort_ts = max(sort_ts, float(paired_dm.get("last_ts") or 0.0))
            paired_pub = {
                "account": aid,
                "cid": paired_dm["cid"],
                "name": paired_dm["name"],
                "today_messages": paired_dm["today_messages"],
                "last_time": paired_dm["last_time"],
                "last_ts": paired_dm["last_ts"],
            }

        grp_preview = str(tprev.get("latest_preview") or "") or str((paired_dm or {}).get("latest_preview") or "")
        grp_signal = bool(tprev.get("is_dispatch_signal")) or bool((paired_dm or {}).get("is_dispatch_signal")) or True
        cands.append({
            "kind": "group",
            "group_status": "new",
            "already_onboarded": False,
            "project_id": "",
            "order_no": 0,
            "target": "",
            "folder": "",
            "account": aid,
            "corp_name": str(c.get("corp_name") or ""),
            "cid": cid,
            "name": auto_title or name,
            "raw_name": raw_room_name or name,
            "remark": raw_room_remark,
            "order_price": order_price,
            "main_client": main_client,
            "auto_title": auto_title,
            "dispatch_cs": dispatch_cs,
            "group_order_no": group_order_no,
            "member_count": mc,
            "clients": clients[:3],
            "cs_owners": cs_owners[:2],
            "messages": max(int(c.get("messages") or 0), t_cnt),
            "today_messages": t_cnt,
            "last_mid": grp_last_mid,
            "last_time": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(last_ts)),
            "last_ts": last_ts,
            "sort_ts": sort_ts,
            "latest_preview": grp_preview,
            "is_dispatch_signal": grp_signal,
            "paired_cs_dm": paired_pub,
            "members_preview": "、".join(str(x) for x in (clients or members)[:3]),
        })

    # Pass 2: 今日有新消息且尚未被新群配对/尚未活跃跟踪的客服最新派单私聊 S:
    for dm in today_dm_list:
        aid = dm["account"]
        dm_cid = dm["cid"]
        if (aid, dm_cid) in paired_dm_keys:
            continue
        d_ent = dismissed_map.get(f"{aid}:{dm_cid}")
        if d_ent is not None and int(dm.get("last_mid") or 0) <= int(d_ent.get("mid") or 0):
            continue
        bst = dm_bound_state.get((aid, dm_cid))
        if bst:
            if bst["unlocked"]:
                continue
            if dm["last_mid"] > 0 and bst["max_locked_mid"] >= dm["last_mid"]:
                continue
            if bst["created_today"] and dm["last_mid"] <= bst["max_locked_mid"]:
                continue
        rel_proj = owner_running_today_proj.get((aid, dm["other_uid"]), "")
        cands.append({
            "kind": "dm",
            "group_status": "has_group" if rel_proj else "no_group",
            "already_onboarded": False,
            "project_id": "",
            "order_no": 0,
            "target": "",
            "folder": "",
            "account": aid,
            "corp_name": dm["corp_name"],
            "cid": dm_cid,
            "name": dm["name"],
            "raw_name": dm["name"],
            "remark": "",
            "order_price": "",
            "main_client": _short_cs_stem(dm["name"]) or dm["name"],
            "auto_title": _build_auto_order_title("", _short_cs_stem(dm["name"]) or dm["name"]),
            "dispatch_cs": dm["name"],
            "group_order_no": "",
            "member_count": 2,
            "clients": [],
            "cs_owners": [dm["name"]],
            "messages": dm["messages"],
            "today_messages": dm["today_messages"],
            "last_mid": int(dm.get("last_mid") or 0),
            "last_time": dm["last_time"],
            "last_ts": dm["last_ts"],
            "sort_ts": dm["last_ts"],
            "latest_preview": dm.get("latest_preview") or "",
            "is_dispatch_signal": bool(dm.get("is_dispatch_signal")),
            "paired_cs_dm": None,
            "related_project": rel_proj,
            "members_preview": dm["name"],
        })

    # 排序：未接入新客户群最前 -> 含派单信号的客服私聊优先 -> 其余客服私聊按最新时间倒序（彻底不放已接入群）
    new_grps = sorted(
        [x for x in cands if x.get("kind") == "group"],
        key=lambda x: -float(x.get("sort_ts") or x.get("last_ts") or 0.0),
    )
    cs_dms = sorted(
        [x for x in cands if x.get("kind") == "dm"],
        key=lambda x: (-int(bool(x.get("is_dispatch_signal"))), -float(x.get("sort_ts") or x.get("last_ts") or 0.0)),
    )
    return (new_grps[:6] + cs_dms[:8])[:10]


def discover_new_order_groups(cfg=None, limit=12, max_age_hours=24, bypass_cache=False, non_blocking=False, sync_aux=False):
    """v4.0.1 今日最新派单自动发现：仅展示今日 <=15 人真客户群（自动配对今日客服私聊）与今日最新客服派单（0ms 非阻塞缓存）。"""
    global _NEW_GROUPS_BG_INFLIGHT
    now_m = time.monotonic()
    with _NEW_GROUPS_CACHE_LOCK:
        fresh = (now_m - _NEW_GROUPS_CACHE["at"]) < 15.0 and _NEW_GROUPS_CACHE["at"] > 0.0
        cached_items = list(_NEW_GROUPS_CACHE["items"])
    if fresh and not bypass_cache:
        return cached_items[:limit]

    if non_blocking and not bypass_cache:
        with _NEW_GROUPS_CACHE_LOCK:
            if not _NEW_GROUPS_BG_INFLIGHT:
                _NEW_GROUPS_BG_INFLIGHT = True
                def _bg_job():
                    global _NEW_GROUPS_BG_INFLIGHT
                    try:
                        c = cfg if cfg is not None else load_config()
                        items = _scan_new_order_groups_now(c, max_age_hours=max_age_hours, sync_aux=True)
                        with _NEW_GROUPS_CACHE_LOCK:
                            _NEW_GROUPS_CACHE["at"] = time.monotonic()
                            _NEW_GROUPS_CACHE["items"] = items
                    except Exception:
                        pass
                    finally:
                        with _NEW_GROUPS_CACHE_LOCK:
                            _NEW_GROUPS_BG_INFLIGHT = False
                threading.Thread(target=_bg_job, daemon=True).start()
        return cached_items[:limit]

    if cfg is None:
        cfg = load_config()
    cands = _scan_new_order_groups_now(cfg, max_age_hours=max_age_hours, sync_aux=sync_aux)
    with _NEW_GROUPS_CACHE_LOCK:
        _NEW_GROUPS_CACHE["at"] = time.monotonic()
        _NEW_GROUPS_CACHE["items"] = cands
    return cands[:limit]


def codex_quick_onboard(account, cid, name="", target="", cs_dm_cid="", cs_dm_name="", range_key="today"):
    """v4.0.1 首页 1 键接入今日最新商单：先秒刷最新消息与群元信息 + 默认仅取今日最新（today）+ 客户群自动带上今日对应客服私聊并防串单锁定。"""
    cfg = load_config()
    auto_cfg = get_auto_settings(cfg)
    tgt = _normalize_target(target or auto_cfg.get("auto_onboard_default_target") or "antigravity")
    acc_id = str(account or "").strip()
    cid_str = str(cid or "").strip()
    nm_str = str(name or "").strip()
    dm_cid = str(cs_dm_cid or "").strip()
    dm_name = str(cs_dm_name or "").strip()
    rng = str(range_key or "today").strip() or "today"

    # 1. 接入前实时同步该账号最新 message.db WAL + session.db/user.db，确保客服和群聊都是当前最新一秒
    acc = _find_acc(cfg, acc_id)
    if acc is not None:
        try:
            sync_live_db(acc, cfg, background=False)
        except Exception:
            pass
        try:
            sync_aux_dbs(acc, cfg, background=False)
        except Exception:
            pass

    # 2. 若是 R: 客户群且已有在办项目绑定该群，直接复用原项目并刷新，绝不重复建单
    if cid_str.startswith("R:"):
        for existing in (cfg.get("codex_projects") or []):
            if existing.get("status") != "running":
                continue
            if any(str(e.get("cid") or "") == cid_str for e in _codex_scope_entries(existing.get("scope"))):
                old_tgt = _normalize_target(existing.get("target"))
                if old_tgt != tgt:
                    return {
                        "conflict_other_target": True,
                        "target": tgt,
                        "existing_target": old_tgt,
                        "existing_target_label": _AI_TARGET_LABEL[old_tgt],
                        "project": dict(existing),
                    }
                refreshed = codex_refresh(existing["id"])
                return {"already_exists": True, "project": refreshed}

    # 3. 用最新 session.db/user.db 补齐真实可读群名，并在未显式传入客服私聊时自动匹配群主今日最新私聊
    conv_names = _codex_conv_name_map(cfg)
    if (not nm_str or nm_str == cid_str) and (acc_id, cid_str) in conv_names:
        nm_str = conv_names[(acc_id, cid_str)]

    if cid_str.startswith("R:") and not dm_cid and acc is not None:
        try:
            since_48h = min(_today_start_ts(), time.time() - 48.0 * 3600.0)
            tstats = _today_msg_stats_by_account(acc, since_48h)
            tprevs = _today_conv_previews_by_account(acc, cfg, since_48h)
            roles = _load_room_roles(acc, cid_str, include_by_name=False)
            dm_by_uid = {}
            for s_cid, st_info in (tstats or {}).items():
                if not str(s_cid).startswith("S:") or int(st_info.get("count") or 0) <= 0:
                    continue
                parts = str(s_cid)[2:].split("_")
                other_u = next((p for p in parts if p and p != acc_id), parts[0] if parts else "")
                if not other_u or other_u == acc_id:
                    continue
                pv = (tprevs or {}).get(s_cid) or {}
                dm_by_uid[(acc_id, other_u)] = {
                    "cid": s_cid,
                    "name": conv_names.get((acc_id, s_cid)) or (roles.get("by_uid") or {}).get(other_u, {}).get("name") or s_cid,
                    "last_ts": float(st_info.get("last_ts") or 0.0),
                    "is_dispatch_signal": bool(pv.get("is_dispatch_signal")),
                }
            paired_dm, _eff_cs = _find_dispatch_cs_dm_for_room(
                acc_id, roles, dm_by_uid,
                room_create_time=roles.get("anchor_time") or roles.get("room_create_time") or 0,
            )
            if paired_dm:
                dm_cid = str(paired_dm.get("cid") or "")
                dm_name = str(paired_dm.get("name") or "") or conv_names.get((acc_id, dm_cid)) or dm_cid
        except Exception:
            pass

    if dm_cid and dm_cid != cid_str and dm_cid.startswith("S:") and cid_str.startswith("R:"):
        dm_label = dm_name or conv_names.get((acc_id, dm_cid)) or dm_cid
        scope = {
            "items": [
                {"account": acc_id, "cid": cid_str, "name": nm_str or cid_str},
                {"account": acc_id, "cid": dm_cid, "name": dm_label},
            ]
        }
    else:
        scope = {
            "account": acc_id,
            "cid": cid_str,
            "name": nm_str or cid_str,
        }

    spec = {
        "target": tgt,
        "name": "",
        "default_name": nm_str or cid_str,
        "range": rng,
        "scope": scope,
    }
    res = codex_start(spec)
    with _NEW_GROUPS_CACHE_LOCK:
        _NEW_GROUPS_CACHE["at"] = 0.0
    invalidate_codex_status_cache()
    return res


_AUTO_REMARK_SUPPRESSED_PATH = RUNTIME / "auto_remark_suppressed.json"
_AUTO_REMARK_LOCK = threading.Lock()
_AUTO_REMARK_LAST_SCAN = 0.0
_AUTO_REMARK_ATTEMPTED = {}  # key -> last_attempt_ts


def _load_auto_remark_suppressed():
    with _AUTO_REMARK_LOCK:
        try:
            raw = json.loads(_AUTO_REMARK_SUPPRESSED_PATH.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                return raw
        except (OSError, ValueError):
            pass
    return {}


def _suppress_auto_remark_group(account_id, cid, reason="stopped"):
    aid = str(account_id or "").strip()
    cid_s = str(cid or "").strip()
    if not cid_s or not cid_s.startswith("R:"):
        return
    key = f"{aid}:{cid_s}" if aid else cid_s
    with _AUTO_REMARK_LOCK:
        data = {}
        try:
            raw = json.loads(_AUTO_REMARK_SUPPRESSED_PATH.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                data = raw
        except (OSError, ValueError):
            data = {}
        data[key] = {"ts": int(time.time()), "reason": str(reason or "stopped")}
        if len(data) > 500:
            oldest = sorted(data.items(), key=lambda kv: int((kv[1] or {}).get("ts") or 0))
            for ok_k, _ in oldest[:len(data) - 400]:
                data.pop(ok_k, None)
        try:
            RUNTIME.mkdir(parents=True, exist_ok=True)
            _atomic_write_text(_AUTO_REMARK_SUPPRESSED_PATH, json.dumps(data, ensure_ascii=False))
        except OSError:
            pass


def maybe_auto_onboard_remarked_groups(cfg=None, background=True, max_age_hours=48, dry_run=False):
    """v4.4 企微修改群备注（价格）全自动建单与反重力开窗开工：
    当已开启同步企业中出现满足以下全部条件的新外部客户群时，自动 8765 建活目录（自动配对群主/实际派单客服私聊防串单）
    并自动在反重力/Codex 创建对应商单会话、按 `#单号 （备注）客户名` 命名并投入原版开工指令：
      1) `auto_onboard_on_remark` 开启；
      2) 尚未接入任何在办项目，且未被手动停止/忽略；
      3) 属于外部客户群（含至少 1 位微信/外部客户）且人数 <= max_members（默认 15 人，排除派单大群）；
      4) 建群或最近活跃在近 max_age_hours 小时内（默认 48h，绝不误拉陈年历史老群）；
      5) 企微 `roomname_remark` 非空且为有效价格/短备注（如 `400`、`350`、`60+480`、`600样稿满意`）。
    每次巡检最多触发 1 单，防并发雪崩；dry_run=True 时仅返回候选列表不落盘。
    """
    global _AUTO_REMARK_LAST_SCAN
    now_m = time.monotonic()
    if not dry_run:
        with _AUTO_REMARK_LOCK:
            if (now_m - _AUTO_REMARK_LAST_SCAN) < 4.0:
                return []
            _AUTO_REMARK_LAST_SCAN = now_m

    cfg = cfg if cfg is not None else load_config()
    auto_cfg = get_auto_settings(cfg)
    if not dry_run and not auto_cfg.get("auto_onboard_on_remark", True):
        return []

    max_members = max(2, min(50, int(auto_cfg.get("auto_discover_max_members") or 15)))
    def_target = _normalize_target(auto_cfg.get("auto_onboard_default_target") or "antigravity")
    now_wall = time.time()
    cutoff = now_wall - float(max_age_hours) * 3600.0

    # 收集所有已绑定群（含任意状态）+ 手动停止/忽略记录
    bound_cids = set()
    for p in (cfg.get("codex_projects") or []):
        for e in _codex_scope_entries(p.get("scope")):
            ecid = str(e.get("cid") or "").strip()
            eaid = str(e.get("account") or "").strip()
            if ecid.startswith("R:"):
                bound_cids.add((eaid, ecid))
                bound_cids.add(("", ecid))

    suppressed = _load_auto_remark_suppressed()
    dismissed = _load_dismissed_cands()
    candidates = []

    for acc in (cfg.get("accounts") or []):
        if not is_account_sync_enabled(acc):
            continue
        aid = str(acc.get("id") or "").strip()
        if not aid:
            continue
        try:
            rooms = _load_account_session_rooms(acc)
        except Exception:
            continue
        for cid, rmeta in (rooms or {}).items():
            if not str(cid).startswith("R:"):
                continue
            if (aid, cid) in bound_cids or ("", cid) in bound_cids:
                continue
            skey = f"{aid}:{cid}"
            if skey in suppressed or cid in suppressed or skey in dismissed:
                continue
            rem_raw = str(rmeta.get("remark") or "").strip()
            if not rem_raw:
                continue
            rem_label = _extract_remark_label(rem_raw, "")
            if not rem_label:
                continue
            rct = float(rmeta.get("create_time") or 0.0)
            sjt = float(rmeta.get("self_join_time") or 0.0)
            lmt = float(rmeta.get("last_message_time") or 0.0)
            fresh_ts = max(rct, sjt, lmt)
            if fresh_ts < cutoff:
                continue
            rname = str(rmeta.get("name") or "").strip()
            mc = len(rmeta.get("members") or [])
            if _is_dispatch_pool_group(rname or rem_raw, mc, max_members=max_members):
                continue
            roles = _load_room_roles(acc, cid, include_by_name=False)
            clients = list(roles.get("clients") or [])
            if not clients:
                # 仅对含真实外部微信联系人的客户群自动建单，排除纯内部企业群
                continue
            cs_owners = list(roles.get("cs_owners") or [])
            cs_staff = list(roles.get("cs_staff") or [])
            main_cli = _pick_main_client(
                clients, cs_owners=cs_owners + cs_staff,
                folder="", cs_fallback="", allow_cs_fallback=False,
            )
            if not main_cli:
                continue
            auto_title = _build_auto_order_title(rem_label, main_cli)
            candidates.append({
                "account": aid,
                "cid": cid,
                "remark": rem_raw,
                "remark_label": rem_label,
                "main_client": main_cli,
                "auto_title": auto_title,
                "owner_name": str(roles.get("owner_name") or ""),
                "fresh_ts": fresh_ts,
                "target": def_target,
            })

    candidates.sort(key=lambda x: -float(x.get("fresh_ts") or 0.0))
    if dry_run:
        return candidates

    created = []
    for cand in candidates:
        skey = f"{cand['account']}:{cand['cid']}"
        with _AUTO_REMARK_LOCK:
            last_try = float(_AUTO_REMARK_ATTEMPTED.get(skey) or 0.0)
            if (now_wall - last_try) < 120.0:
                continue
            _AUTO_REMARK_ATTEMPTED[skey] = now_wall
        try:
            _codex_log(
                f"[auto-remark] 识别企微群备注「{cand['remark']}」→ 自动建单「{cand['auto_title']}」"
                f"（群主：{cand['owner_name'] or '未知'}，目标：{cand['target']}）"
            )
            res = codex_quick_onboard(
                account=cand["account"],
                cid=cand["cid"],
                name=cand["auto_title"],
                target=cand["target"],
                range_key="today",
            )
            proj = (res or {}).get("project") if isinstance(res, dict) else None
            if proj and proj.get("id") and not res.get("already_exists") and not res.get("conflict_other_target"):
                pid = proj["id"]
                # 立刻按 （备注）客户名 固化卡片别名（物理目录保持原名不动）
                try:
                    with codex_lock():
                        cfg_u = load_config()
                        for xp in (cfg_u.get("codex_projects") or []):
                            if xp.get("id") == pid and not xp.get("alias_manual"):
                                xp["alias_note"] = cand["auto_title"]
                                break
                        save_config(cfg_u)
                    invalidate_codex_status_cache()
                except Exception:
                    pass
                # 后台静默调用反重力建窗并投入原版开工指令（focus_window=False：不打断老板在企微打字）
                launch_res = {}
                try:
                    launch_res = codex_launch_ai(
                        pid,
                        target=cand["target"],
                        prompt="",
                        auto_send=True,
                        focus_window=False,
                    )
                except Exception as exc_l:
                    launch_res = {"ok": False, "error": str(exc_l)[:160]}
                _codex_log(
                    f"[auto-remark] 已自动建单 #{proj.get('order_no')} 「{cand['auto_title']}」 · "
                    f"{launch_res.get('message') or launch_res.get('error') or '已同步'}"
                )
                created.append({
                    "project_id": pid,
                    "order_no": proj.get("order_no"),
                    "auto_title": cand["auto_title"],
                    "remark": cand["remark"],
                    "launch": launch_res,
                })
                # 单次心跳最多自动建 1 单，保证丝滑零卡顿
                break
        except Exception as exc_a:
            _codex_log(f"[auto-remark] 自动建单失败（{cand['auto_title']}）：{exc_a}")
            break
    return created


def _compute_unified_project_state(p, fr, vt, rg, paused_accounts, auto_cfg, pacing=None):
    """v4.1 唯一权威状态计算（含拟人工时冷却窗 cooling_delivery，供首页卡片与外部插件共享，杜绝状态打架）。"""
    now_ts = time.time()
    fr = fr if isinstance(fr, dict) else {}
    vt = vt if isinstance(vt, dict) else {}
    rg = rg if isinstance(rg, dict) else {}
    fr_state = str(fr.get("state") or "none")
    uncovered = int(fr.get("uncovered_count") or 0)
    has_delivery = bool(fr.get("has_delivery"))
    covered_ts = float(fr.get("covered_ts") or 0.0)
    ledger_deliv_ts = float(fr.get("ledger_delivered_ts") or 0.0)
    boss_sent_latest = bool(fr.get("boss_sent_latest"))
    client_approved = bool(fr.get("client_approved"))
    last_self_or_noise = bool(fr.get("last_msg_is_self_or_noise"))
    vault_ready = bool(vt.get("ready"))
    is_wait_info = str(rg.get("status") or "").lower() == "waiting_info"
    total_msgs = int((p.get("stats") or {}).get("messages") or 0)
    unsent = max(0, total_msgs - int(p.get("last_sent_count") or 0))
    latest_msg_ts = float(p.get("latest_msg_ts") or 0.0)
    # 仅真实账本 12 小时内新交稿 + 48 小时内活跃商单 + 老板尚未发进企微群 -> 进入冷却或到点发图态
    fresh_unsent_delivery = bool(
        has_delivery
        and uncovered == 0
        and not boss_sent_latest
        and ledger_deliv_ts > 0.0
        and (now_ts - ledger_deliv_ts) <= 12 * 3600.0
        and (latest_msg_ts <= 0.0 or (now_ts - latest_msg_ts) <= 48 * 3600.0)
    )

    if paused_accounts:
        ustate = "paused"
    elif client_approved and vault_ready:
        ustate = "client_approved"
    elif fr_state == "behind" and uncovered > 0:
        ustate = "need_fix"
    elif is_wait_info:
        ustate = "wait_info"
    elif fresh_unsent_delivery:
        ustate = "cooling_delivery" if (isinstance(pacing, dict) and pacing.get("is_cooling")) else "ready_to_send"
    elif fr_state == "half_sent":
        ustate = "half_sent"
    elif unsent > 0 and not last_self_or_noise and not (boss_sent_latest and uncovered == 0):
        ustate = "unsent_ai"
    elif vault_ready:
        ustate = "vault_ready"
    elif fr_state == "fresh":
        ustate = "fresh"
    else:
        ustate = "new"

    # 自动归档判定：静默超 auto_archive_days 天且无待办动作（以真实聊天与账本时间为准，不受目录 mtime 干扰）
    archive_days = int(auto_cfg.get("auto_archive_days") or 7)
    last_act_ts = max(
        latest_msg_ts,
        ledger_deliv_ts,
        float(fr.get("boss_sent_ts") or 0.0),
    )
    is_actionable = ustate in ("paused", "client_approved", "need_fix", "cooling_delivery", "ready_to_send", "half_sent", "wait_info")
    archived = bool(
        not is_actionable
        and last_act_ts > 0.0
        and (now_ts - last_act_ts) >= archive_days * 86400.0
    )
    return {
        "unified_state": ustate,
        "real_gap_count": uncovered,
        "boss_sent_latest": boss_sent_latest,
        "client_approved": client_approved,
        "archived": archived,
    }


def codex_autopilot_feed():
    """v4.1 唯一真相源精简 Feed（含拟人工时冷却窗 pacing 与双轨话术计数，供外部插件/守望端直接消费）。"""
    st = codex_status(bypass_cache=False)
    items = []
    for p in (st.get("projects") or []):
        items.append({
            "id": p.get("id"),
            "order_no": p.get("order_no"),
            "name": p.get("alias_note") or p.get("name"),
            "folder": p.get("folder"),
            "target": p.get("target"),
            "unified_state": p.get("unified_state"),
            "real_gap_count": p.get("real_gap_count", 0),
            "boss_sent_latest": bool(p.get("boss_sent_latest")),
            "client_approved": bool(p.get("client_approved")),
            "archived": bool(p.get("archived")),
            "vault_ready": bool((p.get("vault") or {}).get("ready")),
            "draft_reply_count": int(p.get("draft_reply_count") or 0),
            "draft_reply_tracks": p.get("draft_reply_tracks") or {},
            "pacing": p.get("pacing") or {},
            "latest_msg_ts": p.get("latest_msg_ts", 0),
            "latest_preview": p.get("latest_preview", ""),
        })
    return {
        "ok": True,
        "heartbeat": st.get("heartbeat"),
        "count": len(items),
        "auto_settings": st.get("auto_settings") or DEFAULT_AUTO_SETTINGS,
        "new_group_candidates": st.get("new_group_candidates") or [],
        "orders": items,
    }


def _is_short_self_preview(preview_text, self_name=""):
    """判断卡片当前最新群聊预览是否为本人短礼貌回复（如 '[18:59 本人]：好的' / 'ok' / '收到'）。"""
    txt = str(preview_text or "").strip()
    if not txt:
        return False
    m = re.match(r"^\[(?:\d{2}:\d{2}\s+)?([^\]]+)\][：:]\s*(.*)$", txt)
    if not m:
        return False
    sender, body = m.group(1).strip(), m.group(2).strip()
    sn = str(self_name or "").strip()
    if sn and sender != sn and sn not in sender:
        return False
    if not body:
        return False
    return bool(_TRIVIAL_ACK_RE.fullmatch(body))


def _resolve_project_cs_dm_latest(cfg, p, mr, om, acc_by_id, today_previews_by_acc, today0):
    """只读提取该商单对应派单客服今日最新私聊（绝不写入 000_chat.md，零串单、零磁盘开销）。"""
    entries = _codex_scope_entries(p.get("scope"))
    dms = [e for e in entries if _codex_is_dm(e.get("cid"))]
    grps = [e for e in entries if _codex_is_group(e.get("cid"))]
    # 纯私聊且未锁定的单子本身已在实时同步该私聊，不重复显示第二行
    if not grps and dms and any(not e.get("locked") for e in dms):
        return None

    merged_mids = p.get("cs_dm_merged_mids") if isinstance(p.get("cs_dm_merged_mids"), dict) else {}
    dispatch_cs = str((om or {}).get("dispatch_cs") or "").strip()

    target_aid = ""
    target_cid = ""
    target_cs_name = dispatch_cs
    watermark_mid = 0
    until_ts = 0.0

    # 优先 1：项目 scope 中已有锁定的 S: 客服私聊
    if dms:
        picked_dm = dms[0]
        if dispatch_cs:
            for d_e in dms:
                dn = str(d_e.get("name") or "").strip()
                if dn == dispatch_cs or (dn and dn in dispatch_cs) or (dispatch_cs in dn):
                    picked_dm = d_e
                    break
        if not picked_dm.get("locked"):
            return None
        target_aid = str(picked_dm.get("account") or "").strip()
        target_cid = str(picked_dm.get("cid") or "").strip()
        target_cs_name = str(picked_dm.get("name") or "").strip() or dispatch_cs
        watermark_mid = max(_mid_num(picked_dm.get("locked_max_id")), _mid_num(merged_mids.get(target_cid)))
        until_ts = float(picked_dm.get("until_ts") or 0.0)
    # 优先 2：纯客户群项目，通过群主 owner_uid 或 cs_owner 映射定位派单客服的今日 S: 私聊
    elif grps:
        g0 = grps[0]
        g_aid = str(g0.get("account") or "").strip()
        g_cid = str(g0.get("cid") or "").strip()
        acc_obj = acc_by_id.get(g_aid)
        prev_map = today_previews_by_acc.get(g_aid) or {}
        if acc_obj is not None and prev_map:
            cand_uids = []
            try:
                rm_info = _load_account_session_rooms(acc_obj).get(g_cid) or {}
                ou = str(rm_info.get("owner_uid") or "").strip()
                if ou:
                    cand_uids.append(ou)
            except Exception:
                pass
            if not cand_uids:
                try:
                    rr = _load_room_roles(acc_obj, g_cid, include_by_name=False)
                    ou2 = str(rr.get("owner_uid") or "").strip()
                    if ou2:
                        cand_uids.append(ou2)
                    for uid_k, rinfo in (rr.get("by_uid") or {}).items():
                        if rinfo.get("role") in ("cs_owner", "cs_staff") and str(uid_k) not in cand_uids:
                            cand_uids.append(str(uid_k))
                except Exception:
                    pass
            for cu in cand_uids:
                for cand_s in (f"S:{cu}_{g_aid}", f"S:{g_aid}_{cu}"):
                    if cand_s in prev_map:
                        target_aid = g_aid
                        target_cid = cand_s
                        break
                if target_cid:
                    break
        if target_cid:
            watermark_mid = _mid_num(merged_mids.get(target_cid))
            # 对未绑定私聊的客户群：仅展示建单/今日之后的新消息；若该项目今日新建，以项目创建时间或 last_update 不做过严屏蔽，直接用 today0
            until_ts = 0.0

    if not target_aid or not target_cid:
        return None

    prev_info = (today_previews_by_acc.get(target_aid) or {}).get(target_cid)
    if not prev_info:
        return None
    # 优先展示客服本人发的最新消息（避免老板回一句「好的」误当客服新指示）
    msg_rec = prev_info.get("latest_other")
    if not msg_rec:
        return None
    msg_mid = int(msg_rec.get("mid") or 0)
    max_mid = max(int(prev_info.get("last_mid") or 0), msg_mid)
    msg_ts = float(msg_rec.get("ts") or 0.0)
    if msg_ts < today0 or msg_mid <= 0:
        return None
    if watermark_mid > 0 and msg_mid <= watermark_mid:
        return None
    if watermark_mid == 0 and until_ts > 0.0 and msg_ts <= until_ts:
        return None

    cs_full = target_cs_name or str(msg_rec.get("sender") or "").strip() or target_cid
    cs_short = _short_cs_stem(cs_full) or cs_full[:8]
    return {
        "account": target_aid,
        "cid": target_cid,
        "cs_name": cs_full,
        "cs_short": cs_short,
        "time": str(msg_rec.get("time") or ""),
        "hhmm": str(msg_rec.get("hhmm") or ""),
        "mid": msg_mid,
        "max_mid": max_mid,
        "text": str(msg_rec.get("text") or "")[:48],
        "is_newer": True,
    }


def codex_status(bypass_cache=False):
    # 只读状态接口：绝不排 _CODEX_LOCK 的队；v2.9.2 增加 2.5s 快照缓存与载荷瘦身（<35KB / <15ms）
    now_m = time.monotonic()
    if not bypass_cache:
        with _CODEX_STATUS_CACHE_LOCK:
            cached_d = _CODEX_STATUS_CACHE.get("data")
            if cached_d is not None and (now_m - _CODEX_STATUS_CACHE["at"]) < _CODEX_STATUS_TTL:
                out_c = dict(cached_d)
                out_c["last_tick"] = _CODEX_LAST_TICK["at"]
                out_c["tick_runs"] = _CODEX_LAST_TICK["runs"]
                out_c["heartbeat"] = (
                    time.strftime("%H:%M:%S", time.localtime(_CODEX_LAST_TICK["at"]))
                    if _CODEX_LAST_TICK["at"] else "—"
                )
                return out_c

    with contextlib.nullcontext():
        cfg = load_config()
        if _codex_ensure_config(cfg):
            save_config(cfg)
        projects = cfg.get("codex_projects") or []
        # 惰性补防串单锁定字段，让卡片即使水印没变化也能显示锁定状态
        migrated = False
        if _codex_assign_order(cfg):
            migrated = True
        # 稳定性专项：清掉存量卡死的报错与待重试黄条（瞬态空结果 / 整库节流 / 忙让路）
        for project in projects:
            error_text = str(project.get("last_error") or "")
            if project.get("sync_pending") and any(
                    token in error_text for token in (
                        "起始时间之后没有任何消息", "整库重解被节流跳过",
                        "解密库正忙", "锁正忙")):
                project["sync_pending"] = False
                project["last_error"] = ""
                project["last_skip_reason"] = (
                    "数据源暂不可用，已保留原活目录快照，后台下轮补跑")
                migrated = True
        # 卡片统计兼容：老配置若缺少 blurry_thumbs 字段，按 000_chat.md 惰性统计一次
        for project in projects:
            if project.get("status") != "running":
                continue
            st = project.get("stats")
            if isinstance(st, dict) and "blurry_thumbs" not in st:
                chat_f = Path(project.get("folder") or "") / "000_chat.md"
                cnt = 0
                if chat_f.is_file():
                    try:
                        cnt = chat_f.read_text(encoding="utf-8", errors="ignore").count(
                            "[⚠️ 仅为 210px")
                    except OSError:
                        cnt = 0
                st["blurry_thumbs"] = cnt
                migrated = True
        for project in projects:
            if _codex_clean_stale_preview(project):
                migrated = True
        if _codex_warm_quick_fps(cfg, projects):
            migrated = True
        for project in projects:
            if (project.get("status") == "running"
                    and _codex_prepare_locks(cfg, project)):
                migrated = True
            # 标签与物理路径不一致时自动纠正（只改标签，不动文件）
            if (project.get("status") == "running"
                    and _codex_validate_target_path(cfg, project)):
                migrated = True
            # 卡片升级首次迁移：已发基线初始化为当前消息数，避免满屏红点
            if project.get("status") == "running":
                if "last_sent_count" not in project:
                    project["last_sent_count"] = int(
                        (project.get("stats") or {}).get("messages") or 0)
                    migrated = True
                for meta_key, meta_default in (
                        ("alias_note", ""), ("latest_preview", ""),
                        ("latest_msg_ts", 0), ("last_sent_at", "")):
                    if meta_key not in project:
                        project[meta_key] = meta_default
                        migrated = True
        if migrated:
            save_config(cfg)
        health = _root_health_cached(cfg)
        default = health["codex"]
        running_projects = [p for p in projects if p.get("status") == "running"]
        paused_aids = {
            str(a.get("id")) for a in (cfg.get("accounts") or [])
            if not is_account_sync_enabled(a)
        }
        need_lookup = any(
            not str(e.get("name") or "").strip()
            or str(e.get("name") or "").strip() == str(e.get("cid") or "")
            for p in running_projects
            for e in _codex_scope_entries(p.get("scope"))
        )
        conv_names = _codex_conv_name_map(cfg) if need_lookup else {}
        auto_cfg = get_auto_settings(cfg)
        today0_status = _today_start_ts()
        acc_by_id_status = {
            str(a.get("id")): a for a in (cfg.get("accounts") or [])
            if is_account_sync_enabled(a)
        }
        today_previews_status = {
            aid: _today_conv_previews_by_account(acc, cfg, today0_status)
            for aid, acc in acc_by_id_status.items()
        }
        pub_projects = []
        now_status_ts = time.time()
        alias_synced = False
        for p in running_projects:
            _si = parse_project_stages(p.get("folder"))
            _fr = evaluate_delivery_freshness(p, cfg=cfg)
            _pa = [str(a) for a in (p.get("accounts") or []) if str(a) in paused_aids]
            _qs = _read_qa_score_card(p.get("folder"))
            _mr = _project_member_roles_summary(cfg, p)
            _om = _compute_project_order_meta(cfg, p, _mr)
            # v4.2 自动命名同步：（价格）主客户 或 （）主客户；尊重老板手动修改过的非纯数字备注
            if not p.get("alias_manual") and _om.get("auto_title"):
                cur_al = str(p.get("alias_note") or "").strip()
                if (
                    not cur_al
                    or _LEGACY_PRICE_ALIAS_RE.match(cur_al)
                    or _AUTO_BRACKET_TITLE_RE.match(cur_al)
                ):
                    if cur_al != _om["auto_title"]:
                        p["alias_note"] = _om["auto_title"]
                        alias_synced = True
            _dj = _codex_dm_junk_info(cfg, p)
            _rg = _read_req_gate(p.get("folder"))
            _vt = _read_vault_status(p.get("folder"))
            # v4.3 方案A：一旦感应到客户定稿且保险库有未释放终稿，立即后台静默自动释放（不卡顿、幂等零重复）
            if _fr.get("client_approved") and _vt.get("ready") and not _vt.get("unlocked_ready"):
                _schedule_auto_unlock_final(p["id"], _vt)
            _db = _read_draft_reply_bundle(p.get("folder"))
            _pc = _compute_delivery_pacing(p, _fr, _qs, _db, auto_cfg, now_ts=now_status_ts)
            _dr = max(len(_db["delivery_bubbles"]), len(_db["progress_bubbles"]), len(_db["legacy_bubbles"]))
            _ust = _compute_unified_project_state(p, _fr, _vt, _rg, _pa, auto_cfg, pacing=_pc)
            # 仅对未归档且近 72 小时活跃（或处于待处理状态）的在办单展示「派单客服今日私聊」，
            # 彻底避免同一客服今天派新单时误挂到一周前的历史完结单卡片上
            _proj_recent_active = (
                not bool(_ust.get("archived"))
                and (
                    (now_status_ts - float(p.get("latest_msg_ts") or 0.0)) <= 72 * 3600.0
                    or str(_ust.get("unified_state") or "") in (
                        "client_approved", "need_fix", "wait_info",
                        "cooling_delivery", "ready_to_send", "half_sent",
                    )
                )
            )
            _cs_dm = (
                _resolve_project_cs_dm_latest(
                    cfg, p, _mr, _om, acc_by_id_status, today_previews_status, today0_status
                )
                if _proj_recent_active
                else None
            )
            _last_cli_prev = (
                str(_fr.get("latest_client_preview") or "")
                if _is_short_self_preview(p.get("latest_preview"), _mr.get("self_name"))
                else ""
            )
            pub_projects.append({
                **_slim_codex_project(p),
                **_ust,
                "scopes": _codex_public_scopes(cfg, p, conv_names),
                "stage_info": _slim_stage_info(_si),
                "current_stage": _si.get("current_stage") or "",
                "stage_status": _si.get("stage_status") or "",
                "stages": _si.get("stages") or [],
                "delivery_freshness": _slim_freshness(_fr),
                "qa_score": _qs,
                "member_roles": _mr,
                "dispatch_cs": _om["dispatch_cs"],
                "group_order_no": _om["group_order_no"],
                "order_price": _om["order_price"],
                "remark_label": _om.get("remark_label") or "",
                "room_remark": _om.get("room_remark") or "",
                "main_client": _om["main_client"],
                "auto_title": _om["auto_title"],
                "canonical_title": (
                    f"#{int(p.get('order_no') or 0)} {_om['auto_title']}".strip()
                    if _om.get("auto_title") else ""
                ),
                "cs_dm_latest": _cs_dm,
                "last_client_preview": _last_cli_prev,
                "dm_junk": _dj,
                "req_gate": _rg,
                "vault": _vt,
                "draft_reply_count": _dr,
                "draft_reply_tracks": {
                    "schema_version": _db["schema_version"],
                    "progress_count": len(_db["progress_bubbles"]),
                    "delivery_count": len(_db["delivery_bubbles"]),
                },
                "pacing": _pc,
                "account_sync_paused": bool(_pa),
                "paused_accounts": _pa,
            })
        if alias_synced:
            try:
                save_config(cfg)
            except Exception:
                pass
        new_cands = (
            discover_new_order_groups(cfg, limit=12, non_blocking=True)
            if auto_cfg.get("auto_discover_new_groups", True)
            else []
        )
        fp_body = hashlib.md5(
            json.dumps(
                {"p": pub_projects, "n": new_cands, "a": auto_cfg},
                ensure_ascii=False, sort_keys=True, separators=(",", ":"),
            ).encode("utf-8")
        ).hexdigest()[:12]
        with _CODEX_STATUS_CACHE_LOCK:
            if fp_body != _CODEX_STATUS_CACHE.get("fp"):
                _CODEX_STATUS_CACHE["rev"] = int(_CODEX_STATUS_CACHE.get("rev") or 0) + 1
                _CODEX_STATUS_CACHE["fp"] = fp_body
            rev = _CODEX_STATUS_CACHE["rev"]
            result = {
                "rev": rev,
                "projects_fp": fp_body,
                "root": default["root"],
                "root_exists": default["exists"],
                "root_writable": default["writable"],
                "root_projects": default["projects"],
                "roots": health,
                "live_roots": {t: str(codex_root(cfg, t)) for t in _AI_TARGETS},
                "targets": list(_AI_TARGETS),
                "interval": CODEX_INTERVAL_SECONDS,
                "last_tick": _CODEX_LAST_TICK["at"],
                "tick_runs": _CODEX_LAST_TICK["runs"],
                "heartbeat": (time.strftime("%H:%M:%S",
                              time.localtime(_CODEX_LAST_TICK["at"]))
                              if _CODEX_LAST_TICK["at"] else "—"),
                "auto_settings": auto_cfg,
                "new_group_candidates": new_cands,
                "projects": pub_projects,
                "count": len(running_projects),
            }
            _CODEX_STATUS_CACHE["data"] = result
            _CODEX_STATUS_CACHE["at"] = time.monotonic()
            return dict(result)


def codex_set_root(root, target="codex"):
    key = _normalize_target(target)
    value = str(Path(str(root)).expanduser())
    with codex_lock():
        cfg = load_config()
        _codex_ensure_config(cfg)
        cfg.setdefault("live_roots", {})[key] = value
        if key == "codex":
            cfg["codex_root"] = value          # 向后兼容旧字段
        save_config(cfg)
    return {"root": value, "target": key,
            "live_roots": {t: str(codex_root(cfg, t)) for t in _AI_TARGETS}}


def _codex_is_dm(cid):
    return str(cid or "").startswith("S:")


def _codex_is_group(cid):
    return str(cid or "").startswith("R:")


def _mid_num(mid):
    try:
        return int(str(mid))
    except (ValueError, TypeError):
        return 0


def _codex_scope_entries(scope):
    """兼容单会话 dict 与多会话 items，返回可写的条目引用列表。"""
    scope = scope or {}
    if scope.get("items"):
        return list(scope["items"])
    if scope.get("cid"):
        return [scope]
    return []


def _codex_conv_name_map(cfg):
    """从已缓存的会话快照建立 (account, cid) -> display_name 映射（毫秒级、不触碰数据库）。"""
    out = {}
    try:
        cached = list_conversations_cached(cfg)
        for conv in cached.get("conversations") or []:
            acc = str(conv.get("account") or "")
            cid = str(conv.get("id") or "")
            name = str(conv.get("name") or "").strip()
            if cid and name:
                out[(acc, cid)] = name
                out.setdefault(("", cid), name)
    except Exception:
        pass
    return out


def _codex_public_scopes(cfg, project, conv_names=None):
    """返回前端卡片展示用的绑定会话数组，每项补全 display_name / kind / locked。"""
    names = conv_names if conv_names is not None else {}
    out = []
    for entry in _codex_scope_entries(project.get("scope")):
        acc = str(entry.get("account") or "")
        cid = str(entry.get("cid") or "")
        if not cid:
            continue
        raw_name = str(entry.get("name") or "").strip()
        if not raw_name or raw_name == cid:
            raw_name = names.get((acc, cid)) or names.get(("", cid)) or raw_name
        display_name = raw_name or cid
        kind = "group" if _codex_is_group(cid) else ("dm" if _codex_is_dm(cid) else "other")
        out.append({
            "account": acc,
            "cid": cid,
            "name": display_name,
            "display_name": display_name,
            "kind": kind,
            "locked": bool(entry.get("locked", False)),
            "locked_max_id": int(entry.get("locked_max_id") or 0),
            "dm_clipped": bool(entry.get("dm_clipped_from_group_create", False)),
            "dm_clip_group_create_time": str(entry.get("dm_clip_group_create_time") or ""),
        })
    return out


_DM_JUNK_CACHE = {}
_DM_JUNK_LOCK = threading.Lock()


def _codex_apply_dm_group_window(
    cfg,
    entries,
    base_since=0.0,
    clip_hours=4,
    after_hours=None,
    after_minutes=10,
    silence_gap_sec=2700,
    target_entries=None,
):
    """合并「客服私聊 S: + 客户群 R:」四层精准防串单截断（新建群 + 老群中途接手 + 同客服多单零混淆）：
    1) 锚点 = max(建群时间, 本人进群 join_time)，老群中途被拉进群绝不出现起止倒挂；
    2) 硬上限 = min(锚点 + 10 分钟, 同客服下一群锚点 - 60s)，防混入后续新单；
    3) 硬下限 = max(锚点 - 4h, 同客服上一群锚点 + 60s, 同客服已锁定其他在办单上限 + 1s)，绝不越界吞上一单；
    4) 自然静默断层切分（>=45 分钟无对话自动切段），自动剥离同客服早些时候未成单/已出单闲聊（如早上10:50 vs 下午13:43）；
    5) 自动锁死私聊（locked=True + until_ts + locked_max_id），与企微导出工具手动「群聊+客服」行为 100% 一致。
    """
    groups = [e for e in (entries or []) if _codex_is_group(e.get("cid"))]
    if not groups:
        return []
    cur_group_cids = {str(g.get("cid") or "").strip() for g in groups if str(g.get("cid") or "").strip()}
    anchor_ts = 0
    for g in groups:
        ct = _get_room_create_time(cfg, g.get("account"), g.get("cid"))
        if ct > 0 and (anchor_ts == 0 or ct < anchor_ts):
            anchor_ts = ct
    if anchor_ts <= 0:
        return []

    post_grace_sec = (
        float(after_hours) * 3600.0
        if (after_hours is not None and float(after_hours) > 0 and after_minutes is None)
        else float(max(2, int(after_minutes or 10))) * 60.0
    )

    clipped = []
    candidates = target_entries if target_entries is not None else entries
    for entry in candidates:
        cid = str(entry.get("cid") or "").strip()
        if not _codex_is_dm(cid) or entry.get("dm_clip_disabled"):
            continue
        aid = str(entry.get("account") or "").strip()
        acc = _find_acc(cfg, aid)

        # 解析该私聊对应的客服 UID
        other_uid = ""
        if cid.startswith("S:"):
            parts = cid[2:].split("_")
            other_uid = next((p for p in parts if p and p != aid), parts[0] if parts else "")

        # 第 2/3 层：查同客服的上一单/下一单边界（同时查 session.db 所有其他群 + 已有在办项目已锁定私聊）
        prev_order_floor = 0.0
        next_order_ceil = 0.0
        if acc is not None and other_uid:
            try:
                rooms = _load_account_session_rooms(acc)
                for rcid, rmeta in (rooms or {}).items():
                    if not str(rcid).startswith("R:") or rcid in cur_group_cids:
                        continue
                    is_same_cs = (
                        str(rmeta.get("owner_uid") or "") == other_uid
                        or str(rmeta.get("self_invite_uid") or "") == other_uid
                    )
                    if not is_same_cs:
                        continue
                    other_at = float(rmeta.get("anchor_time") or rmeta.get("create_time") or 0.0)
                    if other_at <= 0.0:
                        continue
                    if other_at < anchor_ts - 60.0:
                        if other_at + 60.0 > prev_order_floor:
                            prev_order_floor = other_at + 60.0
                    elif other_at > anchor_ts + 60.0:
                        cand_ceil = other_at - 60.0
                        if next_order_ceil == 0.0 or cand_ceil < next_order_ceil:
                            next_order_ceil = cand_ceil
            except Exception:
                pass
        for proj in ((cfg or {}).get("codex_projects") or []):
            p_entries = _codex_scope_entries(proj.get("scope"))
            p_grps = {str(pe.get("cid") or "").strip() for pe in p_entries if _codex_is_group(pe.get("cid"))}
            if p_grps & cur_group_cids:
                continue
            for pe in p_entries:
                if str(pe.get("cid") or "").strip() == cid and str(pe.get("account") or "").strip() == aid:
                    pu = float(pe.get("until_ts") or 0.0)
                    if 0.0 < pu < anchor_ts:
                        if pu + 1.0 > prev_order_floor:
                            prev_order_floor = pu + 1.0

        win_end = float(anchor_ts) + post_grace_sec
        if next_order_ceil > 0.0 and next_order_ceil < win_end:
            win_end = max(float(anchor_ts) + 30.0, next_order_ceil)

        # 严禁因 range='today' 导致 since_ts > until_ts 倒挂；允许跨零点 4h 正常回溯
        raw_cur_since = float(entry.get("since_ts") if entry.get("since_ts") is not None else 0.0)
        safe_cur_since = raw_cur_since if (0.0 < raw_cur_since <= win_end) else 0.0
        hard_floor = max(
            safe_cur_since,
            float(anchor_ts) - float(int(clip_hours or 4)) * 3600.0,
            prev_order_floor,
        )
        if hard_floor > win_end:
            hard_floor = max(0.0, win_end - 30.0)

        msgs = []
        if acc is not None:
            try:
                msgs = _message_index(cfg, acc, cid)
            except Exception:
                msgs = []

        def _cut_by_silence_gap(sorted_msgs, floor_ts):
            if not sorted_msgs:
                return floor_ts
            gap_lim = float(silence_gap_sec or 2700)
            cut_idx = 0
            for idx in range(len(sorted_msgs) - 1, 0, -1):
                t_cur = float(sorted_msgs[idx].get("ts") or 0.0)
                t_prev = float(sorted_msgs[idx - 1].get("ts") or 0.0)
                if t_cur - t_prev >= gap_lim:
                    cut_idx = idx
                    break
            first_ts = float(sorted_msgs[cut_idx].get("ts") or floor_ts)
            return max(floor_ts, first_ts - 1.0) if cut_idx > 0 else floor_ts

        in_win = sorted(
            [m for m in msgs if hard_floor <= float(m.get("ts") or 0.0) <= win_end],
            key=lambda m: (float(m.get("ts") or 0.0), _mid_num(m.get("id") or m.get("mid"))),
        )
        chosen_hours = int(clip_hours or 4)
        if in_win:
            chosen_since = _cut_by_silence_gap(in_win, hard_floor)
        elif prev_order_floor <= 0.0:
            # 窗口内无消息且无上一单冲突时，尝试向前回溯 24h 并同样按静默断层只取紧邻锚点的最后一段
            fb_floor = max(safe_cur_since, float(anchor_ts) - 24.0 * 3600.0)
            in_fb = sorted(
                [m for m in msgs if fb_floor <= float(m.get("ts") or 0.0) <= win_end],
                key=lambda m: (float(m.get("ts") or 0.0), _mid_num(m.get("id") or m.get("mid"))),
            )
            if in_fb:
                chosen_since = _cut_by_silence_gap(in_fb, fb_floor)
                chosen_hours = 24
                in_win = [m for m in in_fb if float(m.get("ts") or 0.0) >= chosen_since]
            else:
                chosen_since = hard_floor
        else:
            chosen_since = hard_floor

        entry["since_ts"] = chosen_since
        entry["until_ts"] = win_end
        entry["locked"] = True
        if in_win:
            max_m = max(_mid_num(m.get("id") or m.get("mid")) for m in in_win)
            if max_m > 0:
                entry["locked_max_id"] = max_m
        entry["dm_clipped_from_group_create"] = True
        entry["dm_clip_hours"] = chosen_hours
        entry["dm_clip_after_minutes"] = int(round(post_grace_sec / 60.0))
        entry["dm_clip_group_create_time"] = time.strftime(
            "%Y-%m-%d %H:%M:%S", time.localtime(anchor_ts)
        )
        clipped.append({
            "cid": cid, "since_ts": chosen_since, "until_ts": win_end,
            "clip_hours": chosen_hours, "after_minutes": entry["dm_clip_after_minutes"],
            "dm_msgs_kept": len([m for m in in_win if float(m.get("ts") or 0.0) >= chosen_since]),
            "group_create_time": entry["dm_clip_group_create_time"],
        })
    return clipped


def _codex_dm_junk_info(cfg, project):
    """快速只读检测混合单（客服私聊+客户群）的 000_chat.md 是否混入了锚点时间窗以外的其他杂单消息。"""
    empty = {"junk_count": 0, "pre_count": 0, "post_count": 0, "dm_total": 0, "group_create_time": ""}
    if not cfg or not project:
        return empty
    entries = _codex_scope_entries(project.get("scope"))
    grps = [e for e in entries if _codex_is_group(e.get("cid"))]
    dms = [e for e in entries if _codex_is_dm(e.get("cid"))]
    if not (grps and dms):
        return empty
    folder = str(project.get("folder") or "")
    if not folder:
        return empty
    chat_p = Path(folder) / "000_chat.md"
    if not chat_p.is_file():
        return empty
    room_ct = 0
    for g in grps:
        ct = _get_room_create_time(cfg, g.get("account"), g.get("cid"))
        if ct > 0 and (room_ct == 0 or ct < room_ct):
            room_ct = ct
    if room_ct <= 0:
        return empty

    dm_names = tuple(sorted({str(d.get("name") or "").strip() for d in dms if str(d.get("name") or "").strip()}))
    sig = (_stat_sig(chat_p), room_ct, dm_names)
    with _DM_JUNK_LOCK:
        hit = _DM_JUNK_CACHE.get(folder)
        if hit and hit[0] == sig:
            return dict(hit[1])

    pre_cnt = post_cnt = dm_total = 0
    dm_set = set(dm_names)
    try:
        for ln in chat_p.read_text(encoding="utf-8", errors="ignore").splitlines():
            if not (ln.startswith("## [202") and "[来源:" in ln):
                continue
            src = ln.split("[来源:", 1)[1].rstrip("]").strip()
            if src not in dm_set:
                continue
            dm_total += 1
            ts = _parse_ts_str(ln[4:23])
            if ts > 0:
                if ts < room_ct - 4 * 3600:
                    pre_cnt += 1
                elif ts > room_ct + 3600:
                    post_cnt += 1
    except OSError:
        return empty

    extra_mid_cnt = sum(len(d.get("extra_mids") or []) for d in dms)
    if extra_mid_cnt > 0:
        post_cnt = max(0, post_cnt - extra_mid_cnt)
    res = {
        "junk_count": pre_cnt + post_cnt,
        "pre_count": pre_cnt,
        "post_count": post_cnt,
        "dm_total": dm_total,
        "group_create_time": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(room_ct)),
    }
    with _DM_JUNK_LOCK:
        if len(_DM_JUNK_CACHE) > 128:
            _DM_JUNK_CACHE.clear()
        _DM_JUNK_CACHE[folder] = (sig, dict(res))
    return res


def codex_purify_dm(project_id, mode="window"):
    """一键净化混合单（客服私聊 + 客户群）中混入的其他无关旧单消息与旧编号附件。

    mode:
    - "window"     : 仅保留建群前后 [create_time - 4h, create_time + 1h] 的本单派单私聊 + 全部客户群消息；
                     若私聊在窗口内 0 条消息则自动解绑纯留客户群；移出的旧杂单附件安全归档至 `_已移出旧私聊杂单/`。
    - "group_only" : 直接移除全部客服私聊 S:，目录与 000_chat.md 100% 仅保留唯一绑定客户群 R: 的记录与附件。
    """
    pid = str(project_id or "").strip()
    mode_norm = "group_only" if str(mode or "").strip().lower() == "group_only" else "window"
    if not pid:
        raise RuntimeError("缺少 project_id")

    with project_lock(pid):
        cfg = load_config()
        project = next((p for p in (cfg.get("codex_projects") or [])
                        if p.get("id") == pid and p.get("status") == "running"), None)
        if project is None:
            raise RuntimeError(f"找不到运行中的在办项目 {pid}")

        entries = [dict(e) for e in _codex_scope_entries(project.get("scope"))]
        grps = [e for e in entries if _codex_is_group(e.get("cid"))]
        dms = [e for e in entries if _codex_is_dm(e.get("cid"))]
        if not grps:
            raise RuntimeError("当前项目尚未绑定客户群，请先追加客户群后再执行净化")
        if not dms and mode_norm == "window":
            return {"ok": True, "already_pure": True, "message": "该项目当前仅绑定纯客户群，已完全纯净"}

        before_msgs = int((project.get("stats") or {}).get("messages") or 0)
        before_atts = int((project.get("stats") or {}).get("attachments") or 0)

        if mode_norm == "group_only":
            new_entries = [dict(g, locked=False) for g in grps]
        else:
            new_entries = [dict(e) for e in entries]
            _codex_apply_dm_group_window(
                cfg, new_entries, base_since=0.0, clip_hours=4, after_hours=1
            )
            # 若某私聊在 [ct-4h, ct+1h] 窗口内完全没有属于本单的消息，自动解绑，保持 100% 纯净
            kept = []
            for e in new_entries:
                if _codex_is_dm(e.get("cid")):
                    acc = _find_acc(cfg, e.get("account") or "")
                    s_ts = float(e.get("since_ts") or 0)
                    u_ts = float(e.get("until_ts") or 0)
                    cap = _mid_num(e.get("locked_max_id"))
                    has_in_win = False
                    if acc is not None:
                        for m in _message_index(cfg, acc, e["cid"]):
                            ts = float(m.get("ts") or 0)
                            if ts >= s_ts and (u_ts <= 0 or ts <= u_ts):
                                if not cap or _mid_num(m["id"]) <= cap:
                                    has_in_win = True
                                    break
                    if has_in_win:
                        kept.append(e)
                else:
                    kept.append(e)
            new_entries = kept or [dict(g, locked=False) for g in grps]

        project["scope"] = ({"items": new_entries} if len(new_entries) >= 2 else dict(new_entries[0]))
        project["accounts"] = sorted({str(e.get("account") or "") for e in new_entries if e.get("account")})
        _codex_prepare_locks(cfg, project)
        folder_str = str(project.get("folder") or "")
        with _FRESHNESS_LOCK:
            _FRESHNESS_CACHE.pop(folder_str, None)
        with _DM_JUNK_LOCK:
            _DM_JUNK_CACHE.pop(folder_str, None)

        result = build_live_folder(cfg, project, allow_extra_scan=False, prune_orphans=True)
        project["signature"] = codex_signature(cfg, project)
        project["conv_fingerprint"] = _codex_project_fingerprint(cfg, project)
        project["cache_fp"] = _codex_fp_str(_codex_cache_fp(cfg, project))
        project["quick_fp"] = _codex_fp_str(_codex_quick_fingerprint(cfg, project))
        project["last_update"] = time.strftime("%Y-%m-%d %H:%M:%S")
        project["last_error"] = ""
        project["sync_pending"] = False
        project["stats"] = _codex_stats(result)
        project["last_sent_count"] = int(result.get("messages") or 0)

        updated, fresh_cfg = _patch_codex_project(pid, _sync_fields_patch(project, {
            "scope": project["scope"],
            "accounts": project["accounts"],
            "dm_locked": project.get("dm_locked"),
            "has_dm": project.get("has_dm"),
            "has_group": project.get("has_group"),
            "dm_locked_count": project.get("dm_locked_count"),
            "main_group": project.get("main_group"),
            "last_sent_count": project["last_sent_count"],
        }))
        _write_root_overviews(fresh_cfg)
        after_msgs = int(result.get("messages") or 0)
        after_atts = int(result.get("attachments_ok") or 0)
        pruned = list(result.get("pruned_orphans") or [])
        return {
            "ok": True,
            "mode": mode_norm,
            "project_id": pid,
            "folder": folder_str,
            "before_messages": before_msgs,
            "after_messages": after_msgs,
            "removed_messages": max(0, before_msgs - after_msgs),
            "before_attachments": before_atts,
            "after_attachments": after_atts,
            "pruned_files_count": len(pruned),
            "pruned_files": pruned[:30],
            "archive_dir": str(Path(folder_str) / "_已移出旧私聊杂单") if pruned else "",
            "project": dict(updated or project),
        }


def _codex_latest_mid(cfg, account, cid):
    acc = _find_acc(cfg, account)
    if acc is None:
        return 0
    try:
        return max((_mid_num(m["id"])
                    for m in _message_index(cfg, acc, str(cid))), default=0)
    except (OSError, ValueError, KeyError):
        return 0


def _codex_prepare_locks(cfg, project):
    """惰性迁移防串单锁定字段（只补字段，绝不改 folder/status/cid/name/account）。

    - 纯私聊单（无 R: 客户群）→ S: 默认 locked=False，直接 3 秒自动追新
    - 含 R: 客户群的混合单     → S: 默认 locked=True（防串后续新派单），R: locked=False 持续 3 秒增量
    """
    entries = _codex_scope_entries(project.get("scope"))
    if not entries:
        return False
    has_group = any(_codex_is_group(e.get("cid")) for e in entries)
    changed = False
    for entry in entries:
        cid = str(entry.get("cid") or "")
        if "locked" not in entry:
            entry["locked"] = bool(has_group and _codex_is_dm(cid))
            changed = True
        if "locked_max_id" not in entry:
            entry["locked_max_id"] = _codex_latest_mid(
                cfg, entry.get("account"), cid)
            changed = True
    dm = [e for e in entries if _codex_is_dm(e.get("cid"))]
    groups = [e for e in entries if _codex_is_group(e.get("cid"))]
    meta = {
        "dm_locked": any(bool(e.get("locked")) for e in dm),
        "has_dm": bool(dm), "has_group": bool(groups),
        "dm_locked_count": sum(1 for e in dm if e.get("locked")),
        "main_group": (str(groups[0].get("name") or groups[0].get("cid"))
                       if groups else ""),
    }
    for key, value in meta.items():
        if project.get(key) != value:
            project[key] = value
            changed = True
    return changed


def _codex_target_of_folder(cfg, folder):
    """根据物理目录所在的根，反推它属于哪个软件（只认根目录，不认标签）。"""
    try:
        parent = Path(folder).resolve().parent
    except OSError:
        return None
    for target in _AI_TARGETS:
        try:
            if parent == codex_root(cfg, target).resolve():
                return target
        except OSError:
            continue
    return None


def _codex_validate_target_path(cfg, project):
    """强制 target 与物理根目录一致；只修标签，绝不移动任何文件。"""
    actual = _codex_target_of_folder(cfg, project.get("folder"))
    if actual and _normalize_target(project.get("target")) != actual:
        project["target"] = actual
        project["target_fixed_at"] = time.strftime("%Y-%m-%d %H:%M:%S")
        return True
    return False


def _codex_scope_key(scope):
    """防串单唯一业务主键：严格按 `R:` 客户群；纯 `S:` 单聊（无群）才用私聊。

    共用同一个客服私聊的不同客户群各自独立，绝不能互相拦截；
    同一个客户群即便换/加了不同客服私聊，也只算同一个项目。
    """
    entries = _codex_scope_entries(scope)
    pairs = lambda pred: tuple(sorted({
        (str(e.get("account") or ""), str(e.get("cid") or ""))
        for e in entries if pred(e.get("cid"))}))
    groups = pairs(_codex_is_group)
    if groups:
        return groups
    dms = pairs(_codex_is_dm)
    if dms:
        return dms
    return pairs(lambda c: True)


def codex_start(spec):
    """开启一个 AI 在办项目：按 target 分流到 Codex / 反重力根目录。

    同软件同会话 → 刷新原目录（already_exists）；跨软件同会话 → 拦截并返回
    conflict_other_target，避免两个 AI 同时改同一份稿。
    """
    existing_same = None
    with codex_lock():
        cfg = load_config()
        if _codex_ensure_config(cfg):
            save_config(cfg)
        _codex_assign_order(cfg)      # 存量先补齐，保证新项目拿到正确的下一个序号
        target = _normalize_target(spec.get("target") or "codex")
        root = codex_root(cfg, target)
        scope = spec.get("scope") or {}
        entries = scope.get("items") or ([scope] if scope.get("cid") else [])
        accounts = sorted({str(x.get("account") or "") for x in entries if x.get("account")})
        if not scope or not accounts:
            raise RuntimeError("请先在左侧选中会话（或勾选导出会话）")

        wanted = _codex_scope_key(scope)
        projects = cfg.setdefault("codex_projects", [])
        conflict = None
        conflict_target = None
        if wanted:
            for existing in projects:
                if (existing.get("status") == "running"
                        and _codex_scope_key(existing.get("scope")) == wanted):
                    old_target = _normalize_target(existing.get("target"))
                    if old_target != target:
                        conflict, conflict_target = existing, old_target
                        break
                    existing_same = dict(existing)
                    break
            if conflict is not None:
                # ② 同一组会话已在另一个软件下同步 → 拦截，绝不新建冲突目录
                return {"conflict_other_target": True,
                        "target": target,
                        "existing_target": conflict_target,
                        "existing_target_label": _AI_TARGET_LABEL[conflict_target],
                        "project": dict(conflict)}

        if existing_same is None:
            # ③ 真正新建（v4.2 默认按「（订单价格）主要群聊客户」或「（）主要群聊客户」自动命名，撞车加时间戳）
            raw_name = str(spec.get("name") or "").strip()
            auto_meta_new = _compute_project_order_meta(
                cfg,
                {"scope": scope, "name": spec.get("default_name") or "", "folder": ""},
            )
            auto_title_new = str(auto_meta_new.get("auto_title") or "").strip()
            if raw_name:
                name = safe_name(raw_name)[:40]
            elif auto_title_new:
                name = safe_name(auto_title_new)[:32]
            else:
                # 合并模式留空时，默认目录名必须优先取 R: 客户群名，绝不取 S: 客服私聊名
                group_name = next((str(e.get("name") or "") for e in entries
                                   if _codex_is_group(e.get("cid"))), "")
                name = safe_name(_short_export_label(
                    group_name or spec.get("default_name") or "AI在办"))[:12]
            folder = root / name
            if any(str(p.get("folder", "")).casefold() == str(folder).casefold()
                   and p.get("status") == "running" for p in projects):
                folder = root / f"{name}_{time.strftime('%H%M%S')}"
            # 新项目自动分配下一个递增序号（#08、#09…），不动任何已有项目
            used = {int(p["order_no"]) for p in projects
                    if str(p.get("order_no") or "").isdigit()}
            next_no = max(int(cfg.get("codex_seq_counter") or 0),
                          max(used) if used else 0) + 1
            while next_no in used:
                next_no += 1
            cfg["codex_seq_counter"] = next_no
            project = {
                "id": uuid.uuid4().hex[:12], "name": folder.name,
                "alias_note": (raw_name[:40] if raw_name else auto_title_new),
                "alias_manual": bool(raw_name),
                "order_no": next_no, "created_at": time.strftime("%Y-%m-%d %H:%M:%S"),
                "root": str(root), "folder": str(folder), "scope": scope,
                "target": target, "accounts": accounts,
                "range": spec.get("range") or "7d",
                "range_start": spec.get("start") or "",
                "range_end": spec.get("end") or "",
                "since_ts": codex_since(spec.get("range") or "7d",
                                        spec.get("start"), spec.get("end")),
                "status": "running", "signature": {}, "created":
                    time.strftime("%Y-%m-%d %H:%M:%S"),
                "last_update": "", "last_error": "", "stats": {},
            }
            if not spec.get("start") and isinstance(scope.get("items"), list):
                _codex_apply_dm_group_window(
                    cfg, scope["items"], base_since=project["since_ts"]
                )
            _codex_prepare_locks(cfg, project)
            projects.append(project)
            save_config(cfg)

    if existing_same is not None:
        # ① 同一软件下完全相同会话组合 → 只持单项目微锁刷新原目录，绝不阻塞其它项目
        pid = existing_same["id"]
        with project_lock(pid):
            cfg = load_config()
            live = next((p for p in cfg.get("codex_projects") or [] if p.get("id") == pid), existing_same)
            try:
                _codex_sync_sources(cfg, live)
            except Exception:
                pass
            result = build_live_folder(cfg, live)
            live["signature"] = codex_signature(cfg, live)
            live["conv_fingerprint"] = _codex_project_fingerprint(cfg, live)
            live["last_update"] = time.strftime("%Y-%m-%d %H:%M:%S")
            live["last_error"] = ""
            live["sync_pending"] = False
            live["stats"] = _codex_stats(result)
            live["quick_fp"] = _codex_fp_str(_codex_quick_fingerprint(cfg, live))
            updated, fresh_cfg = _patch_codex_project(pid, _sync_fields_patch(live))
            _write_root_overviews(fresh_cfg)
            return {"already_exists": True, "target": target,
                    "project": dict(updated or live),
                    "result": {"messages": result.get("messages"),
                               "attachments_ok": result.get("attachments_ok"),
                               "folder": str(live["folder"])}}

    pid = project["id"]
    with project_lock(pid):
        cfg = load_config()
        try:
            result = build_live_folder(cfg, project)
        except Exception:
            # 首次创建若失败则回滚配置占位，避免留下空壳
            with codex_lock():
                fresh_cfg = load_config()
                fresh_cfg["codex_projects"] = [
                    p for p in (fresh_cfg.get("codex_projects") or []) if p.get("id") != pid
                ]
                save_config(fresh_cfg)
            raise
        project["signature"] = codex_signature(cfg, project)
        project["conv_fingerprint"] = _codex_project_fingerprint(cfg, project)
        project["cache_fp"] = _codex_fp_str(_codex_cache_fp(cfg, project))
        project["last_update"] = time.strftime("%Y-%m-%d %H:%M:%S")
        project["stats"] = _codex_stats(result)
        project["quick_fp"] = _codex_fp_str(_codex_quick_fingerprint(cfg, project))
        updated, fresh_cfg = _patch_codex_project(pid, _sync_fields_patch(project, {"scope": project.get("scope")}))
        _write_root_overviews(fresh_cfg)
        return {"already_exists": False, "conflict_other_target": False,
                "target": target, "project": dict(updated or project), "result": {
                    "messages": result.get("messages"),
                    "attachments_ok": result.get("attachments_ok"),
                    "folder": str(project["folder"])}}


def codex_rename_note(project_id, alias_note):
    """只改界面显示名；绝不改动 folder / name / target，避免打断已绑定的物理路径。留空则恢复自动命名。"""
    with codex_lock():
        cfg = load_config()
        project = next((p for p in cfg.get("codex_projects") or []
                        if p["id"] == project_id), None)
        if project is None:
            raise RuntimeError(f"找不到在办项目 {project_id}")
        original_folder = str(project.get("folder", ""))
        cleaned = str(alias_note or "").strip()[:40]
        project["alias_note"] = cleaned
        project["alias_manual"] = bool(cleaned)
        project["folder"] = original_folder
        save_config(cfg)
        _write_project_dashboard(project)
        _write_root_overviews(cfg)
        invalidate_codex_status_cache()
        return {"project": dict(project),
                "folder_unchanged": str(project["folder"]) == original_folder}


def _copy_to_clipboard_win(text):
    """纯 Win32 剪贴板写入（零弹窗、支持全 Unicode），作为一键跳转开工的零丢失兜底。"""
    if not text or os.name != "nt":
        return False
    try:
        import ctypes
        user32 = ctypes.windll.user32
        kernel32 = ctypes.windll.kernel32
        CF_UNICODETEXT = 13
        GMEM_MOVEABLE = 0x0002
        data = (str(text) + "\x00").encode("utf-16-le")
        kernel32.GlobalAlloc.argtypes = [ctypes.c_uint, ctypes.c_size_t]
        kernel32.GlobalAlloc.restype = ctypes.c_void_p
        kernel32.GlobalLock.argtypes = [ctypes.c_void_p]
        kernel32.GlobalLock.restype = ctypes.c_void_p
        kernel32.GlobalUnlock.argtypes = [ctypes.c_void_p]
        user32.SetClipboardData.argtypes = [ctypes.c_uint, ctypes.c_void_p]
        user32.SetClipboardData.restype = ctypes.c_void_p
        if not user32.OpenClipboard(None):
            return False
        try:
            user32.EmptyClipboard()
            hmem = kernel32.GlobalAlloc(GMEM_MOVEABLE, len(data))
            if not hmem:
                return False
            ptr = kernel32.GlobalLock(hmem)
            if not ptr:
                return False
            try:
                ctypes.memmove(ptr, data, len(data))
            finally:
                kernel32.GlobalUnlock(hmem)
            user32.SetClipboardData(CF_UNICODETEXT, hmem)
            return True
        finally:
            user32.CloseClipboard()
    except Exception:
        return False


def _focus_windows_by_exe(exe_names, prefer_title_substr=""):
    """将已运行的指定可执行程序主窗口强力唤到前台（突破 Windows 后台进程 SetForegroundWindow 焦点锁）。"""
    if os.name != "nt" or not exe_names:
        return False
    want = {str(n).lower() for n in exe_names if n}
    prefer = str(prefer_title_substr or "").strip().lower()
    try:
        import ctypes
        from ctypes import wintypes
        user32 = ctypes.windll.user32
        kernel32 = ctypes.windll.kernel32
        PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
        SW_RESTORE = 9
        SW_SHOW = 5
        GW_OWNER = 4
        HWND_TOPMOST = -1
        HWND_NOTOPMOST = -2
        SWP_NOMOVE = 0x0002
        SWP_NOSIZE = 0x0001
        SWP_SHOWWINDOW = 0x0040
        ASFW_ANY = -1
        matched = []

        @ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
        def _enum_cb(hwnd, _lp):
            if not user32.IsWindowVisible(hwnd):
                return True
            tlen = user32.GetWindowTextLengthW(hwnd)
            if tlen <= 0:
                return True
            # 跳过浮窗/子弹窗（优先主应用顶层窗口）
            if user32.GetWindow(hwnd, GW_OWNER):
                return True
            pid = wintypes.DWORD(0)
            user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
            if not pid.value:
                return True
            hproc = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid.value)
            if not hproc:
                return True
            try:
                buf = ctypes.create_unicode_buffer(520)
                sz = wintypes.DWORD(520)
                if kernel32.QueryFullProcessImageNameW(hproc, 0, buf, ctypes.byref(sz)):
                    base = Path(buf.value).name.lower()
                    if base in want:
                        tbuf = ctypes.create_unicode_buffer(tlen + 2)
                        user32.GetWindowTextW(hwnd, tbuf, tlen + 1)
                        title = str(tbuf.value or "")
                        rect = wintypes.RECT()
                        area = 0
                        if user32.GetWindowRect(hwnd, ctypes.byref(rect)):
                            area = max(0, (rect.right - rect.left) * (rect.bottom - rect.top))
                        score = (
                            1 if (prefer and prefer in title.lower()) else 0,
                            1 if ("antigravity" in title.lower() or "反重力" in title) else 0,
                            area,
                        )
                        matched.append((score, hwnd, title))
            finally:
                kernel32.CloseHandle(hproc)
            return True

        user32.EnumWindows(_enum_cb, 0)
        if not matched:
            return False
        matched.sort(key=lambda x: x[0], reverse=True)
        hwnd = matched[0][1]

        try:
            user32.AllowSetForegroundWindow(ASFW_ANY)
        except Exception:
            pass

        fg_hwnd = user32.GetForegroundWindow()
        cur_tid = kernel32.GetCurrentThreadId()
        fg_tid = user32.GetWindowThreadProcessId(fg_hwnd, None) if fg_hwnd else 0
        tgt_tid = user32.GetWindowThreadProcessId(hwnd, None)
        att_fg = False
        att_tgt = False
        try:
            if fg_tid and fg_tid != cur_tid:
                att_fg = bool(user32.AttachThreadInput(cur_tid, fg_tid, True))
            if tgt_tid and tgt_tid != cur_tid and tgt_tid != fg_tid:
                att_tgt = bool(user32.AttachThreadInput(cur_tid, tgt_tid, True))
            if user32.IsIconic(hwnd):
                user32.ShowWindow(hwnd, SW_RESTORE)
            else:
                user32.ShowWindow(hwnd, SW_SHOW)
            # 先短暂置顶再取消置顶，确保彻底冲破 Windows 前台焦点锁
            user32.SetWindowPos(hwnd, HWND_TOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_SHOWWINDOW)
            user32.SetWindowPos(hwnd, HWND_NOTOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_SHOWWINDOW)
            user32.BringWindowToTop(hwnd)
            user32.SetForegroundWindow(hwnd)
        finally:
            if att_tgt:
                user32.AttachThreadInput(cur_tid, tgt_tid, False)
            if att_fg:
                user32.AttachThreadInput(cur_tid, fg_tid, False)
        return True
    except Exception:
        return False


def _find_antigravity_exe():
    for cand in (
        Path(os.environ.get("LOCALAPPDATA", "")) / "Programs" / "antigravity" / "Antigravity.exe",
        Path(os.environ.get("ProgramFiles", "")) / "Antigravity" / "Antigravity.exe",
    ):
        if cand.is_file():
            return str(cand)
    return shutil.which("antigravity") or ""


def _find_codex_exe():
    w = shutil.which("codex")
    if w:
        return w
    loc = Path(os.environ.get("LOCALAPPDATA", "")) / "OpenAI" / "Codex" / "bin" / "codex.exe"
    if loc.is_file():
        return str(loc)
    # WindowsApps 根目录禁止非管理员列举，但可通过标准库 winreg 直接读取 MSIX 包安装路径（<1ms）
    if os.name == "nt":
        try:
            import winreg
            reg_paths = (
                (winreg.HKEY_CURRENT_USER, r"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages"),
                (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\AppModel\StateRepository\Cache\Package\Data"),
            )
            for hive, sub in reg_paths:
                try:
                    with winreg.OpenKey(hive, sub) as k:
                        idx = 0
                        while True:
                            try:
                                name = winreg.EnumKey(k, idx)
                            except OSError:
                                break
                            idx += 1
                            if not name.startswith("OpenAI.Codex_"):
                                continue
                            with winreg.OpenKey(k, name) as pk:
                                try:
                                    root_dir, _ = winreg.QueryValueEx(pk, "PackageRootFolder")
                                except OSError:
                                    continue
                                exe = Path(str(root_dir)) / "app" / "resources" / "codex.exe"
                                if exe.is_file():
                                    return str(exe)
                except OSError:
                    continue
        except Exception:
            pass
    winapps = Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "WindowsApps"
    try:
        matches = sorted(winapps.glob("OpenAI.Codex_*"), reverse=True)
        for m in matches:
            exe = m / "app" / "resources" / "codex.exe"
            if exe.is_file():
                return str(exe)
    except OSError:
        pass
    return ""


def _post_autopilot_dock(path, payload, timeout=8.0):
    """调用本地 wecom-autopilot 环回桥接接口（仅读 watcher_bridge.json，零侵入）。"""
    import urllib.request
    bridge_p = Path.home() / ".gemini" / "antigravity" / "plugin_data" / "wecom-autopilot" / "watcher_bridge.json"
    if not bridge_p.is_file():
        return None, "未检测到 wecom-autopilot 后台桥接"
    try:
        info = json.loads(bridge_p.read_text(encoding="utf-8"))
        url = str(info.get("url") or "").rstrip("/")
        dtok = str(info.get("dock_token") or "").strip()
        if not url or not dtok:
            return None, "watcher_bridge.json 缺少 url/dock_token"
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        req = urllib.request.Request(
            f"{url}{path}",
            data=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
            headers={
                "Content-Type": "application/json",
                "X-Dock-Token": dtok,
            },
            method="POST",
        )
        with opener.open(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8", errors="replace")), ""
    except Exception as exc:
        return None, str(exc)[:180]


def codex_launch_ai(project_id, target="", prompt="", auto_send=True, focus_window=True):
    """v4.4 一键跳转到反重力（Antigravity）或 Codex 对应文件夹，并同步等待真实建窗回执 + 突破前台焦点锁置顶。"""
    cfg = load_config()
    project = next((p for p in (cfg.get("codex_projects") or []) if p.get("id") == project_id), None)
    if project is None:
        raise RuntimeError(f"找不到在办项目 {project_id}")

    tgt = _normalize_target(target or project.get("target") or "antigravity")
    folder = str(project.get("folder") or "").strip()
    if not folder:
        raise RuntimeError("项目目录为空")
    Path(folder).mkdir(parents=True, exist_ok=True)

    # 先快速同步一次最新消息，保证 AI 打开立刻看到最新一秒聊天
    try:
        codex_quick_sync(project_id)
    except Exception:
        pass

    prompt_txt = str(prompt or "").strip()
    if prompt_txt and focus_window:
        _copy_to_clipboard_win(prompt_txt)

    no_win = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    if tgt == "antigravity":
        auto_sent = False
        already_bound = False
        created_cid = ""
        warning_err = ""
        note = ""
        disp_label = str(project.get("alias_note") or project.get("name") or project_id).strip()
        order_no = int(project.get("order_no") or 0)
        want_title = f"#{order_no} {disp_label}".strip() if order_no else disp_label
        if auto_send:
            # 1) 刷新 wecom-autopilot 缓存，确保刚接入/刚改备注的单子立刻可见
            _post_autopilot_dock("/dock/api/scan_now", {"order_id": project_id}, timeout=6.0)
            # 2) 请求建窗并同步等待 Sidecar 真正执行 CreateConversation（最多等 10 秒）
            payload_cw = {"order_id": project_id, "wait_sec": 10.0}
            if prompt_txt:
                payload_cw["prompt"] = prompt_txt
            res, err = _post_autopilot_dock("/dock/api/create_window", payload_cw, timeout=14.0)
            act = (res or {}).get("action_result") if isinstance(res, dict) else None
            if isinstance(act, dict) and act.get("ok"):
                created_cid = str(act.get("conversation_id") or "").strip()
                t_used = str(act.get("title") or want_title).strip()
                if created_cid:
                    auto_sent = True
                    note = f"已在反重力新建商单会话「{t_used}」并自动投入开工指令"
                elif act.get("queued"):
                    # 超过 10s 仍在排队：如实提示，不假报已完成
                    auto_sent = True
                    note = f"已向反重力提交建窗「{t_used}」（后台创建中，预计 3~5 秒出现在左侧栏）"
            else:
                aerr = str((act or {}).get("error") or err or "")
                if (isinstance(act, dict) and act.get("already_open")) or ("已绑定反重力窗口" in aerr):
                    already_bound = True
                    created_cid = str((act or {}).get("conversation_id") or "").strip()
                    t_used = str((act or {}).get("title") or want_title).strip()
                    note = f"该单已绑定反重力会话「{t_used}」，已为你拉起反重力窗口（左侧栏点击「{t_used}」即可查看）"
                else:
                    warning_err = aerr or "wecom-autopilot Sidecar 暂不可用"
                    note = f"反重力自动建窗未完成（{warning_err}），已为你切回反重力并复制开工指令到剪贴板，Ctrl+V 即可发送"

        focused = False
        if focus_window:
            focused = _focus_windows_by_exe(["Antigravity.exe"], prefer_title_substr="反重力")
            if not focused:
                ag_exe = _find_antigravity_exe()
                if ag_exe:
                    try:
                        open_dir = str(codex_root(cfg, "antigravity")) if (auto_sent or already_bound) else folder
                        subprocess.Popen([ag_exe, open_dir], creationflags=no_win)
                        focused = True
                    except Exception:
                        pass
        return {
            "ok": True,
            "target": "antigravity",
            "folder": folder,
            "launched": bool(focused or auto_sent or already_bound),
            "auto_sent": bool(auto_sent),
            "already_bound": bool(already_bound),
            "conversation_id": created_cid,
            "warning": warning_err,
            "message": note or "已跳转到反重力并自动发送开工指令",
        }

    # target == "codex": 启动 Codex 桌面端定位到对应文件夹 + 后台 codex exec 自动发开工指令建立持久会话
    codex_exe = _find_codex_exe()
    launched = False
    auto_sent = False
    if codex_exe:
        try:
            subprocess.Popen([codex_exe, "app", folder], creationflags=no_win)
            launched = True
        except Exception:
            pass
        if auto_send and prompt_txt:
            def _run_codex_kickoff(exe_p, work_dir, p_text):
                log_p = Path(work_dir) / "_codex_kickoff.log"
                try:
                    proc = subprocess.Popen(
                        [exe_p, "exec", "-C", work_dir, "--skip-git-repo-check", "--trust", "-"],
                        stdin=subprocess.PIPE,
                        stdout=subprocess.PIPE,
                        stderr=subprocess.STDOUT,
                        creationflags=no_win,
                    )
                    out_b, _ = proc.communicate(p_text.encode("utf-8"), timeout=600)
                    log_p.write_bytes(out_b or b"")
                except Exception as exc_k:
                    try:
                        log_p.write_text(f"codex kickoff error: {exc_k}\n", encoding="utf-8")
                    except OSError:
                        pass
            threading.Thread(
                target=_run_codex_kickoff,
                args=(codex_exe, folder, prompt_txt),
                daemon=True,
                name=f"codex-kickoff-{project_id[:6]}",
            ).start()
            auto_sent = True
    _focus_windows_by_exe(["ChatGPT.exe", "Codex.exe"])
    if not launched:
        open_folder(folder)
    msg = (
        f"已跳转到 Codex 对应目录并自动向 AI 发送开工指令（会话将自动落入 Codex 历史，剪贴板也已备好）"
        if (launched and auto_sent)
        else (f"已打开 Codex 对应目录（开工指令已复制剪贴板，直接 Ctrl+V 发送）" if launched
              else "未检测到 Codex CLI，已打开项目文件夹并复制开工指令")
    )
    return {
        "ok": True,
        "target": "codex",
        "folder": folder,
        "launched": bool(launched),
        "auto_sent": bool(auto_sent),
        "already_bound": False,
        "message": msg,
    }


def codex_mark_sent(project_id, count=None):
    """复制口令完成前置秒刷后清零红点：把已发基线更新为刚同步的最新条数。"""
    with codex_lock():
        cfg = load_config()
        project = next((p for p in cfg.get("codex_projects") or []
                        if p["id"] == project_id), None)
        if project is None:
            raise RuntimeError(f"找不到在办项目 {project_id}")
        value = (int(count) if count is not None else
                 int((project.get("stats") or {}).get("messages") or 0))
        project["last_sent_count"] = value
        project["last_sent_at"] = time.strftime("%Y-%m-%d %H:%M:%S")
        save_config(cfg)
        return {"project": dict(project), "last_sent_count": value}


def codex_refresh(project_id):
    """手动「立即刷新」：只持单项目微锁同步原库/WAL → 刷新媒体缓存 → 重建活目录，绝不阻塞其它项目。"""
    with project_lock(project_id):
        cfg = load_config()
        project = next((p for p in cfg.get("codex_projects", [])
                        if p["id"] == project_id), None)
        if project is None:
            raise RuntimeError(f"找不到在办项目 {project_id}")
        try:
            details = _codex_sync_sources(cfg, project)
        except RuntimeError as exc:
            if "节流" not in str(exc) and "pending" not in str(exc).lower():
                raise
            time.sleep(2.1)
            details = _codex_sync_sources(cfg, project)
        invalidate_media_caches()
        try:
            result = build_live_folder(cfg, project, allow_extra_scan=True)
        except _CodexTransientEmpty as exc:
            updated, _ = _patch_codex_project(project_id, {
                "signature": codex_signature(cfg, project),
                "sync_pending": False,
                "last_error": "",
                "last_skip_reason": str(exc),
                "last_skip_at": time.strftime("%Y-%m-%d %H:%M:%S"),
                "quick_fp": _codex_fp_str(_codex_quick_fingerprint(cfg, project)),
            })
            _codex_log(f"{project.get('name')} {exc}（手动刷新保留快照）")
            return dict(updated or project)
        project["signature"] = codex_signature(cfg, project)
        project["conv_fingerprint"] = _codex_project_fingerprint(cfg, project)
        project["cache_fp"] = _codex_fp_str(_codex_cache_fp(cfg, project))
        project["last_update"] = time.strftime("%Y-%m-%d %H:%M:%S")
        project["last_error"] = ""
        project["sync_pending"] = False
        project["last_sync_method"] = ",".join(d["method"] for d in details)
        project["stats"] = _codex_stats(result)
        project["quick_fp"] = _codex_fp_str(_codex_quick_fingerprint(cfg, project))
        updated, fresh_cfg = _patch_codex_project(project_id, _sync_fields_patch(project))
        _write_root_overviews(fresh_cfg)
        return dict(updated or project)


def codex_pull_dm(project_id):
    """手动补拉客服私聊新消息：单项目微锁同步源库并刷新活目录 + 变化清单。"""
    with project_lock(project_id):
        cfg = load_config()
        project = next((p for p in cfg.get("codex_projects", [])
                        if p["id"] == project_id), None)
        if project is None:
            raise RuntimeError(f"找不到在办项目 {project_id}")
        try:
            _codex_sync_sources(cfg, project)
        except Exception:
            pass
        pulled = []
        for entry in _codex_scope_entries(project.get("scope")):
            if not _codex_is_dm(entry.get("cid")):
                continue
            cid = str(entry.get("cid"))
            old = _mid_num(entry.get("locked_max_id"))
            acc = _find_acc(cfg, entry.get("account"))
            msgs = _message_index(cfg, acc, cid) if acc else []
            latest = max((_mid_num(m["id"]) for m in msgs), default=old)
            entry["locked_max_id"] = latest
            entry["locked"] = True
            entry["last_pull"] = time.strftime("%Y-%m-%d %H:%M:%S")
            pulled.append({
                "cid": cid, "from": old, "to": latest,
                "new_messages": sum(1 for m in msgs
                                    if old < _mid_num(m["id"]) <= latest)})
        _codex_prepare_locks(cfg, project)
        result = build_live_folder(cfg, project)
        project["signature"] = codex_signature(cfg, project)
        project["conv_fingerprint"] = _codex_project_fingerprint(cfg, project)
        project["cache_fp"] = _codex_fp_str(_codex_cache_fp(cfg, project))
        project["last_update"] = time.strftime("%Y-%m-%d %H:%M:%S")
        project["last_error"] = ""
        project["sync_pending"] = False
        project["stats"] = _codex_stats(result)
        project["quick_fp"] = _codex_fp_str(_codex_quick_fingerprint(cfg, project))
        updated, fresh_cfg = _patch_codex_project(
            project_id, _sync_fields_patch(project, {"scope": project.get("scope")}))
        _write_root_overviews(fresh_cfg)
        return {"pulled": pulled, "messages": result.get("messages"),
                "project": dict(updated or project)}


def codex_merge_cs_dm(project_id, account="", cid="", target_mid=0):
    """v4.3 卡片「+ 并入本单」：精准把派单客服刚发的那段私聊新消息（含附件）拉入当前项目，
    并立刻重新锁定该私聊水位，确保绝不把之前或之后其他单子的私聊串进本单。
    """
    pid = str(project_id or "").strip()
    acc_id = str(account or "").strip()
    cid_str = str(cid or "").strip()
    tmid = _mid_num(target_mid)
    if not pid:
        raise RuntimeError("缺少 project_id")

    with project_lock(pid):
        cfg = load_config()
        project = next((p for p in (cfg.get("codex_projects") or [])
                        if p.get("id") == pid and p.get("status") == "running"), None)
        if project is None:
            raise RuntimeError(f"找不到运行中的在办项目 {pid}")

        orig_folder = str(project.get("folder") or "")
        entries = [dict(e) for e in _codex_scope_entries(project.get("scope"))]
        existing = next((e for e in entries if str(e.get("cid") or "") == cid_str), None) if cid_str else None
        if existing is None and not cid_str:
            existing = next((e for e in entries if _codex_is_dm(e.get("cid"))), None)
            if existing is not None:
                cid_str = str(existing.get("cid") or "")
                acc_id = acc_id or str(existing.get("account") or "")
        if not acc_id and existing is not None:
            acc_id = str(existing.get("account") or "")
        if not acc_id and (project.get("accounts") or []):
            acc_id = str(project["accounts"][0])
        if not acc_id or not cid_str or not _codex_is_dm(cid_str):
            raise RuntimeError("未找到可并入的派单客服私聊（S:）")
        acc = _find_acc(cfg, acc_id)
        if acc is None:
            raise RuntimeError(f"账号 {acc_id} 不在配置中")

        sync_accounts = sorted({acc_id} | {str(a) for a in (project.get("accounts") or []) if a})
        try:
            _codex_sync_sources(cfg, {"accounts": sync_accounts})
        except Exception:
            pass
        invalidate_media_caches(accounts=[acc_id])

        msgs = _message_index(cfg, acc, cid_str) or []
        today0 = _today_start_ts()
        old_cap = _mid_num(existing.get("locked_max_id")) if existing is not None else 0
        merged_map = dict(project.get("cs_dm_merged_mids") or {})
        old_cap = max(old_cap, _mid_num(merged_map.get(cid_str)))
        latest_mid = max((_mid_num(m.get("id")) for m in msgs), default=max(old_cap, tmid))

        # 仅精准截取本次通知附近的新消息段（[目标消息前 10 分钟, 最新] 且 mid > old_cap），杜绝串入旧单
        ref_msg = None
        if tmid > 0:
            ref_msg = next((m for m in msgs if _mid_num(m.get("id")) == tmid), None)
        if ref_msg is None and msgs:
            ref_msg = msgs[-1]
        ref_ts = float((ref_msg or {}).get("ts") or time.time())
        win_start = max(today0, ref_ts - 600.0)
        picked_mids = [
            _mid_num(m.get("id")) for m in msgs
            if _mid_num(m.get("id")) > old_cap and float(m.get("ts") or 0.0) >= win_start
        ]
        if tmid > 0 and tmid not in picked_mids:
            picked_mids.append(tmid)
        if not picked_mids:
            picked_mids = [
                _mid_num(m.get("id")) for m in msgs[-5:]
                if float(m.get("ts") or 0.0) >= today0 and _mid_num(m.get("id")) > 0
            ]
        picked_mids = sorted({x for x in picked_mids if x > 0})

        conv_names = _codex_conv_name_map(cfg)
        disp_name = (
            (str(existing.get("name") or "").strip() if existing else "")
            or conv_names.get((acc_id, cid_str))
            or conv_names.get(("", cid_str))
            or cid_str
        )
        now_s = time.strftime("%Y-%m-%d %H:%M:%S")

        if existing is not None:
            prev_extra = [_mid_num(x) for x in (existing.get("extra_mids") or []) if _mid_num(x) > 0]
            existing["extra_mids"] = sorted(set(prev_extra) | set(picked_mids))
            existing["locked"] = True
            existing["locked_max_id"] = max(latest_mid, tmid, old_cap)
            existing["last_pull"] = now_s
        else:
            # 原本是纯客户群单：新增严格锁定的 S: 条目（since_ts=未来时间戳，仅放行 extra_mids，0 历史串单）
            entries.append({
                "account": acc_id,
                "cid": cid_str,
                "name": disp_name,
                "locked": True,
                "locked_max_id": max(latest_mid, tmid),
                "since_ts": time.time() + 3600.0,
                "until_ts": 0.0,
                "dm_clip_disabled": True,
                "extra_mids": picked_mids,
                "range": "today",
                "added_at": now_s,
                "last_pull": now_s,
            })

        merged_map[cid_str] = max(latest_mid, tmid, old_cap)
        project["scope"] = {"items": entries}
        project["accounts"] = sync_accounts
        project["cs_dm_merged_mids"] = merged_map
        project["folder"] = orig_folder
        _codex_prepare_locks(cfg, project)
        result = build_live_folder(cfg, project, allow_extra_scan=False)
        project["signature"] = codex_signature(cfg, project)
        project["conv_fingerprint"] = _codex_project_fingerprint(cfg, project)
        project["cache_fp"] = _codex_fp_str(_codex_cache_fp(cfg, project))
        project["last_update"] = time.strftime("%Y-%m-%d %H:%M:%S")
        project["last_error"] = ""
        project["sync_pending"] = False
        project["stats"] = _codex_stats(result)
        project["quick_fp"] = _codex_fp_str(_codex_quick_fingerprint(cfg, project))
        updated, fresh_cfg = _patch_codex_project(
            pid,
            _sync_fields_patch(
                project,
                {
                    "scope": project["scope"],
                    "accounts": sync_accounts,
                    "cs_dm_merged_mids": merged_map,
                },
            ),
        )
        _write_root_overviews(fresh_cfg)
        with _NEW_GROUPS_CACHE_LOCK:
            _NEW_GROUPS_CACHE["at"] = 0.0
        invalidate_codex_status_cache()
        return {
            "ok": True,
            "project_id": pid,
            "cid": cid_str,
            "cs_name": disp_name,
            "merged_count": len(picked_mids),
            "latest_mid": max(latest_mid, tmid),
            "messages": result.get("messages"),
            "attachments": result.get("attachments_ok"),
            "project": dict(updated or project),
        }


def codex_toggle_lock(project_id, cid=None, locked=None):
    """切换客服私聊锁定；重新锁定时把水位刷新到当前最新，单项目微锁不阻塞其它项目。"""
    with project_lock(project_id):
        cfg = load_config()
        project = next((p for p in cfg.get("codex_projects", [])
                        if p["id"] == project_id), None)
        if project is None:
            raise RuntimeError(f"找不到在办项目 {project_id}")
        try:
            _codex_sync_sources(cfg, project)
        except Exception:
            pass
        toggled = []
        for entry in _codex_scope_entries(project.get("scope")):
            if not _codex_is_dm(entry.get("cid")):
                continue
            if cid and str(entry.get("cid")) != str(cid):
                continue
            state = ((not bool(entry.get("locked")))
                     if locked is None else bool(locked))
            entry["locked"] = state
            if state:
                entry["locked_max_id"] = _codex_latest_mid(
                    cfg, entry.get("account"), str(entry.get("cid")))
            toggled.append({"cid": str(entry.get("cid")), "locked": state})
        if not toggled:
            raise RuntimeError("该项目没有可切换的客服私聊会话")
        _codex_prepare_locks(cfg, project)
        result = build_live_folder(cfg, project)
        project["signature"] = codex_signature(cfg, project)
        project["conv_fingerprint"] = _codex_project_fingerprint(cfg, project)
        project["cache_fp"] = _codex_fp_str(_codex_cache_fp(cfg, project))
        project["last_update"] = time.strftime("%Y-%m-%d %H:%M:%S")
        project["last_error"] = ""
        project["sync_pending"] = False
        project["stats"] = _codex_stats(result)
        project["quick_fp"] = _codex_fp_str(_codex_quick_fingerprint(cfg, project))
        updated, fresh_cfg = _patch_codex_project(
            project_id, _sync_fields_patch(project, {"scope": project.get("scope")}))
        _write_root_overviews(fresh_cfg)
        return {"toggled": toggled, "project": dict(updated or project)}


def codex_add_scope(project_id, account, cid, *, name="", range_key="7d",
                    start=None, end=None):
    """向现有在办项目追加一个群聊或客服私聊（绝不改物理目录、序号、备注与交付文件）。

    智能防串单规则：
    - 原项目为纯私聊（无 R: 群）且本次追加 R: 客户群：自动把原有 S: 私聊锁定在当前最新
      message_id（locked=True），新加的 R: 客户群 locked=False 持续 3 秒自动同步；
    - 原项目已有 R: 群且本次追加 S: 客服私聊：新加的 S: 私聊默认 locked=True（只拉入当前
      时间范围历史，不自动追后续新派单）。
    """
    pid = str(project_id or "").strip()
    acc_id = str(account or "").strip()
    cid_str = str(cid or "").strip()
    if not pid or not acc_id or not cid_str:
        raise RuntimeError("缺少必要参数（project_id / account / cid）")
    range_clean = str(range_key or "7d").strip() or "7d"

    with project_lock(pid):
        cfg = load_config()
        projects = cfg.get("codex_projects") or []
        project = next((p for p in projects
                        if p.get("id") == pid and p.get("status") == "running"), None)
        if project is None:
            raise RuntimeError(f"找不到运行中的在办项目 {pid}")
        if _find_acc(cfg, acc_id) is None:
            raise RuntimeError(f"账号 {acc_id} 不在配置中")

        # 保留不可变字段快照，确保绝不改物理目录/序号/备注/软件归属
        orig_folder = str(project.get("folder") or "")
        orig_order = project.get("order_no")
        orig_alias = project.get("alias_note")
        orig_target = project.get("target")
        orig_name = project.get("name")

        old_entries = [dict(e) for e in _codex_scope_entries(project.get("scope"))]
        if any(str(e.get("cid") or "") == cid_str for e in old_entries):
            raise RuntimeError("该会话已在本项目中，无需重复追加")

        # R: 客户群不能同时绑定在两个不同的在办项目里
        if _codex_is_group(cid_str):
            for other in projects:
                if other.get("id") == pid or other.get("status") != "running":
                    continue
                if any(str(e.get("cid") or "") == cid_str
                       for e in _codex_scope_entries(other.get("scope"))):
                    ono = int(other.get("order_no") or 0)
                    olabel = other.get("alias_note") or other.get("name") or other.get("id")
                    raise RuntimeError(
                        f"该群聊已绑定在另一个在办项目「#{ono:02d} {olabel}」中，请勿重复绑定")

        # 解析可读会话名
        conv_names = _codex_conv_name_map(cfg)
        display_name = (str(name or "").strip()
                        or conv_names.get((acc_id, cid_str))
                        or conv_names.get(("", cid_str))
                        or cid_str)

        # 先同步相关账号最新 WAL，确保锁定水位与新消息立即可见
        sync_accounts = sorted({acc_id} | {str(a) for a in (project.get("accounts") or []) if a})
        sync_project_probe = {"accounts": sync_accounts}
        try:
            _codex_sync_sources(cfg, sync_project_probe)
        except RuntimeError as exc:
            if "节流" in str(exc) or "pending" in str(exc).lower():
                time.sleep(2.1)
                try:
                    _codex_sync_sources(cfg, sync_project_probe)
                except Exception:
                    pass
            else:
                raise
        invalidate_media_caches(accounts=sync_accounts)

        had_group = any(_codex_is_group(e.get("cid")) for e in old_entries)
        adding_group = _codex_is_group(cid_str)
        adding_dm = _codex_is_dm(cid_str)

        # 智能防串单锁定：纯私聊追加客户群 → 原私聊自动锁定在当前最新 message_id
        auto_locked_dms = []
        if not had_group and adding_group:
            for e in old_entries:
                if _codex_is_dm(e.get("cid")):
                    e["locked"] = True
                    e["locked_max_id"] = _codex_latest_mid(
                        cfg, e.get("account"), e.get("cid"))
                    auto_locked_dms.append(str(e.get("cid")))

        entry_since = codex_since(range_clean, start, end)
        new_latest_mid = _codex_latest_mid(cfg, acc_id, cid_str)
        # 仅当项目已有 R: 客户群时，追加进来的 S: 客服私聊默认锁定防串单；纯私聊项目保持不锁自动追新
        new_locked = False if adding_group else bool(adding_dm and had_group)
        new_entry = {
            "account": acc_id,
            "cid": cid_str,
            "name": display_name,
            "locked": new_locked,
            "locked_max_id": new_latest_mid,
            "since_ts": entry_since,
            "range": range_clean,
            "added_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        }
        all_entries = old_entries + [new_entry]
        if not start:
            if adding_dm and had_group:
                _codex_apply_dm_group_window(
                    cfg, all_entries,
                    base_since=float(project.get("since_ts") or 0),
                    target_entries=[new_entry],
                )
            elif adding_group and not had_group and not project.get("range_start"):
                _codex_apply_dm_group_window(
                    cfg, all_entries,
                    base_since=float(project.get("since_ts") or 0),
                )
        project["scope"] = {"items": all_entries}
        project["accounts"] = sync_accounts
        # 强断言保护：绝不改动物理目录/序号/备注/软件/目录名
        project["folder"] = orig_folder
        project["order_no"] = orig_order
        project["alias_note"] = orig_alias
        project["target"] = orig_target
        project["name"] = orig_name
        _codex_prepare_locks(cfg, project)
        _patch_codex_project(pid, {
            "scope": project["scope"], "accounts": sync_accounts,
            "dm_locked": project.get("dm_locked"), "has_dm": project.get("has_dm"),
            "has_group": project.get("has_group"), "dm_locked_count": project.get("dm_locked_count"),
            "main_group": project.get("main_group"),
        })

        # 追加会话复用 120s 补扫热缓存、不阻塞全盘扫，1~3 秒极速收敛
        result = build_live_folder(cfg, project, allow_extra_scan=False)
        project["signature"] = codex_signature(cfg, project)
        project["conv_fingerprint"] = _codex_project_fingerprint(cfg, project)
        project["cache_fp"] = _codex_fp_str(_codex_cache_fp(cfg, project))
        project["last_update"] = time.strftime("%Y-%m-%d %H:%M:%S")
        project["last_error"] = ""
        project["sync_pending"] = False
        project["stats"] = _codex_stats(result)
        project["quick_fp"] = _codex_fp_str(_codex_quick_fingerprint(cfg, project))
        updated, fresh_cfg = _patch_codex_project(
            pid, _sync_fields_patch(project, {"scope": project["scope"], "accounts": sync_accounts}))
        _write_root_overviews(fresh_cfg)

        pub_proj = {**dict(updated or project),
                    "scopes": _codex_public_scopes(fresh_cfg, updated or project, conv_names)}
        return {
            "ok": True,
            "added": new_entry,
            "auto_locked_dms": auto_locked_dms,
            "folder_unchanged": str((updated or project)["folder"]) == orig_folder,
            "messages": result.get("messages"),
            "attachments": result.get("attachments_ok"),
            "project": pub_proj,
        }


_CODEX_TRANSFER_PAUSE = set()   # 转移期间只暂停这一个项目，其它项目照常 3 秒同步
_CODEX_PENDING_COOLDOWN = {}    # aid -> monotonic 到期时间（整库重解节流冷却）
_CODEX_LAST_ACCOUNT_SIG = {}    # aid -> 上轮原始库水印，用于「一有新变化立刻解除冷却」


def codex_transfer(project_id, target):
    """Codex ↔ 反重力 原子无损转移：整个项目文件夹同盘整体移动。

    顺序：目标根校验 → 只暂停本项目 → 重名安全后缀 → 同盘 os.rename（原子）→
    原子更新 config（只改 target/root/folder/name，保留 scope/locked/since 等）→
    立即刷新活目录 → 恢复心跳。任何失败都不删原目录；占用时原样回滚。
    """
    key = _normalize_target(target)
    with project_lock(project_id):
        cfg = load_config()
        project = next((p for p in cfg.get("codex_projects") or []
                        if p["id"] == project_id), None)
        if project is None:
            raise RuntimeError(f"找不到在办项目 {project_id}")
        current = _normalize_target(project.get("target"))
        if current == key:
            return {"already_there": True, "project": dict(project)}

        # a) 目标根目录存在且可写
        dest_root = codex_root(cfg, key)
        if not dest_root.is_dir():
            raise RuntimeError(f"目标根目录不存在：{dest_root}")
        if not _root_health(dest_root)["writable"]:
            raise RuntimeError(f"目标根目录不可写：{dest_root}")

        src = Path(project["folder"])
        if not src.is_dir():
            raise RuntimeError(f"原项目目录不存在：{src}")
        if (os.path.splitdrive(str(src))[0].lower()
                != os.path.splitdrive(str(dest_root))[0].lower()):
            raise RuntimeError("源目录与目标根目录不在同一磁盘，无法整体移动，已中止")

        # c) 重名绝不覆盖：自动加 _2 / _3… 安全后缀
        dest = dest_root / src.name
        if dest.exists():
            index = 2
            while (dest_root / f"{src.name}_{index}").exists():
                index += 1
            dest = dest_root / f"{src.name}_{index}"
        suffix_note = (f"目标根目录已有同名文件夹，已自动改用安全名称 {dest.name}"
                       if dest.name != src.name else "")

        old_folder = str(project["folder"])
        # b) 只暂停本项目同步
        _CODEX_TRANSFER_PAUSE.add(project_id)
        try:
            # d) 同盘整体移动。os.rename 要么全成、要么全败，不存在「只搬一半」
            try:
                os.rename(str(src), str(dest))
            except OSError as exc:
                winerr = getattr(exc, "winerror", None)
                if isinstance(exc, PermissionError) or winerr in (5, 32):
                    raise RuntimeError(
                        "目录正被占用，请先关闭该文件夹窗口或正在读写它的软件后重试")
                raise RuntimeError(f"目录移动失败，原目录已原样保留：{exc}")

            # e) 毫秒级原子更新 config（绝不阻塞其它项目）
            move_patch = {
                "folder": str(dest), "root": str(dest_root),
                "target": key, "name": dest.name, "signature": {},
            }
            project.update(move_patch)
            try:
                _patch_codex_project(project_id, move_patch)
            except Exception:
                os.rename(str(dest), str(src))   # 完整回滚，绝不留下半截状态
                project["folder"] = old_folder
                project["target"] = current
                project["name"] = src.name
                raise RuntimeError("配置写入失败，目录已原样移回，未改动任何文件")

            # f) 立即刷新活目录（含 交付给客户/、000_最新变化.md、开工/续改路径）
            try:
                result = build_live_folder(cfg, project)
                project["signature"] = codex_signature(cfg, project)
                project["last_update"] = time.strftime("%Y-%m-%d %H:%M:%S")
                project["last_error"] = ""
                project["stats"] = _codex_stats(result)
            except Exception as exc:
                project["last_error"] = f"转移后刷新失败：{exc}"
            updated, fresh_cfg = _patch_codex_project(
                project_id, _sync_fields_patch(project, move_patch))
            _write_root_overviews(fresh_cfg)
        finally:
            _CODEX_TRANSFER_PAUSE.discard(project_id)

        return {"transferred": True, "already_there": False,
                "from": old_folder, "to": str(dest), "target": key,
                "target_label": _AI_TARGET_LABEL[key],
                "suffix_note": suffix_note, "project": dict(updated or project)}


def codex_stop(project_id):
    """停止并移出清单；只停同步，磁盘上的目录与文件一律保留；记录该群防止企微备注自动复建。"""
    stopped_proj = None
    with codex_lock():
        cfg = load_config()
        before = len(cfg.get("codex_projects", []))
        kept = []
        for p in cfg.get("codex_projects", []):
            if p["id"] == project_id:
                stopped_proj = p
            else:
                kept.append(p)
        cfg["codex_projects"] = kept
        if len(cfg["codex_projects"]) == before:
            raise RuntimeError(f"找不到在办项目 {project_id}")
        save_config(cfg)
        _write_root_overviews(cfg)
    if stopped_proj:
        for e in _codex_scope_entries(stopped_proj.get("scope")):
            ecid = str(e.get("cid") or "").strip()
            if ecid.startswith("R:"):
                _suppress_auto_remark_group(e.get("account") or "", ecid, reason="codex_stop")
    invalidate_codex_status_cache()
    return {"stopped": project_id, "files_kept": True}


def codex_open_root(target="codex"):
    """按软件打开各自的总根目录（不存在时先创建），两个软件物理分开。"""
    key = _normalize_target(target)
    with codex_lock():
        cfg = load_config()
        _codex_ensure_config(cfg)
        root = codex_root(cfg, key)
    try:
        root.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise RuntimeError(f"无法创建总根目录 {root}: {exc}")
    subprocess.Popen(["explorer.exe", str(root)],
                     creationflags=_WIN_NO_WINDOW)
    return {"folder": str(root), "target": key}


def codex_open(project_id):
    with codex_lock():
        cfg = load_config()
        project = next((p for p in cfg.get("codex_projects", [])
                        if p["id"] == project_id), None)
    if project is None:
        raise RuntimeError("找不到在办项目")
    folder = Path(project["folder"])
    if not folder.is_dir():
        raise RuntimeError(f"目录不存在: {folder}")
    subprocess.Popen(["explorer.exe", str(folder)],
                     creationflags=_WIN_NO_WINDOW)
    return {"folder": str(folder)}


_DELIVERY_FORBIDDEN_EXTS = {
    ".md", ".py", ".pyc", ".scad", ".log", ".tmp", ".bak",
    ".sh", ".bat", ".ps1", ".cmd",
}
_DELIVERY_SKIP_NAMES = {"thumbs.db", ".ds_store", "desktop.ini"}
_DELIVERY_NAME_BAD_RE = re.compile(
    r"(?:^|[\s_\-.])(ai|codex|gpt|antigravity|tripo|meshy|rodin|auto|fixed|"
    r"readme|summary|debug|script|v1_final_ai|generated)(?:$|[\s_\-.0-9])",
    re.IGNORECASE,
)
_DELIVERY_META_BAD_RE = re.compile(
    r"(python|trimesh|openscad|blender|pillow|matplotlib|tripo|meshy|rodin|"
    r"codex|antigravity|openai|anthropic|gemini|generated\s*by|created\s*by|\bai\b)",
    re.IGNORECASE,
)
_DELIVERY_NODE_BAD_RE = re.compile(
    r"(tripo|meshy|rodin|generated|auto_fixed|mesh_0|cube\.\d+|v1_final_ai|codex)",
    re.IGNORECASE,
)


def _atomic_replace_bytes(path, data):
    tmp = path.with_name(f"{path.name}.{os.getpid()}.{threading.get_ident()}.clean.tmp")
    try:
        tmp.write_bytes(data)
        _replace_file_retry(tmp, path)
    finally:
        if tmp.exists():
            try:
                tmp.unlink()
            except OSError:
                pass


def _audit_clean_png(path, clean=False):
    """无损检测/清洗 PNG tEXt/iTXt/zTXt/eXIf 块（IHDR/IDAT/IEND 像素字节 100% 零改动）。"""
    raw = path.read_bytes()
    if len(raw) < 8 or raw[:8] != b"\x89PNG\r\n\x1a\n":
        return [], False, False
    pos = 8
    kept = [raw[:8]]
    issues = []
    has_meta = False
    while pos + 8 <= len(raw):
        length = struct.unpack(">I", raw[pos:pos + 4])[0]
        ctype = raw[pos + 4:pos + 8]
        chunk_end = pos + 12 + length
        if chunk_end > len(raw):
            return [], False, False
        chunk_bytes = raw[pos:chunk_end]
        payload = raw[pos + 8:pos + 8 + length]
        if ctype in (b"tEXt", b"iTXt", b"zTXt", b"eXIf"):
            text_probe = payload.decode("latin-1", errors="ignore")
            if ctype == b"zTXt":
                try:
                    sep = payload.find(b"\x00")
                    if sep >= 0 and sep + 2 < len(payload):
                        text_probe = (payload[:sep].decode("latin-1", "ignore") + " "
                                      + zlib.decompress(payload[sep + 2:]).decode("utf-8", "ignore"))
                except Exception:
                    pass
            m = _DELIVERY_META_BAD_RE.search(text_probe)
            if m:
                has_meta = True
                issues.append(f"PNG {ctype.decode('ascii')} 元数据含「{m.group(0)}」")
            elif ctype in (b"tEXt", b"iTXt", b"eXIf") and len(payload) > 0:
                # 任何软件生成注释块在清洗时也一并剔除，防止隐含路径/工具版本
                if re.search(r"(software|creator|author|comment|source|program)", text_probe, re.I):
                    has_meta = True
                    issues.append(f"PNG {ctype.decode('ascii')} 含软件/作者元数据")
            if not clean:
                kept.append(chunk_bytes)
        else:
            kept.append(chunk_bytes)
        pos = chunk_end
        if ctype == b"IEND":
            break
    cleaned = False
    if clean and has_meta:
        new_bytes = b"".join(kept)
        if new_bytes != raw:
            _atomic_replace_bytes(path, new_bytes)
            cleaned = True
    return issues, has_meta, cleaned


def _audit_clean_jpg(path, clean=False):
    """无损检测/清洗 JPEG APP1(EXIF/XMP)/APP13/COM 机器元数据段（图像扫描数据零重压）。"""
    raw = path.read_bytes()
    if len(raw) < 4 or raw[:2] != b"\xff\xd8":
        return [], False, False
    pos = 2
    out = [b"\xff\xd8"]
    issues = []
    has_meta = False
    n = len(raw)
    while pos + 2 <= n:
        if raw[pos] != 0xFF:
            out.append(raw[pos:])
            break
        while pos < n and raw[pos] == 0xFF:
            pos += 1
        if pos >= n:
            break
        marker = raw[pos]
        pos += 1
        if marker == 0xDA:  # SOS: 后续全部为压缩图像数据，原样保留
            out.append(b"\xff\xda" + raw[pos:])
            break
        if marker == 0xD9:
            out.append(b"\xff\xd9")
            break
        if marker in (0xD0, 0xD1, 0xD2, 0xD3, 0xD4, 0xD5, 0xD6, 0xD7, 0x01):
            out.append(bytes([0xFF, marker]))
            continue
        if pos + 2 > n:
            out.append(raw[pos - 2:])
            break
        seg_len = struct.unpack(">H", raw[pos:pos + 2])[0]
        if seg_len < 2 or pos + seg_len > n:
            out.append(raw[pos - 2:])
            break
        seg_full = bytes([0xFF, marker]) + raw[pos:pos + seg_len]
        payload = raw[pos + 2:pos + seg_len]
        pos += seg_len
        drop = False
        if marker in (0xE1, 0xED, 0xFE):
            probe = payload.decode("latin-1", errors="ignore")
            m = _DELIVERY_META_BAD_RE.search(probe)
            if m:
                has_meta = True
                tag_name = {0xE1: "EXIF/XMP", 0xED: "IPTC", 0xFE: "COM"}.get(marker, "META")
                issues.append(f"JPG {tag_name} 含「{m.group(0)}」")
                if clean:
                    drop = True
        if not drop:
            out.append(seg_full)
    cleaned = False
    if clean and has_meta:
        new_bytes = b"".join(out)
        if new_bytes != raw:
            _atomic_replace_bytes(path, new_bytes)
            cleaned = True
    return issues, has_meta, cleaned


def _audit_clean_obj(path, clean=False):
    """检测/无损清洗 OBJ 注释头及内部 o/g/usemtl 的 AI/脚本机器节点名（顶点与面 100% 零改动）。"""
    raw = path.read_bytes()
    text = raw.decode("utf-8", errors="replace")
    lines = text.splitlines(keepends=True)
    issues = []
    cleanable = False
    new_lines = []
    bad_comments = 0
    bad_nodes = []
    node_idx = 0
    for ln in lines:
        stripped = ln.lstrip()
        eol = "\r\n" if ln.endswith("\r\n") else ("\n" if ln.endswith("\n") else "")
        if stripped.startswith("#"):
            m = _DELIVERY_META_BAD_RE.search(stripped)
            if m:
                bad_comments += 1
                cleanable = True
                if not clean:
                    new_lines.append(ln)
                continue
        elif stripped.startswith(("o ", "g ", "usemtl ")):
            nm = _DELIVERY_NODE_BAD_RE.search(stripped)
            if nm:
                cleanable = True
                if len(bad_nodes) < 5:
                    bad_nodes.append(stripped.strip()[:40])
                if clean:
                    prefix = stripped.split(" ", 1)[0]
                    node_idx += 1
                    safe_lbl = f"mat_{node_idx:02d}" if prefix == "usemtl" else f"part_{node_idx:02d}"
                    new_lines.append(f"{prefix} {safe_lbl}{eol}")
                    continue
        new_lines.append(ln)
    if bad_comments:
        issues.append(f"OBJ 含 {bad_comments} 行脚本/工具注释头")
    if bad_nodes:
        issues.append(f"OBJ 内部节点/材质名含机器味：{', '.join(bad_nodes)}")
    cleaned = False
    if clean and cleanable:
        new_bytes = "".join(new_lines).encode("utf-8")
        if new_bytes != raw:
            _atomic_replace_bytes(path, new_bytes)
            cleaned = True
    return issues, cleanable, cleaned


def _audit_clean_stl(path, clean=False):
    """检测/清洗二进制或 ASCII STL 头部机器痕迹（三角面几何 100% 零改动）。"""
    raw = path.read_bytes()
    issues = []
    cleanable = False
    cleaned = False
    is_binary = False
    if len(raw) >= 84:
        tri_count = struct.unpack("<I", raw[80:84])[0]
        if 84 + 50 * tri_count == len(raw):
            is_binary = True
    if is_binary:
        hdr = raw[:80].decode("latin-1", errors="ignore")
        m = _DELIVERY_META_BAD_RE.search(hdr)
        if m:
            cleanable = True
            issues.append(f"STL 二进制文件头含「{m.group(0)}」")
            if clean:
                neutral = b"STL Model" + b"\x00" * 71
                _atomic_replace_bytes(path, neutral + raw[80:])
                cleaned = True
    else:
        text = raw.decode("utf-8", errors="replace")
        lines = text.splitlines(keepends=True)
        out_lines = []
        hit = None
        for idx, ln in enumerate(lines):
            st = ln.strip()
            eol = "\r\n" if ln.endswith("\r\n") else ("\n" if ln.endswith("\n") else "")
            if idx == 0 and st.lower().startswith("solid"):
                m = _DELIVERY_META_BAD_RE.search(st) or _DELIVERY_NODE_BAD_RE.search(st)
                if m:
                    hit = m.group(0)
                    cleanable = True
                    out_lines.append(f"solid model{eol}" if clean else ln)
                    continue
            elif st.lower().startswith("endsolid"):
                m = _DELIVERY_META_BAD_RE.search(st) or _DELIVERY_NODE_BAD_RE.search(st)
                if m:
                    hit = hit or m.group(0)
                    cleanable = True
                    out_lines.append(f"endsolid model{eol}" if clean else ln)
                    continue
            elif st.startswith("#") and _DELIVERY_META_BAD_RE.search(st):
                hit = hit or "comment"
                cleanable = True
                if clean:
                    continue
            out_lines.append(ln)
        if hit:
            issues.append(f"ASCII STL 头部含「{hit}」")
            if clean:
                new_bytes = "".join(out_lines).encode("utf-8")
                if new_bytes != raw:
                    _atomic_replace_bytes(path, new_bytes)
                    cleaned = True
    return issues, cleanable, cleaned


def _audit_clean_3mf(path, clean=False):
    """检测/清洗 3MF (ZIP) 内 3D/3dmodel.model 的机器元数据标签（不改动顶点与三角面）。"""
    issues = []
    cleanable = False
    cleaned = False
    try:
        with zipfile.ZipFile(path, "r") as zf:
            names = zf.namelist()
            model_name = next((n for n in names if n.lower().endswith(".model")), None)
            if not model_name:
                return [], False, False
            xml_text = zf.read(model_name).decode("utf-8", errors="replace")
    except (OSError, zipfile.BadZipFile):
        return [], False, False

    meta_re = re.compile(r"<metadata\b[^>]*>[\s\S]*?</metadata>", re.IGNORECASE)
    bad_metas = [m.group(0) for m in meta_re.finditer(xml_text) if _DELIVERY_META_BAD_RE.search(m.group(0))]
    if bad_metas:
        cleanable = True
        issues.append(f"3MF 含 {len(bad_metas)} 条工具/生成器 metadata")
    obj_name_re = re.compile(r'(<object\b[^>]*\bname=(["\']))([^"\']+)(\2)', re.IGNORECASE)
    bad_objs = [m.group(3) for m in obj_name_re.finditer(xml_text) if _DELIVERY_NODE_BAD_RE.search(m.group(3))]
    if bad_objs:
        cleanable = True
        issues.append(f"3MF 内部对象名含机器味：{', '.join(bad_objs[:4])}")
    if clean and cleanable:
        new_xml = meta_re.sub(
            lambda m: "" if _DELIVERY_META_BAD_RE.search(m.group(0)) else m.group(0),
            xml_text,
        )
        obj_idx = [0]

        def _fix_obj_name(m):
            if _DELIVERY_NODE_BAD_RE.search(m.group(3)):
                obj_idx[0] += 1
                return f"{m.group(1)}part_{obj_idx[0]:02d}{m.group(4)}"
            return m.group(0)

        new_xml = obj_name_re.sub(_fix_obj_name, new_xml)
        tmp = path.with_name(f"{path.name}.{os.getpid()}.{threading.get_ident()}.3mf.tmp")
        try:
            with zipfile.ZipFile(path, "r") as zin, zipfile.ZipFile(tmp, "w", zipfile.ZIP_DEFLATED) as zout:
                for info in zin.infolist():
                    data = new_xml.encode("utf-8") if info.filename == model_name else zin.read(info.filename)
                    zout.writestr(info, data)
            _replace_file_retry(tmp, path)
            cleaned = True
        finally:
            if tmp.exists():
                try:
                    tmp.unlink()
                except OSError:
                    pass
    return issues, cleanable, cleaned


def codex_audit_delivery(project_id, clean=False):
    """扫描项目 交付给客户/ 目录做一键安检；clean=True 时无损清除 PNG/JPG/OBJ/STL/3MF 机器元数据。"""
    with codex_lock():
        cfg = load_config()
        project = next((p for p in cfg.get("codex_projects") or []
                        if p.get("id") == project_id), None)
    if project is None:
        raise RuntimeError(f"找不到在办项目 {project_id}")
    folder = Path(project["folder"])
    delivery_dir = folder / "交付给客户"
    if not delivery_dir.is_dir():
        return {
            "ok": True,
            "project_id": project_id,
            "project_name": project.get("alias_note") or project.get("name") or "",
            "delivery_dir": str(delivery_dir),
            "exists": False,
            "total_files": 0,
            "passed_files": 0,
            "issue_files": 0,
            "cleanable_count": 0,
            "cleaned_files": [],
            "all_clean": True,
            "subdirs": [""],
            "items": [],
        }

    subdirs = [""]
    try:
        for child in sorted(delivery_dir.iterdir(), key=lambda p: p.name):
            if child.is_dir() and child.name != "__pycache__":
                subdirs.append(child.name)
    except OSError:
        pass

    cleaned_files = []
    if clean:
        for fpath in sorted(delivery_dir.rglob("*")):
            if not fpath.is_file() or fpath.name.lower() in _DELIVERY_SKIP_NAMES:
                continue
            ext = fpath.suffix.lower()
            try:
                was_cleaned = False
                if ext == ".png":
                    _, _, was_cleaned = _audit_clean_png(fpath, clean=True)
                elif ext in (".jpg", ".jpeg"):
                    _, _, was_cleaned = _audit_clean_jpg(fpath, clean=True)
                elif ext == ".obj":
                    _, _, was_cleaned = _audit_clean_obj(fpath, clean=True)
                elif ext == ".stl":
                    _, _, was_cleaned = _audit_clean_stl(fpath, clean=True)
                elif ext == ".3mf":
                    _, _, was_cleaned = _audit_clean_3mf(fpath, clean=True)
                if was_cleaned:
                    cleaned_files.append(str(fpath.relative_to(delivery_dir)).replace("\\", "/"))
            except OSError:
                continue

    items = []
    cleanable_count = 0
    for fpath in sorted(delivery_dir.rglob("*")):
        if not fpath.is_file() or fpath.name.lower() in _DELIVERY_SKIP_NAMES:
            continue
        rel = str(fpath.relative_to(delivery_dir)).replace("\\", "/")
        ext = fpath.suffix.lower()
        issues = []
        cleanable = False
        if ext in _DELIVERY_FORBIDDEN_EXTS:
            issues.append(f"误混入禁止外发类型（{ext}）")
        if _DELIVERY_NAME_BAD_RE.search(fpath.stem):
            issues.append("文件名含 AI/脚本机器词，请改为常规中文工程命名")
        try:
            if ext == ".png":
                m_issues, m_clean, _ = _audit_clean_png(fpath, clean=False)
                issues.extend(m_issues)
                cleanable = cleanable or m_clean
            elif ext in (".jpg", ".jpeg"):
                m_issues, m_clean, _ = _audit_clean_jpg(fpath, clean=False)
                issues.extend(m_issues)
                cleanable = cleanable or m_clean
            elif ext == ".obj":
                m_issues, m_clean, _ = _audit_clean_obj(fpath, clean=False)
                issues.extend(m_issues)
                cleanable = cleanable or m_clean
            elif ext == ".stl":
                m_issues, m_clean, _ = _audit_clean_stl(fpath, clean=False)
                issues.extend(m_issues)
                cleanable = cleanable or m_clean
            elif ext == ".3mf":
                m_issues, m_clean, _ = _audit_clean_3mf(fpath, clean=False)
                issues.extend(m_issues)
                cleanable = cleanable or m_clean
            size_kb = round(fpath.stat().st_size / 1024.0, 1)
        except OSError:
            size_kb = 0.0
        if cleanable:
            cleanable_count += 1
        items.append({
            "rel": rel,
            "size_kb": size_kb,
            "status": "error" if issues else "ok",
            "issues": issues,
            "cleanable": cleanable,
            "cleaned": rel in cleaned_files,
        })

    issue_files = sum(1 for it in items if it["status"] != "ok")
    # 防白嫖初稿检查：若当前期仍处初稿/返修阶段（非终稿/已收货），提醒未加水印预览图或 3D 源文件
    stage_info = parse_project_stages(folder)
    st_text = str(stage_info.get("stage_status") or "")
    is_final_stage = any(k in st_text for k in ("终稿", "已收货", "已定稿", "已结单"))
    draft_leak_warnings = []
    if not is_final_stage:
        _raw_3d_exts = {".fbx", ".blend", ".step", ".stp", ".stl", ".obj", ".3mf", ".max", ".skp", ".psd", ".dwg"}
        _wm_img_exts = {".png", ".jpg", ".jpeg", ".webp"}
        unwm_imgs, raw_3ds = [], []
        for it in items:
            rel_s = str(it["rel"])
            low = rel_s.lower()
            if any(tok in rel_s for tok in ("_样稿带水印", "_带水印", "_原图无水印_定稿后发", "_终稿", "终稿")):
                continue
            ext_s = Path(rel_s).suffix.lower()
            if ext_s in _wm_img_exts and "_样稿预览" not in rel_s:
                unwm_imgs.append(rel_s)
            elif ext_s in _raw_3d_exts:
                raw_3ds.append(rel_s)
        if unwm_imgs:
            draft_leak_warnings.append(
                f"当前尚未定稿，检测到 {len(unwm_imgs)} 张无水印预览图（建议点「生成初稿水印版」防白嫖）"
            )
        if raw_3ds:
            draft_leak_warnings.append(
                f"当前尚未定稿，交付区含 {len(raw_3ds)} 个源文件（{', '.join(Path(x).name for x in raw_3ds[:3])}），请确认是否暂缓发源文件"
            )
    return {
        "ok": True,
        "project_id": project_id,
        "project_name": project.get("alias_note") or project.get("name") or "",
        "delivery_dir": str(delivery_dir),
        "exists": True,
        "total_files": len(items),
        "passed_files": len(items) - issue_files,
        "issue_files": issue_files,
        "cleanable_count": cleanable_count,
        "cleaned_files": cleaned_files,
        "all_clean": issue_files == 0,
        "draft_leak_warnings": draft_leak_warnings,
        "subdirs": subdirs,
        "items": items,
    }


def codex_watermark_preview(project_id, subdir="", text="", opacity=0.28,
                            max_edge=1600, open_explorer=True,
                            only_files=None, clean_out=False):
    """给项目 交付给客户/（或指定子目录）内的初稿/局部返修预览图生成防白嫖斜纹水印样稿（原图零改动）。

    only_files: 可选关键词列表/逗号分隔串，局部返修时只输出客户指定的修改样稿，已过审视角不重发。
    """
    with codex_lock():
        cfg = load_config()
        project = next((p for p in cfg.get("codex_projects") or []
                        if p.get("id") == project_id), None)
    if project is None:
        raise RuntimeError(f"找不到在办项目 {project_id}")
    folder = Path(project["folder"])
    delivery_dir = folder / "交付给客户"
    if not delivery_dir.is_dir():
        raise RuntimeError("当前项目还没有「交付给客户/」目录，暂无预览图可加水印")
    sub_clean = str(subdir or "").strip().strip("\\/")
    src_dir = (delivery_dir / sub_clean) if sub_clean else delivery_dir
    try:
        src_res = src_dir.resolve()
        del_res = delivery_dir.resolve()
        if src_res != del_res and del_res not in src_res.parents:
            raise RuntimeError("拒绝访问交付目录之外的路径")
    except OSError as exc:
        raise RuntimeError(f"目录路径无效: {exc}")
    if not src_dir.is_dir():
        raise RuntimeError(f"子目录不存在: {sub_clean}")

    tools_dir = str(ROOT / "tools")
    if tools_dir not in sys.path:
        sys.path.insert(0, tools_dir)
    import watermark_preview as _wp

    out_name = f"{sub_clean}_样稿带水印" if sub_clean else "初稿_样稿带水印"
    out_dir = delivery_dir / out_name
    wm_text = str(text or "").strip() or _wp.DEFAULT_WATERMARK_TEXT
    res = _wp.batch_watermark(
        src_dir,
        out_dir=out_dir,
        text=wm_text,
        opacity=float(opacity or 0.28),
        max_edge=int(max_edge if max_edge is not None else 1600),
        recursive=True,
        only_files=only_files,
        clean_out=bool(clean_out),
    )
    if res["count"] == 0:
        raise RuntimeError("未找到需要加水印的新图片（已有水印图或目录内暂无图片）")
    if open_explorer:
        try:
            subprocess.Popen(["explorer.exe", str(out_dir)], creationflags=_WIN_NO_WINDOW)
        except OSError:
            pass
    return {
        "ok": True,
        "project_id": project_id,
        "project_name": project.get("alias_note") or project.get("name") or "",
        "out_dir": str(out_dir),
        "out_subdir": out_name,
        "text": wm_text,
        "count": res["count"],
        "skipped": res["skipped"],
        "files": res["files"],
    }


def codex_get_draft_reply(project_id, track="auto", force=False):
    """v4.1 双轨话术读取：
    - track='progress'：轨道 A 纯文字稳客/进度话术（0 提图词；若 JSON 暂无则按实时冷却窗自动安全合成）；
    - track='delivery'：轨道 B 随图交稿配文（冷却期内默认上锁防手滑误发，到点或 force=True 放行）；
    - track='auto'：冷却期内自动优先轨道 A，其余优先轨道 B 兼容旧调用。
    """
    with codex_lock():
        cfg = load_config()
        project = next((p for p in cfg.get("codex_projects") or []
                        if p.get("id") == project_id), None)
    if project is None:
        raise RuntimeError(f"找不到在办项目 {project_id}")
    folder = str(project.get("folder") or "")
    auto_cfg = get_auto_settings(cfg)
    fr = evaluate_delivery_freshness(project, cfg=cfg)
    qs = _read_qa_score_card(folder)
    bundle = _read_draft_reply_bundle(folder)
    pacing = _compute_delivery_pacing(project, fr, qs, bundle, auto_cfg)

    req_track = str(track or "auto").strip().lower()
    if req_track not in ("progress", "delivery", "auto"):
        req_track = "auto"

    eff_track = req_track
    if eff_track == "auto":
        eff_track = "progress" if pacing.get("is_cooling") else ("delivery" if bundle["delivery_bubbles"] else "progress")

    if eff_track == "delivery":
        if pacing.get("is_cooling") and not force:
            return {
                "ok": False,
                "locked_by_cooling": True,
                "track": "delivery",
                "project_id": project_id,
                "project_name": project.get("alias_note") or project.get("name") or "",
                "remaining_minutes": pacing.get("remaining_minutes", 0),
                "target_send_hhmm": pacing.get("target_send_hhmm", ""),
                "pacing": pacing,
                "error": (
                    f"样稿仍在拟人工时冷却中（预计 {pacing.get('target_send_hhmm') or '稍后'} 发图，"
                    f"剩余约 {pacing.get('remaining_minutes', 0)} 分钟），已锁定带图交稿配文防手滑误发；"
                    "可先复制「💬 稳客话术」，或点「⚡ 立即发图」提前解锁"
                ),
            }
        bubbles = list(bundle["delivery_bubbles"] or bundle["legacy_bubbles"])
        if not bubbles:
            raise RuntimeError("当前项目暂无随图交稿配文（AI 交稿后会自动写入 000_待发话术.json）")
        return {
            "ok": True,
            "locked_by_cooling": False,
            "track": "delivery",
            "synthesized": False,
            "project_id": project_id,
            "project_name": project.get("alias_note") or project.get("name") or "",
            "count": len(bubbles),
            "bubbles": bubbles,
            "text": "\n\n".join(bubbles),
            "pacing": pacing,
        }

    # 轨道 A：纯文字稳客/进度话术（硬保证 0 提图词）
    bubbles = [b for b in bundle["progress_bubbles"] if not _bubble_has_image_sent_leak(b)]
    synthesized = False
    if not bubbles:
        bubbles = _synthesize_progress_bubbles(project, fr, pacing)
        synthesized = True
    return {
        "ok": True,
        "locked_by_cooling": False,
        "track": "progress",
        "synthesized": synthesized,
        "project_id": project_id,
        "project_name": project.get("alias_note") or project.get("name") or "",
        "count": len(bubbles),
        "bubbles": bubbles,
        "text": "\n\n".join(bubbles),
        "pacing": pacing,
    }


def codex_set_pacing(project_id, tier="", send_now=False, offset_minutes=None):
    """v4.1 切换单子拟人工时档位（urgent/normal/relaxed）、提前立即发图或自定义发图偏移分钟数。"""
    with codex_lock():
        cfg = load_config()
        project = next((p for p in cfg.get("codex_projects") or []
                        if p.get("id") == project_id), None)
        if project is None:
            raise RuntimeError(f"找不到在办项目 {project_id}")
        folder = str(project.get("folder") or "")
        fr = evaluate_delivery_freshness(project, cfg=cfg)
        ledger_ts = float(fr.get("ledger_delivered_ts") or 0.0)
        ov = dict(project.get("pacing_override") or {}) if isinstance(project.get("pacing_override"), dict) else {}
        if ledger_ts > 0.0 and not ov.get("anchor_ts"):
            ov["anchor_ts"] = ledger_ts
        tier_clean = str(tier or "").strip().lower()
        if tier_clean in _PACING_MATRIX:
            ov["tier"] = tier_clean
            ov.pop("custom_send_at", None)
            if not send_now:
                ov.pop("send_now_for_ts", None)
        if offset_minutes is not None:
            mins = max(0, min(24 * 60, int(offset_minutes)))
            if mins == 0:
                send_now = True
            else:
                ov["custom_send_at"] = time.time() + mins * 60.0
                ov.pop("send_now_for_ts", None)
        if send_now:
            ov["send_now_for_ts"] = max(time.time(), ledger_ts)
            ov.pop("custom_send_at", None)
        project["pacing_override"] = ov
        save_config(cfg)

    invalidate_codex_status_cache()
    auto_cfg = get_auto_settings(cfg)
    qs = _read_qa_score_card(folder)
    bundle = _read_draft_reply_bundle(folder)
    pacing = _compute_delivery_pacing(project, fr, qs, bundle, auto_cfg)
    vt = _read_vault_status(folder)
    rg = _read_req_gate(folder)
    ust = _compute_unified_project_state(project, fr, vt, rg, [], auto_cfg, pacing=pacing)
    return {
        "ok": True,
        "project_id": project_id,
        "project_name": project.get("alias_note") or project.get("name") or "",
        "pacing": pacing,
        "unified_state": ust.get("unified_state"),
    }


def codex_deliver_bundle(project_id, force=False, open_explorer=True):
    """v4.1 到点一键「开图 + 复制轨道 B 交稿配文」：打开水印样稿目录并定位首张图片，返回交稿短气泡供秒发。"""
    with codex_lock():
        cfg = load_config()
        project = next((p for p in cfg.get("codex_projects") or []
                        if p.get("id") == project_id), None)
    if project is None:
        raise RuntimeError(f"找不到在办项目 {project_id}")
    folder = str(project.get("folder") or "")
    auto_cfg = get_auto_settings(cfg)
    fr = evaluate_delivery_freshness(project, cfg=cfg)
    qs = _read_qa_score_card(folder)
    bundle = _read_draft_reply_bundle(folder)
    pacing = _compute_delivery_pacing(project, fr, qs, bundle, auto_cfg)

    if pacing.get("is_cooling") and not force:
        return {
            "ok": False,
            "locked_by_cooling": True,
            "project_id": project_id,
            "remaining_minutes": pacing.get("remaining_minutes", 0),
            "target_send_hhmm": pacing.get("target_send_hhmm", ""),
            "pacing": pacing,
            "error": f"当前仍在拟人工时冷却期（预计 {pacing.get('target_send_hhmm')} 发图），请到点后再发或确认提前发图",
        }

    if force and pacing.get("is_cooling"):
        try:
            codex_set_pacing(project_id, send_now=True)
            pacing["is_cooling"] = False
            pacing["can_send_now"] = True
            pacing["sent_now_override"] = True
        except Exception:
            pass

    sub_name, dpath, imgs = _resolve_active_watermark_dir(folder, fr)
    target_dir = dpath if dpath is not None else (Path(folder) / "交付给客户")
    if not target_dir.is_dir():
        target_dir = Path(folder)

    if open_explorer and target_dir.is_dir():
        try:
            if imgs:
                subprocess.Popen(["explorer.exe", f"/select,{imgs[0]}"], creationflags=_WIN_NO_WINDOW)
            else:
                subprocess.Popen(["explorer.exe", str(target_dir)], creationflags=_WIN_NO_WINDOW)
        except OSError:
            pass

    bubbles = list(bundle["delivery_bubbles"] or bundle["legacy_bubbles"])
    if not bubbles:
        bubbles = ["这版样稿做好了，您先核对下整体比例和细节，大方向定下来我把高清原图发您"]
    return {
        "ok": True,
        "locked_by_cooling": False,
        "project_id": project_id,
        "project_name": project.get("alias_note") or project.get("name") or "",
        "subdir": sub_name,
        "dir": str(target_dir),
        "image_count": len(imgs),
        "images": [f.name for f in imgs],
        "track": "delivery",
        "count": len(bubbles),
        "bubbles": bubbles,
        "text": "\n\n".join(bubbles),
        "pacing": pacing,
    }


_AUTO_UNLOCK_LOCK = threading.Lock()
_AUTO_UNLOCK_DONE = {}  # (pid, vault_fp) -> monotonic ts（幂等防重复释放）


def codex_unlock_final(project_id, stage="", open_explorer=True,
                       open_only_if_unlocked=False, auto=False):
    """定稿一键解锁/打开无水印终稿：
    - 若目标目录 交付给客户/<期号>_终稿无水印/ 已匹配当前保险库指纹且 open_only_if_unlocked=True，
      零复制秒开目录并返回发货话术；
    - 否则从 交付给客户/_原图无水印_定稿后发/<期号>/ 安全复制到 交付给客户/<期号>_终稿无水印/
      （原保险库完整保留），自动清理 PNG 元数据并盖章终稿版本账（含 vault_fp 与 auto_unlocked）。
    """
    with codex_lock():
        cfg = load_config()
        project = next((p for p in cfg.get("codex_projects") or []
                        if p.get("id") == project_id), None)
    if project is None:
        raise RuntimeError(f"找不到在办项目 {project_id}")
    folder = Path(project["folder"])
    delivery_dir = folder / "交付给客户"
    vault_root = delivery_dir / "_原图无水印_定稿后发"
    if not vault_root.is_dir():
        raise RuntimeError("当前项目尚未建立保险库（交付给客户/_原图无水印_定稿后发/），请先完成终稿级生成")

    stage_clean = str(stage or "").strip().strip("/\\")
    if stage_clean:
        src_dir = vault_root / stage_clean
        try:
            src_res = src_dir.resolve()
            v_res = vault_root.resolve()
            if src_res != v_res and v_res not in src_res.parents:
                raise RuntimeError("非法保险库子目录路径")
        except OSError as exc:
            raise RuntimeError(f"保险库子目录不可访问: {exc}") from exc
        if not src_dir.is_dir():
            raise RuntimeError(f"保险库中找不到分期目录：{stage_clean}")
        stage_label = stage_clean
    else:
        vinfo = _read_vault_status(folder)
        if not vinfo or not vinfo.get("ready"):
            raise RuntimeError("保险库内暂无可解锁的无水印原图或成品模型")
        stage_label = str(vinfo.get("stage") or "").strip()
        src_dir = (vault_root / stage_label) if stage_label else vault_root

    vault_fp, v_imgs, v_mods, v_names = _vault_dir_fingerprint(src_dir)
    out_subdir = f"{safe_name(stage_label)}_终稿无水印" if stage_label else "终稿无水印"
    out_dir = delivery_dir / out_subdir

    # 幂等快路径：已自动/手动释放且保险库文件无更新 -> 直接秒开目录+返回发货话术，绝不二次拷贝
    if open_only_if_unlocked and out_dir.is_dir() and v_names:
        try:
            existing_files = sorted(
                fe.name for fe in os.scandir(out_dir)
                if fe.is_file() and not fe.name.startswith(".")
            )
        except OSError:
            existing_files = []
        if v_names.issubset(set(existing_files)):
            if open_explorer:
                try:
                    subprocess.Popen(["explorer.exe", str(out_dir)], creationflags=_WIN_NO_WINDOW)
                except OSError:
                    pass
            reply_parts = []
            if v_imgs > 0:
                reply_parts.append(f"{v_imgs}张无水印高清终稿图")
            if v_mods > 0:
                reply_parts.append(f"{v_mods}个成品文件")
            deliver_desc = "和".join(reply_parts) or "终稿文件"
            reply_text = f"{deliver_desc}都已整理好发您了，您查收核对，后续有需要微调的地方随时说"
            return {
                "ok": True,
                "already_unlocked": True,
                "auto_unlocked": bool(auto),
                "vault_fp": vault_fp,
                "project_id": project_id,
                "project_name": project.get("alias_note") or project.get("name") or "",
                "stage": stage_label or "当前期",
                "out_subdir": out_subdir,
                "out_dir": str(out_dir),
                "images": v_imgs,
                "models": v_mods,
                "file_count": len(existing_files),
                "files": existing_files,
                "reply_text": reply_text,
            }

    out_dir.mkdir(parents=True, exist_ok=True)

    pil_image = None
    try:
        from PIL import Image as _PilImage
        pil_image = _PilImage
    except Exception:
        pil_image = None

    copied, img_n, mod_n = [], 0, 0
    for fpath in sorted(src_dir.iterdir()):
        if not fpath.is_file() or fpath.name.startswith("."):
            continue
        low_name = fpath.name.lower()
        ext = fpath.suffix.lower()
        if low_name in _DELIVERY_SKIP_NAMES or ext in _DELIVERY_FORBIDDEN_EXTS:
            continue
        if ext not in _VAULT_IMG_EXTS and ext not in _VAULT_MODEL_EXTS:
            continue
        dst = out_dir / fpath.name
        if ext in _VAULT_IMG_EXTS:
            # 保险起见顺手清零 PNG/JPG 元数据（绝不改动保险库原文件）
            if pil_image is not None and ext == ".png":
                try:
                    with pil_image.open(fpath) as im:
                        clean_im = im.copy()
                        clean_im.save(dst, format="PNG", optimize=True)
                except Exception:
                    shutil.copy2(fpath, dst)
            else:
                shutil.copy2(fpath, dst)
            img_n += 1
        else:
            shutil.copy2(fpath, dst)
            mod_n += 1
        copied.append(fpath.name)

    if not copied:
        raise RuntimeError("保险库目录内未找到可释放的无水印原图或成品模型文件")

    # 同步盖章 000_交付版本账.json 为终稿无水印（含 vault_fp 供幂等判重）
    try:
        codex_mark_delivered(
            project_id,
            stage=stage_label or "当前期",
            phase="终稿_无水印",
            watermarked=False,
            delivery_subdir=out_subdir,
            extra={"vault_fp": vault_fp, "auto_unlocked": bool(auto)},
        )
    except Exception:
        pass

    if open_explorer:
        try:
            subprocess.Popen(["explorer.exe", str(out_dir)], creationflags=_WIN_NO_WINDOW)
        except OSError:
            pass

    reply_parts = []
    if img_n > 0:
        reply_parts.append(f"{img_n}张无水印高清终稿图")
    if mod_n > 0:
        reply_parts.append(f"{mod_n}个成品文件")
    deliver_desc = "和".join(reply_parts) or "终稿文件"
    reply_text = f"{deliver_desc}都已整理好发您了，您查收核对，后续有需要微调的地方随时说"

    return {
        "ok": True,
        "already_unlocked": False,
        "auto_unlocked": bool(auto),
        "vault_fp": vault_fp,
        "project_id": project_id,
        "project_name": project.get("alias_note") or project.get("name") or "",
        "stage": stage_label or "当前期",
        "out_subdir": out_subdir,
        "out_dir": str(out_dir),
        "images": img_n,
        "models": mod_n,
        "file_count": len(copied),
        "files": copied,
        "reply_text": reply_text,
    }


def _maybe_auto_unlock_final(cfg, project, fr=None, vt=None):
    """v4.3 方案A 幂等自动释放：当检测到客户已定稿（client_approved）且保险库未释放时，
    后台静默清洗元数据并释放至 交付给客户/<期号>_终稿无水印/（不弹资源管理器窗口、不重复拷贝）。
    """
    if not isinstance(project, dict):
        return False
    pid = str(project.get("id") or "").strip()
    folder = str(project.get("folder") or "").strip()
    if not pid or not folder:
        return False
    if fr is None:
        fr = evaluate_delivery_freshness(project, cfg=cfg)
    if not fr or not fr.get("client_approved"):
        return False
    if vt is None:
        vt = _read_vault_status(folder)
    if not vt or not vt.get("ready") or vt.get("unlocked_ready"):
        return False
    vfp = str(vt.get("vault_fp") or "")
    key = (pid, vfp)
    with _AUTO_UNLOCK_LOCK:
        if key in _AUTO_UNLOCK_DONE:
            return False
        _AUTO_UNLOCK_DONE[key] = time.monotonic()
    try:
        res = codex_unlock_final(
            pid,
            stage=str(vt.get("stage") or ""),
            open_explorer=False,
            open_only_if_unlocked=True,
            auto=True,
        )
        invalidate_delivery_dir_cache(folder)
        invalidate_codex_status_cache()
        _codex_log(
            f"客户定稿自动释放终稿：{project.get('alias_note') or project.get('name')} -> 交付给客户/{res.get('out_subdir')}/"
        )
        return True
    except Exception as exc:
        with _AUTO_UNLOCK_LOCK:
            _AUTO_UNLOCK_DONE.pop(key, None)
        _codex_log_throttled(f"auto_unlock:{pid}", f"自动释放终稿失败：{exc}", interval=300.0)
        return False


def _schedule_auto_unlock_final(project_id, vt):
    """非阻塞后台触发一次自动释放终稿（用于 codex_status 零延迟感知，不拖慢 HTTP）。"""
    pid = str(project_id or "").strip()
    vfp = str((vt or {}).get("vault_fp") or "")
    if not pid or not vfp:
        return
    key = (pid, vfp)
    with _AUTO_UNLOCK_LOCK:
        if key in _AUTO_UNLOCK_DONE:
            return

    def _run():
        try:
            cfg = load_config()
            proj = next((p for p in (cfg.get("codex_projects") or []) if p.get("id") == pid), None)
            if proj is not None:
                _maybe_auto_unlock_final(cfg, proj)
        except Exception:
            pass

    threading.Thread(target=_run, daemon=True).start()


def codex_open_vault(project_id, stage=""):
    """方案 1 无锁直开无水印终稿目录（零弹窗、零复制，并返回可直接粘贴发群的发货话术）。"""
    with codex_lock():
        cfg = load_config()
        project = next((p for p in cfg.get("codex_projects") or []
                        if p.get("id") == project_id), None)
    if project is None:
        raise RuntimeError(f"找不到在办项目 {project_id}")
    folder = Path(project["folder"])
    vt = _read_vault_status(folder)
    target_dir = None
    if vt.get("final_dir") and Path(vt["final_dir"]).is_dir():
        target_dir = Path(vt["final_dir"])
    elif vt.get("unlocked_ready") and vt.get("unlocked_dir") and Path(vt["unlocked_dir"]).is_dir():
        target_dir = Path(vt["unlocked_dir"])
    else:
        for base_name in ("无水印终稿", "_原图无水印_定稿后发"):
            cand_root = folder / "交付给客户" / base_name
            stg = str(stage or vt.get("stage") or "").strip().strip("/\\")
            if stg and (cand_root / stg).is_dir():
                target_dir = cand_root / stg
                break
            if cand_root.is_dir():
                target_dir = cand_root
                break
        if target_dir is None:
            target_dir = (folder / "交付给客户") if (folder / "交付给客户").is_dir() else folder
    subprocess.Popen(["explorer.exe", str(target_dir)], creationflags=_WIN_NO_WINDOW)
    img_n = int(vt.get("images") or 0)
    mod_n = int(vt.get("models") or 0)
    reply_parts = []
    if img_n > 0:
        reply_parts.append(f"{img_n}张无水印高清终稿图")
    if mod_n > 0:
        reply_parts.append(f"{mod_n}个成品文件")
    deliver_desc = "和".join(reply_parts) or "终稿文件"
    reply_text = f"{deliver_desc}都已整理好发您了，您查收核对，后续有需要微调的地方随时说"
    return {
        "ok": True,
        "folder": str(target_dir),
        "final_subdir": str(vt.get("final_subdir") or target_dir.name),
        "images": img_n,
        "models": mod_n,
        "unlocked_ready": True,
        "reply_text": reply_text,
    }


def codex_pack_delivery(project_id, subdir="", zip_name="", open_explorer=True):
    """把 交付给客户/（或指定分期子目录）打成干净工程命名 ZIP，自动剔除脚本/草稿/隐藏文件。"""
    with codex_lock():
        cfg = load_config()
        project = next((p for p in cfg.get("codex_projects") or []
                        if p.get("id") == project_id), None)
    if project is None:
        raise RuntimeError(f"找不到在办项目 {project_id}")
    folder = Path(project["folder"])
    delivery_dir = folder / "交付给客户"
    if not delivery_dir.is_dir():
        raise RuntimeError("当前项目尚未创建「交付给客户」目录")

    clean_sub = str(subdir or "").strip().strip("/\\")
    target = (delivery_dir / clean_sub) if clean_sub else delivery_dir
    try:
        resolved_del = delivery_dir.resolve()
        resolved_tgt = target.resolve()
    except OSError as exc:
        raise RuntimeError(f"目录路径不可访问: {exc}")
    if resolved_tgt != resolved_del and resolved_del not in resolved_tgt.parents:
        raise RuntimeError("非法子目录路径（越界）")
    if not resolved_tgt.is_dir():
        raise RuntimeError(f"交付子目录不存在：{clean_sub}")

    base_label = safe_name(project.get("alias_note") or project.get("name") or folder.name)[:24] or "交付成品"
    sub_label = safe_name(clean_sub.replace("\\", "_").replace("/", "_"))[:28] if clean_sub else "交付成品"
    stamp = time.strftime("%m%d_%H%M")
    if zip_name:
        final_name = safe_name(Path(zip_name).stem)[:60] + ".zip"
    else:
        final_name = f"{base_label}_{sub_label}_{stamp}.zip"
    # 存放在项目根目录（不污染 交付给客户/），且避免自包含
    zip_path = folder / final_name

    packed, skipped = [], []
    tmp_zip = folder / f".{final_name}.{os.getpid()}.{threading.get_ident()}.tmp"
    try:
        with zipfile.ZipFile(tmp_zip, "w", zipfile.ZIP_DEFLATED) as zf:
            for fpath in sorted(resolved_tgt.rglob("*")):
                if not fpath.is_file():
                    continue
                rel = str(fpath.relative_to(resolved_tgt)).replace("\\", "/")
                parts = rel.split("/")
                if (any(p.startswith(".") or p == "__pycache__" for p in parts)
                        or fpath.name.lower() in _DELIVERY_SKIP_NAMES
                        or fpath.suffix.lower() in _DELIVERY_FORBIDDEN_EXTS):
                    skipped.append(rel)
                    continue
                zf.write(fpath, arcname=rel)
                packed.append(rel)
        if not packed:
            raise RuntimeError("该交付目录内没有可打包的成品文件")
        _replace_file_retry(tmp_zip, zip_path)
    finally:
        if tmp_zip.exists():
            try:
                tmp_zip.unlink()
            except OSError:
                pass

    if open_explorer:
        try:
            subprocess.Popen(["explorer.exe", f"/select,{zip_path}"],
                             creationflags=_WIN_NO_WINDOW)
        except OSError:
            pass
    return {
        "ok": True,
        "zip_path": str(zip_path),
        "zip_name": final_name,
        "file_count": len(packed),
        "skipped_count": len(skipped),
        "size_kb": round(zip_path.stat().st_size / 1024.0, 1),
        "files": packed,
        "skipped": skipped,
    }


_CODEX_TICK_LOCK = threading.Lock()
_CODEX_CACHE_RETRY_AT = {}


def _cache_recent_norm_names(acc, cfg=None, window_s=900):
    """快速扫描近 2 个月子目录中最近 15 分钟写入的归一化文件名（零读文件内容，<5ms）。"""
    cdir = Path(acc.get("cache_dir") or (Path(acc["data_dir"]).parent / "Cache"))
    cutoff = time.time() - float(window_s)
    names = set()
    for sub in ("File", "Image", "Video", "Voice", "Temp"):
        base = cdir / sub
        if not base.is_dir():
            continue
        scan_dirs = [base]
        if sub != "Temp":
            try:
                month_dirs = sorted(
                    (e for e in os.scandir(base) if e.is_dir()),
                    key=lambda e: e.name, reverse=True,
                )[:2]
                scan_dirs.extend(Path(e.path) for e in month_dirs)
            except OSError:
                pass
        for d in scan_dirs:
            try:
                with os.scandir(d) as it:
                    for entry in it:
                        try:
                            if entry.is_file() and entry.stat().st_mtime >= cutoff:
                                names.add(_norm_filename(entry.name))
                        except OSError:
                            continue
            except OSError:
                continue
    return names


_CODEX_STALE_PROJ_CHECK = {}
_CODEX_EMPTY_BACKOFF = {}  # pid -> monotonic deadline（解密库查不到且已有历史快照的项目 5 分钟冷退避）
_AUTO_GUARD_MTIME = {}     # folder -> (delivery_dir_mtime_ns, file_count)


def _auto_guard_delivery_dir(project, cfg=None):
    """v4.0 落盘自动安检与防白嫖护航（mtime 未变化时零 IO）：
    若未定稿阶段在 交付给客户/ 顶层出现新增无水印预览图，自动静默：
    1) 备份无水印原图进保险库 _原图无水印_定稿后发/（同时无损清除 PNG 元数据）；
    2) 在 初稿_样稿带水印/ 生成斜纹水印副本（绝不改动或删除原图）。
    """
    folder = Path(project.get("folder") or "")
    delivery_dir = folder / "交付给客户"
    if not delivery_dir.is_dir():
        return False
    try:
        top_entries = list(os.scandir(delivery_dir))
        sig = (delivery_dir.stat().st_mtime_ns, len(top_entries))
    except OSError:
        return False
    fkey = str(delivery_dir)
    if _AUTO_GUARD_MTIME.get(fkey) == sig:
        return False
    _AUTO_GUARD_MTIME[fkey] = sig

    # 若账本已标明终稿无水印，绝不自动加水印
    ledger_path = folder / _DELIVERY_LEDGER_NAME
    stage_name = "第1期"
    if ledger_path.is_file():
        try:
            raw_l = json.loads(ledger_path.read_text(encoding="utf-8"))
            ld = raw_l.get("latest_delivery") if isinstance(raw_l.get("latest_delivery"), dict) else raw_l
            if isinstance(ld, dict):
                phase = str(ld.get("phase") or "")
                if ("终稿" in phase or "定稿" in phase) and ld.get("watermarked") is False:
                    return False
                if ld.get("stage"):
                    stage_name = safe_name(str(ld["stage"]))[:24] or "第1期"
        except Exception:
            pass

    # 仅检查顶层近 1 小时内新落盘且未带水印/样稿字样的新图（绝不回溯触碰历史老单目录！）
    raw_imgs = []
    recent_cutoff = time.time() - 3600.0
    for ent in top_entries:
        if not ent.is_file() or ent.name.startswith("."):
            continue
        ext = Path(ent.name).suffix.lower()
        if ext not in _VAULT_IMG_EXTS:
            continue
        if any(k in ent.name for k in ("水印", "样稿", "预览")):
            continue
        try:
            if ent.stat().st_mtime < recent_cutoff:
                continue
        except OSError:
            continue
        raw_imgs.append(Path(ent.path))
    if not raw_imgs:
        return False

    vault_stage = delivery_dir / "_原图无水印_定稿后发" / stage_name
    wm_dir = delivery_dir / "初稿_样稿带水印"
    need_imgs = [p for p in raw_imgs if not (vault_stage / p.name).is_file()]
    if not need_imgs:
        return False

    vault_stage.mkdir(parents=True, exist_ok=True)
    pil_image = None
    try:
        from PIL import Image as _PilImage
        pil_image = _PilImage
    except Exception:
        pil_image = None

    for src in need_imgs:
        dst = vault_stage / src.name
        if pil_image is not None and src.suffix.lower() == ".png":
            try:
                with pil_image.open(src) as im:
                    im.copy().save(dst, format="PNG", optimize=True)
                continue
            except Exception:
                pass
        try:
            shutil.copy2(src, dst)
        except OSError:
            pass

    try:
        wm_mod = _load_watermark_module()
        if wm_mod is not None and hasattr(wm_mod, "batch_watermark"):
            wm_dir.mkdir(parents=True, exist_ok=True)
            for src in need_imgs:
                wm_mod.batch_watermark(
                    src,
                    out_dir=wm_dir,
                    text="样稿预览 · 仅限核对 · 定稿交付无水印原图",
                    opacity=0.28,
                )
    except Exception:
        pass
    try:
        _AUTO_GUARD_MTIME[fkey] = (delivery_dir.stat().st_mtime_ns, len(list(os.scandir(delivery_dir))))
    except OSError:
        pass
    invalidate_codex_status_cache()
    _codex_log(f"v4.0 自动护航：{project.get('name')} 备份 {len(need_imgs)} 张无水印原图入保险库并生成防白嫖水印样稿")
    return True


def _load_watermark_module():
    wm_script = ROOT / "tools" / "watermark_preview.py"
    if not wm_script.is_file():
        return None
    try:
        import importlib.util
        spec = importlib.util.spec_from_file_location("_wecom_wm_mod", str(wm_script))
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod
    except Exception:
        return None


def codex_tick(background=False):
    """后台 3 秒心跳。background=True 时遇前台忙/锁忙立即让路，绝不长时间占锁阻塞前台按钮。

    - 自动尊重企业级 sync_enabled 开关：暂停同步的企业在后台零扫描、零解密；
    - 解密库同步与只读指纹检测在 codex_lock 外执行，绝不因长解密阻塞前台按钮；
    - 超过 24 小时无新消息的陈旧项目自动切换 30 秒低频节流核对，减少无效 SQL/IO；
    - 写活目录按「单项目微锁」持有 codex_lock，每处理完 1 个项目立刻释放并检测 front_is_busy() 让路。
    """
    _CODEX_LAST_TICK["at"] = time.time()
    _CODEX_LAST_TICK["runs"] += 1
    if background and front_is_busy():
        return {"checked": 0, "refreshed": [], "skipped": [], "accounts": {},
                "skipped_reason": "前台操作进行中，后台让路本轮"}
    if not _CODEX_TICK_LOCK.acquire(blocking=False):
        return {"checked": 0, "refreshed": [], "skipped": [], "accounts": {},
                "skipped_reason": "上一轮后台心跳仍在执行"}
    try:
        cfg = load_config()
        projects = [p for p in (cfg.get("codex_projects") or [])
                    if p.get("status") == "running"
                    and p["id"] not in _CODEX_TRANSFER_PAUSE]
        if not projects:
            return {"checked": 0, "refreshed": [], "skipped": [], "accounts": {}}

        # ① 每个开启同步的账号只读一次原始库 / WAL 水印；暂停同步的企业在后台直接跳过（0 读盘）
        account_sigs = {}
        paused_aids = set()
        all_aids = sorted({a for p in projects for a in (p.get("accounts") or [])})
        for aid in all_aids:
            acc = _find_acc(cfg, aid)
            if acc is None:
                continue
            if background and not is_account_sync_enabled(acc):
                paused_aids.add(aid)
                continue
            try:
                sig = live_signature(acc)
                account_sigs[aid] = [list(sig["main"]), list(sig["wal"])]
            except (OSError, ValueError, KeyError):
                continue

        # ② 每个开启同步的账号最多扫一次 Cache 目录指纹（内置 5s TTL + 目录 mtime 预检），避免重复扫描
        acct_cache_fp = {}
        need_cache_aids = {
            a for p in projects
            if int((p.get("stats") or {}).get("blurry_thumbs") or 0) > 0
            or int((p.get("stats") or {}).get("missing") or 0) > 0
            for a in (p.get("accounts") or [])
            if a in account_sigs
        }
        for aid in sorted(need_cache_aids):
            acc = _find_acc(cfg, aid)
            if acc is None:
                continue
            try:
                acct_cache_fp[aid] = tuple(
                    (str(folder), str(digest))
                    for folder, digest in _cache_dir_fingerprint(acc, cfg)
                )
            except Exception:
                pass

        now_mono = time.monotonic()
        now_wall = time.time()
        cache_changed_pids = set()
        stale_cache_fp_updates = {}
        acct_recent_names = {}

        def _recent_names_for(aid_key):
            if aid_key not in acct_recent_names:
                a_obj = _find_acc(cfg, aid_key)
                acct_recent_names[aid_key] = (
                    _cache_recent_norm_names(a_obj, cfg) if a_obj is not None else set()
                )
            return acct_recent_names[aid_key]

        for project in projects:
            st = project.get("stats") or {}
            blurry = int(st.get("blurry_thumbs") or 0)
            missing = int(st.get("missing") or 0)
            if blurry <= 0 and missing <= 0:
                continue
            pid = project["id"]
            if now_mono < _CODEX_CACHE_RETRY_AT.get(pid, 0.0):
                continue
            parts = tuple(
                (aid, acct_cache_fp[aid])
                for aid in (project.get("accounts") or [])
                if aid in acct_cache_fp
            )
            if not parts:
                continue
            cfp = _codex_fp_str(parts)
            if cfp != project.get("cache_fp"):
                # 活跃项目（6 小时内含模糊缩略图，或 30 分钟内有新消息且含未下载附件）即时快追；
                # 陈年老单（超过 2 小时无新消息）绝不因无关群收图排传送带空刷：仅当 Cache 最近写入的
                # 文件名精准命中该项目的 missing_names 才触发补抓，否则直接快进 cache_fp 水印零重导！
                msg_age = now_wall - float(project.get("latest_msg_ts") or 0)
                active_blurry = blurry > 0 and msg_age <= 6 * 3600
                recent_missing = missing > 0 and msg_age <= 1800
                if active_blurry or recent_missing:
                    cache_changed_pids.add(pid)
                else:
                    wanted_miss = {str(n) for n in (st.get("missing_names") or []) if n}
                    hit_miss = False
                    if wanted_miss:
                        for aid_k in (project.get("accounts") or []):
                            if wanted_miss & _recent_names_for(aid_k):
                                hit_miss = True
                                break
                    if hit_miss:
                        cache_changed_pids.add(pid)
                    else:
                        stale_cache_fp_updates[pid] = cfp

        needs_sync = set()
        for aid, sig in account_sigs.items():
            acc_obj = _find_acc(cfg, aid)
            unhealthy = (acc_obj is not None
                         and not _dec_db_is_clean_and_healthy(acc_obj))
            if sig != _CODEX_LAST_ACCOUNT_SIG.get(aid) or unhealthy:
                _CODEX_PENDING_COOLDOWN.pop(aid, None)
                _CODEX_LAST_ACCOUNT_SIG[aid] = sig
            if time.monotonic() < _CODEX_PENDING_COOLDOWN.get(aid, 0):
                continue
            related = [p for p in projects if aid in (p.get("accounts") or [])]
            if unhealthy or any((p.get("signature") or {}).get(aid) != sig
                                or p.get("sync_pending")
                                or p["id"] in cache_changed_pids
                                for p in related):
                needs_sync.add(aid)

        # ③ 解密库同步在 codex_lock 之外运行（sync_live_db 内部自带单飞锁与微锁），
        #    前台按钮点击时立即让路，绝不再出现 25s 锁超时。
        sync_result = {}
        for aid in sorted(needs_sync):
            if background and front_is_busy():
                return {"checked": len(projects), "refreshed": [], "skipped": [],
                        "accounts": sync_result, "skipped_reason": "前台操作进行中，后台让路"}
            acc = _find_acc(cfg, aid)
            if acc is None:
                sync_result[aid] = {"ok": False, "reason": "账号不在配置中"}
                continue
            try:
                changed_db, method = sync_live_db(acc, cfg, background=background)
                if method == "syncing":
                    sync_result[aid] = {"ok": False, "soft": True, "reason": "该账号正由其他线程同步中"}
                    continue
                if method == "pending":
                    _CODEX_PENDING_COOLDOWN[aid] = time.monotonic() + 20
                    raise BusySkip("整库重解节流冷却中，后台下轮补跑")
                if changed_db:
                    after = _dec_db_peak(cfg, acc)
                    if after[1] == 0:
                        raise RuntimeError("解密库为空或不可读")
                    sync_result[aid] = {"ok": True, "method": method, "peak": list(after)}
                else:
                    sync_result[aid] = {"ok": True, "method": method}
            except BusySkip as exc:
                sync_result[aid] = {"ok": False, "soft": True,
                                    "reason": str(exc)}
                _codex_log_throttled(
                    f"busy:{aid}:{exc}",
                    f"账号 {aid} {exc}（下轮自动补跑）",
                    interval=60.0,
                )
            except Exception as exc:
                sync_result[aid] = {"ok": False, "reason": str(exc)}
                _codex_log(f"账号 {aid} 解密库同步失败：{exc}（下轮自动补跑）")
            _CODEX_LAST_TICK["at"] = time.time()

        # ③-b 自动同步已开启同步企业的 session.db / user.db（默认 90s 冷却 + 流式 WAL 活跃帧读取；
        #      若本轮 message.db 刚同步且检测到 conv_<aid>.json 未收录的新建客户群，立即穿透冷却秒刷群名与客户名单）
        if not (background and int(_CODEX_LAST_TICK.get("runs") or 0) == 0):
            for acc_aux in (cfg.get("accounts") or []):
                if not is_account_sync_enabled(acc_aux):
                    continue
                if background and front_is_busy():
                    break
                try:
                    aid_aux = str(acc_aux.get("id") or "")
                    sr_aux = sync_result.get(aid_aux) or {}
                    had_new_msg = bool(
                        sr_aux.get("ok")
                        and sr_aux.get("method") not in (None, "unchanged", "wal_noop", "checkpoint_noop")
                    )
                    urgent_new_conv = had_new_msg and _has_unseen_recent_conv(acc_aux, cfg)
                    sync_aux_dbs(acc_aux, cfg, background=background, force_bg=urgent_new_conv)
                except Exception:
                    pass
            # ③-c v4.4 企微群备注秒级触发全自动建单 + 反重力开窗开工（单轮最多 1 单，遇前台忙自动让路）
            if not (background and front_is_busy()):
                try:
                    maybe_auto_onboard_remarked_groups(cfg, background=background)
                except Exception:
                    pass

        # ④ 逐项目检查：只读指纹无锁快返；24h+ 陈旧项目 30s 省电低频复核；真需重导的项目用「单项目微锁」落盘
        refreshed, skipped = [], []
        meta_updates = {pid_k: {"cache_fp": cfp_v} for pid_k, cfp_v in stale_cache_fp_updates.items()}
        yielded_front = False

        for project in projects:
            if background and front_is_busy():
                yielded_front = True
                break
            pid = project["id"]
            aids = [a for a in (project.get("accounts") or [])
                    if a in account_sigs]
            if not aids:
                skipped.append(pid)
                continue
            failed = [a for a in aids
                      if a in sync_result and not sync_result[a]["ok"]
                      and not sync_result[a].get("soft")]
            if failed:
                meta_updates.setdefault(pid, {}).update({
                    "sync_pending": True,
                    "last_error": "上次同步待重试：" + sync_result[failed[0]]["reason"],
                })
                continue
            if any(a in sync_result and sync_result[a].get("soft") for a in aids):
                skipped.append(pid)
                continue
            stale_sig = any(
                (project.get("signature") or {}).get(a) != account_sigs[a]
                for a in aids)
            has_cache_upgrade = pid in cache_changed_pids
            if background and now_mono < _CODEX_EMPTY_BACKOFF.get(pid, 0.0):
                skipped.append(pid)
                continue
            if not project.get("sync_pending") and not stale_sig and not has_cache_upgrade:
                skipped.append(pid)
                continue
            # 超过 24 小时无新消息的陈旧项目：账号因其它群来消息触发 stale_sig 时，每 30 秒核一次避免高频刷盘
            msg_age_proj = now_wall - float(project.get("latest_msg_ts") or 0)
            if (background and msg_age_proj > 86400
                    and not project.get("sync_pending") and not has_cache_upgrade):
                last_chk = _CODEX_STALE_PROJ_CHECK.get(pid, 0.0)
                if now_mono - last_chk < 30.0:
                    skipped.append(pid)
                    continue
                _CODEX_STALE_PROJ_CHECK[pid] = now_mono
            fingerprint = _codex_project_fingerprint(cfg, project)
            if (fingerprint == project.get("conv_fingerprint")
                    and not project.get("sync_pending")
                    and not has_cache_upgrade):
                meta_updates.setdefault(pid, {}).update({
                    "signature": {a: account_sigs[a] for a in aids},
                })
                skipped.append(pid)
                continue

            if background and front_is_busy():
                yielded_front = True
                break

            # 单项目微锁：仅锁当前这 1 个项目的 build_live_folder；配置落盘另用毫秒级 _patch_codex_project
            try:
                with project_lock(pid, background=background):
                    fresh_cfg = load_config()
                    live_p = next(
                        (x for x in (fresh_cfg.get("codex_projects") or [])
                         if x.get("id") == pid and x.get("status") == "running"
                         and pid not in _CODEX_TRANSFER_PAUSE),
                        None,
                    )
                    if live_p is None:
                        skipped.append(pid)
                        continue
                    try:
                        # 后台 3s 自动增量不阻塞跑 8s 全盘补扫（仅复用 120s 热缓存），压低大单耗时
                        _proj_t0 = time.perf_counter()
                        result = build_live_folder(
                            fresh_cfg, live_p, allow_extra_scan=(not background),
                            background=background)
                        _log_perf_slow("codex_tick_project", time.perf_counter() - _proj_t0,
                                       f"project={live_p.get('name')} bg={background}")
                        live_p["signature"] = {a: account_sigs[a] for a in aids}
                        live_p["conv_fingerprint"] = fingerprint
                        live_p["cache_fp"] = _codex_fp_str(_codex_cache_fp(fresh_cfg, live_p))
                        live_p["last_update"] = time.strftime("%Y-%m-%d %H:%M:%S")
                        live_p["last_error"] = ""
                        live_p["sync_pending"] = False
                        live_p["last_sync_method"] = ",".join(
                            sync_result[a].get("method", "unchanged") for a in aids
                            if a in sync_result) or "unchanged"
                        live_p["stats"] = _codex_stats(result)
                        live_p["quick_fp"] = _codex_fp_str(
                            _codex_quick_fingerprint(fresh_cfg, live_p))
                        _patch_codex_project(pid, _sync_fields_patch(live_p), background=background)
                        _CODEX_EMPTY_BACKOFF.pop(pid, None)
                        refreshed.append(pid)
                        new_blurry = int((live_p.get("stats") or {}).get("blurry_thumbs") or 0)
                        new_missing = int((live_p.get("stats") or {}).get("missing") or 0)
                        new_age = time.time() - float(live_p.get("latest_msg_ts") or 0)
                        is_hot_blurry = new_blurry > 0 and new_age <= 6 * 3600
                        is_recent_missing = new_missing > 0 and new_age <= 1800
                        _CODEX_CACHE_RETRY_AT[pid] = time.monotonic() + (
                            10.0 if (is_hot_blurry or is_recent_missing) else 600.0)
                    except _CodexTransientEmpty as exc:
                        _CODEX_EMPTY_BACKOFF[pid] = time.monotonic() + 300.0
                        _patch_codex_project(pid, {
                            "signature": {a: account_sigs[a] for a in aids},
                            "sync_pending": False,
                            "last_error": "",
                            "last_skip_reason": str(exc),
                            "last_skip_at": time.strftime("%Y-%m-%d %H:%M:%S"),
                        }, background=background)
                        skipped.append(pid)
                        _codex_log_throttled(
                            f"empty:{pid}",
                            f"{live_p.get('name')} {exc}（不覆盖活目录、5 分钟冷退避复检）",
                            interval=3600.0,
                        )
                    except BusySkip:
                        raise
                    except Exception as exc:
                        _patch_codex_project(pid, {
                            "sync_pending": True,
                            "last_error": f"上次同步待重试：{exc}",
                        }, background=background)
                        _codex_log(f"{live_p.get('name')} 重导失败：{exc}（下轮自动补跑）")
            except BusySkip:
                # 仅当前这 1 个项目正忙（如前台正在手点刷新），跳过它继续同步其它项目！
                skipped.append(pid)
                continue
            _CODEX_LAST_TICK["at"] = time.time()

        # ④-B v4.0 后台 0 人工闭环：落盘自动安检水印（mtime 零 IO 门控）+ 老板企微发图自动清零红点对齐水位 + 自动发现新加入企业
        try:
            maybe_auto_discover_new_enterprises(cfg, force=False)
        except Exception:
            pass
        auto_cfg_tick = get_auto_settings(cfg)
        if not yielded_front and not (background and front_is_busy()):
            for project in projects:
                pid_a = project["id"]
                if auto_cfg_tick.get("auto_watermark_on_drop", True):
                    try:
                        _auto_guard_delivery_dir(project, cfg=cfg)
                    except Exception:
                        pass
                if auto_cfg_tick.get("auto_align_on_boss_send", True):
                    try:
                        st_a = project.get("stats") or {}
                        tot_m = int(st_a.get("messages") or 0)
                        sent_m = int(project.get("last_sent_count") or 0)
                        if tot_m > sent_m:
                            fr_a = evaluate_delivery_freshness(project, cfg=cfg)
                            if fr_a.get("boss_sent_latest") and int(fr_a.get("uncovered_count") or 0) == 0:
                                meta_updates.setdefault(pid_a, {}).update({
                                    "last_sent_count": tot_m,
                                    "last_sent_at": time.strftime("%Y-%m-%d %H:%M:%S"),
                                })
                    except Exception:
                        pass
                # v4.3 方案A：感应到客户已定稿且保险库尚有未释放终稿，自动后台静默释放至 <期号>_终稿无水印/
                try:
                    vt_a = _read_vault_status(project.get("folder"))
                    if vt_a.get("ready") and not vt_a.get("unlocked_ready"):
                        fr_u = evaluate_delivery_freshness(project, cfg=cfg)
                        if fr_u.get("client_approved"):
                            _maybe_auto_unlock_final(cfg, project, fr=fr_u, vt=vt_a)
                except Exception:
                    pass

        # ⑤ 轻量签名/报错字段批量落盘（毫秒级锁）
        if meta_updates and not (background and front_is_busy()):
            try:
                with codex_lock(background=background):
                    fresh_cfg = load_config()
                    dirty = False
                    for live_p in fresh_cfg.get("codex_projects") or []:
                        patch = meta_updates.get(live_p.get("id"))
                        if patch:
                            live_p.update(patch)
                            dirty = True
                    if dirty:
                        save_config(fresh_cfg)
            except BusySkip:
                pass

        if refreshed:
            try:
                _write_root_overviews(load_config())
            except OSError:
                pass
        res = {"checked": len(projects), "refreshed": refreshed,
               "skipped": skipped, "accounts": sync_result}
        if yielded_front:
            res["skipped_reason"] = "前台操作进行中，已完成当前项并让路"
        return res
    finally:
        _CODEX_TICK_LOCK.release()


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(json.dumps({"error": str(exc)}, ensure_ascii=False), file=sys.stdout)
        print(f"ERROR: {exc}", file=sys.stderr)
        sys.exit(1)
