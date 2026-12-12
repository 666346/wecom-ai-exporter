#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""企微 AI 导出工具 · 本地 Web 服务。

只监听 127.0.0.1:8765，不对外网开放；复用现有 .venv 与 wecom_tools.py。
用标准库 http.server，无需额外安装 FastAPI / Flask / Streamlit。
"""
import gzip
import json
import os
import queue
import shutil
import sys
import threading
import time
import traceback
import urllib.request
import uuid
import webbrowser
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse, quote

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
import wecom_tools as T  # noqa: E402

HOST = "127.0.0.1"
PORT = 8765
RUNTIME = ROOT / "runtime"
RUNTIME.mkdir(parents=True, exist_ok=True)
LOG_FILE = RUNTIME / "web.log"
UI_FILE = ROOT / "web_ui.html"

LOG_BUFFER = deque(maxlen=600)
LOG_LOCK = threading.Lock()
TASKS = {}
TASKS_LOCK = threading.Lock()
TASK_QUEUE = queue.Queue()   # 常驻 worker，HTTP 入口只入队，绝不现开线程
_TASK_FAIL = {}
SYNC_STOP = threading.Event()
_STATUS_CACHE = {"at": 0.0, "data": None}
_STATUS_LOCK = threading.Lock()
SYNC_THREAD = None
SYNC_ENABLED = False
SYNC_LOCK = threading.Lock()
SERVER = None


def _rotate_log_if_needed(path, max_bytes=1024 * 1024, backups=2):
    """日志文件超过 1MB 自动轮转（保留 .1/.2 历史），防止单文件无限膨胀。"""
    p = Path(path)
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


def log(message):
    line = f"[{time.strftime('%H:%M:%S')}] {message}"
    with LOG_LOCK:
        LOG_BUFFER.append(line)
        try:
            _rotate_log_if_needed(LOG_FILE, max_bytes=1024 * 1024, backups=2)
            with LOG_FILE.open("a", encoding="utf-8") as handle:
                handle.write(line + "\n")
        except OSError:
            pass


# ---------------------------------------------------------------- 异步任务

TASK_TIMEOUT_SECONDS = 240  # 默认任何任务超过 4 分钟仍未收敛就自动置为 error


def start_task(fn, singleton_key=None, hold_front_busy=True, timeout_s=None, **kwargs):
    eff_timeout = int(timeout_s or TASK_TIMEOUT_SECONDS)
    with TASKS_LOCK:
        # 定期清理超过 30 分钟的已完成任务（上限 200 条），防止长跑内存持续上涨
        if len(TASKS) > 120:
            cutoff = time.time() - 1800
            stale_ids = [
                tid for tid, t in TASKS.items()
                if t.get("status") != "running" and float(t.get("started_at") or 0) < cutoff
            ]
            for tid in stale_ids:
                TASKS.pop(tid, None)
                _TASK_FAIL.pop(tid, None)
            if len(TASKS) > 200:
                finished = sorted(
                    ((float(t.get("started_at") or 0), tid)
                     for tid, t in TASKS.items() if t.get("status") != "running")
                )
                for _, tid in finished[: max(0, len(TASKS) - 200)]:
                    TASKS.pop(tid, None)
                    _TASK_FAIL.pop(tid, None)
        if singleton_key:
            for existing_id, existing in TASKS.items():
                if (existing.get("singleton_key") == singleton_key
                        and existing.get("status") == "running"):
                    log(f"[task {existing_id}] 复用运行中的 {singleton_key} 任务（防重复排队）")
                    return existing_id
        task_id = uuid.uuid4().hex[:8]
        TASKS[task_id] = {"status": "running", "log": [], "result": None,
                          "error": None, "started_at": time.time(),
                          "timeout_s": eff_timeout,
                          "singleton_key": singleton_key}

    def emit(message):
        with TASKS_LOCK:
            task = TASKS.get(task_id)
            if task is not None:
                task["log"].append(str(message))
        log(f"[task {task_id}] {message}")

    def fail(reason, detail=""):
        """把 running 收敛为 error；只在仍是 running 时生效，避免覆盖正常完成。"""
        with TASKS_LOCK:
            task = TASKS.get(task_id)
            if task is None or task["status"] != "running":
                return False
            task["error"] = reason
            task["status"] = "error"
            task["log"].append(f"[错误] {reason}")
        log(f"[task {task_id}] ERROR {reason}")
        if detail:
            log(f"[task {task_id}] TRACE {detail[-1000:]}")
        return True

    def runner():
        try:
            # 常规前台短任务置 front_busy 让路；超长重扫内存任务（hold_front_busy=False）不把 19 个在办项目集体锁死
            if hold_front_busy:
                with T.front_busy():
                    result = fn(emit, **kwargs)
            else:
                result = fn(emit, **kwargs)
        except BaseException as exc:
            # SystemExit / KeyboardInterrupt 等 BaseException 也必须收敛。
            fail(f"{type(exc).__name__}: {exc}", traceback.format_exc())
            return
        with TASKS_LOCK:
            task = TASKS.get(task_id)
            if task is not None and task["status"] == "running":
                task["result"] = result
                task["status"] = "done"

    _TASK_FAIL[task_id] = fail
    TASK_QUEUE.put(runner)   # 常驻线程池消费；HTTP 线程 0.1 秒内返回 task_id
    return task_id


def task_worker():
    while True:
        runner = TASK_QUEUE.get()
        try:
            runner()
        finally:
            TASK_QUEUE.task_done()


def task_watchdog():
    """单一常驻巡检替代每任务一个 watchdog 线程，按各自 timeout_s 收敛超时任务。"""
    while True:
        time.sleep(2)
        now = time.time()
        expired = []
        with TASKS_LOCK:
            for task_id, task in TASKS.items():
                lim = float(task.get("timeout_s") or TASK_TIMEOUT_SECONDS)
                if (task.get("status") == "running"
                        and now - float(task.get("started_at") or 0) > lim):
                    expired.append((task_id, int(lim)))
        for task_id, lim in expired:
            fail = _TASK_FAIL.get(task_id)
            if fail:
                fail(f"任务超时（超过 {lim} 秒仍未完成），"
                     "已自动结束；请查看服务日志定位卡点")


def task_export(emit, cid, account, name, ids, zip_mode="timestamp", lite_mode="auto",
                items=None):
    cfg = T.load_config()
    if items:
        # 多会话合并：以第一个会话的账号/ cid 作为兼容字段，实际消息池由 items 决定
        account = str(items[0].get("account") or account)
        cid = str(items[0].get("cid") or cid)
    acc = next((a for a in cfg["accounts"] if a["id"] == account), None)
    if acc is None:
        raise RuntimeError(f"账号 {account} 不在配置中，请先点「重新扫描企微账号与密钥」")
    selected = (sum(len(x.get("ids") or []) for x in items)
                if items else len(ids))
    emit(f"开始导出：{name or cid}（已勾选 {selected} 条消息）")
    if items:
        emit(f"多会话合并模式：{len(items)} 个会话按真实时间统一排序，"
             "附件全局连续编号，打包成 1 个 ZIP…")
    emit("在 runtime/tmp_export 临时目录生成聊天记录和编号附件，随后打包为单个 ZIP…")
    result = T.precise_export(cfg, acc, cid, name, ids,
                              zip_mode=zip_mode, lite_mode=lite_mode,
                              progress=emit, items=items)
    emit(f"聊天导出完成：{result['messages']} 条消息 / {result['attachments_ok']} 个附件"
         f"（扫描缓存 {result['cache_files_scanned']} 个文件，只取命中项）")
    ai = result.get("all_for_ai") or {}
    counts = result.get("counts") or {}
    emit(f"ALL_FOR_AI.md 已在 ZIP 内生成（{ai.get('size_kb')} KB，"
         f"展开 {ai.get('documents')} 个文档正文 / {ai.get('images')} 张图片 / "
         f"{ai.get('other_files')} 个其它原格式文件）")
    emit(f"卡片递归展开：{ai.get('forward_cards', 0)} 张（合并转发/图文混排）共 "
         f"{ai.get('forward_subs', 0)} 条子消息（含各层）；卡片附件 "
         f"{counts.get('card_total_files', 0)} 个 = 已匹配 {counts.get('card_matched', 0)} 个 "
         f"+ 未缓存 {counts.get('card_missing', 0)} 个")
    emit(f"统计自检：实际打包 {counts.get('attachments', 0)} = 分类合计 "
         f"{counts.get('classified', 0)}，未下载 {counts.get('missing', 0)} 个")
    extra = result.get("extra_scan") or {}
    hits = extra.get("hits") or []
    if hits:
        emit(f"来自补扫目录命中 {len(hits)} 个（企微 Cache 未命中，已在本机常用目录精准找回）：")
        for item in hits[:10]:
            emit(f"  · {item['name']} ← {item['dir']}"
                 f"（{item['size']:,} 字节 / 消息期望 {item['expected_size']:,} 字节）")
        emit(f"补扫统计：{len(extra.get('dirs') or [])} 个目录 / "
             f"扫描 {extra.get('scanned_files')} 个文件 / 耗时 {extra.get('elapsed_ms')} ms"
             + ("（达到上限已截断）" if extra.get("truncated") else ""))
    emit(f"ZIP 已生成：{result['zip_path']}"
         f"（{result['zip_size_kb']} KB / {len(result['zip_entries'])} 个包内条目）")
    lite = result.get("lite") or {}
    if lite.get("generated"):
        emit(f"网页 AI 轻量包已生成：{lite['zip_path']}（{lite['zip_size_kb']} KB，"
             f"为完整包的 {lite.get('ratio_pct')}%，节省 {lite.get('saved_kb')} KB）"
             f"【触发原因：{lite.get('reason')}】")
        emit(f"轻量包处理：大图瘦身 {len(lite.get('shrunk') or [])} 张（长边≤1600px / JPG 82%）"
             f" / 超大原件跳过 {len(lite.get('skipped') or [])} 个"
             f" / 原样保留 {lite.get('kept_count')} 个；编号与聊天顺序同完整包完全一致")
        for item in (lite.get("skipped") or [])[:10]:
            emit(f"  · 跳过 {item['name']}（{item['size_mb']} MB）→ 已在 000_chat.md / ALL_FOR_AI.md 原位标注")
    else:
        reason = {"under_20mb": "完整包 ≤20MB，无需额外生成轻量包",
                  "off": "轻量包已关闭"}.get(lite.get("reason"), "未生成轻量包")
        emit(f"轻量包：{reason}")
    emit("临时目录已清理；导出根目录只新增本次的 ZIP，不再生成群文件夹"
         if result.get("temp_dir_cleaned") else
         "临时目录清理未完成（已登记待清理，不影响本次导出结果）")
    emit(f"missing 附件 {len(result.get('missing') or [])} 个"
         "（合并转发里的图片需在企业微信点开卡片查看原图/下载文件后重新导出）")
    return result


def task_refresh(emit, account=""):
    """异步刷新会话列表：HTTP 入口 <0.1s 返回 task_id，仅失效指定企业缓存，不波及他账号。"""
    aid = str(account or "").strip()
    emit("正在刷新当前企业会话与媒体缓存…" if aid else "正在刷新已开启同步的企业会话与媒体缓存…")
    cfg = T.load_config()
    T.invalidate_media_caches(accounts=[aid] if aid else None)
    result = T.list_conversations(cfg, force=True, account=aid)
    scope = f"（企业 {aid}）" if aid else "（已开启同步的企业）"
    log(f"[ui] 会话与媒体缓存已刷新{scope}：{result['count']} 个会话")
    return {"count": result["count"], "account": aid}


_BG_WAL_LOCK = threading.Lock()
_BG_WAL_LAST = {}
_BG_WAL_INFLIGHT = set()


def _trigger_bg_wal_sync(cfg, account_id):
    """所选企业原库 WAL 变化时，在后台单飞非阻塞同步 message.db 与 session.db/user.db，绝不堆叠线程。"""
    aid = str(account_id or "").strip()
    if not aid:
        return
    acc = next((a for a in (cfg.get("accounts") or []) if str(a.get("id")) == aid), None)
    if acc is None or not T.is_account_sync_enabled(acc):
        return
    now = time.monotonic()
    with _BG_WAL_LOCK:
        if aid in _BG_WAL_INFLIGHT or now - _BG_WAL_LAST.get(aid, 0.0) < 15.0:
            return
        _BG_WAL_LAST[aid] = now
        _BG_WAL_INFLIGHT.add(aid)

    def _run():
        try:
            try:
                if T.front_is_busy():
                    return
                T.sync_live_db(acc, cfg, background=True)
            except Exception:
                pass
            try:
                if T.front_is_busy():
                    return
                T.sync_aux_dbs(acc, cfg, background=True)
            except Exception:
                pass
        finally:
            with _BG_WAL_LOCK:
                _BG_WAL_INFLIGHT.discard(aid)

    threading.Thread(target=_run, daemon=True).start()


def status_refresher():
    """后台刷新顶部状态快照（15s 周期，切换同步开关或别名时另有即时更新）；HTTP 只读内存。"""
    while True:
        try:
            data = T.account_status(T.load_config())
            with _STATUS_LOCK:
                _STATUS_CACHE.update({"at": time.time(), "data": data})
        except Exception as exc:
            log(f"[status] 快照刷新异常：{exc}")
        time.sleep(15)


def task_codex_refresh(emit, project_id):
    """异步刷新单个在办项目，避免 HTTP 线程里重导大目录。"""
    emit("正在刷新该在办项目…")
    return {"project": T.codex_refresh(project_id)}


def task_codex_tick(emit):
    """异步全量检测在办清单，避免「刷新清单」按钮阻塞 HTTP 20 秒超时。"""
    emit("正在检测并刷新在办清单…")
    return T.codex_tick(background=False)


def task_codex_start(emit, spec):
    """异步开启/刷新 AI 在办活目录，HTTP <50ms 返回 task_id，绝不触发前端 20s 假超时。"""
    emit("正在同步并创建 AI 在办目录…")
    return T.codex_start(spec)


def task_codex_quick_onboard(emit, account, cid, name="", target="",
                             cs_dm_cid="", cs_dm_name="", range_key="today"):
    """v4.0.1 首页一键接入今日最新商单（实时同步最新消息 + 客户群自动带入今日客服私聊防串单 + 秒复制开工指令）。"""
    emit(f"正在同步最新消息并一键接入「{name or cid}」…")
    return T.codex_quick_onboard(
        account=account, cid=cid, name=name, target=target,
        cs_dm_cid=cs_dm_cid, cs_dm_name=cs_dm_name, range_key=range_key,
    )


def task_codex_add_scope(emit, project_id, account, cid, name="",
                         range_key="7d", start=None, end=None):
    """异步向已有在办项目追加群聊/私聊，彻底根治 20s HTTP 超时撕裂。"""
    emit(f"正在向项目追加会话「{name or cid}」并增量同步…")
    return T.codex_add_scope(
        project_id, account, cid,
        name=name, range_key=range_key, start=start, end=end,
    )


def task_codex_pull_dm(emit, project_id):
    """异步补拉锁定客服私聊的新消息。"""
    emit("正在补拉客服私聊新消息…")
    return T.codex_pull_dm(project_id)


def task_codex_transfer(emit, project_id, target):
    """异步在 Codex ↔ 反重力根目录间原子转移项目。"""
    emit("正在原子转移项目目录并刷新同步…")
    return T.codex_transfer(project_id, target)


def task_rescan(emit):
    emit("正在扫描 WXWork.exe 进程内存（约 1–2 分钟，有时间上限），请确保企业微信已登录并运行…")
    result = T.rescan(progress=emit)
    for line in result.get("scan_lines", []):
        emit(line)
    if result.get("scan_limited"):
        emit("扫描达到时间上限，已保留本次与历史 key；如需找更多账号，可切换企微账号后再点一次")
    for item in result.get("refreshed", []):
        emit(f"账号 {item['account']}：刷新 {item['conversations']} 个会话")
    for error in result.get("errors", []):
        emit(f"跳过：{error}")
    emit(f"完成：解锁 key {len(result.get('keys', []))} 把，新增账号 {len(result.get('added', []))} 个")
    return result


# ---------------------------------------------------------------- 内置 5 分钟同步

def sync_worker():
    log("[sync] 自动同步已开启（间隔 300 秒，后台非阻塞让路）")
    while not SYNC_STOP.is_set():
        try:
            if T.front_is_busy():
                log("[sync] 前台操作进行中，后台本轮让路")
            else:
                cfg = T.load_config()
                result = T.sync(cfg, background=True)
                if result.get("skipped"):
                    log(f"[sync] 检查完成：无变化（{result.get('reason', '')}）")
                else:
                    log(f"[sync] 刷新完成 @ {result.get('time')}，变化账号 "
                        f"{', '.join(result.get('changed', [])) or '无'}")
                    for item in result.get("results", []):
                        if item.get("messages"):
                            log(f"[sync]   {item.get('name')} → {item['messages']} 条 / "
                                f"{item.get('attachments_ok', 0)} 附件 / ZIP "
                                f"{item.get('zip_name', '')} / missing "
                                f"{len(item.get('missing') or [])}")
                    for error in result.get("errors", []):
                        log(f"[sync]   ERR {error}")
        except T.BusySkip as exc:
            log(f"[sync] {exc}")
        except Exception as exc:
            log(f"[sync] 异常：{exc}")
        SYNC_STOP.wait(300)
    log("[sync] 自动同步已停止")


def set_sync(enabled):
    global SYNC_THREAD, SYNC_ENABLED
    with SYNC_LOCK:
        if enabled and not SYNC_ENABLED:
            SYNC_STOP.clear()
            SYNC_THREAD = threading.Thread(target=sync_worker, daemon=True)
            SYNC_THREAD.start()
            SYNC_ENABLED = True
        elif not enabled and SYNC_ENABLED:
            SYNC_STOP.set()
            SYNC_ENABLED = False
        return SYNC_ENABLED


# ---------------------------------------------------------------- HTTP

def _boost_http_thread_priority():
    """进程已保持 NORMAL 优先级，HTTP 线程保持 NORMAL 即可，不再拔高至 HIGHEST 抢占企业微信等前台窗口。"""
    return None


class Server(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 64
    # Windows 下 SO_REUSEADDR (allow_reuse_address=True) 会允许两个进程同时绑定 8765 引发双开互殴！
    allow_reuse_address = (sys.platform != "win32")

    def server_bind(self):
        if sys.platform == "win32":
            import socket
            SO_EXCLUSIVEADDRUSE = getattr(socket, "SO_EXCLUSIVEADDRUSE", -5)
            try:
                self.socket.setsockopt(socket.SOL_SOCKET, SO_EXCLUSIVEADDRUSE, 1)
            except OSError:
                pass
        super().server_bind()


class Handler(BaseHTTPRequestHandler):
    server_version = "WeComLocal/1.0"

    def handle(self):
        _boost_http_thread_priority()
        super().handle()

    def log_message(self, fmt, *args):
        pass  # 不刷控制台

    def _send(self, code, body, content_type):
        data = body if isinstance(body, bytes) else str(body).encode("utf-8")
        use_gzip = (
            len(data) >= 1024
            and ("json" in content_type or "text/" in content_type)
            and "gzip" in str(self.headers.get("Accept-Encoding") or "").lower()
        )
        if use_gzip:
            data = gzip.compress(data, compresslevel=4)
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        if use_gzip:
            self.send_header("Content-Encoding", "gzip")
            self.send_header("Vary", "Accept-Encoding")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control",
                         "no-store, no-cache, must-revalidate, max-age=0")
        self.send_header("Pragma", "no-cache")
        self.send_header("Expires", "0")
        self.end_headers()
        try:
            self.wfile.write(data)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _json(self, obj, code=200):
        # 紧凑序列化（去掉 indent=2 空白膨胀，单次 /api/codex/status 再省 35% 体积与 3 倍 CPU）
        self._send(code, json.dumps(obj, ensure_ascii=False, separators=(",", ":")),
                   "application/json; charset=utf-8")

    def _send_zip(self, target):
        size = target.stat().st_size
        filename = target.name
        ascii_name = filename.encode("ascii", "replace").decode("ascii")
        self.send_response(200)
        self.send_header("Content-Type", "application/zip")
        self.send_header(
            "Content-Disposition",
            f"attachment; filename=\"{ascii_name}\"; filename*=UTF-8''{quote(filename, safe='')}",
        )
        self.send_header("Content-Length", str(size))
        self.send_header("Cache-Control",
                         "no-store, no-cache, must-revalidate, max-age=0")
        self.send_header("Pragma", "no-cache")
        self.send_header("Expires", "0")
        self.end_headers()
        try:
            with target.open("rb") as source:
                shutil.copyfileobj(source, self.wfile, 1024 * 1024)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _body(self):
        length = int(self.headers.get("Content-Length") or 0)
        if not length:
            return {}
        try:
            return json.loads(self.rfile.read(length).decode("utf-8"))
        except Exception:
            return {}

    def _handle(self, method):
        parsed = urlparse(self.path)
        path, query = parsed.path, parse_qs(parsed.query)
        body = self._body() if method == "POST" else {}
        try:
            if method == "GET":
                if path in ("/", "/index.html"):
                    return self._send(200, UI_FILE.read_text(encoding="utf-8"),
                                      "text/html; charset=utf-8")
                if path == "/api/health":
                    return self._json({
                        "ok": True, "port": PORT,
                        "time": time.strftime("%Y-%m-%d %H:%M:%S"),
                        "heartbeat_age": round(
                            time.time() - T._CODEX_LAST_TICK["at"], 2),
                        "tick_runs": T._CODEX_LAST_TICK["runs"],
                        "front_busy": T.front_is_busy()})
                if path == "/api/sandbox-status":
                    return self._json({
                        "sandbox": T.sandbox_status(),
                        "pythonpath": os.environ.get("PYTHONPATH", ""),
                        "ignore_environment": bool(sys.flags.ignore_environment),
                        "sitecustomize_loaded": "sitecustomize" in sys.modules,
                        "isolated": ("workbuddy" not in
                                     os.environ.get("PYTHONPATH", "").lower()
                                     and "shim" not in
                                     os.environ.get("PYTHONPATH", "").lower()),
                    })
                if path == "/api/codex/status":
                    bypass = query.get("fresh", ["0"])[0] in ("1", "true")
                    return self._json(T.codex_status(bypass_cache=bypass))
                if path == "/api/codex/autopilot-feed":
                    return self._json(T.codex_autopilot_feed())
                if path == "/api/codex/discover-new":
                    bypass = query.get("fresh", ["0"])[0] in ("1", "true")
                    return self._json({
                        "ok": True,
                        "candidates": T.discover_new_order_groups(
                            bypass_cache=bypass, sync_aux=bypass,
                        ),
                    })
                if path == "/api/auto-settings":
                    return self._json({"ok": True, "auto_settings": T.get_auto_settings()})
                if path == "/api/codex/draft-reply":
                    pid = (query.get("id") or query.get("project_id") or [""])[0].strip()
                    trk = (query.get("track") or ["auto"])[0].strip()
                    frc = (query.get("force") or ["0"])[0].strip() in ("1", "true")
                    return self._json(T.codex_get_draft_reply(pid, track=trk, force=frc))
                if path == "/api/status":
                    # 100% 只读后台已算好的内存快照：HTTP 线程零 stat / 零子进程
                    with _STATUS_LOCK:
                        data = _STATUS_CACHE["data"]
                    return self._json(data or {"accounts": [],
                                               "locked_accounts": [],
                                               "wecom_running": False,
                                               "total_accounts": 0})
                if path == "/api/conversations":
                    # 只读会话缓存快照，高频轮询 100% 无锁、毫秒返回；
                    # fresh=1 时同步该企业（或全部已开启同步企业）最新 message.db WAL 与 session.db/user.db，确保新建群名与客户名秒可搜
                    cfg_cv = T.load_config()
                    req_acc = query.get("account", [""])[0].strip()
                    fresh_cv = query.get("fresh", ["0"])[0] in ("1", "true")
                    if fresh_cv:
                        target_accs = [
                            a for a in (cfg_cv.get("accounts") or [])
                            if (str(a.get("id")) == req_acc if req_acc else T.is_account_sync_enabled(a))
                        ]
                        for acc_f in target_accs:
                            try:
                                # message.db 走 0ms 非阻塞后台单飞同步（绝不和 codex_worker 抢 12s 账号锁），
                                # 同步直刷 session.db / user.db（70~260ms）确保新建群名与客户名单秒级可见
                                T._spawn_async_live_sync(acc_f, cfg_cv)
                            except Exception:
                                pass
                            try:
                                T.sync_aux_dbs(acc_f, cfg_cv, background=False)
                            except Exception:
                                pass
                    elif req_acc and not T.front_is_busy():
                        codex_alive = (time.time() - float(T._CODEX_LAST_TICK.get("at") or 0)) < 15.0
                        monitored_by_codex = any(
                            p.get("status") == "running" and req_acc in (p.get("accounts") or [])
                            for p in (cfg_cv.get("codex_projects") or [])
                        )
                        if not (codex_alive and monitored_by_codex):
                            _trigger_bg_wal_sync(cfg_cv, req_acc)
                    res_cv = T.list_conversations_cached(cfg_cv)
                    if fresh_cv:
                        res_cv["synced"] = True
                    return self._json(res_cv)
                if path == "/api/preview":
                    cid = query.get("cid", [""])[0]
                    account = query.get("account", [""])[0]
                    cfg = T.load_config()
                    acc = next((a for a in cfg["accounts"] if a["id"] == account), None)
                    if acc is None:
                        raise RuntimeError(f"账号 {account} 不在配置中")
                    return self._json(T.preview_messages(cfg, acc, cid, 20))
                if path == "/api/messages":
                    _m0 = time.perf_counter()
                    cid = query.get("cid", [""])[0]
                    account = query.get("account", [""])[0]
                    range_key = query.get("range", ["all"])[0]
                    start = query.get("start", [""])[0]
                    end = query.get("end", [""])[0]
                    cfg = T.load_config()
                    acc = next((a for a in cfg["accounts"] if a["id"] == account), None)
                    if acc is None:
                        raise RuntimeError(f"账号 {account} 不在配置中")
                    result = T.messages_window(
                        cfg, acc, cid, range_key, start, end, allow_stale=True)
                    if time.perf_counter() - _m0 > 1:
                        log(f"[msg-http] 慢请求 {cid} {time.perf_counter()-_m0:.2f}s")
                    return self._json(result)
                if path == "/api/changes":
                    # 前端 8 秒静默轮询：水印检查 + WAL 增量补丁，不做全量解析
                    cid = query.get("cid", [""])[0]
                    account = query.get("account", [""])[0]
                    last_id = query.get("last_id", [""])[0]
                    cfg = T.load_config()
                    acc = next((a for a in cfg["accounts"] if a["id"] == account), None)
                    if acc is None:
                        raise RuntimeError(f"账号 {account} 不在配置中")
                    return self._json(T.check_changes(cfg, acc, cid, last_id))
                if path == "/api/thumb":
                    # 合并转发里的图片缩略图：只按 会话+消息+序号 反查本机缓存
                    cid = query.get("cid", [""])[0]
                    account = query.get("account", [""])[0]
                    mid = query.get("mid", [""])[0]
                    try:
                        sub_i, file_i = int(query.get("i", ["0"])[0]), int(query.get("j", ["0"])[0])
                    except ValueError:
                        raise RuntimeError("缩略图序号无效")
                    cfg = T.load_config()
                    acc = next((a for a in cfg["accounts"] if a["id"] == account), None)
                    if acc is None:
                        raise RuntimeError(f"账号 {account} 不在配置中")
                    source, ext = T.forward_thumb(acc, cid, mid, sub_i, file_i)
                    if source is None:
                        return self._send(404, "图片尚未缓存", "text/plain; charset=utf-8")
                    if source.stat().st_size > 20 * 1024 * 1024:
                        return self._send(413, "图片过大", "text/plain; charset=utf-8")
                    mime = {".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".png": "image/png",
                            ".gif": "image/gif", ".webp": "image/webp"}.get(ext, "image/jpeg")
                    return self._send(200, source.read_bytes(), mime)
                if path == "/api/watch":
                    return self._json(T.watch_get())
                if path == "/api/sync-status":
                    data = T.sync_status()
                    with SYNC_LOCK:
                        data["enabled"] = SYNC_ENABLED
                    return self._json(data)
                if path == "/api/logs":
                    n = int(query.get("n", ["80"])[0])
                    with LOG_LOCK:
                        lines = list(LOG_BUFFER)[-n:]
                    return self._json({"lines": lines})
                if path == "/api/task":
                    task_id = query.get("id", [""])[0]
                    with TASKS_LOCK:
                        task = dict(TASKS.get(task_id, {"status": "missing",
                                                        "error": "任务不存在", "log": []}))
                    return self._json(task)
                if path == "/api/extra-scan-dirs":
                    cfg = T.load_config()
                    return self._json({"dirs": T.get_extra_scan_dirs(cfg),
                                       "defaults": T.default_extra_scan_dirs(cfg),
                                       "initialized": "extra_scan_dirs" in cfg})
                if path == "/api/voice":
                    target = T.resolve_voice_audio(query.get("path", [""])[0])
                    data, _ = T.silk_to_mp3(target)
                    if not data:
                        raise RuntimeError("语音转 MP3 失败，请检查 pysilk / ffmpeg 是否可用")
                    return self._send(200, data, "audio/mpeg")
                if path in ("/api/download-zip", "/api/download-lite"):
                    target = T.resolve_export_zip(query.get("path", [""])[0])
                    return self._send_zip(target)

            if method == "POST":
                if path == "/api/extra-scan-dirs":
                    dirs = body.get("dirs")
                    if dirs is None:
                        # 兼容单条增删
                        current = T.get_extra_scan_dirs(T.load_config())
                        action, value = body.get("action"), str(body.get("path") or "").strip()
                        if action == "add" and value:
                            if value.casefold() not in {x.casefold() for x in current}:
                                current.append(value)
                            dirs = current
                        elif action == "remove" and value:
                            dirs = [x for x in current if x.casefold() != value.casefold()]
                        else:
                            raise RuntimeError("缺少 dirs / action+path")
                    saved = T.save_extra_scan_dirs(dirs)
                    log(f"[ui] 补扫目录已更新：{len(saved)} 个")
                    return self._json({"dirs": saved, "ok": True})
                if path == "/api/sandbox-selftest":
                    return self._json(T.sandbox_delete_selftest())
                if path == "/api/codex/start":
                    scope_key = T._codex_scope_key((body.get("scope") or {}))
                    skey = f"codex_start:{body.get('target') or 'codex'}:{scope_key}" if scope_key else "codex_start"
                    return self._json({"task_id": start_task(
                        task_codex_start, singleton_key=skey, spec=dict(body))})
                if path == "/api/codex/quick-onboard":
                    acc_q = str(body.get("account") or "").strip()
                    cid_q = str(body.get("cid") or "").strip()
                    nm_q = str(body.get("name") or "").strip()
                    tgt_q = str(body.get("target") or "").strip()
                    dm_cid_q = str(body.get("cs_dm_cid") or "").strip()
                    dm_nm_q = str(body.get("cs_dm_name") or "").strip()
                    rng_q = str(body.get("range") or "today").strip() or "today"
                    skey_q = f"quick_onboard:{acc_q}:{cid_q}" if cid_q else "quick_onboard"
                    return self._json({"task_id": start_task(
                        task_codex_quick_onboard,
                        singleton_key=skey_q,
                        account=acc_q, cid=cid_q, name=nm_q, target=tgt_q,
                        cs_dm_cid=dm_cid_q, cs_dm_name=dm_nm_q, range_key=rng_q)})
                if path == "/api/auto-settings":
                    return self._json(T.save_auto_settings(body if isinstance(body, dict) else {}))
                if path == "/api/codex/refresh":
                    pid = str(body.get("id") or "")
                    return self._json({"task_id": start_task(
                        task_codex_refresh,
                        singleton_key=(f"codex_refresh:{pid}" if pid else None),
                        project_id=pid)})
                if path == "/api/codex/quick-sync":
                    return self._json(T.codex_quick_sync(body.get("id") or ""))
                if path == "/api/codex/rename-note":
                    return self._json(T.codex_rename_note(
                        body.get("id") or "", body.get("alias_note") or ""))
                if path == "/api/codex/launch-ai":
                    return self._json(T.codex_launch_ai(
                        body.get("id") or "",
                        target=str(body.get("target") or ""),
                        prompt=str(body.get("prompt") or ""),
                        auto_send=bool(body.get("auto_send", True)),
                        focus_window=bool(body.get("focus_window", True)),
                    ))
                if path == "/api/codex/mark-sent":
                    return self._json(T.codex_mark_sent(
                        body.get("id") or "", body.get("count")))
                if path == "/api/codex/pull-dm":
                    pid = str(body.get("id") or "")
                    return self._json({"task_id": start_task(
                        task_codex_pull_dm,
                        singleton_key=(f"codex_pull_dm:{pid}" if pid else None),
                        project_id=pid)})
                if path == "/api/codex/toggle-lock":
                    with T.front_busy():
                        return self._json(T.codex_toggle_lock(
                            body.get("id") or "", body.get("cid"),
                            body.get("locked")))
                if path == "/api/codex/purify-dm":
                    with T.front_busy():
                        return self._json(T.codex_purify_dm(
                            body.get("project_id") or body.get("id") or "",
                            mode=str(body.get("mode") or "window"),
                        ))
                if path == "/api/codex/add-scope":
                    pid = str(body.get("project_id") or body.get("id") or "")
                    cid_s = str(body.get("cid") or "")
                    skey = f"codex_add_scope:{pid}:{cid_s}" if (pid and cid_s) else None
                    return self._json({"task_id": start_task(
                        task_codex_add_scope, singleton_key=skey,
                        project_id=pid,
                        account=body.get("account") or "",
                        cid=cid_s,
                        name=body.get("name") or "",
                        range_key=body.get("range") or "7d",
                        start=body.get("start"),
                        end=body.get("end"),
                    )})
                if path == "/api/codex/audit-delivery":
                    with T.front_busy():
                        pid_ad = body.get("project_id") or body.get("id") or ""
                        res_ad = T.codex_audit_delivery(pid_ad, clean=bool(body.get("clean")))
                        T.invalidate_delivery_dir_cache()
                        T.invalidate_codex_status_cache()
                        return self._json(res_ad)
                if path == "/api/codex/pack-delivery":
                    with T.front_busy():
                        res_pk = T.codex_pack_delivery(
                            body.get("project_id") or body.get("id") or "",
                            subdir=str(body.get("subdir") or ""),
                            zip_name=str(body.get("zip_name") or ""),
                            open_explorer=bool(body.get("open_explorer", True)),
                        )
                        T.invalidate_delivery_dir_cache()
                        T.invalidate_codex_status_cache()
                        return self._json(res_pk)
                if path == "/api/codex/watermark-preview":
                    with T.front_busy():
                        res_wm = T.codex_watermark_preview(
                            body.get("project_id") or body.get("id") or "",
                            subdir=str(body.get("subdir") or ""),
                            text=str(body.get("text") or ""),
                            opacity=float(body.get("opacity") or 0.28),
                            max_edge=int(body.get("max_edge") or 1600),
                            open_explorer=bool(body.get("open_explorer", True)),
                            only_files=body.get("only_files"),
                            clean_out=bool(body.get("clean_out", False)),
                        )
                        T.invalidate_delivery_dir_cache()
                        T.invalidate_codex_status_cache()
                        return self._json(res_wm)
                if path == "/api/codex/mark-delivered":
                    with T.front_busy():
                        return self._json(T.codex_mark_delivered(
                            body.get("project_id") or body.get("id") or "",
                            stage=str(body.get("stage") or ""),
                            phase=str(body.get("phase") or "初稿_带水印"),
                            watermarked=bool(body.get("watermarked", True)),
                            delivery_subdir=str(body.get("delivery_subdir") or ""),
                        ))
                if path == "/api/codex/dismiss-candidate":
                    return self._json(T.dismiss_new_candidate(
                        body.get("account") or "",
                        body.get("cid") or "",
                        last_mid=body.get("last_mid") or 0,
                    ))
                if path == "/api/codex/merge-cs-dm":
                    with T.front_busy():
                        return self._json(T.codex_merge_cs_dm(
                            body.get("project_id") or body.get("id") or "",
                            account=str(body.get("account") or ""),
                            cid=str(body.get("cid") or ""),
                            target_mid=body.get("mid") or body.get("target_mid") or 0,
                        ))
                if path == "/api/codex/open-vault":
                    return self._json(T.codex_open_vault(
                        body.get("project_id") or body.get("id") or "",
                        stage=str(body.get("stage") or ""),
                    ))
                if path == "/api/codex/unlock-final":
                    with T.front_busy():
                        res_uf = T.codex_unlock_final(
                            body.get("project_id") or body.get("id") or "",
                            stage=str(body.get("stage") or ""),
                            open_explorer=bool(body.get("open_explorer", True)),
                            open_only_if_unlocked=bool(body.get("open_only_if_unlocked", False)),
                        )
                        T.invalidate_delivery_dir_cache()
                        T.invalidate_codex_status_cache()
                        return self._json(res_uf)
                if path == "/api/codex/draft-reply":
                    return self._json(T.codex_get_draft_reply(
                        body.get("project_id") or body.get("id") or "",
                        track=str(body.get("track") or "auto"),
                        force=bool(body.get("force", False)),
                    ))
                if path == "/api/codex/set-pacing":
                    return self._json(T.codex_set_pacing(
                        body.get("project_id") or body.get("id") or "",
                        tier=str(body.get("tier") or ""),
                        send_now=bool(body.get("send_now", False)),
                        offset_minutes=body.get("offset_minutes"),
                    ))
                if path == "/api/codex/deliver-bundle":
                    return self._json(T.codex_deliver_bundle(
                        body.get("project_id") or body.get("id") or "",
                        force=bool(body.get("force", False)),
                        open_explorer=bool(body.get("open_explorer", True)),
                    ))
                if path == "/api/codex/transfer":
                    pid = str(body.get("id") or "")
                    tgt = str(body.get("target") or "codex")
                    return self._json({"task_id": start_task(
                        task_codex_transfer,
                        singleton_key=(f"codex_transfer:{pid}" if pid else None),
                        project_id=pid, target=tgt)})
                if path == "/api/codex/stop":
                    with T.front_busy():
                        return self._json(T.codex_stop(body.get("id") or ""))
                if path == "/api/codex/open":
                    return self._json(T.codex_open(body.get("id") or ""))
                if path == "/api/codex/open-root":
                    return self._json(T.codex_open_root(
                        body.get("target") or "codex"))
                if path == "/api/codex/root":
                    return self._json(T.codex_set_root(
                        body.get("root") or "", body.get("target") or "codex"))
                if path == "/api/codex/tick":
                    return self._json({"task_id": start_task(
                        task_codex_tick, singleton_key="codex_tick")})
                if path == "/api/export":
                    cid, account = body.get("cid"), body.get("account")
                    ids = body.get("ids") or []
                    items = body.get("items") or []
                    zip_mode = body.get("zip_mode") or "timestamp"
                    lite_mode = body.get("lite_mode") or "auto"
                    if items:
                        if len(items) < 2:
                            raise RuntimeError("合并导出至少需要 2 个会话")
                        clean_items = [{
                            "account": str(x.get("account") or ""),
                            "cid": str(x.get("cid") or ""),
                            "name": str(x.get("name") or ""),
                            "ids": [str(i) for i in (x.get("ids") or [])],
                        } for x in items]
                        if any(not x["account"] or not x["cid"] or not x["ids"]
                               for x in clean_items):
                            raise RuntimeError("合并导出里有会话缺少账号 / cid / 已选消息")
                        return self._json({"task_id": start_task(
                            task_export, cid=clean_items[0]["cid"],
                            account=clean_items[0]["account"],
                            name=body.get("name"), ids=[], zip_mode=zip_mode,
                            lite_mode=lite_mode, items=clean_items)})
                    if not cid or not account:
                        raise RuntimeError("缺少 cid / account")
                    if not ids:
                        raise RuntimeError("没有勾选任何消息，请先在右侧列表里选择")
                    return self._json({"task_id": start_task(
                        task_export, cid=cid, account=account, name=body.get("name"),
                        ids=[str(x) for x in ids], zip_mode=zip_mode,
                        lite_mode=lite_mode)})
                if path == "/api/rescan":
                    # 重扫密钥耗时 1~3 分钟，严禁长占 front_busy 锁死后台 19 个在办项目
                    return self._json({"task_id": start_task(
                        task_rescan, singleton_key="rescan",
                        hold_front_busy=False, timeout_s=360)})
                if path == "/api/refresh":
                    # 全部耗时任务异步化：HTTP <0.1s 返回 task_id（同类型任务防重入）；支持按当前企业秒刷
                    req_acc = str(body.get("account") or "").strip()
                    skey = f"refresh:{req_acc}" if req_acc else "refresh"
                    return self._json({"task_id": start_task(
                        task_refresh, singleton_key=skey, account=req_acc)})
                if path == "/api/watch":
                    return self._json(T.watch_set(body.get("ids") or []))
                if path == "/api/sync-control":
                    return self._json({"enabled": set_sync(bool(body.get("enabled")))})
                if path == "/api/account/sync":
                    mode = body.get("mode")
                    states = body.get("states")
                    if mode or isinstance(states, dict):
                        res = T.set_accounts_sync_batch(mode=mode, states=states)
                        log(f"[ui] 批量更新企业同步开关（mode={res.get('mode')}）："
                            f"{res.get('enabled_count')}/{res.get('total_count')} 家企业开启同步")
                    else:
                        aid = str(body.get("account") or "").strip()
                        enabled = bool(body.get("enabled"))
                        res = T.set_account_sync(aid, enabled)
                        log(f"[ui] 企业 {aid} 自动同步已{'开启' if enabled else '暂停'}")
                    if res.get("status"):
                        with _STATUS_LOCK:
                            _STATUS_CACHE.update({"at": time.time(), "data": res["status"]})
                    return self._json(res)
                if path == "/api/account/alias":
                    aid = str(body.get("account") or "").strip()
                    corp_name = str(body.get("corp_name") or "").strip()
                    res = T.set_account_alias(aid, corp_name)
                    log(f"[ui] 企业 {aid} 显示名称已更新为：{res.get('corp_name')}")
                    if res.get("status"):
                        with _STATUS_LOCK:
                            _STATUS_CACHE.update({"at": time.time(), "data": res["status"]})
                    return self._json(res)
                if path == "/api/account/retire":
                    aid = str(body.get("account") or body.get("id") or "").strip()
                    res = T.retire_account(aid)
                    log(f"[ui] 已移出旧企业 {aid}（后续若重新登录发消息将自动加回）")
                    if res.get("status"):
                        with _STATUS_LOCK:
                            _STATUS_CACHE.update({"at": time.time(), "data": res["status"]})
                    return self._json(res)
                if path == "/api/open-folder":
                    return self._json(T.open_folder(body.get("path") or ""))
                if path == "/api/prune-cache":
                    target = body.get("path") or ""
                    if not target:
                        raise RuntimeError("缺少 path")
                    result = T.prune_cache(target)
                    log(f"[ui] 清理旧缓存：{result.get('removed', 0)} 个文件（保留 {result.get('kept', 0)} 个）")
                    return self._json(result)
                if path == "/api/shutdown":
                    self._json({"stopping": True})
                    threading.Thread(target=lambda: SERVER.shutdown(), daemon=True).start()
                    return None
            return self._json({"error": "未知路径 " + path}, 404)
        except Exception as exc:
            return self._json({"error": str(exc), "trace": traceback.format_exc()[-700:]}, 500)

    def do_GET(self):
        self._handle("GET")

    def do_POST(self):
        self._handle("POST")


def codex_worker():
    """自适应心跳（活跃 3s / 静止退避 8s）：非阻塞让路 + 独立 watchdog 堆栈自检，绝不静默假死。"""
    log(f"[codex] 实时在办目录监控已启动（活跃 {T.CODEX_INTERVAL_SECONDS}s / 静止 8s 自适应水印检查）")
    worker_tid = threading.get_ident()

    def _worker_stack_summary():
        try:
            frame = sys._current_frames().get(worker_tid)
            if frame is None:
                return ""
            stack = traceback.extract_stack(frame)
            tail = [f"{Path(s.filename).name}:{s.lineno}({s.name})" for s in stack[-5:]]
            return " -> ".join(tail)
        except Exception:
            return ""

    def watchdog():
        while True:
            time.sleep(15)
            gap = time.time() - T._CODEX_LAST_TICK["at"]
            if gap > 600:
                log(f"[codex][watchdog] 检测到系统睡眠唤醒（间隔 {gap:.0f}s），已自动重置心跳计时")
                T._CODEX_PENDING_COOLDOWN.clear()
                T._CODEX_LAST_TICK["at"] = time.time()
            elif gap > 60:
                where = _worker_stack_summary()
                log(f"[codex][watchdog] 心跳停滞 {gap:.0f}s，清冷却并记录告警"
                    + (f" | stack: {where}" if where else ""))
                T._CODEX_PENDING_COOLDOWN.clear()
                T._CODEX_LAST_TICK["at"] = time.time()

    threading.Thread(target=watchdog, daemon=True).start()
    _last_skip_msg = ""
    _last_skip_at = 0.0
    _idle_streak = 0
    while True:
        had_activity = False
        try:
            outcome = T.codex_tick(background=True)
            if outcome.get("refreshed"):
                had_activity = True
                log(f"[codex] 增量刷新 {len(outcome['refreshed'])} 个项目"
                    f"，精准跳过 {len(outcome.get('skipped') or [])} 个")
                _last_skip_msg = ""
            elif outcome.get("skipped_reason"):
                had_activity = True
                reason = str(outcome["skipped_reason"])
                now_m = time.monotonic()
                if reason != _last_skip_msg or now_m - _last_skip_at >= 30.0:
                    log(f"[codex] {reason}")
                    _last_skip_msg = reason
                    _last_skip_at = now_m
            elif any(
                v.get("method") not in (None, "unchanged", "wal_noop", "checkpoint_noop", "checkpoint_cooldown")
                for v in (outcome.get("accounts") or {}).values()
                if isinstance(v, dict)
            ):
                had_activity = True
        except T.BusySkip as exc:
            had_activity = True
            reason = str(exc)
            now_m = time.monotonic()
            if reason != _last_skip_msg or now_m - _last_skip_at >= 30.0:
                log(f"[codex] {reason}")
                _last_skip_msg = reason
                _last_skip_at = now_m
        except Exception as exc:
            had_activity = True
            log(f"[codex] tick 异常：{type(exc).__name__}: {exc}")
            T._CODEX_PENDING_COOLDOWN.clear()
        if had_activity:
            _idle_streak = 0
            sleep_s = T.CODEX_INTERVAL_SECONDS
        else:
            _idle_streak += 1
            sleep_s = 8 if _idle_streak >= 5 else T.CODEX_INTERVAL_SECONDS
        time.sleep(sleep_s)


_SINGLE_INSTANCE_MUTEX = None


def _acquire_single_instance_mutex():
    """Windows 单实例硬互斥锁：杜绝双开 web_app.py 同绑 8765 互殴引发 600MB/5s 磁盘风暴。"""
    global _SINGLE_INSTANCE_MUTEX
    if sys.platform != "win32":
        return True
    try:
        import ctypes
        from ctypes import wintypes
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.CreateMutexW.argtypes = [wintypes.LPVOID, wintypes.BOOL, wintypes.LPCWSTR]
        k32.CreateMutexW.restype = wintypes.HANDLE
        k32.CloseHandle.argtypes = [wintypes.HANDLE]
        k32.CloseHandle.restype = wintypes.BOOL
        handle = k32.CreateMutexW(None, False, f"Local\\WeComAIWorkbench_{PORT}_SingleInstance")
        err = ctypes.get_last_error()
        if not handle:
            return True
        if err == 183:  # ERROR_ALREADY_EXISTS
            k32.CloseHandle(handle)
            return False
        _SINGLE_INSTANCE_MUTEX = handle
        return True
    except Exception:
        return True


def main():
    global SERVER
    url = f"http://{HOST}:{PORT}"
    if not _acquire_single_instance_mutex():
        print("An instance is already running (single-instance mutex); exiting cleanly.", flush=True)
        if os.environ.get("WECOM_NO_BROWSER") != "1":
            webbrowser.open_new(url)
        return
    try:
        SERVER = Server((HOST, PORT), Handler)
    except OSError:
        try:
            with urllib.request.urlopen(url + "/api/health", timeout=2) as response:
                if response.status == 200:
                    print("An instance is already running; opening the existing page.", flush=True)
                    if os.environ.get("WECOM_NO_BROWSER") != "1":
                        webbrowser.open_new(url)
                    return
        except Exception:
            pass
        print(f"[ERROR] Port {PORT} is occupied by another program.", flush=True)
        sys.exit(2)

    log("=" * 56)
    log(f"本地服务启动：{url}")
    if sys.platform == "win32":
        # v2.9.2：取消进程级 BelowNormal 降权（内存 >85% 换页时低优先级进程会被饿死 60~74s 触发心跳停滞），
        # 保持默认 NORMAL 调度优先级，依靠单飞微锁与轻量化缓存杜绝抢占前台。
        log("[perf] 本地服务保持 NORMAL 正常调度优先级（已关闭进程级 BelowNormal，杜绝高内存换页饿死停滞）")
    _sb = T.sandbox_status()
    log(f"[sandbox] sitecustomize_loaded={_sb['shim_loaded']} "
        f"restored_delete_primitives={_sb['restored']} "
        f"ignore_environment={bool(sys.flags.ignore_environment)}")
    def _boot_warmup():
        # 后台异步启动初始化：HTTP 端口先秒级就绪（/api/health < 0.3s），绝不再阻塞 launch_web.vbs 与浏览器
        _cfg_boot = None
        try:
            # 启动时先对已超 1MB 的历史日志执行一次温和轮转
            for _lf in (LOG_FILE, RUNTIME / "codex_sync.log", RUNTIME / "slow_requests.log"):
                _rotate_log_if_needed(_lf, max_bytes=1024 * 1024, backups=2)
            _cfg_boot = T.load_config()
            _freed_bytes, _removed_dirs = 0, 0
            _cutoff = time.time() - 7200
            for _tmp_root in (RUNTIME / "tmp_export", RUNTIME / "tmp_export_live"):
                if not _tmp_root.is_dir():
                    continue
                for _child in list(_tmp_root.iterdir()):
                    try:
                        if _child.stat().st_mtime < _cutoff:
                            if _child.is_dir():
                                _freed_bytes += sum(
                                    f.stat().st_size for f in _child.rglob("*") if f.is_file()
                                )
                                shutil.rmtree(_child, ignore_errors=True)
                            else:
                                _freed_bytes += _child.stat().st_size
                                _child.unlink(missing_ok=True)
                            _removed_dirs += 1
                    except OSError:
                        pass
            _sidecars_cleaned = 0
            for _acc in _cfg_boot.get("accounts") or []:
                _dd = Path(_acc.get("decrypted_dir") or "")
                if not _dd.is_dir():
                    continue
                for _dbn in ("message.db", "session.db", "user.db", "message_idx.db"):
                    _dbp = _dd / _dbn
                    for _suf in ("-journal", "-wal", "-shm"):
                        _sp = Path(str(_dbp) + _suf)
                        if _sp.exists():
                            try:
                                _sp.unlink(missing_ok=True)
                                _sidecars_cleaned += 1
                            except OSError:
                                pass
            if _removed_dirs or _sidecars_cleaned:
                log(f"[cleanup] 启动清扫完成：移除 {_removed_dirs} 个孤儿临时导出目录"
                    f"（释放 {_freed_bytes / 1048576:.1f} MB），清理 {_sidecars_cleaned} 个解密库旧侧车")
        except Exception as exc:
            log(f"[db] 启动清扫跳过（不影响启动）：{exc}")

        # 顶部状态快照先就绪，再立即拉起在办目录实时监控
        try:
            _STATUS_CACHE.update({"at": time.time(),
                                  "data": T.account_status(T.load_config())})
        except Exception as exc:
            log(f"[status] 首次快照失败：{exc}")

        try:
            _dash_res = T.refresh_codex_dashboards(T.load_config())
            log(f"[dashboard] 启动核对完成：看板更新 {len(_dash_res.get('boards_updated') or [])} 个 / "
                f"总览更新 {len(_dash_res.get('overviews_updated') or [])} 个")
        except Exception as exc:
            log(f"[dashboard] 启动核对跳过：{exc}")

        threading.Thread(target=codex_worker, daemon=True).start()

        # 温和低优先后台预热侧车索引与在办会话快照（仅预热已开启同步的企业，每条间隔 50ms 让出磁盘与 CPU）
        try:
            _cfg_warm = _cfg_boot or T.load_config()
            for _acc in _cfg_warm.get("accounts") or []:
                if not T.is_account_sync_enabled(_acc):
                    continue
                try:
                    T._ensure_message_index(_acc, _cfg_warm)
                except Exception:
                    pass
                time.sleep(0.03)
            _warm_t0 = time.perf_counter()
            _seen = set()
            for _project in _cfg_warm.get("codex_projects") or []:
                if _project.get("status") != "running":
                    continue
                for _entry in T._codex_scope_entries(_project.get("scope")):
                    _aid, _cid = str(_entry.get("account") or ""), str(_entry.get("cid") or "")
                    if (_aid, _cid) in _seen or not _cid:
                        continue
                    _acc = T._find_acc(_cfg_warm, _aid)
                    if not _acc or not T.is_account_sync_enabled(_acc):
                        continue
                    _seen.add((_aid, _cid))
                    try:
                        T._message_index(_cfg_warm, _acc, _cid, allow_stale=False, background=True)
                    except T.BusySkip:
                        time.sleep(0.2)
                    except Exception:
                        pass
                    time.sleep(0.05)
            log(f"[msg-index] 后台温和预热 {len(_seen)} 个会话完成"
                f"（{time.perf_counter() - _warm_t0:.1f}s）")
        except Exception as exc:
            log(f"[msg-index] 后台预热跳过：{exc}")

    for _ in range(4):
        threading.Thread(target=task_worker, daemon=True).start()
    threading.Thread(target=task_watchdog, daemon=True).start()
    threading.Thread(target=status_refresher, daemon=True).start()
    threading.Thread(target=_boot_warmup, daemon=True).start()
    print(f"WeCom AI Export Tool running at {url}", flush=True)
    print("Keep this window open. Close it or press Ctrl+C to stop the service.", flush=True)
    if os.environ.get("WECOM_NO_BROWSER") != "1":
        threading.Thread(target=lambda: (time.sleep(1.0), webbrowser.open_new(url)),
                         daemon=True).start()
    _boost_http_thread_priority()
    try:
        SERVER.serve_forever(poll_interval=0.2)
    except KeyboardInterrupt:
        pass
    finally:
        set_sync(False)
        SERVER.server_close()
        log("本地服务已停止")


if __name__ == "__main__":
    main()
