#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""商业初稿/样稿防白嫖平铺斜纹水印工具（纯本地 Pillow，零上传，绝不改动原图）。

特性：
- 双层自适配深浅底图（浅白文字 + 微弱暗影描边，默认透明度 0.22），暗场与亮场均清晰可辨、
  不影响客户审看材质/灯光/比例，同时斜向交错平铺无法通过裁边或简单涂抹白嫖；
- 自动限制长边（默认 <=1600px）并以干净 RGB JPEG 输出，彻底剥离 EXIF / PNG-tEXt / 软件元数据；
- 严格物理隔离：原图 100% 保持不动，水印样稿写入独立输出目录并自动带 `_样稿预览` 后缀；
- 自动跳过已带 `_样稿预览` / `_带水印` 标记的文件，防重复叠水印。
"""
import argparse
import json
import math
import os
import sys
from pathlib import Path

DEFAULT_WATERMARK_TEXT = "样稿预览 · 仅限核对 · 定稿交付无水印原图"
IMAGE_EXTS = {".png", ".jpg", ".jpeg", ".webp", ".bmp", ".tif", ".tiff"}
ALREADY_WM_TOKENS = ("_样稿预览", "_带水印", "_watermark", "_wm_preview")
SKIP_DIR_TOKENS = ("_样稿带水印", "_带水印", "_原图无水印_定稿后发", "__pycache__")


def _pick_font(font_size):
    from PIL import ImageFont

    windir = Path(os.environ.get("WINDIR", r"C:\Windows"))
    candidates = [
        windir / "Fonts" / "msyh.ttc",
        windir / "Fonts" / "msyhbd.ttc",
        windir / "Fonts" / "simhei.ttf",
        windir / "Fonts" / "simsun.ttc",
        windir / "Fonts" / "arial.ttf",
        Path("/usr/share/fonts/truetype/noto/NotoSansCJK-Regular.ttc"),
        Path("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"),
    ]
    for fp in candidates:
        if fp.is_file():
            try:
                return ImageFont.truetype(str(fp), font_size)
            except OSError:
                continue
    return ImageFont.load_default()


def _is_already_watermarked(path: Path) -> bool:
    stem = path.stem.lower()
    return any(tok.lower() in stem for tok in ALREADY_WM_TOKENS)


def apply_watermark_image(
    src_path: Path,
    dst_path: Path,
    text: str = DEFAULT_WATERMARK_TEXT,
    opacity: float = 0.28,
    angle: float = 28.0,
    max_edge: int = 1600,
    quality: int = 88,
):
    """给单张图片添加高反差双层斜向交错防白嫖水印并剥离全部元数据输出到 dst_path（原图零改动）。"""
    from PIL import Image, ImageDraw

    src_path = Path(src_path)
    dst_path = Path(dst_path)
    text = str(text or DEFAULT_WATERMARK_TEXT).strip() or DEFAULT_WATERMARK_TEXT
    opacity = max(0.08, min(0.65, float(opacity)))

    with Image.open(src_path) as im:
        im = im.convert("RGBA")
        w, h = im.size
        if max_edge and max(w, h) > int(max_edge):
            scale = int(max_edge) / float(max(w, h))
            nw, nh = max(1, int(round(w * scale))), max(1, int(round(h * scale)))
            im = im.resize((nw, nh), Image.Resampling.LANCZOS)
            w, h = im.size

        # 按画面短边自适应字号，保证 800px~1600px 浅灰/纯白/暗场图均清晰可辨且不遮挡细节
        font_size = max(18, min(40, int(min(w, h) * 0.030)))
        font = _pick_font(font_size)

        # 在足够覆盖旋转后画面的大透明层上绘制双层高反差交错平铺水印
        diag = int(math.hypot(w, h)) + 200
        overlay = Image.new("RGBA", (diag, diag), (0, 0, 0, 0))
        draw = ImageDraw.Draw(overlay)

        bbox = draw.textbbox((0, 0), text, font=font)
        tw = max(1, bbox[2] - bbox[0])
        th = max(1, bbox[3] - bbox[1])

        step_x = int(tw + max(75, font_size * 3.6))
        step_y = int(th + max(78, font_size * 3.8))

        alpha_light = int(round(255 * opacity))
        alpha_shadow = int(round(255 * min(0.65, opacity * 0.85)))
        fill_light = (255, 255, 255, alpha_light)
        fill_shadow = (15, 23, 42, alpha_shadow)

        row_idx = 0
        y = -step_y
        while y < diag + step_y:
            x_offset = (step_x // 2) if (row_idx % 2 == 1) else 0
            x = -step_x + x_offset
            while x < diag + step_x:
                draw.text((x + 1, y + 1), text, font=font, fill=fill_shadow)
                draw.text((x - 1, y - 1), text, font=font, fill=fill_shadow)
                draw.text((x, y), text, font=font, fill=fill_light)
                x += step_x
            y += step_y
            row_idx += 1

        rotated = overlay.rotate(angle, resample=Image.Resampling.BICUBIC, expand=False)
        left = (diag - w) // 2
        top = (diag - h) // 2
        cropped = rotated.crop((left, top, left + w, top + h))

        merged = Image.alpha_composite(im, cropped).convert("RGB")
        dst_path.parent.mkdir(parents=True, exist_ok=True)
        # 显式不传 exif / icc_profile / pnginfo，输出 100% 无机器元数据干净样稿
        merged.save(dst_path, format="JPEG", quality=int(quality), optimize=True, progressive=True)

    return {
        "source": str(src_path),
        "output": str(dst_path),
        "width": w,
        "height": h,
        "size_kb": round(dst_path.stat().st_size / 1024.0, 1),
    }


def _matches_only_files(path: Path, rel: Path, only_files) -> bool:
    if not only_files:
        return True
    name_l = path.name.lower()
    stem_l = path.stem.lower()
    rel_l = str(rel).replace("\\", "/").lower()
    for tok in only_files:
        t = str(tok or "").strip().lower()
        if not t:
            continue
        if t in name_l or t in stem_l or t in rel_l:
            return True
    return False


def batch_watermark(
    input_path: Path,
    out_dir: Path = None,
    text: str = DEFAULT_WATERMARK_TEXT,
    opacity: float = 0.28,
    angle: float = 28.0,
    max_edge: int = 1600,
    recursive: bool = True,
    only_files=None,
    clean_out: bool = False,
):
    """对单张图片或目录批量/精准挑图生成防白嫖水印样稿，原图零改动。

    only_files: 可选关键词列表（如 ["01_正视图", "06_顶部鱼灯"]），局部返修时只出客户指定的修改样稿，
    绝不重发客户已满意的其余视角。
    """
    src = Path(input_path)
    if not src.exists():
        raise FileNotFoundError(f"路径不存在: {src}")

    if isinstance(only_files, str):
        only_files = [x.strip() for x in only_files.replace("，", ",").split(",") if x.strip()]
    elif only_files:
        only_files = [str(x).strip() for x in only_files if str(x).strip()]
    else:
        only_files = []

    if src.is_file():
        target_dir = Path(out_dir) if out_dir else (src.parent / f"{src.parent.name}_样稿带水印")
        dst_name = f"{src.stem}_样稿预览.jpg" if not _is_already_watermarked(src) else f"{src.stem}.jpg"
        rec = apply_watermark_image(
            src, target_dir / dst_name,
            text=text, opacity=opacity, angle=angle, max_edge=max_edge,
        )
        return {
            "ok": True,
            "out_dir": str(target_dir),
            "text": text,
            "count": 1,
            "skipped": 0,
            "files": [rec],
        }

    target_dir = Path(out_dir) if out_dir else (src / "初稿_样稿带水印")
    if clean_out and target_dir.is_dir():
        for old_f in list(target_dir.rglob("*")):
            if old_f.is_file() and old_f.suffix.lower() in IMAGE_EXTS:
                try:
                    old_f.unlink()
                except OSError:
                    pass
    target_resolved = target_dir.resolve()
    files_out = []
    skipped = 0

    iterator = sorted(src.rglob("*") if recursive else src.iterdir())
    for fp in iterator:
        if not fp.is_file():
            continue
        if fp.suffix.lower() not in IMAGE_EXTS:
            continue
        try:
            fp_res = fp.resolve()
            if fp_res == target_resolved or target_resolved in fp_res.parents:
                skipped += 1
                continue
        except OSError:
            pass
        rel = fp.relative_to(src)
        if any(any(tok in part for tok in SKIP_DIR_TOKENS) for part in rel.parts[:-1]):
            skipped += 1
            continue
        if _is_already_watermarked(fp):
            skipped += 1
            continue
        if only_files and not _matches_only_files(fp, rel, only_files):
            skipped += 1
            continue
        dst_rel = rel.with_name(f"{fp.stem}_样稿预览.jpg")
        dst = target_dir / dst_rel
        rec = apply_watermark_image(
            fp, dst, text=text, opacity=opacity, angle=angle, max_edge=max_edge,
        )
        rec["rel"] = str(dst_rel).replace("\\", "/")
        files_out.append(rec)

    return {
        "ok": True,
        "out_dir": str(target_dir),
        "text": text,
        "count": len(files_out),
        "skipped": skipped,
        "files": files_out,
    }


def main():
    parser = argparse.ArgumentParser(description="商业初稿防白嫖平铺斜纹水印工具")
    parser.add_argument("input", help="单张图片路径或包含预览图的目录")
    parser.add_argument("--out-dir", default="", help="水印样稿输出目录（留空自动在同级生成 *_样稿带水印/）")
    parser.add_argument("--text", default=DEFAULT_WATERMARK_TEXT, help="平铺水印文案")
    parser.add_argument("--opacity", type=float, default=0.28, help="水印不透明度 0.08~0.65（默认 0.28）")
    parser.add_argument("--angle", type=float, default=28.0, help="斜纹倾角（默认 28 度）")
    parser.add_argument("--max-edge", type=int, default=1600, help="样稿长边上限像素（默认 1600，0 表示原尺寸）")
    parser.add_argument("--include", default="", help="局部返修精准挑图：逗号分隔文件名关键词（只给指定样稿加水印，已过审视角不重发）")
    parser.add_argument("--clean-out", action="store_true", help="写入前先清理输出目录中的旧样稿图片，防误发多余已过审视角")
    parser.add_argument("--no-recursive", action="store_true", help="仅处理顶层图片，不递归子目录")
    parser.add_argument("--json", action="store_true", help="输出 JSON 格式结果")
    args = parser.parse_args()

    res = batch_watermark(
        Path(args.input),
        out_dir=(Path(args.out_dir) if args.out_dir else None),
        text=args.text,
        opacity=args.opacity,
        angle=args.angle,
        max_edge=args.max_edge,
        recursive=(not args.no_recursive),
        only_files=args.include,
        clean_out=bool(args.clean_out),
    )
    if args.json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        print(f"已生成 {res['count']} 张防白嫖水印样稿（跳过 {res['skipped']} 张） -> {res['out_dir']}")
        for item in res["files"][:10]:
            print(f"  · {item.get('rel') or Path(item['output']).name} ({item['width']}x{item['height']}, {item['size_kb']} KB)")


if __name__ == "__main__":
    main()
