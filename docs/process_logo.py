"""
Process `lawsnlookups.jpg` into crisp, halo-free transparent PNG assets for both
Dark (`#0C0C0B`) and Light (`#FDFCFB`) page backgrounds, plus a 64x64 favicon.
"""

from __future__ import annotations

import os
from collections import deque

import numpy as np
from PIL import Image

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC_JPG = os.path.join(ROOT, "lawsnlookups.jpg")
ASSETS_DIR = os.path.join(ROOT, "site", "assets")


def build_logos() -> None:
    os.makedirs(ASSETS_DIR, exist_ok=True)
    img = Image.open(SRC_JPG).convert("RGB")
    arr = np.asarray(img, dtype=np.float32)
    h, w, _ = arr.shape

    corners = np.concatenate(
        [arr[:30, :30].reshape(-1, 3), arr[:30, -30:].reshape(-1, 3), arr[-30:, :30].reshape(-1, 3)],
        axis=0,
    )
    bg_rgb = np.median(corners, axis=0)
    dist = np.linalg.norm(arr - bg_rgb[None, None, :], axis=2)

    # Connected components of dark slate pixels
    dark_mask = dist < 38.0
    visited = np.zeros((h, w), dtype=bool)
    comp_id = np.full((h, w), -1, dtype=np.int32)
    comp_touches_border: list[bool] = []
    comp_sizes: list[int] = []
    comp_bboxes: list[tuple[int, int, int, int]] = []

    cid = 0
    for y in range(h):
        for x in range(w):
            if dark_mask[y, x] and not visited[y, x]:
                q = deque([(y, x)])
                visited[y, x] = True
                touches = False
                size = 0
                y0, y1, x0, x1 = y, y, x, x
                while q:
                    cy, cx = q.popleft()
                    comp_id[cy, cx] = cid
                    size += 1
                    if cy == 0 or cy == h - 1 or cx == 0 or cx == w - 1:
                        touches = True
                    y0, y1 = min(y0, cy), max(y1, cy)
                    x0, x1 = min(x0, cx), max(x1, cx)
                    for ny, nx in ((cy - 1, cx), (cy + 1, cx), (cy, cx - 1), (cy, cx + 1)):
                        if 0 <= ny < h and 0 <= nx < w and dark_mask[ny, nx] and not visited[ny, nx]:
                            visited[ny, nx] = True
                            q.append((ny, nx))
                comp_touches_border.append(touches)
                comp_sizes.append(size)
                comp_bboxes.append((y0, y1, x0, x1))
                cid += 1

    # Preserve dark pupils & inner eye rings strictly inside the `OO` region
    keep_opaque_dark = np.zeros((h, w), dtype=bool)
    pupil_bboxes: list[tuple[int, int, int, int]] = []
    for idx in range(cid):
        if comp_touches_border[idx]:
            continue
        y0, y1, x0, x1 = comp_bboxes[idx]
        cx_norm = 0.5 * (x0 + x1) / w
        cy_norm = 0.5 * (y0 + y1) / h
        if 0.54 <= cx_norm <= 0.69 and 0.40 <= cy_norm <= 0.57 and comp_sizes[idx] > 40:
            keep_opaque_dark[comp_id == idx] = True
            pupil_bboxes.append((y0, y1, x0, x1))

    alpha = np.clip((dist - 16.0) / (74.0 - 16.0), 0.0, 1.0)
    alpha[keep_opaque_dark] = 1.0

    safe_alpha = np.maximum(alpha, 0.05)[:, :, None]
    unmixed_rgb = np.clip((arr - (1.0 - safe_alpha) * bg_rgb[None, None, :]) / safe_alpha, 0.0, 255.0)
    unmixed_rgb[keep_opaque_dark] = arr[keep_opaque_dark]

    # Tight bounding-box crop (`alpha > 0.25` avoids stray compression noise in background)
    ys, xs = np.where(alpha > 0.25)
    pad = 10
    y_min, y_max = max(0, int(ys.min()) - pad), min(h, int(ys.max()) + pad + 1)
    x_min, x_max = max(0, int(xs.min()) - pad), min(w, int(xs.max()) + pad + 1)

    crop_rgb = unmixed_rgb[y_min:y_max, x_min:x_max].copy()
    crop_a = alpha[y_min:y_max, x_min:x_max].copy()
    crop_pupils = keep_opaque_dark[y_min:y_max, x_min:x_max].copy()

    # ── 1. Dark-Theme Transparent Logo (`logo-dark.png`) ─────────────────
    dark_rgba = np.dstack([crop_rgb, crop_a * 255.0]).astype(np.uint8)
    dark_img = Image.fromarray(dark_rgba, mode="RGBA")
    target_h = 112
    target_w = int(round(dark_img.width * (target_h / dark_img.height)))
    dark_web = dark_img.resize((target_w, target_h), Image.Resampling.LANCZOS)
    dark_web.save(os.path.join(ASSETS_DIR, "logo-dark.png"), optimize=True)

    # ── 2. Light-Theme Transparent Logo (`logo-light.png`) ───────────────
    ch, cw, _ = crop_rgb.shape
    light_rgb = crop_rgb.copy()
    r, g, b = crop_rgb[:, :, 0], crop_rgb[:, :, 1], crop_rgb[:, :, 2]
    is_red = (r - g) > 40.0

    # Restrict white sclera strictly to the inner ovals of the two eyes (never outer O rings!)
    yy, xx = np.ogrid[:ch, :cw]
    eye_sclera = np.zeros((ch, cw), dtype=bool)
    lum = 0.299 * r + 0.587 * g + 0.114 * b
    for y0, y1, x0, x1 in pupil_bboxes:
        cy = 0.5 * ((y0 - y_min) + (y1 - y_min))
        cx = 0.5 * ((x0 - x_min) + (x1 - x_min))
        ry = max(12.0, (y1 - y0) * 0.46)
        rx = max(10.0, (x1 - x0) * 0.46)
        in_inner_eye = (((yy - cy) / ry) ** 2 + ((xx - cx) / rx) ** 2) <= 1.0
        eye_sclera |= in_inner_eye & (lum > 175.0) & (~crop_pupils)

    neutral_stroke = (~is_red) & (~eye_sclera) & (~crop_pupils)
    lum_norm = np.clip(lum / 255.0, 0.0, 1.0)
    ink_shade = 20.0 + (1.0 - lum_norm) * 34.0
    light_rgb[neutral_stroke, 0] = ink_shade[neutral_stroke]
    light_rgb[neutral_stroke, 1] = ink_shade[neutral_stroke] * 0.96
    light_rgb[neutral_stroke, 2] = ink_shade[neutral_stroke] * 0.92

    # Crimson-terracotta `N'` tuned for warm alabaster paper
    light_rgb[is_red, 0] = np.clip(r[is_red] * 0.94, 175, 214)
    light_rgb[is_red, 1] = np.clip(g[is_red] * 0.88, 28, 56)
    light_rgb[is_red, 2] = np.clip(b[is_red] * 0.80, 28, 48)

    light_rgb[crop_pupils] = np.array([20.0, 19.0, 18.0])
    light_rgb[eye_sclera] = np.array([253.0, 252.0, 251.0])

    light_rgba = np.dstack([light_rgb, crop_a * 255.0]).astype(np.uint8)
    light_img = Image.fromarray(light_rgba, mode="RGBA")
    light_web = light_img.resize((target_w, target_h), Image.Resampling.LANCZOS)
    light_web.save(os.path.join(ASSETS_DIR, "logo-light.png"), optimize=True)

    # ── 3. Favicon (`favicon.png`) ───────────────────────────────────────
    py, px = np.where(crop_pupils)
    if len(py) > 0:
        ey0, ey1 = max(0, int(py.min()) - 60), min(ch, int(py.max()) + 45)
        ex0, ex1 = max(0, int(px.min()) - 45), min(cw, int(px.max()) + 55)
        eyes_crop = dark_img.crop((ex0, ey0, ex1, ey1))
        side = max(eyes_crop.width, eyes_crop.height) + 14
        fav = Image.new("RGBA", (side, side), (12, 12, 11, 255))
        fav.paste(
            eyes_crop,
            ((side - eyes_crop.width) // 2, (side - eyes_crop.height) // 2),
            eyes_crop,
        )
        fav.resize((64, 64), Image.Resampling.LANCZOS).save(os.path.join(ASSETS_DIR, "favicon.png"))

    print(f"Saved crisp transparent logos -> {ASSETS_DIR} ({target_w}x{target_h})")


if __name__ == "__main__":
    build_logos()
