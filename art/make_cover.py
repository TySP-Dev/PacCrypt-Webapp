"""Draws art/cover.gif (animated) and art/cover.png (its first frame).

    uv run --with pillow --with numpy python art/make_cover.py

Pixel art at 320x180, scaled 4x to 1280x720. Patchwork's limits for an animated cover: 16:9, 15 MB,
about 160 frames at this size, nothing important at the edges, no flashing, and a first frame that
works alone (cards show it as a still). Every motion repeats exactly once per loop.
"""
import math
import sys
from pathlib import Path

import numpy as np
from PIL import Image

sys.path.insert(0, str(Path(__file__).parent))
from pixels import FONT, GLITCH, LOGO, text_mask  # noqa: E402

W, H, SCALE, FRAMES, MS = 320, 180, 4, 72, 60
OUT = Path(__file__).parent
rng = np.random.default_rng(7)

BG = (5, 6, 15)
YELLOW, CYAN, MAGENTA, GREEN = (255, 212, 0), (34, 243, 255), (255, 62, 165), (57, 255, 136)
BAYER = np.array([[0, 8, 2, 10], [12, 4, 14, 6], [3, 11, 1, 9], [15, 7, 13, 5]]) / 16.0
DITHER = np.tile(BAYER, (H // 4, W // 4))
yy, xx = np.mgrid[0:H, 0:W].astype(float)
CX, FLOOR = 160, 150


def light(amount, steps=7):
    """Turns a smooth 0..1 light into a few dithered steps, so it reads as pixel art."""
    return np.clip(np.floor(np.clip(amount, 0, 1) * steps + DITHER) / steps, 0, 1)


def glow(cx, cy, r, squash=1.0):
    return np.clip(1 - np.hypot(xx - cx, (yy - cy) * squash) / r, 0, 1) ** 1.6


def rect(img, x, y, w, h, c):
    x0, y0, x1, y1 = max(0, int(x)), max(0, int(y)), min(W, int(x + w)), min(H, int(y + h))
    if x1 > x0 and y1 > y0:
        img[y0:y1, x0:x1] = c


def stamp(img, rows, x, y, px, c):
    for r, row in enumerate(rows):
        for q, bit in enumerate(row):
            if bit in "1#":
                rect(img, x + q * px, y + r * px, px, px, c)


def outline(mask, n=1):
    big = mask.copy()
    for _ in range(n):
        p = np.pad(big, 1)
        big = p[1:-1, 1:-1] | p[:-2, 1:-1] | p[2:, 1:-1] | p[1:-1, :-2] | p[1:-1, 2:]
    return big & ~mask


def mask_of(rows, x, y, px):
    m = np.zeros((H, W, 3))
    stamp(m, rows, x, y, px, (1, 1, 1))
    return m[..., 0] > 0


# ---------------------------------------------------------------- the stone (never moves)
def stones():
    a = np.zeros((H, W, 3))
    a[:] = (13, 16, 44)
    for row, y in enumerate(range(0, FLOOR, 10)):
        for x in range(-20 + (row % 2) * 10, W, 20):
            v = 0.8 + 0.4 * rng.random()
            rect(a, x, y, 20, 10, tuple(np.array((18, 23, 62)) * v))
            rect(a, x, y, 20, 1, tuple(np.array((32, 41, 100)) * v))
            rect(a, x, y + 9, 20, 1, (6, 8, 24))
            rect(a, x + 19, y, 1, 10, (6, 8, 24))
            if rng.random() < 0.18:
                rect(a, x + 4 + rng.integers(8), y + 3 + rng.integers(4), 3, 1, (8, 10, 30))
    # floor slabs in perspective
    for y in range(FLOOR, H):
        d = (y - FLOOR) / (H - FLOOR)
        a[y] = np.array((16, 20, 54)) * (0.75 + 0.5 * d)
    for y in (150, 152, 156, 162, 170):
        rect(a, 0, y, W, 1, (6, 8, 24))
    for k in range(-14, 15):
        for y in range(FLOOR, H):
            x = CX + k * (13 + (y - FLOOR) * 0.75)
            rect(a, x, y, 1, 1, (6, 8, 24))
    return a


def pillar(a, x):
    for i in range(18):
        s = math.sin((i + 0.5) / 18 * math.pi)
        rect(a, x + i, 22, 1, FLOOR - 22, tuple(np.array((30, 38, 98)) * (0.35 + 0.75 * s)))
    for y in range(34, FLOOR - 8, 22):
        rect(a, x, y, 18, 1, (9, 11, 34))
    for y, w in ((14, 26), (18, 22), (FLOOR - 8, 22), (FLOOR - 4, 26)):
        rect(a, x + 9 - w / 2, y, w, 4, (36, 46, 116))
        rect(a, x + 9 - w / 2, y, w, 1, (70, 86, 180))
        rect(a, x + 9 - w / 2, y + 3, w, 1, (9, 11, 34))


ARCH_R, ARCH_Y = 58, 62
arch_d = np.where(yy < ARCH_Y, np.hypot(xx - CX, yy - ARCH_Y), np.abs(xx - CX))
inside = (arch_d < ARCH_R) & (yy < FLOOR)
ring = (arch_d >= ARCH_R) & (arch_d < ARCH_R + 9) & (yy < FLOOR)

base = stones()
for px_ in (18, 76 - 18, 262 - 18 + 0, 284):
    pillar(base, px_)
angle = np.arctan2(yy - ARCH_Y, xx - CX)
joint = np.where(yy < ARCH_Y, np.floor(angle / 0.2), np.floor((yy - ARCH_Y) / 11))
base[ring] = (34, 43, 110)
jitter = (joint * 37 % 5) / 5
base[ring] *= (0.75 + 0.35 * jitter[ring])[:, None]
edge = (np.roll(joint, 1, 0) != joint) | (np.roll(joint, 1, 1) != joint)
base[ring & edge] = (9, 11, 34)
base[outline(inside)] = (90, 108, 214)
base[inside] = (7, 6, 22)

TITLE = "PACCRYPT"
T_PX, T_ROWS = 4, text_mask(TITLE)
T_W = len(T_ROWS[0]) * T_PX
TX, TY = CX - T_W // 2, 104
title = mask_of(T_ROWS, TX, TY, T_PX)
L_PX = 5
LX, LY = CX - len(LOGO[0]) * L_PX // 2, 12
TAG = text_mask("LOCK IT. KEEP IT. SHARE IT.")

TORCHES = [(47, 78, CYAN), (273, 78, MAGENTA)]
# circuit traces in the floor, running to the mascot
WIRES = [
    [(0, 168), (74, 168), (84, 158), (134, 158), (134, 150)],
    [(0, 176), (110, 176), (126, 160), (146, 160), (146, 150)],
    [(320, 168), (246, 168), (236, 158), (186, 158), (186, 150)],
    [(320, 176), (210, 176), (194, 160), (174, 160), (174, 150)],
]


def walk(points):
    out = []
    for (x0, y0), (x1, y1) in zip(points, points[1:]):
        n = max(abs(x1 - x0), abs(y1 - y0))
        out += [(round(x0 + (x1 - x0) * i / n), round(y0 + (y1 - y0) * i / n)) for i in range(n)]
    return out + [points[-1]]


PATHS = [walk(w) for w in WIRES]
HEX = "0123456789ABCDEF"
COLS = [
    dict(x=x, n=int(rng.integers(5, 9)), off=int(rng.integers(0, 24)), chars=[HEX[i] for i in rng.integers(0, 16, 24)])
    for x in range(CX - 54, CX + 52, 7)
]
DUST = [(rng.random() * W, rng.random() * FLOOR, rng.random()) for _ in range(34)]


def bug(img, x, y, c, f):
    for r, row in enumerate(GLITCH[(f // 9) % 2]):
        for q, ch in enumerate(row):
            if ch != ".":
                rect(img, x + q * 2, y + r * 2, 2, 2, {"e": (255, 255, 255), "p": BG}.get(ch, c))


def key(img, x, y, c):
    for r, row in enumerate([".###.......", "##.##......", "#...#######", "##.##..#.#.", ".###...#.#."]):
        for q, ch in enumerate(row):
            if ch == "#":
                rect(img, x + q * 2, y + r * 2, 2, 2, c)


def add(img, amount, colour):
    img += amount[..., None] * np.array(colour)


def frame(f):
    t = f / FRAMES
    wave = lambda n, p=0.0: math.sin(2 * math.pi * (n * t + p))  # noqa: E731
    slow = lambda n, p=0.0: math.sin(2 * math.pi * (n * (f // 4 * 4) / FRAMES + p))  # noqa: E731
    img = base.copy()

    # ciphertext drifting down inside the arch
    for c in COLS:
        for i in range(24):
            y = ((i * 8 + c["off"] * 8 + t * 192) % 192) - 16
            tail = (i % 12) / 12
            if i % 12 < c["n"]:
                v = 0.10 + 0.28 * tail
                sub = np.zeros_like(img)
                stamp(sub, FONT[c["chars"][i]], c["x"], y, 1, (1, 1, 1))
                m = (sub[..., 0] > 0) & inside
                img[m] = np.array((60, 120, 255)) * v

    # rays and halo behind the mascot
    rays = 0.5 + 0.5 * np.cos(np.arctan2(yy - 54, xx - CX) * 12 + 2 * math.pi * t)
    halo = glow(CX, 54, 78) * (0.55 + 0.25 * rays) * inside
    add(img, light(halo) * 0.55, (150, 40, 150))
    add(img, light(glow(CX, 54, 46) * (0.8 + 0.08 * slow(1))) * 0.35 * inside, (60, 150, 255))

    # torches
    for i, (x, y, c) in enumerate(TORCHES):
        flick = 0.88 + 0.06 * slow(3, i * 0.3)
        add(img, light(glow(x, y - 8, 74) * flick) * 0.42 * ~inside, c)
        rect(img, x - 4, y + 4, 9, 3, (70, 86, 180))
        rect(img, x - 1, y + 7, 3, 12, (44, 55, 130))
        for k in range(12):
            w = (5, 5, 5, 4, 4, 3, 3, 2, 2, 1, 1, 1)[k]
            if k > 8 + 2 * wave(6, i * 0.4):
                break
            sway = round(k / 9 * 2 * wave(4, k * 0.06 + i * 0.5))
            rect(img, x - w + sway + 0.5, y + 3 - k * 2, w * 2, 2, c)
            if w > 2:
                rect(img, x - w // 2 + sway + 0.5, y + 3 - k * 2, w, 2, (240, 250, 255))
        add(img, light(glow(x, FLOOR + 10, 60, 3) * flick) * 0.35 * (yy >= FLOOR), c)

    # bits running down the traces to the lock
    for n, p in enumerate(PATHS):
        for x, y in p:
            rect(img, x, y, 1, 1, (26, 74, 128))
        c = CYAN if n < 2 else MAGENTA
        for k in range(4):
            at = ((k / 4 + t) % 1) * len(p)
            for tail in range(9):
                j = int(at) - tail
                if 0 <= j < len(p):
                    rect(img, *p[j], 2 if tail == 0 else 1, 2 if tail == 0 else 1, tuple(np.array(c) * (1 - tail / 10)))

    # dust rising
    for x, y, p in DUST:
        yy_ = (y - t * FLOOR) % FLOOR
        rect(img, x + 3 * math.sin(2 * math.pi * (t + p)), yy_, 1, 1, (92, 110, 200))

    # the mascot, breathing by a pixel
    ly = LY + round(0.5 + 0.9 * wave(1))
    m = mask_of(LOGO, LX, ly, L_PX)
    img[outline(m, 3)] = (5, 6, 15)
    img[outline(m, 1)] = (120, 70, 0)
    shade = np.clip(1.12 - (yy - ly) / 85 * 0.5 - (xx - LX) / 75 * 0.22, 0, 1.1)
    shade = np.floor(shade * 6 + DITHER) / 6
    gold = np.clip(shade[..., None] * np.array(YELLOW), 0, 255)
    img[m] = gold[m]
    top = m & ~np.roll(m, 1, 0)
    img[top] = (255, 246, 170)
    # keyhole eyes, with a light that looks left and right
    look = round(3 * wave(1, 0.0))
    blink = 50 <= f < 54
    for ex in (3, 9):
        x0, y0 = LX + ex * L_PX, ly + 8 * L_PX
        img[y0 : y0 + 20, x0 : x0 + 15][~m[y0 : y0 + 20, x0 : x0 + 15]] = (22, 6, 30)
        if blink:
            rect(img, x0 + 2, y0 + 5, 11, 2, MAGENTA)
        else:
            rect(img, x0 + 4 + look, y0 + 2, 7, 6, MAGENTA)
            rect(img, x0 + 6 + look, y0 + 3, 3, 3, (255, 214, 240))

    # the title: dark slab, colour through the letters, one slow shine
    img[outline(title, 3)] = (5, 6, 15)
    drop = np.roll(np.roll(title, 2, 0), 2, 1) & ~title
    img[drop] = (150, 20, 95)
    k = np.clip((yy - TY) / 28, 0, 1)[..., None]
    k = np.floor(k * 5 + DITHER[..., None]) / 5
    col = np.array((255, 232, 90)) * (1 - k) + np.array((255, 150, 20)) * k
    shine = ((xx + yy * 0.7) - (TX - 60 + t * (T_W + 160))) % (T_W + 160)
    col = np.where((shine < 16)[..., None], (255, 255, 235), col)
    img[title] = col[title]

    # tagline
    tx = CX - len(TAG[0]) // 2
    rect(img, tx - 7, 137, len(TAG[0]) + 14, 13, (5, 6, 15))
    rect(img, tx - 7, 137, len(TAG[0]) + 14, 1, (34, 120, 160))
    rect(img, tx - 7, 149, len(TAG[0]) + 14, 1, (34, 120, 160))
    stamp(img, TAG, tx, 140, 1, CYAN)

    # a key chased along the floor by two glitches; off screen when the loop closes
    x = -70 + t * (W + 150)
    y = 158 + round(1.2 * wave(9))
    for dx, dy, c in ((-52, 0, GREEN), (-28, 2, MAGENTA)):
        rect(img, x + dx + 1, 175, 14, 1, (4, 5, 14))
        bug(img, x + dx, 158 + dy + round(wave(9, dx)), c, f)
    rect(img, x + 2, 175, 20, 1, (4, 5, 14))
    key(img, x, y + 2, YELLOW)

    # darker corners
    img *= (1 - 0.55 * light(np.clip(np.hypot((xx - CX) / 190, (yy - 84) / 125) - 0.62, 0, 1), 6))[..., None]
    return np.clip(img, 0, 255).astype(np.uint8)


def main():
    start = 20  # the still: title unlit by the shine, the key in view
    frames = [Image.fromarray(frame((start + i) % FRAMES)) for i in range(FRAMES)]
    # One palette for all frames, or colours would shimmer between them.
    strip = Image.new("RGB", (W, H * 12))
    for i in range(12):
        strip.paste(frames[i * FRAMES // 12], (0, H * i))
    pal = strip.quantize(120, method=Image.Quantize.MEDIANCUT, dither=Image.Dither.NONE)
    # Small bright things are too few pixels to earn a palette entry, so give them one.
    keep = [v * k // 100 for c in (GREEN, MAGENTA, CYAN) for k in (100, 80, 65) for v in c]
    pal.putpalette(pal.getpalette()[:360] + keep)
    size = (W * SCALE, H * SCALE)
    idx = [np.array(f.quantize(palette=pal, dither=Image.Dither.NONE)) for f in frames]
    # Pixels that didn't change since the last frame are transparent (index 255): long runs, small file.
    out = [idx[0]] + [np.where(b == a, 255, b).astype(np.uint8) for a, b in zip(idx, idx[1:])]
    quant = []
    for a in out:
        im = Image.fromarray(a, "P")
        im.putpalette((pal.getpalette() + [0] * 768)[:768])
        quant.append(im.resize(size, Image.Resampling.NEAREST))
    quant[0].save(OUT / "cover.gif", save_all=True, append_images=quant[1:], duration=MS, loop=0, optimize=False, disposal=1, transparency=255)
    frames[0].resize(size, Image.Resampling.NEAREST).save(OUT / "cover.png", optimize=True)
    print("cover.gif", round((OUT / "cover.gif").stat().st_size / 1e6, 2), "MB,", FRAMES, "frames,", FRAMES * MS / 1000, "s")


if __name__ == "__main__":
    main()
