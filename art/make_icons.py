"""Draws the 11 achievement badges and the logo.

    uv run --with pillow python art/make_icons.py

art/achievements/<id>.svg  the pixel art, 32x32 cells, one path per colour
web/public/icons/<id>.png  the same at 128x128, the size Patchwork uses; patchwork.json points at these
art/icons/<name>.svg       the app's icons (web/src/components/pix-art.ts), for the README
web/src/logo.svg           the mascot, also the browser tab icon
"""
import re
import sys
from pathlib import Path

from PIL import Image

sys.path.insert(0, str(Path(__file__).parent))
from pixels import FONT, GLITCH, LOGO, ROOT  # noqa: E402

COLOURS = {
    "Y": "#ffd400", "y": "#b87a00", "l": "#fff3a0", "C": "#22f3ff", "c": "#1478a8", "M": "#ff3ea5", "m": "#97195f",
    "G": "#39ff88", "g": "#138a4c", "O": "#ff9a3c", "o": "#a34d12", "W": "#f4f7ff", "w": "#8f9bd0", "K": "#05060f",
    "N": "#0d1238", "n": "#151c52",
}

ART = {
    # a padlock snapping shut
    "first-encrypt": ("C", """
.....WCCCCCC....
....WCCCCCCCC...
...WCC....CCC...
...WCC.....CC...
...WCC.....CC...
...WCC.....CC...
.WWWWWWWWWWWWWW.
.WCCCCCCCCCCCCc.
.WCCCCKKKKCCCCc.
.WCCCCKKKKCCCCc.
.WCCCCKKKKCCCCc.
.WCCCCCKKCCCCCc.
.WCCCCCKKCCCCCc.
.WCCCCCKKCCCCCc.
.WCCCCCCCCCCCCc.
.cccccccccccccc.
"""),
    # an hourglass, running on bits
    "first-totp": ("G", """
.YYYYYYYYYYYYYY.
.yyyyyyyyyyyyyy.
..W..........w..
..W.G.GG.GG..w..
..W.GGGGGGGG.w..
...W.GGGGGG.w...
....W.GGGG.w....
.....W.GG.w.....
.....W.GG.w.....
....W......w....
...W...GG...w...
..W..........w..
..W...GGGG...w..
..W.GGGGGGGG.w..
.YYYYYYYYYYYYYY.
.yyyyyyyyyyyyyy.
"""),
    # a vault door with its wheel
    "vault-created": ("Y", """
WWWWWWWWWWWWWWWW
WwwwwwwwwwwwwwwK
Ww...KKKKKK...wK
Ww..KKKYYKKK..wK
Ww.KKYKYYKYKK.wK
WwKKKYYYYYYKKKwK
WwKKKYYKKYYKKKwK
WwKYYYKMMKYYYKwK
WwKYYYKMMKYYYKwK
WwKKKYYKKYYKKKwK
WwKKKYYYYYYKKKwK
Ww.KKYKYYKYKK.wK
Ww..KKKYYKKK..wK
Ww...KKKKKK...wK
WwwwwwwwwwwwwwwK
.KK..........KK.
"""),
    # a shield, ticked
    "profile-secured": ("C", """
.......WW.......
.....WWCCcc.....
.WWWWCCCCCCcccc.
.WCCCCCCCCCCCCc.
.WCCCCCCCCCCWWc.
.WCCCCCCCCCWWWc.
.WCCCCCCCCWWWCc.
.WCWWCCCCWWWCCc.
.WCWWWCCWWWCCCc.
.WCCWWWWWWCCCCc.
..WCCWWWWCCCCc..
..WCCCWWCCCCCc..
...WCCCCCCCCc...
....WCCCCCCc....
.....WCCCCc.....
.......cc.......
"""),
    # a floppy disk with a keyhole label
    "backup-made": ("M", """
MMMMMMMMMMMMMM..
MMMwwwwwwwwMMMM.
MMMwwwwwKKwMMMMM
MMMwwwwwKKwMMMMM
MMMwwwwwKKwMMMMM
MMMwwwwwwwwMMMMM
MMMMMMMMMMMMMMMM
MMMMMMMMMMMMMMMM
MMWWWWWWWWWWWWMM
MMWWWWKKKKWWWWMM
MMWWWWKKKKWWWWMM
MMWWWWWKKWWWWWMM
MMWWWWWKKWWWWWMM
MMWWWWWWWWWWWWMM
MMWWWWWWWWWWWWMM
mmmmmmmmmmmmmmmm
"""),
    # an ornate key
    "key-master": ("Y", """
.....lYYYYy.....
....lYYYYYYy....
...lYY.MM.YYy...
...lYY.MM.YYy...
...lYY....YYy...
....lYYYYYYy....
.....lYYYYy.....
......lYYy......
.....lYYYYy.....
......lYYy......
......lYYy......
......lYYYYYy...
......lYYyyYy...
......lYYYYYy...
......lYYyyYy...
......yyyy.yy...
"""),
    # a parcel tied with ribbon, on the move
    "pacshare-sent": ("O", """
.....MM..MM.....
....M..MM..M....
....MMMMMMMM....
.WWWWWWMMWWWWWW.
.OOOOOOMMOOOOOo.
.OOOOOOMMOOOOOo.
.ooooooMMoooooo.
..OOOOOMMOOOOo..
..OOOOOMMOOOOo..
..OOOOKKKKOOOo..
..MMMMKYYKMMMM..
..OOOOKYYKOOOo..
..OOOOKKKKOOOo..
..OOOOOMMOOOOo..
..OOOOOMMOOOOo..
..oooooooooooo..
"""),
    # a speech bubble that only shows ciphertext
    "secure-message": ("C", """
.WWWWWWWWWWWWWW.
WWWWWWWWWWWWWWWW
WWWWWWWWWWWWWWWW
WWMWWMMMWMWWMMWW
WWMWWMWMWMWWWWWW
WWMWWMMMWMWWMMWW
WWWWWWWWWWWWWWWW
WWccWcWWcccWcWWW
WWWWWcWWcWcWcWWW
WWccWcWWcccWcWWW
WWWWWWWWWWWWWWWW
wwwwwwwwwwwwwwww
...WWWw.........
...WWw..........
...Ww...........
...w............
"""),
    # two people, one tick
    "verified-contact": ("G", """
...CCCC.........
..CCCCCC..MMMM..
..CKCCKC.MMMMMM.
..CCCCCC.MKMMKM.
..CCCCCC.MMMMMM.
...CCCC..MMMMMM.
....CC....MMMM..
.CCCCCCCC..MM...
CCCCCCCCMMMMMMM.
CCCCCCCMMMMMMKKK
CCCCCCCMMMMMKGGK
CCCCCCMKKKMKGGGK
cccccmKGGGKGGGK.
......KKGGGGGK..
.......KKGGGK...
........KKKK....
"""),
    "pacman-1000": ("M", None),
    "completionist": ("Y", None),
}


def plate(edge):
    """The badge every achievement shares: a dark cut-corner tile with a coloured rim."""
    g = [["."] * 32 for _ in range(32)]
    cut = lambda x, y, n: min(x, 31 - x) + min(y, 31 - y) >= n  # noqa: E731
    dark = {"Y": "y", "C": "c", "M": "m", "G": "g", "O": "o"}[edge]
    for y in range(32):
        for x in range(32):
            if not cut(x, y, 4):
                continue
            rim = min(x, y, 31 - x, 31 - y)
            inner = min(rim, (min(x, 31 - x) + min(y, 31 - y) - 4))
            if inner < 1:
                g[y][x] = "K"
            elif inner < 3:
                g[y][x] = edge if x + y < 31 else dark
            elif inner < 4:
                g[y][x] = "K"
            else:
                g[y][x] = "n" if (x + y) % 2 == 0 and y < 14 else "N"
    return g


def put(g, rows, x, y, colour=None):
    for r, row in enumerate(rows):
        for c, ch in enumerate(row):
            if ch not in ".0":
                g[y + r][x + c] = colour or ch


def draw(name):
    edge, art = ART[name]
    g = plate(edge)
    if art:
        put(g, art.split(), 8, 8)
    elif name == "pacman-1000":  # a beaten glitch over the score
        big = [
            "".join({"#": "G", "e": "W", "p": "K", ".": "."}[c] * 2 for c in row) for row in GLITCH[0] for _ in range(2)
        ]
        put(g, big, 8, 5)
        put(g, FONT["1"], 10, 22, "Y")
        put(g, FONT["K"], 16, 22, "Y")
    else:  # the mascot, crowned
        put(g, ["M..M..M", "MM.M.MM", "MMMMMMM", "mmmmmmm"], 12, 5)
        put(g, [r.replace("#", "Y") for r in LOGO], 8, 9)
        put(g, ["M.....M"], 12, 17)
    return ["".join(r) for r in g]


def paths(rows, colours):
    out = []
    for ch in sorted({c for r in rows for c in r} - {"."}):
        d = "".join(
            f"M{m.start()} {y}h{len(m[0])}v1h-{len(m[0])}z" for y, r in enumerate(rows) for m in re.finditer(re.escape(ch) + "+", r)
        )
        out.append(f'<path fill="{colours[ch]}" d="{d}"/>')
    return "\n".join(out)


def svg(rows, colours, box):
    return f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="{box}" shape-rendering="crispEdges">\n{paths(rows, colours)}\n</svg>\n'


def main():
    src, png = ROOT / "art/achievements", ROOT / "web/public/icons"
    src.mkdir(parents=True, exist_ok=True)
    png.mkdir(parents=True, exist_ok=True)
    for name in ART:
        rows = draw(name)
        assert len(rows) == 32 and all(len(r) == 32 for r in rows), name
        (src / f"{name}.svg").write_text(svg(rows, COLOURS, "0 0 32 32"))
        im = Image.new("RGBA", (32, 32))
        for y, r in enumerate(rows):
            for x, c in enumerate(r):
                if c != ".":
                    im.putpixel((x, y), (*bytes.fromhex(COLOURS[c][1:]), 255))
        im.resize((128, 128), Image.Resampling.NEAREST).save(png / f"{name}.png", optimize=True)
    face = [list(r.replace("#", "Y")) for r in LOGO]
    face[8][4] = face[8][10] = "M"
    (ROOT / "web/src/logo.svg").write_text(svg(["".join(r) for r in face], COLOURS, "-1 0 17 17"))
    icons = ROOT / "art/icons"
    icons.mkdir(exist_ok=True)
    source = (ROOT / "web/src/components/pix-art.ts").read_text().split("export type")[0]
    found = re.findall(r"^  (\w+): `\n(.*?)`", source, re.S | re.M)
    for name, art in found:
        text = svg(art.split(), {"#": "#ff3ea5", "+": "#ff3ea566"}, "0 0 12 12")
        (icons / f"{name}.svg").write_text(text)
    print(len(ART), "badges,", len(found), "icons")


if __name__ == "__main__":
    main()
