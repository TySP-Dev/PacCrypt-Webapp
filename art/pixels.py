"""The PacCrypt mascot and 5x7 pixel font, shared by the art scripts. Both are original art."""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# A padlock that is also a skull: keyholes for eyes, key teeth for a jaw.
LOGO = [
    "....#######....",
    "...#########...",
    "..###.....###..",
    "..##.......##..",
    "..##.......##..",
    ".#############.",
    "###############",
    "###############",
    "###...###...###",
    "###...###...###",
    "####.#####.####",
    "###...###...###",
    "#######.#######",
    ".#############.",
    "..###########..",
    "..##.##.##.##..",
    "..##.##.##.##..",
]

# The app's own font, read from its source so the two can't drift apart.
_src = (ROOT / "web/src/theme/PixelText.tsx").read_text()
FONT = {
    a or b: re.findall(r"'([01]{5})'", rows)
    for a, b, rows in re.findall(r"^  (?:'(.)'|(\w)): \[(.*)\],$", _src, re.M)
}
FONT["."] = ["00000"] * 5 + ["01100", "01100"]


def text_mask(text):
    """Rows of 0/1 for a line of text, one blank column between letters."""
    return ["0".join(FONT[c][r] for c in text.upper()) for r in range(7)]


# Bit Heist's glitches: a data block with one eye, shattering. `e` is the eye, `p` its pupil.
# web/src/features/arcade/draw.ts has the same two frames.
GLITCH = [
    ["##.####.", "##.#####", "...#####", "###ee###", "###ep###", "#####...", "#####.##", ".####.##"],
    [".####.##", "#####.##", "#####...", "###ee###", "###ep###", "...#####", "##.#####", "##.####."],
]
