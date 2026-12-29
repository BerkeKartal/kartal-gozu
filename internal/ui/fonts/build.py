"""Makes the web UI's typefaces from GitLab Sans and GitLab Mono.

The originals are variable fonts without hints: on a plain screen the tops
and bars of their letters fall between two pixels and look soft. This cuts
out the characters the UI needs at its two weights, hints them with
ttfautohint, and gives the result names of its own, as what comes out is no
longer the original (and "GitLab" is a trademark). Their copyright and
license stay in the files.

    pip install fonttools brotli skia-pathops ttfautohint-py
    npm pack @gitlab/fonts && tar xf gitlab-fonts-*.tgz
    python internal/ui/fonts/build.py <folder with the two .woff2 files>

Made with @gitlab/fonts 1.3.1.
"""
import glob
import io
import os
import sys

from fontTools import subset
from fontTools.ttLib import TTFont
from fontTools.varLib import instancer
from ttfautohint import ttfautohint

HERE = os.path.dirname(os.path.abspath(__file__))
STATIC = os.path.join(HERE, "..", "static")

# Latin with its extensions, punctuation, currencies, arrows, mathematical
# signs, box drawing and shapes, and whatever else the UI's own files hold.
RANGES = [(0x20, 0x250), (0x2B0, 0x370), (0x1E00, 0x1F00), (0x2000, 0x2070), (0x20A0, 0x20C0), (0x2100, 0x2150),
          (0x2190, 0x2270), (0x2300, 0x2330), (0x2500, 0x2600)]
FEATURES = ["kern", "liga", "calt", "ccmp", "locl", "mark", "mkmk", "tnum", "case"]
STRONG = 1  # ttfautohint's stem width mode that puts strokes on whole pixels

FONTS = [
    ("GitLabSans.woff2", "Kartal Gozu Sans", "kartal-gozu-sans", {"opsz": 14}),
    ("GitLabMono.woff2", "Kartal Gozu Mono", "kartal-gozu-mono", {}),
]
WEIGHTS = {400: "Regular", 600: "SemiBold"}


def characters():
    out = {c for a, b in RANGES for c in range(a, b)}
    for kind in ("*.js", "*.html", "*.css"):
        for path in glob.glob(os.path.join(STATIC, kind)):
            with open(path, encoding="utf-8") as f:
                out |= {ord(c) for c in f.read()}
    return out


def rename(font, family, style, original):
    names = font["name"]
    names.names = [n for n in names.names if n.nameID in (0, 5, 8, 9, 11, 12, 13, 14)]
    full = f"{family} {style}"
    for name_id, text in {
        1: family if style == "Regular" else full,
        2: "Regular",
        3: f"{full}; from {original}",
        4: full,
        6: full.replace(" ", "") if style == "Regular" else f"{family.replace(' ', '')}-{style}",
        10: f"Modified from {original} for the web UI of Kartal Gozu: fewer characters, one weight, hinted with ttfautohint.",
        16: family,
        17: style,
    }.items():
        names.setName(text, name_id, 3, 1, 0x409)


def build(folder, source, family, file, axes, weight):
    font = TTFont(os.path.join(folder, source))
    original = font["name"].getDebugName(4) or source
    font.flavor = None
    options = subset.Options()
    options.layout_features = FEATURES
    options.notdef_outline = True
    options.name_IDs = ["*"]
    cut = subset.Subsetter(options)
    cut.populate(unicodes=characters())
    cut.subset(font)
    font = instancer.instantiateVariableFont(font, {"wght": weight, **axes}, overlap=instancer.OverlapMode.REMOVE)
    rename(font, family, WEIGHTS[weight], original)
    plain = io.BytesIO()
    font.save(plain)
    hinted = ttfautohint(in_buffer=plain.getvalue(), hinting_range_min=8, hinting_range_max=50, hinting_limit=80,
                         increase_x_height=0, dw_cleartype_stem_width_mode=STRONG, gray_stem_width_mode=STRONG,
                         default_script="latn", fallback_script="latn", no_info=True)
    font = TTFont(io.BytesIO(hinted))
    font.flavor = "woff2"
    font.save(os.path.join(STATIC, f"{file}-{weight}.woff2"))
    print(f"{file}-{weight}.woff2", len(font.getBestCmap()), "characters")


if __name__ == "__main__":
    for source, family, file, axes in FONTS:
        for weight in WEIGHTS:
            build(sys.argv[1], source, family, file, axes, weight)
