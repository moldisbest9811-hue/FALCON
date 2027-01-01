"""Generate the FALCON Windows .ico application icon using Pillow."""
from pathlib import Path
from PIL import Image, ImageDraw, ImageFilter

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "assets" / "falcon.ico"
OUT.parent.mkdir(parents=True, exist_ok=True)

def render(size: int) -> Image.Image:
    scale = size / 256
    def p(value): return int(value * scale)
    image = Image.new("RGBA", (size, size), (7, 13, 23, 255))
    glow = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    gd = ImageDraw.Draw(glow)
    gd.ellipse((p(30), p(22), p(226), p(230)), fill=(0, 155, 255, 70))
    glow = glow.filter(ImageFilter.GaussianBlur(p(20)))
    image.alpha_composite(glow)
    d = ImageDraw.Draw(image)
    shield = [(128, 9), (225, 48), (213, 153), (174, 211),
              (128, 246), (82, 211), (43, 153), (31, 48)]
    shield = [(p(x), p(y)) for x, y in shield]
    d.polygon(shield, fill=(13, 31, 51, 255), outline=(32, 205, 255, 255), width=p(5))
    inner = [(128, 25), (207, 57), (197, 145), (164, 193),
             (128, 222), (92, 193), (59, 145), (49, 57)]
    d.line([(p(x), p(y)) for x, y in inner + [inner[0]]],
           fill=(90, 150, 190, 255), width=p(2), joint="curve")
    # Angular falcon profile: brow, crown, hooked beak, cheek and neck.
    bird = [(52, 153), (91, 91), (137, 66), (188, 78),
            (157, 101), (198, 117), (174, 128), (195, 150),
            (153, 145), (126, 173), (105, 201), (99, 164),
            (72, 177)]
    d.polygon([(p(x), p(y)) for x, y in bird],
              fill=(220, 235, 247, 255), outline=(24, 190, 245, 255), width=p(3))
    d.polygon([(p(x), p(y)) for x, y in [(128, 91), (162, 103), (140, 112)]],
              fill=(5, 15, 27, 255))
    d.ellipse((p(144), p(102), p(155), p(113)), fill=(0, 220, 255, 255))
    d.polygon([(p(x), p(y)) for x, y in [(183, 118), (211, 126), (180, 136)]],
              fill=(0, 178, 255, 255))
    return image

frames = [render(n) for n in (256, 128, 64, 48, 32, 16)]
frames[0].save(OUT, format="ICO", sizes=[(n, n) for n in (256, 128, 64, 48, 32, 16)],
               append_images=frames[1:])
print(f"Created {OUT}")
