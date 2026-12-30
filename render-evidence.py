from pathlib import Path
from PIL import Image, ImageDraw, ImageFont

root = Path(__file__).parent
evidence = root / "evidence"
log_lines = (evidence / "yasa.log").read_text(encoding="utf-8", errors="replace").splitlines()
dynamic = (evidence / "dynamic-poc.json").read_text(encoding="utf-8-sig").strip()

selected = []
for line in log_lines:
    if any(
        marker in line
        for marker in (
            "SINK RULE:",
            "SINK Attribute:",
            "SOURCE:",
            "Var Pass:",
            "SINK:",
            "# Total-findings",
            "Files analyzed",
            "Lines of code",
            "Sinks matched",
            "Valid entrypoints",
            "Findings                           :",
        )
    ):
        selected.append(line.strip())

lines = [
    "CVE-2026-85722 / @tinyhttp/send 2.2.5",
    "YASA 0.3.3 - taint-flow-javascript-default",
    "",
    *selected[:18],
    "",
    "Independent runtime proof:",
    *dynamic.splitlines(),
]

font_path = Path(r"C:\Windows\Fonts\consola.ttf")
font = ImageFont.truetype(str(font_path), 24)
title_font = ImageFont.truetype(str(font_path), 32)
width = 1600
line_height = 34
height = max(1000, 90 + line_height * len(lines))
image = Image.new("RGB", (width, height), "#111827")
draw = ImageDraw.Draw(image)
y = 30
for index, line in enumerate(lines):
    current_font = title_font if index == 0 else font
    color = "#f9fafb" if index == 0 else "#d1d5db"
    draw.text((38, y), line, font=current_font, fill=color)
    y += 46 if index == 0 else line_height

output = evidence / "screenshot.png"
image.save(output)
print(output)
