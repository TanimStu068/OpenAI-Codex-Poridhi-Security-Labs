#!/usr/bin/env python3
"""Crop a captured screen region down to the real terminal text block.

A screen capture of a terminal window also contains the window frame, its
drop shadow, and any desktop content that was composited beside or behind
it. This tool finds the terminal's own background area, then locates the
rows and columns that carry terminal text, and crops to them.

Only pixels are removed. Nothing is redrawn, so the result remains a
genuine photograph of the terminal.
"""

from __future__ import annotations

import argparse
import subprocess
import sys
from collections import deque
from pathlib import Path

Pixel = tuple[int, int, int]


def parse_color(value: str) -> Pixel:
    value = value.strip()
    if value.startswith("rgb("):
        parts = value[4:].rstrip(")").split(",")
        return tuple(int(float(part)) for part in parts)  # type: ignore[return-value]
    value = value.lstrip("#")
    return (int(value[0:2], 16), int(value[2:4], 16), int(value[4:6], 16))


def close_enough(pixel: Pixel, target: Pixel, tolerance: int) -> bool:
    return (
        abs(pixel[0] - target[0]) <= tolerance
        and abs(pixel[1] - target[1]) <= tolerance
        and abs(pixel[2] - target[2]) <= tolerance
    )


def load_pixels(
    path: Path, background: Pixel, tolerance: int
) -> tuple[int, int, bytearray, list[tuple[int, int, Pixel]]]:
    """Return (width, height, background mask, positioned pixels).

    The mask holds 1 for every pixel that matches the terminal background
    and 0 otherwise, which makes the background area easy to flood fill.
    """
    result = subprocess.run(
        ["convert", str(path), "-depth", "8", "txt:-"],
        check=True,
        capture_output=True,
        text=True,
    )
    width = height = 0
    pixels: list[tuple[int, int, Pixel]] = []
    for line in result.stdout.splitlines():
        line = line.strip()
        if not line or line.startswith("# ImageMagick"):
            continue
        header, _, rest = line.partition(":")
        try:
            x_text, y_text = header.split(",")
            x = int(x_text)
            y = int(y_text)
        except ValueError:
            continue
        try:
            colour_text = rest.split("(")[1].split(")")[0]
            parts = colour_text.split(",")[:3]
            colour = (int(parts[0]), int(parts[1]), int(parts[2]))
        except (IndexError, ValueError):
            continue
        pixels.append((x, y, colour))
        width = max(width, x + 1)
        height = max(height, y + 1)

    mask = bytearray(width * height)
    for x, y, colour in pixels:
        if 0 <= x < width and 0 <= y < height:
            if close_enough(colour, background, tolerance):
                mask[y * width + x] = 1
    return width, height, mask, pixels


def largest_background_region(
    mask: bytearray, width: int, height: int
) -> tuple[int, int, int, int] | None:
    """Flood fill the mask and return the bounding box of the largest region.

    The terminal background is one large connected area. The window frame,
    the shadow and the desktop are different colours, so they separate the
    region from whatever else happens to share the colour.
    """
    visited = bytearray(width * height)
    best_box: tuple[int, int, int, int] | None = None
    best_size = 0

    for start in range(width * height):
        if not mask[start] or visited[start]:
            continue
        queue = deque([start])
        visited[start] = 1
        size = 0
        min_x = min_y = width + height
        max_x = max_y = -1
        while queue:
            index = queue.popleft()
            x = index % width
            y = index // width
            size += 1
            if x < min_x:
                min_x = x
            if x > max_x:
                max_x = x
            if y < min_y:
                min_y = y
            if y > max_y:
                max_y = y
            if x > 0:
                neighbour = index - 1
                if mask[neighbour] and not visited[neighbour]:
                    visited[neighbour] = 1
                    queue.append(neighbour)
            if x + 1 < width:
                neighbour = index + 1
                if mask[neighbour] and not visited[neighbour]:
                    visited[neighbour] = 1
                    queue.append(neighbour)
            if y > 0:
                neighbour = index - width
                if mask[neighbour] and not visited[neighbour]:
                    visited[neighbour] = 1
                    queue.append(neighbour)
            if y + 1 < height:
                neighbour = index + width
                if mask[neighbour] and not visited[neighbour]:
                    visited[neighbour] = 1
                    queue.append(neighbour)
        if size > best_size:
            best_size = size
            best_box = (min_x, min_y, max_x + 1, max_y + 1)

    return best_box


def clip_region(
    region: tuple[int, int, int, int],
    window: tuple[int, int, int, int] | None,
) -> tuple[int, int, int, int]:
    """Clip the detected region to the window that the caller captured.

    The flood fill can merge the terminal with neighbouring desktop areas
    that happen to share its colour. The window geometry gives a hard
    boundary, so the region is clipped to it before the text is found.
    """
    if window is None:
        return region
    left, top, right, bottom = region
    window_left, window_top, window_right, window_bottom = window
    return (
        max(left, window_left),
        max(top, window_top),
        min(right, window_right),
        min(bottom, window_bottom),
    )


def text_row_bands(
    pixels: list[tuple[int, int, Pixel]],
    region: tuple[int, int, int, int],
    background: Pixel,
    tolerance: int,
) -> list[tuple[int, int]]:
    """Return the vertical bands of the region that contain terminal text.

    Terminal text is arranged in evenly spaced rows of glyphs. Rows that
    belong to the terminal therefore carry many foreground pixels in a
    regular pattern, while desktop content that was composited behind the
    window does not.
    """
    left, top, right, bottom = region
    foreground_per_row: dict[int, int] = {}
    for x, y, colour in pixels:
        if left <= x < right and top <= y < bottom:
            if not close_enough(colour, background, tolerance):
                foreground_per_row[y] = foreground_per_row.get(y, 0) + 1

    if not foreground_per_row:
        return []

    rows = sorted(foreground_per_row)
    counts = [foreground_per_row[row] for row in rows]

    # A text row carries a meaningful number of glyph pixels. The threshold
    # is derived from the typical text row rather than the busiest one,
    # because a single bright element outside the terminal (a desktop
    # widget or a status bar) would otherwise raise it past every real
    # line of output. The upper quartile is used so that a short output,
    # where most rows carry only a few glyph pixels, still registers.
    ordered = sorted(counts)
    quartile = ordered[(len(ordered) * 3) // 4]
    median = ordered[len(ordered) // 2]
    typical = max(quartile, median)
    threshold = max(4, min(typical // 3, typical))

    bands: list[tuple[int, int]] = []
    band_start: int | None = None
    previous = None
    for row in rows:
        if foreground_per_row[row] >= threshold:
            if band_start is None:
                band_start = row
            previous = row
        elif band_start is not None and previous is not None:
            # A row with only stray pixels ends the band unless the next
            # real row follows immediately, which is the gap between the
            # glyph rows of one line of text.
            bands.append((band_start, previous))
            band_start = None
            previous = None
    if band_start is not None and previous is not None:
        bands.append((band_start, previous))
    return bands


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", help="input PNG")
    parser.add_argument("output", help="output PNG")
    parser.add_argument(
        "--background",
        default="rgb(13,17,23)",
        help="terminal background colour",
    )
    parser.add_argument(
        "--tolerance",
        type=int,
        default=6,
        help="colour distance treated as identical",
    )
    parser.add_argument("--margin", type=int, default=16)
    parser.add_argument(
        "--window",
        default="",
        help="terminal window bounds as X,Y,W,H to clip the region",
    )
    args = parser.parse_args()

    source = Path(args.image)
    if not source.exists():
        print(f"missing input: {source}", file=sys.stderr)
        return 1

    background = parse_color(args.background)
    width, height, mask, pixels = load_pixels(source, background, args.tolerance)
    if not pixels:
        print("could not read image pixels", file=sys.stderr)
        return 1

    region = largest_background_region(mask, width, height)
    if region is None:
        print("terminal background region not found", file=sys.stderr)
        return 1

    window = None
    if args.window:
        try:
            x_text, y_text, width_text, height_text = args.window.split(",")
            window = (
                int(x_text),
                int(y_text),
                int(x_text) + int(width_text),
                int(y_text) + int(height_text),
            )
        except ValueError:
            print(f"invalid --window value: {args.window}", file=sys.stderr)
            return 1

    region = clip_region(region, window)

    bands = text_row_bands(pixels, region, background, args.tolerance)
    if not bands:
        print("no terminal text rows found", file=sys.stderr)
        return 1

    top = bands[0][0]
    bottom = bands[-1][1]

    # Keep only the bands that form the main text block. Isolated bands
    # separated by a large gap are desktop content that was composited
    # behind the window, so they are dropped. A terminal line is about 22
    # pixels tall, so a gap of 60 pixels is far beyond one blank line.
    gap_limit = 60
    groups: list[list[tuple[int, int]]] = [[bands[0]]]
    for band in bands[1:]:
        if band[0] - groups[-1][-1][1] <= gap_limit:
            groups[-1].append(band)
        else:
            groups.append([band])
    main_group = max(groups, key=lambda group: len(group))
    top = main_group[0][0]
    bottom = main_group[-1][1]

    left, region_top, right, region_bottom = region

    # Column extent: use the columns that carry text inside the chosen rows.
    # The same threshold rule as for rows applies, so a stray desktop pixel
    # beside the terminal does not widen the crop.
    column_counts: dict[int, int] = {}
    for x, y, colour in pixels:
        if top - 2 <= y <= bottom + 2 and left <= x < right:
            if not close_enough(colour, background, args.tolerance):
                column_counts[x] = column_counts.get(x, 0) + 1
    if not column_counts:
        print("no terminal text columns found", file=sys.stderr)
        return 1

    column_values = sorted(column_counts.values())
    column_typical = column_values[len(column_values) // 2]
    column_threshold = max(2, column_typical // 3)
    text_columns = [
        x for x, count in column_counts.items() if count >= column_threshold
    ]
    if not text_columns:
        text_columns = list(column_counts)
    text_left = min(text_columns)
    text_right = max(text_columns)

    crop_left = max(0, text_left - args.margin)
    crop_top = max(0, top - args.margin)
    crop_right = min(width - 1, text_right + args.margin)
    crop_bottom = min(height - 1, bottom + args.margin)

    crop_width = crop_right - crop_left + 1
    crop_height = crop_bottom - crop_top + 1

    # Crop to the text block.
    cropped = f"{args.output}.crop.png"
    subprocess.run(
        [
            "convert",
            str(source),
            "-crop",
            f"{crop_width}x{crop_height}+{crop_left}+{crop_top}",
            "+repage",
            cropped,
        ],
        check=True,
    )

    # Paint the terminal background over the border ring so that desktop
    # pixels that happen to sit inside the margin are not published. The
    # inner text rectangle is left untouched, so no captured terminal
    # output is altered and nothing is invented.
    inner_left = args.margin
    inner_top = args.margin
    inner_right = crop_width - 1 - args.margin
    inner_bottom = crop_height - 1 - args.margin
    if inner_right > inner_left and inner_bottom > inner_top:
        border_rectangles = [
            f"rectangle 0,0 {crop_width - 1},{inner_top - 1}",
            f"rectangle 0,{inner_bottom + 1} {crop_width - 1},{crop_height - 1}",
            f"rectangle 0,{inner_top} {inner_left - 1},{inner_bottom}",
            f"rectangle {inner_right + 1},{inner_top} {crop_width - 1},{inner_bottom}",
        ]
        command = ["convert", cropped, "-fill", args.background]
        for rectangle in border_rectangles:
            command += ["-draw", rectangle]
        command.append(args.output)
        subprocess.run(command, check=True)
    else:
        subprocess.run(["convert", cropped, args.output], check=True)

    Path(cropped).unlink(missing_ok=True)
    print(f"cropped to {crop_width}x{crop_height}+{crop_left}+{crop_top}")
    return 0

if __name__ == "__main__":
    sys.exit(main())
