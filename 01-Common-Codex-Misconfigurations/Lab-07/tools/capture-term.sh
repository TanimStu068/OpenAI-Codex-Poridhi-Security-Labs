#!/usr/bin/env bash
# Capture a genuine screenshot of a real terminal window on a live X11 display.
#
# This script runs a real lab command inside a real gnome-terminal window and
# captures the actual screen pixels with ImageMagick's `import'. Nothing about
# the output is synthesised: the image contains whatever the terminal really
# displayed.
#
# The window is placed at a known position, sized to fit the real output, and
# the capture is cropped to the terminal's own text region so the published
# screenshot contains the command and its result without unrelated desktop
# content.
#
# A command is normally run twice: once to measure how much room the output
# needs, and once inside the terminal that is photographed. That is harmless
# for the review scenarios but wrong for a destructive command such as
# `clean`. Pass --no-measure to skip the measurement run and supply the row
# count with --rows instead.
#
# Usage: capture-term.sh [--no-measure] [--rows N] <output.png> <title> <command>

set -euo pipefail

MEASURE=1
ROWS_OVERRIDE=""

# Options may appear before or after the positional arguments, so collect the
# positionals and the options separately.
POSITIONALS=()
while [ $# -gt 0 ]; do
  case "$1" in
    --no-measure)
      MEASURE=0
      shift
      ;;
    --rows)
      if [ $# -lt 2 ]; then
        echo "ERROR: --rows needs a value" >&2
        exit 2
      fi
      ROWS_OVERRIDE="$2"
      shift 2
      ;;
    --)
      shift
      while [ $# -gt 0 ]; do
        POSITIONALS+=("$1")
        shift
      done
      ;;
    *)
      POSITIONALS+=("$1")
      shift
      ;;
  esac
done

if [ "${#POSITIONALS[@]}" -ne 3 ]; then
  echo "usage: capture-term.sh [--no-measure] [--rows N] <output.png> <title> <command>" >&2
  exit 2
fi

OUT="${POSITIONALS[0]}"
TITLE="${POSITIONALS[1]}"
CMD="${POSITIONALS[2]}"

LAB_DIR="$(pwd)"

# The terminal font is a fixed 13pt monospace, so a 150 column window is
# wide enough for the lab output without wrapping.
COLUMNS=150

if [ -n "$ROWS_OVERRIDE" ]; then
  ROWS="$ROWS_OVERRIDE"
elif [ "$MEASURE" -eq 1 ]; then
  # Measure the real output so the terminal can be sized to fit it. The
  # command is run in the lab directory, exactly as the terminal will run it.
  OUTPUT="$(cd "$LAB_DIR" && bash -c "$CMD" 2>&1 || true)"

  # A capture that shows a failure is not usable evidence. Refuse to write
  # the image rather than publish a screenshot of an error.
  if printf '%s\n' "$OUTPUT" | grep -qE '^(ERROR|Traceback)'; then
    echo "ERROR: the command failed, so no screenshot was written:" >&2
    printf '%s\n' "$OUTPUT" | sed 's/^/  /' >&2
    exit 2
  fi

  # Long output lines wrap in the terminal, so the number of rows the
  # terminal needs is larger than the number of lines the command printed.
  # Count the wrapped rows instead of the raw line count.
  DISPLAY_ROWS=0
  while IFS= read -r line; do
    width="${#line}"
    if [ "$width" -gt $((COLUMNS - 2)) ]; then
      DISPLAY_ROWS=$((DISPLAY_ROWS + (width / (COLUMNS - 2) + 1)))
    else
      DISPLAY_ROWS=$((DISPLAY_ROWS + 1))
    fi
  done <<< "$OUTPUT"

  # The window needs room for the echoed command line, the output, the
  # shell's own prompt, and a blank line, plus headroom so nothing scrolls
  # off the top.
  ROWS=$((DISPLAY_ROWS + 8))
else
  ROWS=14
fi

if [ "$ROWS" -lt 12 ]; then
  ROWS=12
fi
if [ "$ROWS" -gt 44 ]; then
  ROWS=44
fi

# Build the shell program that runs inside the real terminal. The command is
# echoed by the shell so the screenshot shows the command line and its real
# output together. The exit status is written to a file so the capture can
# confirm the command actually succeeded, and the trailing sleep keeps the
# window open long enough to be photographed.
STATUS_FILE="${OUT%.png}.status"
rm -f "$STATUS_FILE"
SCRIPT="printf '\033[1;32m\$\033[0m %s\n' \"$CMD\"; $CMD; STATUS=\$?; printf '\n'; printf '%s' \"\$STATUS\" > '$STATUS_FILE'; sleep 900"

# Launch a real terminal window at a known position with a readable font.
gnome-terminal --title="$TITLE" \
  --geometry="${COLUMNS}x${ROWS}+60+80" \
  --working-directory="$LAB_DIR" \
  -- bash -c "$SCRIPT" >/dev/null 2>&1 &

# Wait for the window to map, then raise it so it is the visible window.
sleep 3.5
WINDOW_ID=""
for _ in $(seq 1 24); do
  WINDOW_ID="$(xdotool search --name "^${TITLE}\$" 2>/dev/null | head -1 || true)"
  [ -n "$WINDOW_ID" ] && break
  sleep 0.5
done

if [ -z "$WINDOW_ID" ]; then
  echo "ERROR: terminal window '$TITLE' did not appear" >&2
  exit 1
fi

xdotool windowactivate --sync "$WINDOW_ID" 2>/dev/null || true
sleep 1.5

# Read the window's real geometry so the crop is bounded by the terminal
# and never reaches the desktop behind it.
eval "$(xdotool getwindowgeometry --shell "$WINDOW_ID")"
WIN_X=$X
WIN_Y=$Y
WIN_W=$WIDTH
WIN_H=$HEIGHT

# Capture real screen pixels.
RAW="${OUT%.png}.raw.png"
import -window root "$RAW"

# Confirm the command inside the terminal really succeeded. A screenshot of a
# failed command is not usable evidence, so it is rejected instead of being
# published. The status file is written by the terminal itself.
for _ in $(seq 1 20); do
  [ -f "$STATUS_FILE" ] && break
  sleep 0.5
done
if [ ! -f "$STATUS_FILE" ]; then
  echo "ERROR: the terminal did not report a status, so no screenshot was written." >&2
  rm -f "$RAW"
  exit 2
fi
STATUS="$(cat "$STATUS_FILE")"
rm -f "$STATUS_FILE"
if [ "$STATUS" != "0" ]; then
  echo "ERROR: the command exited with status $STATUS, so no screenshot was written." >&2
  rm -f "$RAW"
  exit 2
fi

# Crop to the terminal's own text region. Only pixels are removed, so the
# result is still a genuine photograph of the terminal.
python3 "$LAB_DIR/tools/crop-to-text.py" "$RAW" "$OUT" \
  --window "${WIN_X},${WIN_Y},${WIN_W},${WIN_H}"
rm -f "$RAW"

SIZE="$(identify -format '%wx%h' "$OUT")"
printf 'captured %s (%s, %s rows)\n' "$(basename "$OUT")" "$SIZE" "$ROWS"
