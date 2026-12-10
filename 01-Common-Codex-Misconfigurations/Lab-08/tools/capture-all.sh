#!/usr/bin/env bash
# Capture the Lab-08 evidence screenshots from real terminal runs.
#
# Every image is a genuine screen capture of a real gnome-terminal window
# running the real lab manager. The lab performs no network access, records
# no live Codex session, and touches no real audit log, so each capture shows
# only synthetic event review output.
#
# The capture order follows the eight evidence topics the lab documents:
# setup, the CLI surface, audit event inspection, suspicious activity
# detection, missing audit event detection, security verification, report
# generation, and safe cleanup.
#
# Usage: capture-all.sh [output-directory]

set -euo pipefail

LAB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_DIR="${1:-$LAB_DIR/assets/screenshots}"
mkdir -p "$OUT_DIR"

cd "$LAB_DIR"

# Close any leftover capture windows from a previous run.
for w in $(xdotool search --name "^LAB08-" 2>/dev/null || true); do
  xdotool windowkill "$w" 2>/dev/null || true
done
sleep 1

# The lab root is created once and reused, so every capture shows the same
# synthetic event stream being reviewed.
LAB_ROOT="$(ls -d /tmp/codex-lab-08-* 2>/dev/null | head -1 || true)"
if [ -z "$LAB_ROOT" ]; then
  LAB_ROOT="$(python3 scripts/lab08.py create 2>/dev/null | grep '^Lab root:' | cut -d' ' -f3)"
fi
if [ -z "$LAB_ROOT" ]; then
  echo "ERROR: no lab root available" >&2
  exit 1
fi
printf 'using lab root %s\n\n' "$LAB_ROOT"

# capture <slug> <title> <command>
capture() {
  local slug="$1" title="$2" cmd="$3"
  printf 'capturing %-40s ' "$slug"
  bash "$LAB_DIR/tools/capture-term.sh" "$OUT_DIR/$slug.png" "$title" "$cmd" >/dev/null
  # Close the capture window so the next one is on top.
  sleep 0.6
  for w in $(xdotool search --name "^$title\$" 2>/dev/null || true); do
    xdotool windowkill "$w" 2>/dev/null || true
  done
  sleep 0.8
}

# 1. Lab setup - the disposable temporary root and the six synthetic scenarios.
capture "01-lab-setup" "LAB08-SETUP" \
  "python3 scripts/lab08.py create"

# 2. The available CLI commands and the six fixed scenarios.
capture "02-cli-commands" "LAB08-CLI" \
  "python3 scripts/lab08.py --help && python3 scripts/lab08.py run --help"

# 3. Synthetic audit event inspection - the fixture set and the safety
#    boundary that states nothing live was recorded.
capture "03-audit-event-inspection" "LAB08-INSPECT" \
  "python3 scripts/lab08.py inspect --root '$LAB_ROOT'"

# 4. Audit log review - the logging configuration findings for scenario 01.
capture "04-audit-log-review" "LAB08-REVIEW" \
  "python3 scripts/lab08.py run --root '$LAB_ROOT' scenario-01"

# 5. Suspicious activity detection - the detection rule verdicts.
capture "05-suspicious-activity-detection" "LAB08-DETECT" \
  "python3 scripts/lab08.py run --root '$LAB_ROOT' scenario-02"

# 6. Missing audit event detection - the monitoring coverage gaps, which is
#    where an event type that is never recorded is reported.
capture "06-missing-audit-event-detection" "LAB08-GAPS" \
  "python3 scripts/lab08.py run --root '$LAB_ROOT' scenario-05"

# 7. Sensitive file access monitoring - the sensitive path findings.
capture "07-sensitive-access-monitoring" "LAB08-SENSITIVE" \
  "python3 scripts/lab08.py run --root '$LAB_ROOT' scenario-03"

# 8. Unauthorized activity detection - the unknown actor findings.
capture "08-unauthorized-activity-detection" "LAB08-UNAUTHORIZED" \
  "python3 scripts/lab08.py run --root '$LAB_ROOT' scenario-04"

# 9. The audit evidence report. The earlier scenarios are run quietly first
#    so the prerequisite ordering is satisfied before the report is built.
for scenario in scenario-01 scenario-02 scenario-03 scenario-04 scenario-05; do
  python3 scripts/lab08.py run --root "$LAB_ROOT" "$scenario" >/dev/null 2>&1 || true
done
capture "09-audit-evidence-report" "LAB08-REPORT" \
  "python3 scripts/lab08.py run --root '$LAB_ROOT' scenario-06"

# 10. Security verification - every recorded scenario recomputed and checked
#     against the recorded evidence.
capture "10-security-verification" "LAB08-VERIFY" \
  "python3 scripts/lab08.py verify --root '$LAB_ROOT'"

# 11. The confirmed cleanup, shown on a separate disposable root so the
# evidence captured above stays readable. The cleanup is destructive, so
# the capture skips the measurement run.
CLEAN_ROOT="$(python3 scripts/lab08.py create 2>/dev/null | grep '^Lab root:' | cut -d' ' -f3)"
if [ -n "$CLEAN_ROOT" ]; then
  printf 'capturing %-40s ' "11-confirmed-cleanup"
  bash "$LAB_DIR/tools/capture-term.sh" "$OUT_DIR/11-confirmed-cleanup.png" \
    "LAB08-CLEAN" \
    "python3 scripts/lab08.py clean --root '$CLEAN_ROOT' --confirm" \
    --no-measure --rows 14 >/dev/null
  sleep 0.6
  for w in $(xdotool search --name "^LAB08-CLEAN\$" 2>/dev/null || true); do
    xdotool windowkill "$w" 2>/dev/null || true
  done
  sleep 0.8
fi

printf '\nCaptured %s screenshots in %s\n' "$(ls "$OUT_DIR"/[0-9][0-9]-*.png 2>/dev/null | wc -l)" "$OUT_DIR"

# The capture run owns the temporary roots it created, so it removes them
# rather than leaving them behind in the temporary directory.
for root in /tmp/codex-lab-08-*; do
  [ -d "$root" ] || continue
  python3 scripts/lab08.py clean --root "$root" --confirm >/dev/null 2>&1 || true
done
