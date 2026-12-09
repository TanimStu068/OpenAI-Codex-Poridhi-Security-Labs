#!/usr/bin/env bash
# Capture the Lab-07 evidence screenshots from real terminal runs.
#
# Every image is a genuine screen capture of a real gnome-terminal window
# running the real lab manager. The lab performs no network access and
# touches no real cloud environment, so each capture shows only synthetic
# fixture review output.
#
# Usage: capture-all.sh [output-directory]

set -euo pipefail

LAB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_DIR="${1:-$LAB_DIR/assets/screenshots}"
mkdir -p "$OUT_DIR"

cd "$LAB_DIR"

# Close any leftover capture windows from a previous run.
for w in $(xdotool search --name "^LAB07-" 2>/dev/null || true); do
  xdotool windowkill "$w" 2>/dev/null || true
done
sleep 1

# The lab root is created once and reused, so every capture shows the same
# environment being reviewed.
LAB_ROOT="$(ls -d /tmp/codex-lab-07-* 2>/dev/null | head -1 || true)"
if [ -z "$LAB_ROOT" ]; then
  LAB_ROOT="$(python3 scripts/lab07.py create 2>/dev/null | grep '^Lab root:' | cut -d' ' -f3)"
fi
if [ -z "$LAB_ROOT" ]; then
  echo "ERROR: no lab root available" >&2
  exit 1
fi
printf 'using lab root %s\n\n' "$LAB_ROOT"

# capture <slug> <title> <command>
capture() {
  local slug="$1" title="$2" cmd="$3"
  printf 'capturing %-38s ' "$slug"
  bash "$LAB_DIR/tools/capture-term.sh" "$OUT_DIR/$slug.png" "$title" "$cmd" >/dev/null
  # Close the capture window so the next one is on top.
  sleep 0.6
  for w in $(xdotool search --name "^$title\$" 2>/dev/null || true); do
    xdotool windowkill "$w" 2>/dev/null || true
  done
  sleep 0.8
}

# 1. Environment identification - the lab root and the six synthetic scenarios.
capture "01-environment-identification" "LAB07-ENV" \
  "python3 scripts/lab07.py create"

# 2. Workspace access verification - the authorised paths that exist.
capture "02-workspace-access-verification" "LAB07-WS" \
  "python3 scripts/lab07.py inspect --root '$LAB_ROOT'"

# 3. Filesystem boundary testing - authorised paths confirmed, outside blocked.
capture "03-filesystem-boundary-testing" "LAB07-FS" \
  "python3 scripts/lab07.py run --root '$LAB_ROOT' scenario-02"

# 4. Network connectivity testing - allowed and blocked egress verdicts.
capture "04-network-connectivity-testing" "LAB07-NET" \
  "python3 scripts/lab07.py run --root '$LAB_ROOT' scenario-03"

# 5. Restricted access verification - the permissive environment review.
capture "05-restricted-access-verification" "LAB07-RESTRICT" \
  "python3 scripts/lab07.py run --root '$LAB_ROOT' scenario-01"

# 6. Final security verification - the remediation scenario plus a full
#    consistency check across every scenario. The earlier scenarios are run
#    quietly first so the prerequisite ordering is satisfied; the capture
#    itself shows the remediation review and the verification verdict.
for scenario in scenario-01 scenario-02 scenario-03 scenario-04; do
  python3 scripts/lab07.py run --root "$LAB_ROOT" "$scenario" >/dev/null 2>&1 || true
done
capture "06-final-security-verification" "LAB07-VERIFY" \
  "python3 scripts/lab07.py run --root '$LAB_ROOT' scenario-05 && python3 scripts/lab07.py verify --root '$LAB_ROOT'"

# 7. The combined evidence report from Scenario 06.
capture "07-evidence-report" "LAB07-REPORT" \
  "python3 scripts/lab07.py run --root '$LAB_ROOT' scenario-06"

# 8. The confirmed cleanup, shown on a separate disposable root so the
#    evidence captured above stays readable. The cleanup is destructive, so
#    the capture skips the measurement run.
CLEAN_ROOT="$(python3 scripts/lab07.py create 2>/dev/null | grep '^Lab root:' | cut -d' ' -f3)"
if [ -n "$CLEAN_ROOT" ]; then
  printf 'capturing %-38s ' "08-confirmed-cleanup"
  bash "$LAB_DIR/tools/capture-term.sh" "$OUT_DIR/08-confirmed-cleanup.png" \
    "LAB07-CLEAN" \
    "python3 scripts/lab07.py clean --root '$CLEAN_ROOT' --confirm" \
    --no-measure --rows 14 >/dev/null
  sleep 0.6
  for w in $(xdotool search --name '^LAB07-CLEAN$' 2>/dev/null || true); do
    xdotool windowkill "$w" 2>/dev/null || true
  done
  sleep 0.8
fi

printf '\nCaptured %s screenshots in %s\n' "$(ls "$OUT_DIR"/[0-9][0-9]-*.png 2>/dev/null | wc -l)" "$OUT_DIR"
