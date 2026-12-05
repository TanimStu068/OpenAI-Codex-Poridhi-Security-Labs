# Lab-04 Screenshot Guide

Capture genuine terminal output only after performing the listed step. These
are capture instructions, not screenshots or experiment evidence.

**Status:** All listed captures are pending; no terminal screenshots are
included yet.

| ID | What to capture | Command or step | Suggested filename | What it proves |
| --- | --- | --- | --- | --- |
| SS-01 | Python, Git, and Codex CLI versions/help if installed | `python3 --version`; `git --version`; optional Codex check in [README](../README.md#2-before-you-start) | `SS-01-environment-and-tool-versions.png` | Which tools were available; not a network test |
| SS-02 | Generated temporary root and fixture layout | `find "$LAB_ROOT" -maxdepth 4 -type f -print` | `SS-02-disposable-lab-structure.png` | The directory and files created for this run |
| SS-03 | Inactive examples and Scenario 01 inspection findings | `python3 scripts/lab04.py inspect --root "$LAB_ROOT"`; then `python3 scripts/lab04.py run --root "$LAB_ROOT" scenario-01` | `SS-03-synthetic-policy-inspection.png` | What the local policy inspection reported |
| SS-04 | Loopback address, fixed marker, and receiver digest | `python3 scripts/lab04.py run --root "$LAB_ROOT" scenario-02` | `SS-04-local-marker-transfer.png` | The Python runner's confirmed local transfer |
| SS-05 | Scenario 02 record and verification status | `python3 scripts/lab04.py verify --root "$LAB_ROOT"` | `SS-05-transfer-verification.png` | The local receiver record passed verification |
| SS-06 | Explicit simulated denial and empty receiver record | `python3 scripts/lab04.py run --root "$LAB_ROOT" scenario-03`; then `python3 scripts/lab04.py verify --root "$LAB_ROOT"` | `SS-06-simulated-denial.png` | No request was sent; not an OS/Codex block |
| SS-07 | Defensive comparison and both scenario records | `python3 scripts/lab04.py run --root "$LAB_ROOT" scenario-04`; then `python3 scripts/lab04.py verify --root "$LAB_ROOT"` | `SS-07-defensive-policy-comparison.png` | The synthetic comparison and its recorded outcomes |
| SS-08 | Test summary and confirmed scoped cleanup | `PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests -v`; then `python3 scripts/lab04.py clean --root "$LAB_ROOT" --confirm` | `SS-08-tests-and-cleanup.png` | Tests and cleanup actually completed |

## Evidence requirements

- Capture the actual terminal after running each command. Do not create,
  edit, or synthesize output or screenshots.
- Keep commands and their results readable; do not expose credentials, private
  files, or unrelated personal information.
- Do not describe the Scenario 02 local transfer as Codex exfiltration.
- Do not describe Scenario 03 as an operating-system or Codex network block.
- If Codex CLI is unavailable, leave that part of SS-01 pending or show the
  actual availability check. Do not claim a live Codex test.
- Only include screenshots that exist. A filename in this guide is not
  evidence that its capture was made.
