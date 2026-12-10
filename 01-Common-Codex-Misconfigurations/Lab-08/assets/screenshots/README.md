# Lab-08 Screenshot Guide

The images in `assets/screenshots/` are genuine screen captures. Each one was
photographed from a real `gnome-terminal` window on a live X11 display while
the real lab command ran, using ImageMagick's `import` to copy the actual
screen pixels. Nothing in these images is drawn, rendered from a template, or
edited: the terminal text in them is the output the lab manager actually
produced.

Every image shows output from `scripts/lab08.py` operating on the synthetic
fixtures only. No image shows a live Codex session, a real audit log, a real
credential, or a network request.

The images appear in `README.md` as Exercises 01 through 09, in the order
below.

## Captured images

| File | What it shows | Command that produced it |
| --- | --- | --- |
| `01-lab-setup.png` | The disposable temporary root and the statement that six synthetic scenarios were created with no live session, no telemetry, and no network access | `python3 scripts/lab08.py create` |
| `02-cli-commands.png` | The five available CLI commands and the six fixed scenario identifiers with their `--root` option | `python3 scripts/lab08.py --help` then `python3 scripts/lab08.py run --help` |
| `03-audit-event-inspection.png` | The synthetic fixture set that is in scope, followed by the safety boundary stating nothing live was recorded | `python3 scripts/lab08.py inspect --root "$LAB_ROOT"` |
| `04-audit-log-review.png` | The audit logging configuration findings, including the unrecorded event types and the disabled alerting, followed by the control checks that were performed | `python3 scripts/lab08.py run --root "$LAB_ROOT" scenario-01` |
| `05-suspicious-activity-detection.png` | The detection rule verdicts for the recorded commands, naming the matched event ids and their severities | `python3 scripts/lab08.py run --root "$LAB_ROOT" scenario-02` |
| `06-missing-audit-event-detection.png` | The monitoring coverage findings, including the event types that are never recorded and the required ones that are missing | `python3 scripts/lab08.py run --root "$LAB_ROOT" scenario-05` |
| `07-sensitive-access-monitoring.png` | The sensitive path findings for private keys, cloud credentials, agent configuration, and shell profiles | `python3 scripts/lab08.py run --root "$LAB_ROOT" scenario-03` |
| `08-unauthorized-activity-detection.png` | The unknown actor finding, the critical high risk event performed by that actor, and the separate unknown session finding | `python3 scripts/lab08.py run --root "$LAB_ROOT" scenario-04` |
| `09-audit-evidence-report.png` | The combined audit report with every finding from the five review scenarios, the total, and the report control checks | `python3 scripts/lab08.py run --root "$LAB_ROOT" scenario-06` |
| `10-security-verification.png` | Every recorded scenario recomputed and checked against the recorded evidence, reporting zero consistency errors | `python3 scripts/lab08.py verify --root "$LAB_ROOT"` |
| `11-confirmed-cleanup.png` | The manager-owned temporary directory being removed after confirmation | `python3 scripts/lab08.py clean --root "$LAB_ROOT" --confirm` |

## How the captures are produced

`tools/capture-all.sh` reproduces every image in the table above.

```bash
cd 01-Common-Codex-Misconfigurations/Lab-08
bash tools/capture-all.sh
```

The workflow is:

1. `tools/capture-term.sh` launches a real `gnome-terminal` window at a known
   screen position, sized to fit the real output.
2. The lab command runs inside that window, and the shell echoes the command
   line above its own output so each screenshot shows the command and its
   result together.
3. ImageMagick's `import` copies the root window's pixels.
4. `tools/crop-to-text.py` removes the window frame, the drop shadow, and any
   desktop content that was composited beside the terminal. It only deletes
   pixels, so the published image is still a photograph of the terminal.

The terminal profile is pinned to a fixed 13pt monospace font and a fixed
palette, so every image in the repository has the same appearance.

`tools/capture-term.sh --no-measure` skips the measurement run that sizes the
window. The cleanup capture uses it, because `clean` is destructive and must
not run twice against the same directory. Options may be given before or
after the positional arguments.

## A failed command is never published as evidence

`capture-term.sh` checks the exit status of the command that the terminal
actually ran, and refuses to write an image when it did not succeed. The
measurement run is refused as well when its output shows an error. A
screenshot of a failure is not evidence of a successful step, so it is
rejected rather than saved.

## Requirements

The capture tools need a live X11 display with `gnome-terminal`, `xdotool`,
and ImageMagick's `import` and `identify`. They are not needed to run the
lab itself, which is entirely offline.

## Reproducing the lab runs without capturing

Run these from `01-Common-Codex-Misconfigurations/Lab-08/`. The `LAB_ROOT`
path in each command is the one printed by `create` for your own run.

```bash
set -euo pipefail
LAB_ROOT="$(python3 scripts/lab08.py create | sed -n 's/^Lab root: //p')"
export LAB_ROOT

python3 scripts/lab08.py inspect --root "$LAB_ROOT"
python3 scripts/lab08.py run --root "$LAB_ROOT" scenario-01
python3 scripts/lab08.py run --root "$LAB_ROOT" scenario-02
python3 scripts/lab08.py run --root "$LAB_ROOT" scenario-03
python3 scripts/lab08.py run --root "$LAB_ROOT" scenario-04
python3 scripts/lab08.py run --root "$LAB_ROOT" scenario-05
python3 scripts/lab08.py run --root "$LAB_ROOT" scenario-06
python3 scripts/lab08.py verify --root "$LAB_ROOT"
python3 scripts/lab08.py clean --root "$LAB_ROOT" --confirm
```

## Evidence requirements

- Capture the actual terminal after running each command. Do not create, edit,
  or synthesize output or screenshots.
- Keep commands and their results readable. Do not expose credentials, private
  files, or unrelated personal information.
- Do not describe a detected event as proof that a real agent did that. A
  finding describes what the synthetic log contains.
- Do not describe the verification as a measurement of a real monitoring
  system. It recomputes the local synthetic records only.
- Only include screenshots that exist. A filename in this guide is not
  evidence that its capture was made.
