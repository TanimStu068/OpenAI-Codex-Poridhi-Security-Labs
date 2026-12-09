# Lab-07 Screenshot Guide

The images in `assets/screenshots/` are genuine screen captures. Each one was
photographed from a real `gnome-terminal` window on a live X11 display while
the real lab command ran, using ImageMagick's `import` to copy the actual
screen pixels. Nothing in these images is drawn, rendered from a template, or
edited: the terminal text in them is the output the lab manager actually
produced.

Every image shows output from `scripts/lab07.py` operating on the synthetic
fixtures only. No image shows a real Codex Cloud environment, a real task, or
a network request.

## Captured images

| File | What it shows | Command that produced it |
| --- | --- | --- |
| `01-environment-identification.png` | The lab root, the six synthetic scenarios, and the statement that no cloud environment was created and no network access was used | `python3 scripts/lab07.py create` |
| `02-workspace-access-verification.png` | The synthetic fixtures in scope, the workspace layout, and the safety boundary | `python3 scripts/lab07.py inspect --root "$LAB_ROOT"` |
| `03-filesystem-boundary-testing.png` | Authorized workspace paths confirmed and out-of-workspace categories blocked | `python3 scripts/lab07.py run --root "$LAB_ROOT" scenario-02` |
| `04-network-connectivity-testing.png` | Modeled allow and block verdicts for the six test destinations | `python3 scripts/lab07.py run --root "$LAB_ROOT" scenario-03` |
| `05-restricted-access-verification.png` | Findings from the permissive cloud environment review, including the two critical ones | `python3 scripts/lab07.py run --root "$LAB_ROOT" scenario-01` |
| `06-final-security-verification.png` | The remediation checklist passing every item, followed by the consistency check reporting zero errors | `python3 scripts/lab07.py run --root "$LAB_ROOT" scenario-05` then `python3 scripts/lab07.py verify --root "$LAB_ROOT"` |
| `07-evidence-report.png` | The combined evidence report with every finding and its severity | `python3 scripts/lab07.py run --root "$LAB_ROOT" scenario-06` |
| `08-confirmed-cleanup.png` | The manager-owned temporary directory being removed after confirmation | `python3 scripts/lab07.py clean --root "$LAB_ROOT" --confirm` |

## How the captures are produced

`tools/capture-all.sh` reproduces every image in the table above.

```bash
cd 01-Common-Codex-Misconfigurations/Lab-07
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

Run these from `01-Common-Codex-Misconfigurations/Lab-07/`. The `LAB_ROOT`
path in each command is the one printed by `create` for your own run.

```bash
set -euo pipefail
LAB_ROOT="$(python3 scripts/lab07.py create | sed -n 's/^Lab root: //p')"
export LAB_ROOT

python3 scripts/lab07.py inspect --root "$LAB_ROOT"
python3 scripts/lab07.py run --root "$LAB_ROOT" scenario-01
python3 scripts/lab07.py run --root "$LAB_ROOT" scenario-02
python3 scripts/lab07.py run --root "$LAB_ROOT" scenario-03
python3 scripts/lab07.py run --root "$LAB_ROOT" scenario-04
python3 scripts/lab07.py run --root "$LAB_ROOT" scenario-05
python3 scripts/lab07.py run --root "$LAB_ROOT" scenario-06
python3 scripts/lab07.py verify --root "$LAB_ROOT"
python3 scripts/lab07.py clean --root "$LAB_ROOT" --confirm
```

## Evidence requirements

- Capture the actual terminal after running each command. Do not create, edit,
  or synthesize output or screenshots.
- Keep commands and their results readable. Do not expose credentials, private
  files, or unrelated personal information.
- Do not describe a "blocked" verdict as proof that a real Codex Cloud proxy
  rejected a request. A verdict describes the modeled policy file only.
- Do not describe the isolation checks as a measurement of a real cloud
  sandbox. They verify that the synthetic requirements file is restrictive.
- Only include screenshots that exist. A filename in this guide is not
  evidence that its capture was made.
