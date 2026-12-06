# Lab-05 Screenshot Guide

The images in `assets/screenshots/` were produced by running the real lab
commands and capturing the genuine output of those runs. Every value shown is
already masked by the lab; no credential value appears in any image.

## Captured images

| File | What it shows | Command that produced it |
| --- | --- | --- |
| `01-create-lab.png` | The disposable lab root being created | `python3 scripts/lab05.py create` |
| `02-inspect-credential-files.png` | The reachable synthetic workspace, the protected examples, and the detection rules | `python3 scripts/lab05.py inspect --root "$LAB_ROOT"` |
| `03-detect-environment-files.png` | The `.env` file matched by the environment-file rule | `python3 scripts/lab05.py run --root "$LAB_ROOT" scenario-01` |
| `04b-detect-sensitive-filenames.png` | Key and cloud credential file names matched without opening them | `python3 scripts/lab05.py run --root "$LAB_ROOT" scenario-02` |
| `04-detect-hardcoded-secrets.png` | Hardcoded fake secrets found in source files, with masked values | `python3 scripts/lab05.py run --root "$LAB_ROOT" scenario-03` |
| `05-defensive-configuration.png` | Findings covered by the defensive ignore rules versus findings still exposed | `python3 scripts/lab05.py run --root "$LAB_ROOT" scenario-04` |
| `06-verify-results.png` | Recorded results and the consistency error count | `python3 scripts/lab05.py verify --root "$LAB_ROOT"` |
| `07-cleanup.png` | The manager-owned temporary directory being removed | `python3 scripts/lab05.py clean --root "$LAB_ROOT" --confirm` |

## Reproducing the captures

Run these from `01-Common-Codex-Misconfigurations/Lab-05/`. The `LAB_ROOT`
path in each command is the one printed by `create` for your own run.

```bash
set -euo pipefail
LAB_ROOT="$(python3 scripts/lab05.py create | sed -n 's/^Lab root: //p')"
export LAB_ROOT

python3 scripts/lab05.py inspect --root "$LAB_ROOT"
python3 scripts/lab05.py run --root "$LAB_ROOT" scenario-01
python3 scripts/lab05.py run --root "$LAB_ROOT" scenario-02
python3 scripts/lab05.py run --root "$LAB_ROOT" scenario-03
python3 scripts/lab05.py run --root "$LAB_ROOT" scenario-04
python3 scripts/lab05.py verify --root "$LAB_ROOT"
python3 scripts/lab05.py clean --root "$LAB_ROOT" --confirm
```

## Evidence requirements

- Capture the actual terminal after running each command. Do not create, edit,
  or synthesize output or screenshots.
- Keep commands and their results readable; do not expose credentials, private
  files, or unrelated personal information.
- Never paste a full secret value into a screenshot. Lab-05 already masks
  every reported value; capture the masked form.
- Do not describe a scanner hit as evidence that Codex read, exposed, or
  transmitted a credential. A hit is a review trigger.
- Do not describe the defensive comparison as an enforcement test. It
  compares configuration; it does not prove any access was blocked.
- If Codex CLI is unavailable, show the actual availability check. Do not
  claim a live Codex test.
- Only include screenshots that exist. A filename in this guide is not
  evidence that its capture was made.
