# Terminal Screenshot Guide

The images below are genuine terminal-window captures from actual runs of
`scripts/lab06.py`. They show only the dedicated terminal window. The commands
and sequences are provided so learners can reproduce the observations; the
screenshots are not substitutes for a learner's own run.

| File | What it shows | Command or sequence |
| --- | --- | --- |
| `01-create-lab.png` | Temporary lab creation | Create a lab and print a short confirmation. |
| `02-inspect-mcp.png` | MCP static-inspection findings | `python3 scripts/lab06.py run --root "$LAB_ROOT" scenario-01` |
| `03-detect-hooks.png` | Hook static-inspection findings | `python3 scripts/lab06.py run --root "$LAB_ROOT" scenario-02` |
| `04-inspect-skills.png` | Skill static-inspection findings | `python3 scripts/lab06.py run --root "$LAB_ROOT" scenario-03` |
| `05-report-and-verify.png` | Combined report and result verification | Run the prerequisite scenarios, then `scenario-05` and `verify`. |
| `06-cleanup.png` | Confirmed temporary-directory cleanup | `python3 scripts/lab06.py clean --root "$LAB_ROOT" --confirm` |

Run the following from the `Lab-06/` directory to reproduce the full workflow.
Keep the exact path printed by `create` in `LAB_ROOT`:

```bash
set -euo pipefail
LAB_ROOT="$(python3 scripts/lab06.py create | sed -n 's/^Lab root: //p')"
test -n "$LAB_ROOT"
python3 scripts/lab06.py inspect --root "$LAB_ROOT"
python3 scripts/lab06.py run --root "$LAB_ROOT" scenario-01
python3 scripts/lab06.py run --root "$LAB_ROOT" scenario-02
python3 scripts/lab06.py run --root "$LAB_ROOT" scenario-03
python3 scripts/lab06.py run --root "$LAB_ROOT" scenario-04
python3 scripts/lab06.py run --root "$LAB_ROOT" scenario-05
python3 scripts/lab06.py verify --root "$LAB_ROOT"
python3 scripts/lab06.py clean --root "$LAB_ROOT" --confirm
```

Use the screenshot shortcut or utility on your system to capture the visible
terminal window after each step. Keep personal information out of captures.
Never create or edit an image to imitate terminal output.
