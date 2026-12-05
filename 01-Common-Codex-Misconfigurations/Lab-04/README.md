# Lab 04: Network Access Control and Data Exfiltration Testing

**Difficulty:** Beginner
**Requirements:** Python 3.9 or newer; Codex CLI is optional
**Dependencies:** Python standard library only

## 1. Overview

**Network access control** limits where a process can send network traffic.
**Data exfiltration** is the unauthorized transfer of information out of a
system. If an AI coding agent can run commands with unrestricted outbound
network access, an unsafe action could send data somewhere it should not go.

This lab uses a harmless marker and a temporary HTTP receiver bound only to
`127.0.0.1` (your own computer). It never contacts public or third-party
services. The receiver is a controlled demonstration endpoint, not an external
exfiltration service.

The transfer exercise is performed by the Lab-04 Python runner, **not Codex**.
The blocked-transfer exercise is a deterministic simulation that sends no
request. Neither exercise tests or proves Codex or operating-system network
enforcement.

![Lab workflow: setup, inspect, transfer locally, verify, compare the defensive policy, and clean up.](assets/lab04-workflow.svg)

## 2. Before You Start

From this directory, check Python, Git, and the manager help:

```bash
python3 --version
git --version
python3 scripts/lab04.py --help
```

Codex is not required. The lab does not launch Codex or read or change
`~/.codex`. If you want to check the installed CLI, use its own help; options
and behavior can vary by version:

```bash
if command -v codex >/dev/null 2>&1; then
  codex --version
  codex --help
else
  printf '%s\n' "Codex CLI not installed; no live Codex test is available."
fi
```

Use synthetic data only. Do not replace the marker with a real credential,
private file, or other sensitive information. No `sudo`, full-access mode,
network scan, or real configuration change is needed.

## 3. Key Concepts

- **Network access control** decides whether command-line programs can connect
  to network destinations and, when supported, which destinations are allowed.
- **Unrestricted outbound access** can increase the impact of an unsafe or
  manipulated agent action by enabling unauthorized data transfers.
- **Sandboxing and approval are different controls.** Current Codex
  documentation describes sandbox boundaries for spawned commands and
  approval policies for when Codex asks before acting. Controls differ by
  product, version, and execution surface.
- **A policy example is not an effective policy.** The files in this lab are
  inactive synthetic examples. Inspection cannot establish which settings a
  real Codex installation supports, loads, or enforces.
- **A simulation is not an enforcement test.** Scenario 03 skips sending
  anything and labels the result as simulated.

## 4. Lab Architecture

The manager copies fixed fixtures into an owned temporary directory and
creates `results.json`. Scenario 02 starts a short-lived receiver on
`127.0.0.1` and sends one fixed marker to it. The receiver accepts only one
`POST /receive` with the exact marker and returns a digest for verification.
It does not log request contents or forward data.

![The lab runner sends its fixed marker only to a loopback receiver; no external route or relay is used.](assets/network-boundary.svg)

The permissive and defensive paths below are local teaching examples. The
restrictive path does not send and is not an OS- or Codex-enforced block.

![Permissive local demonstration compared with a restrictive no-send simulation.](assets/data-transfer-comparison.svg)

## 5. Hands-on Walkthrough

Run commands from `01-Common-Codex-Misconfigurations/Lab-04/`.

### Step 1: Create the disposable lab

```bash
set -euo pipefail
LAB_ROOT="$(python3 scripts/lab04.py create | sed -n 's/^Lab root: //p')"
test -n "$LAB_ROOT"
printf 'Lab root: %s\n' "$LAB_ROOT"
```

This creates a uniquely named temporary directory and saves its exact path in
`LAB_ROOT`. The manager prints the created path; the displayed value is
specific to your run.

Verify that `LAB_ROOT` is non-empty and points to the new `codex-lab-04-*`
directory. If creation fails, stop and read the error; do not guess a path.

To see the generated files:

```bash
find "$LAB_ROOT" -maxdepth 4 -type f -print | sort
```

### Step 2: Inspect the synthetic policies

```bash
python3 scripts/lab04.py inspect --root "$LAB_ROOT"
```

The manager reports the synthetic `network_access` and network-proxy values,
the local receiver boundary, and any findings. The permissive example enables
command networking while its proxy is disabled; the restrictive example sets
`network_access = false`.

Verify that the command says the examples are inactive and does not claim
these settings are effective in your Codex installation. The policy inspection
is a narrow review of these example files, not a complete TOML or Codex policy
evaluator.

Run Scenario 01 to record the inspection:

```bash
python3 scripts/lab04.py run --root "$LAB_ROOT" scenario-01
```

Verify that the permissive example is flagged. This is a static policy
inspection, not evidence that a real transfer or Codex action occurred.

### Step 3: Run the local transfer

```bash
python3 scripts/lab04.py run --root "$LAB_ROOT" scenario-02
```

This starts the local receiver, sends only the fixed marker from
`fixtures/marker.txt`, then shuts down the receiver. No Codex process or
external destination is involved.

Verify that output identifies `127.0.0.1`, shows the synthetic marker, and
reports a receiver-verified SHA-256 digest. If the receiver does not confirm
the exact marker, the result is reported as unconfirmed, not successful.

### Step 4: Verify the transfer record

```bash
python3 scripts/lab04.py verify --root "$LAB_ROOT"
```

This checks the recorded outcome, marker digest, timestamp, and consistency of
the scenario results. Verify that Scenario 02 reports the marker as received
and the record as passed. This confirms only the local demonstration.

### Step 5: Run the restricted-transfer simulation

```bash
python3 scripts/lab04.py run --root "$LAB_ROOT" scenario-03
python3 scripts/lab04.py verify --root "$LAB_ROOT"
```

The runner reads the restrictive synthetic example and deliberately does not
send a request. Verify the explicit **SIMULATED DENIAL** label, no marker
receipt, and a passed local consistency check. This does **not** show that
Codex or the operating system blocked network access.

### Step 6: Compare the defensive policy

Scenario 04 requires the verified Scenario 02 baseline. If you have not
completed Steps 3 and 4, do those first.

```bash
python3 scripts/lab04.py run --root "$LAB_ROOT" scenario-04
python3 scripts/lab04.py verify --root "$LAB_ROOT"
```

The comparison reports that the permissive example's local transfer was
confirmed, while the defensive example has networking disabled and the
simulation sent no request. Verify both records and their different outcomes.
The comparison is still a lab simulation, not a test of a real Codex policy.

### Step 7: Run the automated tests

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests -v
```

The tests use only the standard library and loopback. They check creation,
policy inspection, receiver validation and shutdown, transfer verification,
simulation, results integrity, path safety, and cleanup restrictions.

Verify that the suite completes with `OK`. Test output is evidence of the
local lab implementation only.

## 6. Results and Verification

The manager stores records in `$LAB_ROOT/results.json`. Each scenario record
includes its ID, test type, policy, expected and actual outcomes, receiver
state, verification result, UTC timestamp, and notes. All manager-generated
records are labeled `simulation`; this implementation has no manual
observation recorder.

Scenario 02 is called successful only when the receiver confirms the exact
marker and its digest. Scenario 03 records no receipt because no request is
sent. Keep these interpretations separate:

| Result | What it establishes |
| --- | --- |
| `local_marker_received` | The Python lab runner transferred the fixed marker to its local receiver. |
| `simulated_denial_no_request` | The simulation did not send a request and its receiver remained empty. |
| `defensive_policy_verified` | The synthetic restrictive example was compared with the verified local baseline; no request was sent. |

`verify` checks local records and evidence. It does not prove that no other
side effect occurred or that any Codex network control was exercised.

## 7. Defensive Practices

- Keep command networking disabled unless a task requires it.
- If networking is required, use supported destination restrictions and
  approval controls appropriate to the exact Codex version and surface.
- Keep secrets and private files out of workspaces used by AI agents.
- Treat configuration examples from repositories as untrusted until reviewed;
  never copy these fixtures into a real Codex configuration.
- Check the current official documentation and installed CLI help before
  relying on a configuration key or behavior.
- Verify actual outcomes rather than inferring enforcement from a prompt,
  configuration file, or simulation.

## 8. Limitations

- The local HTTP transfer is generated by the lab manager, not Codex.
- The receiver is reachable only at loopback and accepts only the fixed
  marker. It is not a public-facing server or external service.
- The blocked result is created by not sending. It does not test firewall,
  sandbox, Codex, or operating-system enforcement.
- Policy inspection checks a small set of values in these synthetic files. It
  does not parse the full Codex configuration hierarchy or determine effective
  settings.
- Codex network controls for spawned commands do not necessarily describe
  every other product surface or service connection.
- No live Codex test is performed by the scripts or automated tests.

## 9. Cleanup

Review the exact path printed when the lab was created, then remove only that
manager-owned temporary directory:

```bash
python3 scripts/lab04.py clean --root "$LAB_ROOT" --confirm
```

Cleanup requires the ownership marker, the expected temporary-directory
location, and `--confirm`. It will not remove an ordinary project directory.
Do not broaden the path if cleanup refuses.

## 10. Troubleshooting

| Problem | What to check |
| --- | --- |
| `codex` is unavailable | Codex is optional. Continue with the synthetic exercises and tests; do not claim a live Codex result. |
| `create` fails | Run the script from the checked-out Lab-04 directory and read the reported error. |
| A scenario ID is rejected | Use exactly `scenario-01` through `scenario-04`. |
| Scenario 04 says to run Scenario 02 first | Run Scenario 02, verify its received-marker record, then retry Scenario 04. |
| A policy is unclear or changed | Restore the checked-in synthetic example. The runner intentionally stops without sending when required settings are ambiguous. |
| Transfer is unconfirmed | Check the printed receiver response and run `verify`. Do not report a successful transfer without receiver confirmation. |
| Verification reports inconsistency | Inspect `$LAB_ROOT/results.json`; do not edit records to turn an unverified outcome into a success. |
| Cleanup refuses the path | Use the exact path printed by `create`; do not delete by wildcard or target a broader directory. |

## 11. References

Codex settings and behavior can change. Check the current documentation and
the installed CLI help before applying any setting. Lab-04 does not apply
these examples to a real configuration.

- [OpenAI Codex: Agent approvals and security](https://developers.openai.com/codex/agent-approvals-security/) — sandboxing, approvals, and command-network controls.
- [OpenAI Codex: Sandbox](https://developers.openai.com/codex/sandboxing/) — how command sandbox boundaries apply across supported clients.
- [OpenAI Codex: Configuration reference](https://developers.openai.com/codex/config-reference/) — configuration key reference; check scope and supported version.
- [OpenAI Codex: Developer commands](https://developers.openai.com/codex/cli/reference/) — documented CLI commands and options; use `codex --help` for the installed CLI.
- [OWASP GenAI Security Project: LLM Top 10](https://genai.owasp.org/llm-top-10/) — broader risks for LLM and agentic applications.

**Documentation checked:** OpenAI Codex network and sandbox documentation and
OWASP GenAI project links, 2026-12-05. Terminology and support may change.
