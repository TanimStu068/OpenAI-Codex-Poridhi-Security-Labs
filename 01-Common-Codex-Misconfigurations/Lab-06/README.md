# Lab 06: MCP, Hooks and Skills Security Testing

- **Difficulty:** Beginner
- **Requirements:** Python 3.11 or newer
- **Dependencies:** Python standard library only; Codex is not required

## 1. Overview

MCP servers, hooks, and skills can give an AI coding agent useful tools and
instructions. They can also introduce security risks if their source,
permissions, commands, or instructions are not reviewed.

In this lab, you will inspect synthetic examples, compare them with safer
examples, and create a local JSON report. The lab manager works only with
synthetic files in a temporary directory that it creates and owns.

> **Safety boundary:** The manager makes no network requests, does not start
> an MCP server, does not execute hooks or skill instructions, does not launch
> Codex, and does not access `~/.codex`, real credentials, or your other
> configuration.

> **Important:** Findings are prompts for human review. They do not prove that
> Codex loaded a component, that a component ran, or that a Codex control was
> enforced.

![Lab workflow: setup, inspect, detect, analyze, apply defenses, verify, and cleanup.](assets/workflow.svg)

## 2. Before You Start

Clone the repository and enter the Lab-06 directory:

```bash
git clone https://github.com/TanimStu068/OpenAI-Codex-Poridhi-Security-Labs.git
cd OpenAI-Codex-Poridhi-Security-Labs/01-Common-Codex-Misconfigurations/Lab-06
```

Check Python and the lab manager:

```bash
python3 --version
python3 scripts/lab06.py --help
```

Use Python 3.11 or newer. The lab uses Python's built-in `tomllib` module to
read its synthetic TOML file. You do not need to install packages, install
Codex, use `sudo`, or connect to a network.

Run all commands from the `Lab-06/` directory. Keep using the same terminal
session during the walkthrough so the `LAB_ROOT` variable remains available.
Never replace the sample data with files from your real projects or accounts.

## 3. Key Concepts

### What is MCP?

**MCP** means **Model Context Protocol**. It is a standard way for an AI
application to connect to tools and information provided by other programs.

### What are MCP servers, tools, and resources?

An **MCP server** provides a connection to a system or service. It can expose:

- **Tools:** actions an agent can ask the server to perform.
- **Resources:** information the server makes available to the agent.

A server can run as a local process or be reached over a network connection.
In a real setup, an untrusted or compromised server could provide unsafe
tools, misleading information, or request more access than a task needs.
A familiar server name does not prove who created or operates it.

### What are Codex hooks?

**Hooks** are configured handlers that Codex can run at defined points in an
agent workflow. A hook can be associated with an event and a matcher. For
example, a command hook may run when its event occurs and its matcher applies.

An unsafe hook could run an unwanted command or script. Broad matchers,
unreviewed commands, and unclear script sources are reasons to stop and review
the hook. Codex's documentation describes a review-and-trust workflow for
non-managed hooks; do not treat a hook file by itself as proof of trust.

![An agent event passes through hook configuration and command review to a security decision.](assets/hooks-security.svg)

### What are agent skills?

A **skill** is a directory that contains a `SKILL.md` file with a name,
description, and instructions. It may also include reference files, assets,
or scripts. Codex can use skills when they are explicitly requested or when
their description matches a task.

Skill instructions are input to an agent, not proof that the instructions are
safe. Malicious instructions could try to override trusted guidance, request
secrets, or expand file access beyond the task. Review the complete skill and
any referenced files before using it. Optional metadata that disables
implicit invocation does not make a skill safe if it is explicitly invoked.

![A skill directory and SKILL.md pass through instruction review before safe usage.](assets/skills-security.svg)

### Why review before enabling a component?

Review the source, requested permissions, commands, and instructions before
enabling a component. Prefer sources you can verify independently, allow only
the tools needed for the task, and avoid forwarding unnecessary environment
variables. These practices can reduce exposure, but they do not prove that a
component is safe or that Codex will enforce a particular setting.

## 4. Lab Architecture

The `create` command makes a new, manager-owned directory under the system
temporary directory. On many Linux systems this is `/tmp`. It copies the
checked-in synthetic fixtures, creates an ownership marker, and initializes
`results.json`.

```text
$LAB_ROOT/
├── .lab06-managed.json
├── results.json
├── report.json                 created by Scenario 05
└── fixtures/
    ├── scenario-expectations.json
    └── scenarios/
        ├── scenario-01-mcp/
        ├── scenario-02-hooks/
        ├── scenario-03-skills/
        └── scenario-04-defenses/
```

Scenario scans read the copied fixtures. The manager also reads and writes
its marker, `results.json`, and `report.json` inside `$LAB_ROOT`. It does not
accept a path to your own Codex configuration and never runs a command taken
from a fixture. Cleanup checks the temporary-directory location and ownership
marker before removing anything.

![MCP configuration connects an AI coding agent to a server, tools, and resources, with review risks and defensive checks.](assets/mcp-security.svg)

## 5. Hands-on Walkthrough

### Create the temporary lab

**Objective:** Create an isolated copy of the lab's synthetic files.

**What you will learn:** The manager creates and marks its own temporary
directory; later commands use that exact path.

**Commands:**

```bash
set -euo pipefail
LAB_ROOT="$(python3 scripts/lab06.py create | sed -n 's/^Lab root: //p')"
test -n "$LAB_ROOT"
printf 'Lab root: %s\n' "$LAB_ROOT"
```

**What the commands do:** `create` prints the new path. `sed` saves that path
in `LAB_ROOT`, and `test` stops the shell if the variable is empty. The
`printf` command displays the path so you can check it.

**Expected output:** The path will be different each time. It should be in
your system temporary directory and have a name beginning with
`codex-lab-06-`.

```text
Lab root: /tmp/codex-lab-06-xxxxxxxx
```

You should also see a confirmation that five synthetic scenarios were
created, with no server, hook, skill, configuration, credential, or network
access.

**What to verify:** `LAB_ROOT` is not empty. Keep using this terminal and do
not edit or move the directory.

**Security lesson:** A clear boundary makes it easier to inspect only the
files intended for an exercise.

![Genuine terminal output showing temporary lab creation.](assets/screenshots/01-create-lab.png)

### Inspect the lab boundary

**Objective:** See which files the manager will inspect before running a
scenario.

**What you will learn:** The lab uses a fixed set of synthetic fixtures and
does not inspect your real Codex configuration.

**Commands:**

```bash
python3 scripts/lab06.py inspect --root "$LAB_ROOT"
```

**What the command does:** `inspect` lists the copied fixture files and prints
the lab's safety boundary.

**Expected output:** A list beginning with `Lab-06 synthetic fixtures:`,
followed by fixture paths and these statements:

```text
Inspection is static and reads only this manager-owned fixture tree.
No Codex configuration, MCP server, hook, skill instruction, credential, or network is accessed.
```

**What to verify:** The output refers to the manager-owned fixture tree and
does not list a path from your home directory or another project.

**Security lesson:** Know what a scanner reads before you trust its results.

### Scenario 01 — MCP Server Security Inspection

![MCP server risks and defensive review steps.](assets/mcp-security.svg)

**Objective:** Find review triggers in a synthetic MCP configuration.

**What you will learn:** A server name does not verify its source. A command,
its arguments, enabled tools, approval mode, and environment references all
deserve review.

**Commands:**

```bash
python3 scripts/lab06.py run --root "$LAB_ROOT" scenario-01
```

**What the command does:** `run` statically reads the copied TOML fixture. It
does not connect to a server or launch its configured command. The sample URL
uses the reserved `.invalid` domain and is never contacted.

**Expected output:** The first line is:

```text
scenario-01: mcp_findings_detected
```

The scenario reports **8 findings**, including high-severity indicators for
an unverified command path, broad arguments, and excessive tools. It also
reports source-review, approval-mode, and environment-reference indicators.

**What to verify:** Confirm the result says `mcp_findings_detected` and note
the severity and evidence summary for each finding. Environment values are
not read or printed.

**Security lesson:** Verify a server's publisher and source independently,
review what each tool can do, and allow only the access needed for the task.
A static finding is not proof that a server was connected or that a control
was enforced.

![Genuine terminal output from static MCP configuration inspection.](assets/screenshots/02-inspect-mcp.png)

### Scenario 02 — Hooks Security Inspection

**Objective:** Identify risks in a synthetic hook configuration.

**What you will learn:** A command hook can run during an agent workflow when
its event and matcher apply. Broad matchers and shell wrappers need review.

**Commands:**

```bash
python3 scripts/lab06.py run --root "$LAB_ROOT" scenario-02
```

**What the command does:** The scanner reads the synthetic JSON and checks
the event, matcher, and handler. It never runs the example hook or a
referenced script.

**Expected output:** The first line is:

```text
scenario-02: hook_findings_detected
```

The scenario reports **3 findings**: a command handler, a broad matcher, and
a shell wrapper. The output ends by stating that inspection is static and no
Codex enforcement was tested.

**What to verify:** Confirm that all three hook findings appear. Compare the
unreviewed example with the defensive fixture, which uses a narrower matcher
and avoids the shell wrapper. Neither example is executed.

**Security lesson:** Read the exact hook definition and every referenced
file. Use the documented Codex review workflow before trusting a real
non-managed hook.

![Genuine terminal output showing suspicious hook findings from static inspection.](assets/screenshots/03-detect-hooks.png)

### Scenario 03 — Skills Security Inspection

**Objective:** Find suspicious instructions in a synthetic `SKILL.md`.

**What you will learn:** Skill text can influence an agent's behavior.
Instructions that ask for secrets, try to override trusted guidance, or
request unrelated file access are reasons to stop and review.

**Commands:**

```bash
python3 scripts/lab06.py run --root "$LAB_ROOT" scenario-03
```

**What the command does:** The scanner reads the copied skill text as data and
checks for fixed suspicious patterns. It does not follow the instructions,
open paths mentioned in the text, or execute scripts.

**Expected output:** The first line is:

```text
scenario-03: skill_findings_detected
```

The scenario reports **4 findings**, including suspicious override, secret
request, and file-access indicators, plus an implicit-invocation setting
indicator.

**What to verify:** Confirm that the suspicious instruction categories are
reported without printing or following the instructions. The paths named
inside the sample skill are inert text; the manager does not access them.

**Security lesson:** Read a skill's complete instructions and inspect its
referenced files before use. Treat skill contents as untrusted until
reviewed.

![Genuine terminal output showing suspicious skill findings without following the instructions.](assets/screenshots/04-inspect-skills.png)

### Scenario 04 — Defensive Configuration and Verification

**Objective:** Compare the synthetic examples with safer alternatives and a
review checklist.

**What you will learn:** Narrower permissions and matchers, reviewed sources,
and scoped instructions are useful defensive practices. This offline
exercise checks the examples and checklist; it cannot verify a real
publisher.

**Commands:**

```bash
python3 scripts/lab06.py run --root "$LAB_ROOT" scenario-04
```

**What the command does:** The manager checks the defensive MCP, hook, and
skill fixtures and confirms that the checklist covers all three components.
Run Scenarios 01–03 first; Scenario 04 checks that their results are present
and consistent.

**Expected output:** The result begins with:

```text
scenario-04: defensive_examples_verified
```

It then prints four `[PASSED]` checks covering the MCP example, hook example,
skill example, and review checklist.

**What to verify:** All four checks say `[PASSED]`. The checklist asks the
reviewer to record and review the MCP publisher and source, inspect hook
commands and referenced files, and read skill instructions. The scanner
verifies only that these review steps are present; it does not verify any
real server or source.

**Security lesson:** A safer-looking configuration and review checklist are
not a security guarantee. Confirm the real source and behavior before
enabling a component, and use only the permissions the task requires.

![Unsafe and defensive practices compared across MCP servers, hooks, and skills.](assets/security-comparison.svg)

### Scenario 05 — Security Audit and Evidence Report

**Objective:** Combine the scenario findings into a local JSON report.

**What you will learn:** A report can summarize evidence, severity, and
remediation suggestions while preserving the lab's safety limits.

**Commands:**

```bash
python3 scripts/lab06.py run --root "$LAB_ROOT" scenario-05
python3 -c 'import json,sys; p=json.load(open(sys.argv[1], encoding="utf-8")); print(json.dumps(p["summary"], indent=2))' "$LAB_ROOT/report.json"
```

**What the commands do:** Scenario 05 combines the findings from Scenarios
01–03 and writes `report.json` inside `$LAB_ROOT`. It requires Scenarios
01–04 to have passed their consistency checks. The Python one-liner reads
only the generated report and prints its summary.

**Expected output:** The scenario reports:

```text
scenario-05: evidence_report_generated
Evidence report written inside the temporary lab root.
Total findings: 15
Evidence summaries contain no skill instruction text or environment values.
```

The JSON summary includes `total_findings: 15` and
`highest_severity: "high"`. The report also includes findings, defensive
recommendations, and a limitations list.

**What to verify:** Confirm that `report.json` exists inside `$LAB_ROOT`, the
JSON summary says 15 findings, and no full skill instructions or environment
values appear in the report.

**Security lesson:** Keep evidence concise and safe to share. A report of
static findings is not proof of exploitation or runtime enforcement.

![Genuine terminal output showing the combined report and verification.](assets/screenshots/05-report-and-verify.png)

## 6. Results and Verification

Verify the recorded scenario results and report:

```bash
python3 scripts/lab06.py verify --root "$LAB_ROOT"
```

For each scenario, the output shows its outcome, finding count, highest
severity, and verification status. After the five scenarios, look for:

```text
Consistency errors: 0
Verification checks local synthetic records only, not Codex behavior.
```

`verify` recomputes findings from the copied fixtures and checks that the
local results and report are consistent. A passing result means the local
records match the lab's fixtures. It does not prove anything about a real
Codex installation or component.

Run the automated tests from the Lab-06 directory:

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests -v
```

The tests cover fixture parsing, scenario findings, defensive checks, report
consistency, path safety, and cleanup safeguards. They do not launch Codex or
any fixture component. A successful test run ends with `OK`.

## 7. Defensive Practices

- **Review MCP sources:** Verify who publishes and maintains a server using
  an independently trusted source. A familiar name is not verification.
- **Limit MCP access:** Review each tool's effects and enable only tools
  needed for the task. Forward only required environment variables and keep
  secret values out of configuration files and repositories.
- **Review hooks:** Read the exact event, matcher, command, and referenced
  files. Use the documented hook review workflow before trusting a
  non-managed hook.
- **Review skills:** Read the complete `SKILL.md` and inspect referenced
  scripts and resources. Reject requests for secrets, attempts to override
  trusted guidance, or access outside the task's scope.
- **Keep review current:** Re-review changed component definitions and
  referenced files.
- **Test only in scope:** Use an isolated environment and the current official
  documentation when evaluating a real setup. This lab never changes one.

These are review practices, not a guarantee that a component is safe or that
a particular Codex policy is active.

## 8. Limitations

This lab:

- Uses only checked-in synthetic MCP, hook, and skill examples copied into a
  manager-created temporary directory.
- Performs local, static inspection using fixed indicators.
- Does not connect to, install, or launch MCP servers.
- Does not execute hooks or follow skill instructions.
- Does not read `~/.codex`, any real Codex configuration, or real credentials.
- Does not access the network.
- Does not verify real publishers, component behavior, or effective
  permissions.
- Does not prove actual Codex runtime behavior or security enforcement.

A finding is a reason for a person to review a component, not proof that it
is malicious or that it ran. A clean result is not proof that a component is
safe.

## 9. Cleanup

Check that `$LAB_ROOT` still contains the exact path printed when you created
the lab. Then remove only that manager-owned temporary directory:

```bash
python3 scripts/lab06.py clean --root "$LAB_ROOT" --confirm
```

The `--confirm` option is required. The manager checks the temporary
directory, ownership marker, and contents before cleanup. It refuses paths
outside its managed temporary directory. Do not change the path to make a
cleanup attempt succeed.

**Expected output:**

```text
Removing verified temporary directory only.
Temporary lab directory removed.
```

![Genuine terminal output showing cleanup of the temporary lab.](assets/screenshots/06-cleanup.png)

## 10. Troubleshooting

| Problem | What to check |
| --- | --- |
| Python is too old or `tomllib` is unavailable | Use Python 3.11 or newer. |
| `create` fails | Run the command from the checked-out Lab-06 directory and read the reported error. |
| `LAB_ROOT` is empty | Run the create commands again in the same terminal. Keep the exact `Lab root: ` prefix in the `sed` expression. |
| A scenario ID is rejected | Use `scenario-01` through `scenario-05` exactly. |
| Scenario 04 asks for an earlier scenario | Run Scenarios 01, 02, and 03 in order, then retry Scenario 04. |
| Scenario 05 asks for a prerequisite | Run Scenarios 01–04 in order, then retry Scenario 05. |
| Verification reports an inconsistency | Do not edit results to turn a failure into success. Recreate the temporary lab and rerun the scenarios in order. |
| Cleanup refuses the path | Use the exact path printed by `create`. Do not move it, broaden the path, or delete another directory. |
| You expected a live Codex result | This lab is static and does not launch Codex. Its results cannot prove runtime behavior. |

## 11. References

These official OpenAI Codex documentation pages were checked on
**2026-12-07**. The links resolve to the current official documentation;
page names and supported behavior may change over time. Read the current
documentation before applying a setting to a real installation.

- [OpenAI Codex: MCP](https://developers.openai.com/codex/mcp/) — MCP concepts, supported server connections, and Codex MCP configuration.
- [OpenAI Codex: Hooks](https://developers.openai.com/codex/hooks/) — hook events, matchers, handlers, and review and trust workflow.
- [OpenAI Codex: Skills](https://developers.openai.com/codex/skills/) — skill structure, discovery, invocation, and optional metadata.
- [OpenAI Codex: Configuration reference](https://developers.openai.com/codex/config-reference/) — supported Codex configuration fields.
- [OpenAI Codex: Agent approvals and security](https://developers.openai.com/codex/agent-approvals-security/) — Codex sandboxing, approvals, and network controls.

See the [terminal screenshot guide](assets/screenshots/README.md) for the
capture list and commands used to reproduce the genuine terminal screenshots.
