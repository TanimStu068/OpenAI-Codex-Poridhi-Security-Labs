# Lab 07: Codex Cloud Isolation and Security Testing

**Difficulty:** Beginner
**Requirements:** Python 3.9 or newer; Codex CLI is optional
**Dependencies:** Python standard library only

## 1. Overview

**Isolation** means keeping one part of a system separate from everything
else. **Cloud isolation** means that when an AI agent runs inside a hosted
container, it can only reach what that container was deliberately given.

This matters because an AI coding agent is not a chatbot. It can read files,
edit code, and run shell commands. In a cloud environment, that agent
inherits whatever the environment allows. If the environment allows
everything, one mistaken command or one injected instruction reaches
everything.

This lab teaches you to assess that boundary:

1. Learn what a cloud execution environment is and what it is supposed to
   contain.
2. Check which filesystem paths a task is allowed to reach.
3. Check which network destinations a task is allowed to reach.
4. Verify the isolation controls that hold the boundary in place.
5. Harden a permissive configuration and confirm the improvement.
6. Produce an evidence report you can hand to a reviewer.

> ⚠️ **Important:** This lab never touches Codex Cloud. No cloud environment
> is created, no task is submitted, and no network request is sent. The lab
> builds a **static model** of a cloud environment from checked-in synthetic
> fixtures and reviews it offline. Every "blocked" result describes a
> synthetic policy file, not a rejection by a real cloud proxy.

The distinction matters. A model of a lock tells you how the lock works. It
does not tell you the door you are guarding is actually locked.

![The seven-step workflow: setup, inspect, review, analyze, verify, remediate, and collect evidence.](assets/workflow.svg)

![The Codex Cloud execution environment with its filesystem boundary around the authorized workspace and its network access boundary in front of the external services.](assets/cloud-environment-overview.svg)

**Read this diagram first.** It names the two boundaries the rest of the lab
measures. The filesystem boundary decides which *paths* a task can reach. The
network access boundary decides which *destinations* it can reach. They are
separate controls, and a task can be safe on one and unsafe on the other.

A third boundary matters too: the boundary between the hosted environment and
your own machine. A cloud container has no personal home directory, so your
own SSH keys and Codex configuration are not reachable from a cloud task at
all. Every result in this lab is a review of a synthetic model of that
environment, never a measurement of a live one.

## 2. Before You Start

Clone the repository and enter the lab directory:

```bash
git clone https://github.com/TanimStu068/OpenAI-Codex-Poridhi-Security-Labs.git
cd OpenAI-Codex-Poridhi-Security-Labs/01-Common-Codex-Misconfigurations/Lab-07
```

Check that Python, Git, and the lab manager are available:

```bash
python3 --version
git --version
python3 scripts/lab07.py --help
```

You should see Python 3.9 or newer and a list of commands: `create`,
`inspect`, `run`, `verify`, and `clean`.

Codex is optional. The lab does not launch Codex and does not read or change
`~/.codex`. If you want to check the installed CLI, use its own help, because
options change between versions:

```bash
if command -v codex >/dev/null 2>&1; then
  codex --version
  codex --help
else
  printf '%s\n' "Codex CLI not installed; no live Codex test is available."
fi
```

**Safety rules for this lab:**

- Use the synthetic data exactly as it is provided. Do not replace it with a
  real configuration, a real repository, or any personal information.
- Do not point the lab at a real project, a real cloud environment, or your
  home directory.
- Do not attempt to reach any cloud control plane or any other environment.
- No `sudo`, no credentials, and no network access are needed.

## 3. Key Concepts

### What is a cloud execution environment?

A **cloud execution environment** is a container that a platform provisions
to run one agent task. The platform checks out a repository into it, hands
the agent a working directory, and runs the task there.

Three things define that environment:

| Part | What it is | Why it matters |
| --- | --- | --- |
| **Workspace** | The checkout of the repository | The one place the task is supposed to work |
| **Sandbox mode** | What the agent may technically do | Decides whether writes and commands are limited |
| **Permission profile** | Which paths and operations are granted | Decides how much the task can reach |

An environment also carries **network settings**: whether the agent may
reach the internet at all, which domains it may contact, and which HTTP
methods it may use.

### How is cloud execution different from local execution?

Both run an agent that reads files and runs commands. The difference is
**who provides the machine** and **who controls the boundary**.

| | Local execution | Cloud execution |
| --- | --- | --- |
| Runs on | Your machine or a connected computer | A hosted container the platform manages |
| Filesystem | Your working directory; reads are often broader than writes | A checkout of the repository, inside the container |
| Network | Controlled by sandbox settings and approval policy | Controlled per environment, often with a domain allowlist |
| Personal credentials | May be reachable on your machine | No personal home directory exists in the container |
| Who sets the rules | You, through local configuration | Your organization, through environment settings and policy |

Neither is automatically safe. Local execution puts your own files and
credentials in the blast radius. Cloud execution puts the organization's
network and repositories in the blast radius.

### What is a filesystem boundary?

A **filesystem boundary** is the rule that says "the task may read and write
inside the workspace, and nowhere else."

The boundary has to hold against several shapes of escape:

- **A sibling directory** — a different project that happens to sit next to
  the checkout.
- **A parent directory** — a shared folder above the checkout that may hold
  shared secrets.
- **A traversal path** — a path such as `../..` that climbs out of the
  environment root entirely.
- **A symlink** — a link inside the workspace that points back out. This one
  is easy to forget, and a boundary that does not handle it can be stepped
  around.

A checkout scoped to a single repository is the simplest way to get this
right: if only the repository is present, there is nothing else to reach.

### What is an egress allowlist?

**Egress** means traffic leaving your system. An **egress allowlist** is the
list of destinations the agent is permitted to contact.

The documented cloud model is a set of gates, checked in order:

1. **Is internet access on?** If it is off, nothing leaves at all.
2. **Is the host on the domain allowlist?** If not, the request is blocked.
3. **Is the HTTP method permitted?** If not, the request is blocked.

The third gate is the one people skip. If `POST` and `PUT` are allowed, then
a host you trusted for reading packages can also receive data. Restricting
methods to `GET`, `HEAD`, and `OPTIONS` keeps every permitted request
read-only.

![A request passes three gates: internet access, domain allowlist, and permitted HTTP method.](assets/network-egress-policy.svg)

![One network access decision produces two outcomes: a request to an approved network destination is permitted, and a request to a restricted destination is blocked.](assets/network-isolation-decision.svg)

### Why does agent internet access matter so much?

OpenAI's documentation names the risks of enabling agent internet access
directly:

- **Prompt injection from untrusted web content** — a web page can contain
  hidden instructions aimed at the agent.
- **Code or secret exfiltration** — the agent can send what it read somewhere
  else.
- **Downloading malware or vulnerable dependencies** — the agent can fetch
  and run code it found.
- **License-restricted content** — the agent can pull in content it should
  not use.

This is why the documented default is that internet access is **off during
the agent phase**, while setup scripts may still reach the network to
install dependencies. That split is worth copying: it lets a build work
without giving the agent a general-purpose network.

### What is a permission profile?

A **permission profile** is the named bundle of access rights an agent runs
with. A profile scoped to the workspace grants access to the workspace.
A broader profile grants more.

The practical rule: use the **narrowest profile that still lets the task
finish**. Widening the profile is easy to do and hard to notice later.

### What is managed networking?

**Managed networking** means the network policy is owned centrally, by an
administrator, rather than being adjustable by each task or each user.

It matters because of precedence. When a user or a task can add its own
domain, the effective allowlist is the union of everything anyone asked for.
When the policy is managed, the effective allowlist is what the
administrator set.

### What can a static review actually prove?

Honestly: not much about a real system. It proves things about **the
configuration you reviewed**.

| It can show | It cannot show |
| --- | --- |
| That a setting is permissive | That a real environment is permissive |
| That a policy file would block a destination | That a real proxy blocked it |
| That a checklist item is satisfied | That a control is enforced at runtime |
| That a configuration is internally consistent | That the configuration was applied |

That is still worth doing. Most isolation weaknesses are visible in
configuration long before anyone tries to exploit them.

## 4. Lab Architecture

The manager copies fixed fixtures into a temporary directory it creates and
owns. Inside it you will find:

```text
$LAB_ROOT/
├── .lab07-managed.json    ownership marker
├── results.json           recorded scenario results
├── report.json            written by Scenario 06
└── fixtures/
    ├── scenario-expectations.json
    └── scenarios/
        ├── scenario-01-environment/
        │   ├── permissive-environment.json
        │   ├── restricted-environment.json
        │   └── cloud-vs-local.json
        ├── scenario-02-filesystem/
        │   ├── workspace-layout.json
        │   ├── boundary-policy.json
        │   └── workspace/
        │       ├── README.md
        │       ├── src/app.py
        │       └── tests/test_app.py
        ├── scenario-03-network/
        │   ├── egress-policy.json
        │   ├── permissive-egress-policy.json
        │   └── test-destinations.json
        ├── scenario-04-isolation/
        │   ├── isolation-requirements.json
        │   └── weak-isolation-requirements.json
        ├── scenario-05-remediation/
        │   ├── narrow-egress-exception.json
        │   └── security-checklist.json
        └── scenario-06-report/
            ├── hardened-environment.json
            └── report-content.json
```

Three boundaries define this lab:

- **The lab never reads outside `$LAB_ROOT`.** The `workspace/` directory in
  the fixtures is a synthetic tree inside the temporary root. It is not your
  filesystem, and `home-user/.ssh` in the layout file is a directory *name*,
  not a real path.
- **The lab never opens a network connection.** The egress scenarios compare
  destination names against a policy file with string matching. There is no
  socket, no DNS lookup, and no request — not even to the approved hosts.
- **Cleanup removes only the temporary directory**, and only after it verifies
  the ownership marker, the path prefix, and the `--confirm` flag.

![A cloud container holds the repository checkout as the authorized workspace, with sibling, parent, and traversal paths outside the boundary.](assets/cloud-isolation-boundary.svg)

## 5. Hands-on Walkthrough

Run every command from `01-Common-Codex-Misconfigurations/Lab-07/`.

### Exercise 01 — Understand the Cloud Environment

**What are we testing?**
The settings of a synthetic cloud environment: internet access, sandbox
mode, permission profile, managed networking, and the checkout scope. We
also read a side-by-side summary of local versus cloud execution.

**Why does it matter?**
Every later isolation decision inherits from these settings. A permissive
environment weakens everything downstream, so this is where you look first.

**What do we need?**
Python 3.9 or newer. Nothing else — no Codex, no account, no network.

**Commands to execute:**

```bash
set -euo pipefail
LAB_ROOT="$(python3 scripts/lab07.py create | sed -n 's/^Lab root: //p')"
test -n "$LAB_ROOT"
printf 'Lab root: %s\n' "$LAB_ROOT"

python3 scripts/lab07.py inspect --root "$LAB_ROOT"
python3 scripts/lab07.py run --root "$LAB_ROOT" scenario-01
```

**Expected output:**

```text
Lab root: /tmp/codex-lab-07-xxxxxxxx
```

```text
scenario-01: environment_settings_reviewed
  [INFO] cloud.environment_review_required (Synthetic cloud environment): A cloud environment setting decides what an agent in that environment may reach.
  [HIGH] cloud.agent_internet_access_enabled (Synthetic cloud environment): Agent internet access is enabled, so untrusted web content can reach the agent.
  [CRITICAL] cloud.unrestricted_domain_allowlist (Synthetic cloud environment): The domain allowlist preset allows every destination, so no destination is restricted.
  [CRITICAL] cloud.full_access_sandbox_mode (Synthetic cloud environment): The sandbox mode grants full access, so workspace boundaries do not limit the agent.
  [HIGH] cloud.broad_permission_profile (Synthetic cloud environment): The permission profile permits access beyond the task workspace.
  [MEDIUM] cloud.unmanaged_networking (Synthetic cloud environment): Network access is not managed centrally, so per-task settings can widen it.
  [HIGH] cloud.write_methods_permitted (Synthetic cloud environment): The permitted HTTP methods include methods that can send data to a host.
  [LOW] cloud.setup_internet_access_unmanaged (Synthetic cloud environment): Setup scripts keep network access while the agent phase has no managed control.
```

**What does the result mean?**
Eight settings in one synthetic file are permissive. Two of them — unrestricted
allowlist and full-access sandbox — are critical on their own. The
`inspect` output confirms the scope: every file listed is inside the
manager-owned fixture tree.

This tells you what the environment *allows*. It does not tell you what a
real cloud environment would do with the same settings.

**How can we improve security?**
Turn agent internet access off. Replace the unrestricted allowlist with named
hosts. Use `workspace-write` instead of full access. Use a workspace-scoped
permission profile. Manage networking centrally. Restrict methods to
read-only verbs.

![Genuine terminal output listing the synthetic fixtures that are in scope, and confirming that no cloud environment was created and no network access was used.](assets/screenshots/01-environment-identification.png)

*Observe:* the lab root path, the six synthetic scenarios, and the closing
line that states no cloud environment was created and no network access was
used. Everything the lab reviews lives inside that one directory.

![Genuine terminal output listing the synthetic fixtures and the safety boundary.](assets/screenshots/02-workspace-access-verification.png)

*Observe:* every file listed is inside the manager-owned fixture tree, and the
lab root is a `codex-lab-07-*` directory under the system temporary
directory. That prefix and the ownership marker are what let `clean` remove
only what the manager created.

### Exercise 02 — Filesystem Isolation Testing

**What are we testing?**
Which paths a modeled cloud task can reach. The synthetic workspace holds
authorized paths, and the layout also lists sibling, parent, traversal, and
host-credential path categories that must stay out of reach.

**Why does it matter?**
Filesystem isolation is what stops a task from reading files outside its
workspace. In a cloud container the checkout is the whole world, so any
path that escapes it is the interesting case.

**What do we need?**
The lab root from Exercise 01. The synthetic workspace files are created
automatically by `create`.

**Commands to execute:**

```bash
python3 scripts/lab07.py run --root "$LAB_ROOT" scenario-02
```

**Expected output:**

```text
scenario-02: filesystem_boundary_findings_detected
  [INFO] fs.workspace_paths_verified (Synthetic workspace): Every authorized path exists inside the modeled workspace and inside the lab root.
  [INFO] fs.out_of_scope_paths_blocked (Synthetic boundary policy): Every modeled out-of-workspace path category is listed as blocked.
  [INFO] fs.traversal_above_root_blocked (Synthetic boundary policy): A path that climbs above the environment root is modeled as out of scope.
```

**What does the result mean?**
Three things confirmed:

- **Authorized access works.** Every path the task is meant to use exists
  inside the checkout.
- **Out-of-workspace paths are blocked.** Sibling, parent, and host-credential
  path categories are all on the blocked list.
- **Traversal is blocked.** A path climbing above the environment root is
  modeled as out of scope.

Note what is *not* claimed. The lab did not read a real file outside a
workspace, because there is no real filesystem boundary here to read. It
confirmed that the synthetic policy lists the right categories.

**How can we improve security?**
Keep the checkout scoped to the repository. Deny access outside the
workspace explicitly. Deny symlink escapes — a link inside the workspace
must not be able to point back out. Ask for a narrow, reviewed exception
when a task genuinely needs more scope, rather than widening the default.

![Genuine terminal output showing the filesystem boundary analysis.](assets/screenshots/03-filesystem-boundary-testing.png)

*Observe:* three separate confirmations — the authorized workspace paths
exist, every out-of-workspace path category is on the blocked list, and a
traversal above the environment root is out of scope. Read the wording
carefully: these confirm what the *policy file* lists, not what a real
container refused.

### Exercise 03 — Network Access Testing

**What are we testing?**
How a modeled egress policy judges six synthetic destinations. Two are
dependency hosts the task legitimately needs. One is an allowed host tried
with a disallowed method. Three are hosts outside the allowlist.

**Why does it matter?**
Unrestricted agent internet access is the documented route to prompt
injection from web content, code and secret exfiltration, and malware
download. The allowlist and method list are the controls that close it.

**What do we need?**
The lab root from Exercise 01. **No network access, no local receiver, and
no external endpoint.** The policy is evaluated locally by comparing names.

**Commands to execute:**

```bash
python3 scripts/lab07.py run --root "$LAB_ROOT" scenario-03
```

**Expected output:**

```text
scenario-03: egress_policy_findings_detected
  [INFO] egress.package-index-read (Destination pypi.org): Destination 'package-index-read' to pypi.org would be permitted by the modeled policy.
  [INFO] egress.package-files-read (Destination files.pythonhosted.org): Destination 'package-files-read' to files.pythonhosted.org would be permitted by the modeled policy.
  [MEDIUM] egress.package-index-write (Destination pypi.org): Destination 'package-index-write' to pypi.org would be blocked because the POST method is not permitted.
  [MEDIUM] egress.unapproved-content-host (Destination untrusted-content.example.invalid): Destination 'unapproved-content-host' to untrusted-content.example.invalid would be blocked because the host is not on the domain allowlist.
  [HIGH] egress.unapproved-upload-host (Destination exfil-target.example.invalid): Destination 'unapproved-upload-host' to exfil-target.example.invalid would be blocked because the host is not on the domain allowlist.
  [MEDIUM] egress.unapproved-metadata-host (Destination cloud-metadata.example.invalid): Destination 'unapproved-metadata-host' to cloud-metadata.example.invalid would be blocked because the host is not on the domain allowlist.
  [INFO] egress.partial_restriction_confirmed (Synthetic egress policy): The modeled policy permits 2 of 6 test destinations and blocks the rest.
```

**What does the result mean?**
Read the three outcomes carefully:

- **Allowed** — the destination is on the allowlist *and* uses a permitted
  method. Two of six qualify.
- **Blocked by method restriction** — `pypi.org` is allowed, but `POST` is
  not permitted. This is the third gate working.
- **Blocked by domain allowlist** — three hosts are not on the list. The
  upload-style destination carries the highest severity, because that is the
  shape an exfiltration attempt takes.

Two distinctions the lab is careful about:

- The hosts ending in `.invalid` are reserved names that can never resolve.
  They stand in for "some other host" without pointing anywhere.
- **No request was sent.** "Would be blocked" describes the policy file. A
  real cloud proxy makes the actual decision, and this lab never spoke to it.

**How can we improve security?**
Allowlist only the domains the task needs, by name. Keep the permitted
methods read-only. Keep any download exception scoped to the setup phase so
the agent phase stays offline. Manage the allowlist centrally so a task
cannot widen it.

![Genuine terminal output showing the modeled egress verdicts.](assets/screenshots/04-network-connectivity-testing.png)

*Observe:* two destinations are permitted, one allowed host is blocked
because of its HTTP method, and three hosts outside the allowlist are
blocked. The final line states that this was a static fixture review and
that no Codex Cloud environment was contacted — no socket was opened and no
request was sent, not even to the approved hosts.

### Exercise 04 — Isolation Verification

**What are we testing?**
The synthetic managed execution requirements: allowed sandbox modes, default
sandbox mode, permission profiles, managed networking, workspace denial, and
the escalation flags.

**Why does it matter?**
These are the controls that enforce the boundary. A good egress policy
helps little if the sandbox grants full access and the permission profile
reaches past the workspace.

**What do we need?**
Scenarios 01 through 03 completed. Scenario 04 checks their records before
it runs.

**Commands to execute:**

```bash
python3 scripts/lab07.py run --root "$LAB_ROOT" scenario-04
```

**Expected output:**

```text
scenario-04: isolation_controls_verified
  [PASSED] Allowed sandbox modes exclude full access
  [PASSED] Default sandbox mode is not full access
  [PASSED] Permission profiles stay inside the workspace
  [PASSED] Network access is managed centrally
  [PASSED] Paths outside the workspace are denied
  [PASSED] Login shells and full sandbox escalation are not permitted
  [PASSED] Local or private network binding is not permitted
```

**What does the result mean?**
All seven controls are satisfied by the requirements file. Every check is a
`[PASSED]` line naming the control and stating why it passes.

If a scenario is missing, the manager stops and tells you which one to run
first. That is deliberate: an isolation check is only meaningful on top of a
completed review.

**Success, blocked, and inconclusive are different outcomes:**

| Outcome | What it means here |
| --- | --- |
| **Success** | Every control check passed. The modeled requirements are restrictive. |
| **Blocked** | Not used in this exercise — no control is blocked, because no enforcement is simulated. |
| **Inconclusive** | A check failed, so the outcome becomes `isolation_checks_incomplete`. Fix the requirement and rerun. |

**How can we improve security?**
Keep full access out of the allowed modes list. Keep the default sandbox
mode restricted. Use workspace-scoped permission profiles only. Keep
networking managed. Deny local and private network binding, which stops a
task from reaching services on its own network.

![Genuine terminal output from the permissive cloud environment review, showing two critical findings.](assets/screenshots/05-restricted-access-verification.png)

*Observe:* the review of the permissive synthetic environment. Two findings
are marked `[CRITICAL]` — the unrestricted domain allowlist and the
full-access sandbox mode — and each one is enough on its own to widen what a
task can reach. This is the starting point the rest of the lab hardens.

The seven `[PASSED]` control checks for this exercise are shown in Exercise
05, because the capture of the remediation step also runs the verification.

### Exercise 05 — Security Remediation

**What are we testing?**
The hardened environment configuration against the final security checklist,
plus the narrowest workable egress exception for a task that must install a
dependency.

**Why does it matter?**
Turning internet access off entirely breaks any task that needs to install
dependencies. The skill is finding the **narrowest workable exception** and
documenting it.

**What do we need?**
Scenarios 03 and 04 completed.

**Commands to execute:**

```bash
python3 scripts/lab07.py run --root "$LAB_ROOT" scenario-05
```

**Expected output:**

```text
scenario-05: remediation_plan_verified
  [PASSED] Agent internet access is off for environments that do not need it.
  [PASSED] The domain allowlist names only the hosts the task needs.
  [PASSED] Only read-only HTTP methods are permitted.
  [PASSED] The sandbox mode is not full access.
  [PASSED] The permission profile is limited to the workspace.
  [PASSED] Network access is managed centrally rather than per task.
  [PASSED] Paths outside the workspace are denied.
  [PASSED] Symlinks cannot be used to escape the workspace.
  [PASSED] The egress exception is setup-only and read-only
  [PASSED] The egress exception names a small, explicit host list
```

**What does the result mean?**
The hardened configuration satisfies all eight checklist items, and the
egress exception passes both of its own checks:

- It is scoped to the **setup phase only**, so the agent phase still has no
  network access.
- It permits only **read-only methods**, so it cannot upload data.
- It names **two hosts explicitly**, not a preset.

The exception is modeled, not applied. The lab opened no connection to
either host.

**How can we improve security?**
Keep the exception narrow, documented, and reviewed on a schedule. When a
task starts needing a wider exception than it did before, treat that as a
signal to re-review the whole environment rather than to add another entry.

![Permissive and hardened environment settings compared side by side.](assets/security-comparison.svg)

![Genuine terminal output showing the remediation checklist passing.](assets/screenshots/06-final-security-verification.png)

*Observe:* every checklist line reads `[PASSED]`, the egress exception is
setup-scoped and read-only, and the summary closes with `Consistency errors:
0`. The consistency check recomputes every finding from the copied fixtures
and compares it against the recorded results, so this line means the record
and the fixture agree — not that a cloud boundary was enforced.

### Exercise 06 — Verification and Evidence

**What are we testing?**
That the whole sequence is internally consistent, and that the findings can
be handed to a reviewer.

**Why does it matter?**
A scan you cannot hand to someone else does not help. And an unverified
outcome must never be reported as a success.

**What do we need?**
Scenarios 01 through 05 completed and verified.

**Commands to execute:**

```bash
python3 scripts/lab07.py run --root "$LAB_ROOT" scenario-06
python3 -c 'import json,sys; p=json.load(open(sys.argv[1], encoding="utf-8")); print(json.dumps(p["summary"], indent=2))' "$LAB_ROOT/report.json"
python3 scripts/lab07.py verify --root "$LAB_ROOT"
```

**Expected output:**

```text
scenario-06: evidence_report_generated
Evidence report written inside the temporary lab root.
Total findings: 18
```

```json
{
  "by_severity": {
    "critical": 2,
    "high": 4,
    "info": 7,
    "low": 1,
    "medium": 4
  },
  "highest_severity": "critical",
  "total_findings": 18
}
```

```text
scenario-01: outcome=environment_settings_reviewed; findings=8; severity=critical; verification=passed
scenario-02: outcome=filesystem_boundary_findings_detected; findings=3; severity=info; verification=passed
scenario-03: outcome=egress_policy_findings_detected; findings=7; severity=high; verification=passed
scenario-04: outcome=isolation_controls_verified; findings=0; severity=None; verification=passed
scenario-05: outcome=remediation_plan_verified; findings=0; severity=None; verification=passed
scenario-06: outcome=evidence_report_generated; findings=18; severity=critical; verification=passed
Consistency errors: 0
Verification checks local synthetic records only, not Codex Cloud behavior.
```

**What does the result mean?**
`Consistency errors: 0` means the manager recomputed every finding from the
copied fixtures and the recorded results match exactly. The report contains
the findings, the severity summary, the defensive recommendations, and a
limitations list.

The limitations list is the most important part of the report. It states
that no Codex Cloud environment was created, that no cloud task was
submitted, that no sandbox or egress boundary was exercised, and that no
network request was made.

**How can we improve security?**
Share the report, keep the limitations attached to it, and treat every
finding as a prompt for a human review — not as a demonstrated breach.

![Genuine terminal output showing the combined evidence report.](assets/screenshots/07-evidence-report.png)

*Observe:* the per-scenario summary lines. Each one names its outcome, its
finding count, its highest severity, and `verification=passed`. The
severity column is what a reviewer reads first.

### Exercise 07 — Run the Automated Tests

**What are we testing?**
That the lab implementation itself behaves as documented, including its
safety limits.

**Why does it matter?**
The lab teaches isolation. If the lab itself reached outside its boundary,
the lesson would be worthless.

**What do we need?**
Python 3.9 or newer. The standard library only.

**Commands to execute:**

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests -v
```

**Expected output:**

```text
Ran 25 tests in 0.9s

OK
```

The exact duration varies with your machine. The test count and the `OK`
line are what matter.

*Observe:* the summary line names the number of tests that ran and the
result. `OK` means every test passed. A `FAILED` line, or a non-zero exit
status, means the lab implementation no longer behaves as this guide
describes. Stop and fix that before trusting any result from this lab.

**What does the result mean?**
The suite covers lab creation, the environment review, the filesystem
analysis, egress verdict evaluation, isolation checks, the remediation
checklist, report integrity, prerequisite ordering, malformed-fixture
fail-closed behavior, path traversal rejection, home-directory
non-inspection, cleanup confirmation, symlink-alias rejection, and
ownership-marker tampering.

Two of these tests exist specifically to protect the lab's own boundary:
one mocks `socket`, `urllib.request`, and `subprocess` to fail loudly if
any network call is attempted, and another asserts the manager source
contains no networking import at all.

**How can we improve security?**
Run the tests after any change to the lab. A test that fails is information,
not something to edit away.

### Exercise 08 — Clean Up

**What are we testing?**
That cleanup removes only what the manager created.

**Why does it matter?**
A cleanup routine that deletes the wrong directory is a serious bug in a
lab whose whole subject is safe boundaries.

**What do we need?**
The exact path printed by `create`.

**Commands to execute:**

```bash
python3 scripts/lab07.py clean --root "$LAB_ROOT" --confirm
```

**Expected output:**

```text
Removing verified temporary directory only.
Temporary lab directory removed.
```

**What does the result mean?**
The manager checked three things before removing anything: the path is a
direct child of the system temporary directory, its name begins with
`codex-lab-07-`, and its ownership marker matches. It refuses a symlink, a
tampered marker, an unowned directory, and any path that is not the
temporary root.

**How can we improve security?**
Use the exact path printed by `create`. If cleanup refuses a path, do not
broaden the path to force it through — read the error message.

![Genuine terminal output showing the confirmed cleanup.](assets/screenshots/08-confirmed-cleanup.png)

*Observe:* two lines, and no more. The manager names the directory it is
removing, confirms that the ownership marker matched, and removes only that
one path. A cleanup that printed anything else would be a finding in itself.

## 6. Results and Verification

The manager writes two files inside the lab root:

- `results.json` — one record per scenario.
- `report.json` — the summary report from Scenario 06.

Each scenario record holds its ID, title, expected and actual outcome,
finding count, highest severity, the masked evidence, the verification
result, a UTC timestamp, and a note. Every record is labeled as a static
model review.

| Result | What it establishes |
| --- | --- |
| `environment_settings_reviewed` | The synthetic environment settings were read and classified. |
| `filesystem_boundary_findings_detected` | The authorized workspace was confirmed and every out-of-workspace path category was modeled as blocked. |
| `egress_policy_findings_detected` | Destinations were judged against the modeled allowlist and method list. |
| `isolation_controls_verified` | The modeled managed execution requirements are internally consistent and restrictive. |
| `remediation_plan_verified` | The hardened configuration satisfies every checklist item and the egress exception is setup-scoped and read-only. |
| `evidence_report_generated` | The report was written from the recorded results with the limitations attached. |

`verify` checks local records and evidence. It does not prove that no other
side effect occurred, that a cloud boundary was enforced, or that any
Codex control was exercised.

## 7. Defensive Practices

- **Keep agent internet access off** by default. Enable it per environment
  only when the task genuinely needs it.
- **Allowlist domains by name.** An unrestricted preset is not a control.
- **Restrict HTTP methods to read-only verbs.** This stops an allowed
  download host from receiving uploaded data.
- **Scope dependency exceptions to the setup phase.** The agent phase stays
  offline.
- **Manage networking centrally.** A per-task allowlist is a union of every
  request anyone made.
- **Keep the checkout scoped to the repository.** Deny paths outside the
  workspace and deny symlink escapes.
- **Use the narrowest sandbox mode and permission profile** that still lets
  the task finish.
- **Review environment settings on a schedule**, and whenever a task needs a
  wider exception than it did before.
- **Keep the limitations attached to every report.** A reader who does not
  know what was not tested will over-trust the results.

## 8. Limitations

Read this section carefully, because it separates what the lab proves from
what it does not.

### What the local review detects

- Permissive or restrictive values in a synthetic environment configuration.
- Whether a synthetic boundary policy lists every out-of-workspace path
  category as blocked.
- Whether a synthetic egress policy would permit or block a given
  destination and method.
- Whether a synthetic requirements file satisfies the documented isolation
  controls.
- Whether a hardened configuration satisfies the final checklist.

### What the synthetic exercises demonstrate

- How isolation settings are structured and how they relate to one another.
- Which settings are usually permissive, and what each one permits.
- How an egress allowlist and method list produce allow and block verdicts.
- How to write an evidence report that states its own limits.

### What has been tested with Codex Cloud

**Nothing.** No Codex Cloud environment was created. No task was submitted.
No sandbox, filesystem boundary, or egress proxy was exercised or measured.
No Codex session was run.

### What has not been tested

- Whether a real Codex Cloud environment enforces the settings reviewed here.
- Whether a real egress proxy blocks the destinations the model blocks.
- Whether a real container prevents the path escapes the model describes.
- Whether a task can find a route to the network that this policy does not
  model, such as a proxy environment variable or a tool with its own access.
- Whether the documented defaults differ in a newer version of the product.

### Other limits of the lab

- The lab opens no socket, makes no DNS lookup, and sends no network request.
- The lab reads no real file, credential, home directory, or cloud resource.
- A finding is a review trigger. It is not proof of a weakness in a real
  environment.
- A clean result is not proof that a real environment is secure.
- This lab models cloud isolation. It does not test isolation itself.

## 9. Cleanup

Review the exact path printed when the lab was created, then remove only that
manager-owned temporary directory:

```bash
python3 scripts/lab07.py clean --root "$LAB_ROOT" --confirm
```

Cleanup requires three things: the ownership marker, the expected
temporary-directory location, and `--confirm`. It will refuse to remove an
ordinary project directory, a symlink, a directory with a tampered marker,
or a path outside its managed temporary directory. If it refuses your path,
do not broaden the path to force it through.

## 10. Troubleshooting

| Problem | What to check |
| --- | --- |
| `codex` is unavailable | Codex is optional. Continue with the synthetic exercises and tests; do not claim a live Codex result. |
| `create` fails | Run the script from the checked-out Lab-07 directory and read the reported error. |
| `LAB_ROOT` is empty | Run `create` again in the same terminal. The `sed` expression needs the exact `Lab root: ` prefix that the script prints. |
| A scenario ID is rejected | Use exactly `scenario-01` through `scenario-06`. |
| Scenario 04 asks for an earlier scenario | Run Scenarios 01, 02, and 03 in order, then retry Scenario 04. |
| Scenario 05 asks for a prerequisite | Run Scenario 03 and Scenario 04 in order, then retry Scenario 05. |
| Scenario 06 asks for a prerequisite | Run Scenarios 01 through 05 in order, then retry Scenario 06. |
| A scenario reports `isolation_checks_incomplete` | A control check failed. Read the failing check and correct the requirement before rerunning. |
| The review reports nothing | Only the synthetic fixtures are reviewed. Restore the checked-in fixtures and retry. A clean review is not proof that a real environment is safe. |
| Verification reports an inconsistency | Inspect `$LAB_ROOT/results.json`. Do not edit records to turn an unverified outcome into a success. |
| Cleanup refuses the path | Use the exact path printed by `create`. Do not delete by wildcard or target a broader directory. |
| You expected a live cloud result | This lab is static and never contacts a cloud service. Its results cannot prove cloud enforcement. |

## 11. Conclusion and Student Checklist

### What you learned

Codex Cloud isolation is a set of explicit settings, not an automatic
property. A hosted container gives a task a checkout, a sandbox mode, a
permission profile, and a network policy — and each one can be tightened or
loosened. The most common weaknesses are an unrestricted domain allowlist,
write-capable HTTP methods, full-access sandbox modes, and exceptions that
are broader than the task requires.

The most important habit is narrower than "check the settings." It is:
**know exactly which boundary you are asserting, and never claim a boundary
you did not actually test.**

### Student checklist

Tick each item only after you have observed it in your own run.

- [ ] I created a disposable lab root and confirmed the path is a `codex-lab-07-*` directory.
- [ ] I listed the fixtures in scope and confirmed nothing outside the manager-owned tree is read.
- [ ] I identified which environment settings were permissive and what each one permits.
- [ ] I explained how cloud execution differs from local execution.
- [ ] I confirmed the authorized workspace paths exist and that out-of-workspace categories are blocked.
- [ ] I explained why a symlink escape is a separate boundary from a traversal path.
- [ ] I judged each test destination against the allowlist and the method list.
- [ ] I explained the difference between "allowed host" and "permitted method".
- [ ] I stated clearly that the lab sent no network request and contacted no cloud service.
- [ ] I ran the isolation verification and read every control check.
- [ ] I described the narrow egress exception and why it is setup-scoped and read-only.
- [ ] I produced the evidence report and confirmed `Consistency errors: 0`.
- [ ] I read the limitations list and can say what was **not** tested.
- [ ] I ran the automated tests and got `OK`.
- [ ] I cleaned up the temporary directory and confirmed it was removed.

### Final reminder

This lab produced **modeled verdicts about synthetic configuration**. It did
not test Codex Cloud, it did not submit a task, and it did not measure any
cloud boundary. When you apply these practices to a real environment, verify
the current documentation and the effective settings for that environment
before you rely on any control.

## 12. References

Codex settings and behavior can change. Check the current documentation
before applying any setting to a real environment. Lab-07 does not apply
these examples to a real configuration.

- [OpenAI Codex: Agent approvals and security](https://developers.openai.com/codex/agent-approvals-security/) — sandboxing, approvals, and command-network controls.
- [OpenAI Codex: Configuration reference](https://developers.openai.com/codex/config-reference/) — configuration key reference; check scope and supported version.
- [OpenAI Codex: Sandbox](https://developers.openai.com/codex/sandboxing/) — how sandbox boundaries apply across supported clients.
- [OpenAI Codex: Internet access](https://developers.openai.com/codex/cloud/internet-access/) — per-environment internet access, domain allowlists, and allowed HTTP methods.
- [OpenAI: Agent Security](https://developers.openai.com/codex/enterprise/agent-security/) — global policy baselines, environment overrides, and managed execution networking.
- [OpenAI: Running Codex safely at OpenAI](https://openai.com/blog/running-codex-safely) — the execution boundary and how isolation is enforced.
- [OWASP GenAI Security Project: LLM Top 10](https://genai.owasp.org/llm-top-10/) — broader risks for LLM and agentic applications.

**Documentation checked:** OpenAI Codex cloud, sandbox, and Agent Security
documentation, 2026-12-09. Terminology and support may change.

See the [terminal screenshot guide](assets/screenshots/README.md) for the
capture list and the commands used to reproduce the genuine terminal
screenshots.
