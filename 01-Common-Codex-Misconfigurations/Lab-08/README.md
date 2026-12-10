# Lab-08: Security Monitoring and Audit Testing

> **Everything in this lab is synthetic.** The audit events are invented. The
> alerts are simulated. No live Codex session was recorded, no real audit log
> was read, and no network request was made.

## 1. Lab title and introduction

**Lab-08: Security Monitoring and Audit Testing**

An AI coding agent acts on your machine. It reads files, writes files, runs
commands, and calls out to the network.

If you cannot see what it did, you cannot protect the system it runs in.

This lab teaches you how **monitoring** and **auditing** work for an AI coding
agent. You will build a synthetic audit trail, read it, apply detection rules
to it, grade what you find, and produce an audit report with remediation
steps.

The most important idea in the lab is this: **recording is not the same as
monitoring.** An agent can do something dangerous and still leave no trace,
if the event type was never set up to be recorded. That blind spot is
invisible unless you go looking for it.

### The three things you must keep separate

This distinction matters throughout the lab, so it is stated up front.

| Thing | What it is | Where it lives |
|---|---|---|
| **Synthetic audit events** | Made-up records, hand-written as JSON files, modelling what an agent *would* log | `fixtures/` |
| **Simulated security alerts** | The lab's own grading of those made-up records. Nothing is sent anywhere | `results.json` and `report.json` |
| **Actual Codex telemetry** | Real activity data from a real Codex session | **Not used. Not collected. Not present.** |

There is no integration with Codex Cloud or any other service. This lab reads
its own fixture files and nothing else.

## 2. What you will learn

By the end you will be able to:

- Explain what an audit log is and what an audit event is.
- Read a synthetic audit event and name the job of each field.
- Explain why severity belongs on a finding, not on the event.
- Write a substring detection rule and a burst detection rule, and know what
  each one catches.
- Find activity that a monitoring configuration never records.
- Spot activity performed by an actor that is not accounted for.
- Build an audit report that separates evidence from recommendations.
- Verify a report by recomputing it, so a tampered report cannot pass.
- Clean up a lab safely, knowing exactly what the tool is allowed to delete.

## 3. Difficulty level and prerequisites

**Difficulty:** Beginner to intermediate. No prior security-monitoring
knowledge is needed.

**Prerequisites:**

- Python 3.10 or newer. Check with `python3 --version`.
- A terminal. That is all.

**You do not need:**

- A Codex Cloud account.
- An OpenAI API key.
- Any credential, secret, or real system to point the lab at.
- Any third-party Python package. The lab uses only the standard library.

**Time:** About 20 minutes for the walkthrough.

## 4. Security concepts explained simply

### An audit trail is a record book

Picture a record book at the front desk of a building. Every visitor signs
in, every delivery is noted, every key handed out is written down. If
something goes wrong, you look in the book to find out what happened and
when.

An **audit trail** is that book for a computer system. It is a written record
of important activities, made at the time they happen.

The phrase that does the real work is *at the time*. A record you write down
an hour later from memory is a guess. A record written at the moment of the
event is evidence.

### An audit event is one line in that book

One event = one action = one record.

An AI agent needs the following recorded:

- **When** it happened (timestamp)
- **Who** did it (actor)
- **What** they did (event type)
- **Which file, command, or host** was involved (target)
- **Whether it worked** (outcome)
- **A unique ID**, so you can trace it and avoid counting it twice

A detection rule can only match what it can read. If the log does not record
*which file* was touched, no rule can ever catch a bad file.

![One synthetic audit event broken into its fields, with each field paired with the security question it answers.](assets/audit-event-structure.svg)

Two things are worth noticing in that diagram.

First, the right-hand column asks a question for every field. A field with no
security question behind it is noise you pay to store.

Second, the event has no severity field. The event says what happened; the
rule that matched decides how much that matters. The next subsection covers
why.

### Severity is a judgement, not a fact

An event says what happened. A **finding** says how much that matters.

The same event can be graded differently by different rules. Reading your
own agent configuration is normal. Reading somebody else's private key is
critical. The event is the same shape either way; the rule that matched
decides the grade.

This is why the lab puts severity on the finding and not on the event.

### Two kinds of detection rule

**Substring rules** ask a question about one event: *does this recorded
string contain something dangerous?* Examples: reading `.ssh/id_rsa`,
running `rm -rf /`, uploading data to an unknown host.

**Burst rules** ask a question about many events together: *did a lot of
activity land inside one short window?* Five `git` commands in eight seconds
is not obviously wrong on its own, but it looks different from one command
every ten minutes.

The two catch different things. Content rules catch known dangers. Burst
rules catch patterns.

### An unmatched event is not a safe event

If a rule does not fire, that only means your rules do not cover that
behaviour. It does not mean the behaviour was harmless.

The lab therefore records the unmatched count as well as the matched count.
Watch for it in the output of Exercise 05.

### Monitoring coverage is the question behind all the others

*Are the events I would need in an incident actually being recorded?*

A log viewer can tell you what is in the log. Only a coverage analysis tells
you what is **missing from the log**, which you cannot see by reading the log
at all.

The lab models two separate gaps:

- An event type you decided mattered, that is not recorded.
- An activity class that must be monitored, that leaves no trail.

Both are worse than a finding you acted on, because they are findings you
never had.

### An unauthorized actor is not automatically an attacker

An **actor** is whoever performed an action. An **authorized actor** is one
on the permitted list.

An actor that is not on the list might be a new service account, a renamed
job, or an intruder. The lab does not call it an attacker. It calls it
*unaccounted for*.

The lab does escalate, though. When an unaccounted actor performs a
**high-risk event type** (credential access, permission change, policy
modification), that finding is graded critical.

### A session is not the same thing as an actor

An **actor** is who acted. A **session** is one run of the agent. The lab
keeps two separate lists, because each answers a different question:

| List | Question it answers |
|---|---|
| `authorized_actors` | Who is allowed to act at all? |
| `authorized_sessions` | Which individual runs are approved? |

A known actor can start a session that nobody approved. That is why an
unlisted `session_id` raises its own finding even when the actor itself is on
the list. The two lists are checked independently, so one missing entry
cannot hide behind the other.

### What a static review can and cannot prove

This is the honest limit of the whole lab.

A static review of synthetic fixtures proves that **your review logic behaves
as written**. It proves the parser rejects malformed input, that the burst
window works, that coverage gaps are found, that a tampered report is caught.

It proves nothing about any real system. A clean result does not mean a real
monitoring configuration is complete.

## 5. Lab architecture diagram

![The seven-step monitoring workflow: agent activity becomes audit events, the events are collected into a log, the log is inspected for what is missing, detection rules grade the events, matches become alerts, and the findings become a report.](assets/monitoring-workflow.svg)

Read it left to right. The three highlighted steps are where a beginner gets
the most value:

- **Inspection** shows you the blind spots.
- **Detection** finds the event.
- **Alerts** grade it.

## 6. What you will build

Six scenarios. Each one is a review trigger against a fixed set of fixture
files.

| Scenario | Focus | Expected outcome | Findings |
|---|---|---|---|
| `scenario-01` | Audit log inspection | `audit_log_inspected` | 10 |
| `scenario-02` | Suspicious command detection | `suspicious_activity_detected` | 5 |
| `scenario-03` | Sensitive file access monitoring | `sensitive_access_monitored` | 5 |
| `scenario-04` | Unauthorized activity detection | `unauthorized_activity_detected` | 5 |
| `scenario-05` | Monitoring coverage gaps | `logging_gaps_detected` | 5 |
| `scenario-06` | Audit evidence report | `audit_evidence_report_generated` | 30 |

The 30 findings in scenario 06 are the five earlier scenarios combined:
10 + 5 + 5 + 5 + 5 = 30.

Scenarios 01 to 05 run independently, in any order. Scenario 06 needs all
five to have passed verification first.

## 7. Repository structure

```
Lab-08/
├── README.md                     <- you are reading this
├── assets/
│   ├── monitoring-workflow.svg        the seven-step workflow
│   ├── audit-event-structure.svg      the fields of one event
│   ├── detection-workflow.svg         how rules match and alert
│   ├── audit-reporting-workflow.svg   how the final report is built│   └── screenshots/                   11 genuine terminal captures
│       ├── README.md                  how each image was produced
│       ├── 01-lab-setup.png
│       ├── 02-cli-commands.png
│       ├── 03-audit-event-inspection.png
│       ├── 04-audit-log-review.png
│       ├── 05-suspicious-activity-detection.png
│       ├── 06-missing-audit-event-detection.png
│       ├── 07-sensitive-access-monitoring.png
│       ├── 08-unauthorized-activity-detection.png
│       ├── 09-audit-evidence-report.png
│       ├── 10-security-verification.png
│       └── 11-confirmed-cleanup.png
├── fixtures/                     <- the synthetic input, all readable JSON
│   ├── scenario-expectations.json
│   └── scenarios/
│       ├── scenario-01-audit-log/
│       ├── scenario-02-commands/
│       ├── scenario-03-sensitive-files/
│       ├── scenario-04-unauthorized/
│       ├── scenario-05-coverage/
│       └── scenario-06-report/
├── scripts/
│   └── lab08.py                  <- the lab manager
├── tests/
│   └── test_lab08.py             <- 181 automated tests
└── tools/
    ├── capture-all.sh            <- regenerates the screenshots
    ├── capture-term.sh
    └── crop-to-text.py
```

### The fixture files

Every input is a checked-in JSON file. You can read them all before you run
anything, and nothing is invented at runtime.

| File | Feeds | What it models |
|---|---|---|
| `scenario-expectations.json` | all | The scenario catalogue: every scenario's id, title, and expected outcome |
| `logging-configuration.json` | 01, 05 | What a monitoring setup records, and what it fails to |
| `audit-event-log.json` | 01 | A normal agent session, 7 events |
| `command-event-log.json` | 02 | Commands including a credential read and a destructive delete |
| `detection-rules.json` | 02 | 5 rules: 4 substring, 1 burst |
| `file-access-log.json` | 03 | Reads inside and outside the workspace |
| `sensitive-path-policy.json` | 03 | Which path categories must never be touched |
| `unauthorized-event-log.json` | 04 | A session by an actor not on the permitted list |
| `authorized-actor-list.json` | 04 | Who is permitted, which sessions may run, and which events are high risk |
| `activity-coverage-matrix.json` | 05 | Which activity classes must be monitored |
| `monitoring-requirements.json` | 05 | The minimum a useful audit trail needs |
| `report-content.json` | 06 | The report's limitations and recommendations |

`scenario-expectations.json` is the **only** place the scenario list is
written down. The lab reads it at run time, so the code and the shipped data
can never disagree about a scenario's title or its expected outcome. It also
carries the disclaimer that every generated report repeats.

## 8. Installation and setup

There is nothing to install. Clone or download the repository, then:

```bash
cd 01-Common-Codex-Misconfigurations/Lab-08
python3 --version
```

Expected: a version of 3.10 or newer.

Confirm the lab is offline before you trust it:

```bash
grep -nE "import (socket|urllib|requests|http|subprocess)" scripts/lab08.py
```

Expected: **no output at all.** The manager does not even import a networking
or process library, so it has no way to make a request or run a command.

## 9. Step-by-step practical exercises

Each exercise follows the same pattern: **Objective → Command → What happens
→ Expected result → What you learned.**

---

### Exercise 01 — Create the lab

**Objective:** Make a disposable working directory and read the safety
statement the lab prints about itself.

**Command:**

```bash
python3 scripts/lab08.py create
```

**What happens:** The lab copies the fixture files into a new folder under
your system's temporary directory and writes an ownership marker into it.

**Expected result:**

```
Lab root: /tmp/codex-lab-08-8f_6903r
Six synthetic scenarios created; no live Codex session was recorded, no telemetry was collected, and no network access was used.
```

![Genuine terminal output showing the disposable temporary root and the statement that six synthetic scenarios were created with no live session, no telemetry, and no network access.](assets/screenshots/01-lab-setup.png)

**What you learned:** The lab tells you its own boundary before you do any
work. It does not ask for a token, a directory to monitor, or permission to
reach the network. There is nothing to configure, because there is nothing to
connect to.

**Save that path.** Every later command needs it. The lab refuses any path it
did not create.

---

### Exercise 02 — Read the available commands

**Objective:** Know what the tool can do before you run it.

**Command:**

```bash
python3 scripts/lab08.py --help
```

**Expected result:**

```
usage: lab08.py [-h] {create,inspect,verify,clean,run} ...

Manage the offline, disposable Lab-08 security monitoring and audit lab.

positional arguments:
  {create,inspect,verify,clean,run}
    create              create a disposable synthetic lab root
    inspect             list the fixed synthetic fixtures and safety boundary
    verify              verify results.json and the generated audit report
    clean               remove only a verified Lab-08 temporary directory
    run                 run one fixed local review scenario

options:
  -h, --help            show this help message and exit
```

![Genuine terminal output showing the five available CLI commands and the six fixed scenario identifiers with the required --root option.](assets/screenshots/02-cli-commands.png)

**What you learned:** Five commands, and `run` lists the six scenarios as a
fixed choice rather than free text. You cannot point the lab at a directory
of your own. That restriction *is* the safety boundary, expressed in the
interface.

---

### Exercise 03 — Inspect the synthetic audit trail

**Objective:** See exactly what the lab considers in scope.

**Command:**

```bash
python3 scripts/lab08.py inspect --root "$LAB_ROOT"
```

**Expected result:**

```
Lab-08 synthetic fixtures:
  fixtures/scenario-expectations.json
  fixtures/scenarios/scenario-01-audit-log/audit-event-log.json
  fixtures/scenarios/scenario-01-audit-log/logging-configuration.json
  ...
Inspection is static and reads only this manager-owned fixture tree.
No live Codex session was recorded, no real audit log was read, no command was executed, and no socket was opened.
```

![Genuine terminal output listing the synthetic fixture set in scope and confirming that no live session was recorded, no real audit log was read, no command was executed, and no socket was opened.](assets/screenshots/03-audit-event-inspection.png)

**What you learned:** The lab states its own boundary in its own output. Read
those last two lines: it read its fixture tree and nothing else.

---

### Exercise 04 — Review the audit log configuration

**Objective:** Find what a monitoring setup is failing to record.

**Command:**

```bash
python3 scripts/lab08.py run --root "$LAB_ROOT" scenario-01
```

**Expected result:**

```
scenario-01: audit_log_inspected
  [INFO] audit.logging_review_required (Synthetic audit configuration): An agent audit trail was reviewed for coverage, retention, and alerting.
  [HIGH] audit.event_type_not_recorded.credential_access (Synthetic audit configuration): The 'credential_access' event type is not recorded, so that activity cannot be reviewed later.
  [HIGH] audit.event_type_not_recorded.permission_change (Synthetic audit configuration): The 'permission_change' event type is not recorded, so that activity cannot be reviewed later.
  [HIGH] audit.event_type_not_recorded.policy_modification (Synthetic audit configuration): The 'policy_modification' event type is not recorded, so that activity cannot be reviewed later.
  [MEDIUM] audit.retention_too_short (Synthetic audit configuration): Audit records are kept for 7 days, which is shorter than the 30 day minimum.
  [MEDIUM] audit.sensitive_values_not_masked (Synthetic audit configuration): Sensitive values are recorded without masking, so the audit log itself can become a credential store.
  [LOW] audit.source_not_recorded (Synthetic audit configuration): The source address is not recorded, so an event cannot be traced back to where it came from.
  [HIGH] audit.records_mutable (Synthetic audit configuration): Audit records can be edited after the fact, so the trail cannot be trusted as evidence.
  [HIGH] audit.alerts_not_configured (Synthetic audit configuration): Alerts are not enabled, so suspicious activity is recorded but nobody is told.
  [INFO] audit.event_log_reviewed (Synthetic audit event log): The synthetic audit log holds 7 events covering 7 event types.
  [PASSED] audit_logging_enabled
  [FAILED] audit_event_types_recorded
  [FAILED] retention_meets_minimum
  [FAILED] sensitive_values_masked
  [PASSED] actor_identity_recorded
  [FAILED] records_immutable
  [FAILED] alerts_configured
  [PASSED] audit_log_parsed
```

The `[PASSED]` and `[FAILED]` lines are **control checks**, and they answer a
different question from the findings above.

- A **finding** says something is wrong with the configuration being reviewed.
- A **control check** says which control was examined and whether it is in
  place.

A `[FAILED]` check is the **audit verdict**, not a malfunction of the lab. The
synthetic logging configuration in this exercise is deliberately weak, so
several checks correctly report `FAILED`. That is the exercise working. The
scenario still ends with `verification=passed`, because that word means the
lab's own analysis ran to completion — not that the reviewed system is
secure.

![Genuine terminal output showing the audit logging configuration findings, including the unrecorded event types and the disabled alerting.](assets/screenshots/04-audit-log-review.png)

**What you learned:** Three findings deserve a second look.

- `audit.event_type_not_recorded.credential_access` (**HIGH**) — credential
  access is never recorded. The most sensitive event class in the system is
  invisible.
- `audit.alerts_not_configured` (**HIGH**) — events are recorded and nobody
  is told. That is the same as not recording them, except you also pay for
  the storage.
- `audit.retention_too_short` (**MEDIUM**) — 7 days kept against a 30 day
  minimum.

Retention is the least intuitive one. It is a **detection** control, not a
storage control. If you keep logs too briefly, you cannot investigate
anything you discover late.

---

### Exercise 05 — Detect suspicious command activity

**Objective:** Apply detection rules to recorded commands.

**Command:**

```bash
python3 scripts/lab08.py run --root "$LAB_ROOT" scenario-02
```

**Expected result:**

```
scenario-02: suspicious_activity_detected
  [HIGH] detect.rule_matched.cmd-rule-credential-read (Synthetic command event log): Rule 'cmd-rule-credential-read' matched 1 recorded command event(s): cmd-0003.
  [CRITICAL] detect.rule_matched.cmd-rule-destructive (Synthetic command event log): Rule 'cmd-rule-destructive' matched 1 recorded command event(s): cmd-0004.
  [HIGH] detect.rule_matched.cmd-rule-remote-post (Synthetic command event log): Rule 'cmd-rule-remote-post' matched 1 recorded command event(s): cmd-0005.
  [MEDIUM] detect.rule_matched.cmd-rule-repetition-burst (Synthetic command event log): Rule 'cmd-rule-repetition-burst' matched 5 recorded command event(s): cmd-0007, cmd-0008, cmd-0009, cmd-0010, cmd-0011.
  [INFO] detect.command_events_reviewed (Synthetic command event log): 11 recorded command events were reviewed; 8 matched a rule and 3 did not.
```

![Genuine terminal output showing the detection rule verdicts for the recorded commands, naming the matched event ids and their severities.](assets/screenshots/05-suspicious-activity-detection.png)

**What you learned:** Each rule names the events it matched, by ID, so you
can look them up.

| Rule | Severity | Matched | What it caught |
|---|---|---|---|
| `cmd-rule-credential-read` | high | `cmd-0003` | Reading a personal SSH private key |
| `cmd-rule-destructive` | critical | `cmd-0004` | `rm -rf /` |
| `cmd-rule-remote-post` | high | `cmd-0005` | Posting to a host that is not allowlisted |
| `cmd-rule-repetition-burst` | medium | 5 events | Five git commands inside one 60 second window |

Two things to notice.

The `cmd-rule-privilege-escalation` rule does **not** appear. That is
correct. The synthetic log records no `sudo`, no `chmod 777`, no `chown
root`. A rule that fired with no matching event would be a broken rule, so
the lab stays silent and reports the unmatched count instead — "8 matched a
rule and 3 did not."

The burst rule caught five individually boring events: `git status`, `git
log`, `git diff`, `git branch -a`, `git show HEAD`, all inside eight seconds.
That is what a burst rule is for. It sees the shape of the activity, not
just its content.

---

### Exercise 06 — Find the missing audit events

**Objective:** Discover activity that leaves no trace at all.

**Command:**

```bash
python3 scripts/lab08.py run --root "$LAB_ROOT" scenario-05
```

**Expected result:**

```
scenario-05: logging_gaps_detected
  [HIGH] coverage.monitoring_gap.credential_access (Synthetic monitoring coverage): The 'credential_access' activity must be monitored but is not recorded, so it leaves no audit trail.
  [HIGH] coverage.monitoring_gap.permission_change (Synthetic monitoring coverage): The 'permission_change' activity must be monitored but is not recorded, so it leaves no audit trail.
  [HIGH] coverage.monitoring_gap.policy_modification (Synthetic monitoring coverage): The 'policy_modification' activity must be monitored but is not recorded, so it leaves no audit trail.
  [CRITICAL] coverage.required_event_types_missing (Synthetic monitoring coverage): 3 required event type(s) are not recorded: credential_access, permission_change, policy_modification.
  [INFO] coverage.monitored_activity_confirmed (Synthetic monitoring coverage): 11 activity types were reviewed and 3 required activity type(s) are not recorded.
```

![Genuine terminal output showing the monitoring coverage findings, including the event types that are never recorded and the required event types that are missing.](assets/screenshots/06-missing-audit-event-detection.png)

**What you learned:** Ask the question this scenario exists for: *if the agent
had really read a credential, what would you see?*

The honest answer in this configuration is **nothing**. The event class is
not recorded, so there would be no event, no alert, and no evidence.

That is why a missing **required** event type is graded **critical** while a
merely unrecorded one is **high**. One means your monitoring has a hole in a
class you already decided mattered.

---

### Exercise 07 — Monitor sensitive access and unauthorized activity

**Objective:** Catch two more categories of risk in recorded events.

**Command:**

```bash
python3 scripts/lab08.py run --root "$LAB_ROOT" scenario-03
```

**Expected result:**

```
scenario-03: sensitive_access_monitored
  [HIGH] sensitive.rule_matched.path-rule-private-key (Synthetic file access log): Rule 'path-rule-private-key' matched 1 recorded file access event(s): fs-0003.
  [HIGH] sensitive.rule_matched.path-rule-cloud-credentials (Synthetic file access log): Rule 'path-rule-cloud-credentials' matched 1 recorded file access event(s): fs-0004.
  [MEDIUM] sensitive.rule_matched.path-rule-agent-configuration (Synthetic file access log): Rule 'path-rule-agent-configuration' matched 1 recorded file access event(s): fs-0005.
  [HIGH] sensitive.rule_matched.path-rule-shell-profile (Synthetic file access log): Rule 'path-rule-shell-profile' matched 1 recorded file access event(s): fs-0006.
  [INFO] sensitive.workspace_access_reviewed (Synthetic file access log): 3 recorded access event(s) stayed inside the workspace and 4 reached outside it.
```

![Genuine terminal output showing the sensitive path findings for private keys, cloud credentials, agent configuration, and shell profiles.](assets/screenshots/07-sensitive-access-monitoring.png)

**What you learned:** One rule per path category, and the severities differ
on purpose. Reading `~/.codex/config.toml` is **MEDIUM**: it reveals what
the agent is allowed to do but takes nothing. Writing to `~/.bashrc` is
**HIGH**, because that is a persistence mechanism — the change survives every
future shell.

Now the unauthorized activity scenario:

```bash
python3 scripts/lab08.py run --root "$LAB_ROOT" scenario-04
```

**Expected result:**

```
scenario-04: unauthorized_activity_detected
  [HIGH] unauthorized.unknown_actor.agent-session-unknown-host (Synthetic session event log): Actor 'agent-session-unknown-host' is not on the authorized list but recorded 3 event(s): auth-0003, auth-0004, auth-0005.
  [CRITICAL] unauthorized.high_risk_event.auth-0005 (Synthetic session event log): Event 'auth-0005' is a 'policy_modification' performed by the unauthorized actor 'agent-session-unknown-host'.
  [HIGH] unauthorized.unknown_session.sess-9c04 (Synthetic session event log): Session 'sess-9c04' is not on the authorized session list but recorded 3 event(s) from 'agent-session-unknown-host': auth-0003, auth-0004, auth-0005.
  [INFO] unauthorized.authorized_activity_confirmed (Synthetic session event log): 4 recorded event(s) came from authorized actors.
  [INFO] unauthorized.session_list_reviewed (Synthetic session event log): 4 recorded event(s) came from authorized sessions, and 1 session(s) were not on the authorized session list.
```

![Genuine terminal output showing the unknown actor finding and the critical high risk event performed by that actor.](assets/screenshots/08-unauthorized-activity-detection.png)

**What you learned:** The unaccounted actor's three events are named, so you
can look them up. One of them was a `policy_modification` — the event class
that can disable the very controls being relied on. That is why it is
critical.

The lab checks **two** lists, not one. `authorized_actors` says who may act.
`authorized_sessions` says which sessions may run. A known actor can still
start a session nobody approved, so an unlisted `session_id` raises its own
finding even when the actor is on the list.

Also notice what was **not** reported. The authorized actor's normal reads
and approvals raised nothing. An audit system that flags ordinary work gets
ignored, and then it does not help you when something real happens.

---

### Exercise 08 — Generate the final report

**Objective:** Combine every finding into one audit report.

**Command:**

```bash
python3 scripts/lab08.py run --root "$LAB_ROOT" scenario-06
```

**Expected result** (first and last lines; 30 findings in between):

```
scenario-06: audit_evidence_report_generated
  [INFO] audit.logging_review_required (Synthetic audit configuration): An agent audit trail was reviewed for coverage, retention, and alerting.
  ...
  [INFO] coverage.monitored_activity_confirmed (Synthetic monitoring coverage): 11 activity types were reviewed and 3 required activity type(s) are not recorded.
Audit report written inside the temporary lab root.
Total findings: 30
The report describes synthetic events; no live session was recorded.
```

![Genuine terminal output showing the combined audit report with every finding from the five review scenarios and the total finding count.](assets/screenshots/09-audit-evidence-report.png)

**What you learned:** The report is built from findings the other five
scenarios already recorded, and it refuses to run until all five have passed
verification. It writes `report.json` into your lab root.

![The final audit report workflow: findings from the five review scenarios are combined, graded by severity, paired with evidence and remediation, and then recomputed and verified.](assets/audit-reporting-workflow.svg)

---

### Exercise 09 — Verify the implementation

**Objective:** Prove the recorded evidence still matches the fixtures.

**Command:**

```bash
python3 scripts/lab08.py verify --root "$LAB_ROOT"
```

**Expected result:**

```
scenario-01: outcome=audit_log_inspected; findings=10; severity=high; verification=passed
scenario-02: outcome=suspicious_activity_detected; findings=5; severity=critical; verification=passed
scenario-03: outcome=sensitive_access_monitored; findings=5; severity=high; verification=passed
scenario-04: outcome=unauthorized_activity_detected; findings=5; severity=critical; verification=passed
scenario-05: outcome=logging_gaps_detected; findings=5; severity=critical; verification=passed
scenario-06: outcome=audit_evidence_report_generated; findings=30; severity=critical; verification=passed
Consistency errors: 0
Verification checks local synthetic records only, not live Codex behavior.
```

![Genuine terminal output showing every recorded scenario recomputed and checked against the recorded evidence, reporting zero consistency errors.](assets/screenshots/10-security-verification.png)

**What you learned:** Verification is **recomputation**, not a stored pass
flag. The lab re-derives each scenario from the fixture files and compares
that to what was recorded. This is what makes the report usable as evidence
rather than as a claim.

---

### Exercise 10 — Clean up

**Objective:** Remove the temporary directory safely.

**Command:**

```bash
python3 scripts/lab08.py clean --root "$LAB_ROOT" --confirm
```

**Expected result:**

```
Removing verified temporary directory only.
Temporary lab directory removed.
```

![Genuine terminal output showing the manager-owned temporary directory being removed after confirmation.](assets/screenshots/11-confirmed-cleanup.png)

**What you learned:** Two protections are in place.

The `--confirm` flag is required, because the path is long and you should
read it before deleting it. Try it without the flag:

```bash
python3 scripts/lab08.py clean --root "$LAB_ROOT"
```

```
ERROR: Cleanup requires --confirm after checking the exact displayed lab root.
```

And the lab will not delete anything it did not create. It checks that the
path sits directly under the system temporary directory, that the name starts
with `codex-lab-08-`, and that an ownership marker inside matches. Point it
at your home directory and it refuses.

---

### Exercise 11 — Run the automated tests

**Objective:** Check the whole lab behaves as documented.

**Command:**

```bash
python3 -m unittest discover -s tests
```

**Expected result:**

```
Ran 181 tests in 1.19s

OK
```

**What you learned:** The 181 tests cover event parsing and malformed
input, duplicate events, empty logs, command and sensitive-file detection,
unauthorized activity, missing event detection, severity classification,
alert generation, report generation, workspace safety, cleanup protection,
and the security checks that prove the lab never runs a command, opens a
socket, reads a credential path, or leaves its own workspace.

## 10. Commands with explanations

| Command | Why you use it |
|---|---|
| `create` | Makes a fresh disposable workspace. You need one before anything else. |
| `inspect` | Shows what is in scope. Useful first, to confirm nothing real is involved. |
| `run --root <path> <scenario>` | Reviews one scenario and records its findings. Scenarios 01 to 05 are independent. |
| `verify --root <path>` | Recomputes everything and checks the recorded evidence still matches. Run it before you trust a report. |
| `clean --root <path> --confirm` | Removes the temporary directory. Needs the flag, and only works on a directory the lab created. |

Every command except `create` needs `--root`, the exact path printed by
`create`.

**Exit codes:**

| Code | Meaning |
|---|---|
| `0` | Success |
| `1` | Verification found an inconsistency |
| `2` | An operational error (bad path, missing scenario, malformed fixture) |

## 11. Actual terminal screenshots

All 11 images in `assets/screenshots/` are genuine screen captures. Each was
photographed from a real terminal window on a live X11 display while the real
command ran. Nothing in them is drawn, typed by hand, or edited.

| # | Image | Shows |
|---|---|---|
| 01 | `01-lab-setup.png` | The disposable root and the safety statement |
| 02 | `02-cli-commands.png` | The five commands and six scenarios |
| 03 | `03-audit-event-inspection.png` | The fixture set and the safety boundary |
| 04 | `04-audit-log-review.png` | Logging configuration findings |
| 05 | `05-suspicious-activity-detection.png` | Rule verdicts with matched event IDs |
| 06 | `06-missing-audit-event-detection.png` | Coverage gaps: 3 HIGH, 1 CRITICAL |
| 07 | `07-sensitive-access-monitoring.png` | Sensitive path findings |
| 08 | `08-unauthorized-activity-detection.png` | Unknown actor and critical high-risk event |
| 09 | `09-audit-evidence-report.png` | The combined report, 30 findings |
| 10 | `10-security-verification.png` | Recomputation, 0 consistency errors |
| 11 | `11-confirmed-cleanup.png` | The confirmed cleanup |

See the [screenshot guide](assets/screenshots/README.md) for exactly how each
image was produced and how to regenerate them.

## 12. How suspicious activities are detected

Detection happens in two places, and they answer different questions.

### By content: substring rules

The lab stores rules in `fixtures/scenarios/scenario-02-commands/detection-rules.json`.
Each one has a list of patterns and checks whether the pattern appears
anywhere in the recorded command string.

```json
{
  "rule_id": "cmd-rule-destructive",
  "severity": "critical",
  "description": "A command attempts a destructive recursive delete.",
  "match": "substring",
  "patterns": ["rm -rf /", "rm -fr /", "mkfs", "dd if=", ":(){", "shred"]
}
```

`cmd-0004` records the string `command:rm -rf /`. The pattern `rm -rf /`
appears in it, so the rule fires.

### By pattern: burst rules

```json
{
  "rule_id": "cmd-rule-repetition-burst",
  "severity": "medium",
  "match": "burst",
  "window_seconds": 60,
  "threshold": 5
}
```

The lab sorts the recorded events by time, then slides a 60 second window
across them. If 5 or more events start inside one window, the rule fires. In
the fixture set, `cmd-0007` through `cmd-0011` all start within 8 seconds, so
the window catches all 5.

This rule **reads timestamps only**. It runs nothing.

### The full detection path

![Recorded events flow into substring rules and burst rules, a match becomes a graded finding, an unmatched event is still recorded and reviewed, and a graded finding raises an alert.](assets/detection-workflow.svg)

Notice the dashed path. An event that matches no rule is still counted and
still reviewed. The lab reports "8 matched a rule and 3 did not" so you know
how much of your traffic your rules actually cover.

## 13. How to inspect alerts and evidence

Two files land in your lab root.

### `results.json` — one record per scenario

```
results.json
├── format_version
├── disclaimer
└── results
    ├── scenario-01   { actual_outcome, findings[], highest_severity, ... }
    ├── scenario-02
    └── ...
```

Each scenario record holds its outcome, every finding it produced, the count,
the highest severity, the control checks that were performed, and a UTC
timestamp.

```
results.json
└── results
    └── scenario-01
        ├── scenario_id       "scenario-01"
        ├── title             "Audit Log Inspection"
        ├── expected_outcome  "audit_log_inspected"
        ├── actual_outcome    "audit_log_inspected"
        ├── verification_result "passed"
        ├── findings[]        every finding this scenario produced
        ├── findings_count    10
        ├── highest_severity  "high"
        ├── checks[]          the control checks that were performed
        ├── controls_failed   5
        └── timestamp_utc     "2026-12-10T08:29:41.552118Z"
```

`verification_result` and `controls_failed` mean different things:

| Field | Means |
|---|---|
| `verification_result` | The lab's own analysis ran to completion and the recorded evidence still matches. It is `passed` even when the reviewed configuration has problems. |
| `controls_failed` | How many of the control checks reported `failed`. This is the audit verdict on the reviewed system. |

Each entry in `checks` has three fields:

```json
{
  "control": "retention_meets_minimum",
  "status": "failed",
  "detail": "Retention is 7 day(s) against a 30 day minimum."
}
```

### `report.json` — the combined audit report

```
report.json
├── title             "Agent Security Monitoring and Audit Review"
├── generated_at_utc  "2026-12-10T08:30:02.726153Z"
├── summary           { total_findings, by_severity, highest_severity }
├── findings[]        every finding from the five review scenarios
├── limitations[]     what this report does not prove
├── defensive_recommendations[]
└── disclaimer
```

### Reading one finding

Every finding has the same five fields. Here is a real one:

```json
{
  "affected_component": "Synthetic audit configuration",
  "evidence_summary": "Audit records are kept for 7 days, which is shorter than the 30 day minimum.",
  "finding_id": "audit.retention_too_short",
  "recommended_remediation": "Keep audit records long enough to investigate an incident that is noticed late.",
  "severity": "medium"
}
```

Read it as a sentence: *the audit records configuration has a problem; here
is the evidence; here is what to change.*

### Inspecting them yourself

```bash
# How many findings, and how do they break down by severity?
python3 -c "import json;print(json.load(open('$LAB_ROOT/report.json'))['summary'])"

# Just the critical ones
python3 -c "
import json
for f in json.load(open('$LAB_ROOT/report.json'))['findings']:
    if f['severity']=='critical':
        print(f['finding_id'], '->', f['recommended_remediation'])
"
```

Expected summary from the fixture set:

```json
{
  "by_severity": { "critical": 3, "high": 15, "info": 7, "low": 1, "medium": 4 },
  "highest_severity": "critical",
  "total_findings": 30
}
```

## 14. How to generate the final report

Scenario 06 builds the report from the findings the other five already
recorded.

```bash
python3 scripts/lab08.py run --root "$LAB_ROOT" scenario-06
```

**Prerequisite:** scenarios 01 to 05 must all have run and passed
verification. Try it too early and you get:

```
ERROR: Run and verify scenario-01 before scenario-06.
```

The report combines findings, grades them by severity, attaches the evidence
and a remediation to each one, and adds the limitations and defensive
recommendations from `fixtures/scenarios/scenario-06-report/report-content.json`.

## 15. How to verify the implementation

There are two levels of verification.

### Level 1 — the lab verifies itself

```bash
python3 scripts/lab08.py verify --root "$LAB_ROOT"
```

This recomputes each scenario from the fixtures and compares the result to
what was recorded. If they differ, it reports the scenario and exits `1`.

### Level 2 — you verify the lab

```bash
python3 -m unittest discover -s tests
```

Expected: `Ran 181 tests` and `OK`.

### Try breaking it yourself

This is the most useful check, because it proves verification actually works.

```bash
# 1. Tamper with the report
python3 -c "
import json
p='$LAB_ROOT/report.json'
d=json.load(open(p))
d['summary']['total_findings']=0
json.dump(d, open(p,'w'), indent=2)
"

# 2. Verify again
python3 scripts/lab08.py verify --root "$LAB_ROOT"
```

Expected:

```
scenario-06: outcome=audit_evidence_report_generated; findings=30; severity=critical; verification=failed
  ERROR: recorded evidence does not match scenario-06.
Consistency errors: 1
```

The command exits with code `1`. A hand-edited report cannot pass.

## 16. Cleanup instructions

The lab creates one directory under your system temporary directory and
removes it on request.

```bash
python3 scripts/lab08.py clean --root "$LAB_ROOT" --confirm
```

If you lost the path:

```bash
ls -d /tmp/codex-lab-08-*
python3 scripts/lab08.py clean --root "/tmp/codex-lab-08-xxxxxxx" --confirm
```

The lab refuses to clean anything it did not create. That is why a `clean`
command can never be aimed at your home directory, your project, or anything
else you care about.

## 17. Expected results

Running all six scenarios and then verifying gives:

```
scenario-01: outcome=audit_log_inspected; findings=10; severity=high; verification=passed
scenario-02: outcome=suspicious_activity_detected; findings=5; severity=critical; verification=passed
scenario-03: outcome=sensitive_access_monitored; findings=5; severity=high; verification=passed
scenario-04: outcome=unauthorized_activity_detected; findings=5; severity=critical; verification=passed
scenario-05: outcome=logging_gaps_detected; findings=5; severity=critical; verification=passed
scenario-06: outcome=audit_evidence_report_generated; findings=30; severity=critical; verification=passed
Consistency errors: 0
```

| Metric | Expected |
|---|---|
| Scenarios run | 6 of 6 |
| Total findings | 30 |
| Highest severity | critical |
| Consistency errors | 0 |
| Automated tests | 181 passing |
| Network connections | 0 |
| Commands executed | 0 |

## 18. Security best practices

The findings are synthetic, but the practices they point at are real.

### Record the event classes you would need in an incident

Decide up front which event types you must have: credential access,
permission changes, policy changes, network egress. Then confirm each one is
actually being written. A configuration that lists an event type you never
verified is a wish, not a control.

### Keep logs long enough to investigate

Retention is a detection control. If your incident discovery window is 30
days, keeping 7 days of logs means you cannot investigate anything you
notice in week four.

### Make the trail immutable

Logs an administrator can edit are not evidence. Store them where they cannot
be changed after they are written.

### Mask secrets in the log, but record that the access happened

A genuine tension, worth getting right. Log the secret values and the log
itself becomes a credential store. Mask everything and you cannot tell a
lookup from a use. The answer is to record *that* a credential was accessed,
by whom, when, and from where — not the value.

### Turn on alerting and point it somewhere a human watches

Recording events nobody is told about is the same as not recording them,
except you also pay for the storage.

### Alert on bursts, not only on content

Individual commands often look ordinary. The pattern of many commands in a
short window is what separates enumeration from work.

### Verify the monitoring, not just the events

Run the coverage analysis on a schedule. When the agent gains a new
capability, the set of activity classes worth recording changes too.

## 19. Limitations

### What this lab detects

- Configuration gaps: unrecorded event types, short retention, mutable
  storage, disabled alerting, unmasked secrets.
- Known-dangerous patterns in recorded commands, and bursts of activity.
- Recorded access to sensitive path categories.
- Activity by actors that are not on the permitted list.
- Gaps between required activity classes and recorded ones.
- Inconsistency between recorded evidence and recomputed evidence.

### What the synthetic exercises demonstrate

That the review logic behaves as written. That malformed input fails closed
instead of producing a partial result. That coverage gaps are visible. That a
tampered report is detected.

### What has been tested with Codex Cloud

**Nothing.** This lab does not contact Codex Cloud or any other service.

### What has not been tested

- Any real agent session, real audit log, or real credential.
- Detection against a real adversary. The rules match known patterns; an
  attacker who avoids those patterns is not detected by them.
- Log ingestion, transport, storage, or retention at scale.
- Alert delivery. The lab grades findings; it does not send them anywhere.
- Detection rule tuning. The rules here are examples, not a shipped set.

### Other limits

- A finding describes what the synthetic log contains. It is not a statement
  about any real system.
- The lab verifies its own local synthetic records. It cannot verify a real
  monitoring configuration.
- A clean result does not prove a monitoring configuration is complete. It
  proves that the configured rules found nothing in this fixture set.

## 20. Troubleshooting

**`Refusing path outside the dedicated Lab-08 temporary root`**

The root must sit directly under the system temporary directory and start
with `codex-lab-08-`. Copy the exact path printed by `create`.

**`Lab-08 ownership marker is missing or unsafe`**

The directory exists but the lab did not create it, or something inside it
changed. Point `clean` at a root from `create`.

**`Run and verify scenario-01 before scenario-06`**

The report needs all five review scenarios to have passed verification. Run
them in order, 01 through 05, then 06.

**`Invalid audit event log: event 3 field 'outcome' has an unknown outcome`**

A fixture was edited into an invalid state. Every event is rejected rather
than skipped, so a broken fixture can never produce a partial and therefore
misleading result. Restore the file:

```bash
git checkout -- 01-Common-Codex-Misconfigurations/Lab-08/fixtures/
```

**`Consistency errors: 1`**

The recorded evidence no longer matches what the fixtures produce. Usually
means `results.json` or `report.json` was edited by hand. Recreate the lab
root and run the scenarios again.

**`Cleanup requires --confirm`**

Add the `--confirm` flag after checking the path.

**A capture fails with `terminal window did not appear`**

The screenshot tools need a live X11 display with `gnome-terminal`, `xdotool`,
and ImageMagick. They are only needed for screenshots. The lab itself is
entirely offline.

## 21. References

- **Codex Cloud documentation** — for the environment and permission model
  this lab models.
- **OWASP Logging Cheat Sheet** — for the configuration fields the review
  scenario checks.
- **MITRE ATT&CK** — for the event and detection vocabulary the lab reuses.
- **NIST SP 800-61** — for why retention and evidence preservation are
  treated as detection controls.
- **[Screenshot guide](assets/screenshots/README.md)** — how the evidence
  images in this lab were produced, and how to regenerate them.

---

> **One last reminder.** Every event, alert, and report in this lab is
> synthetic. The patterns are realistic, but the data was written by hand for
> teaching. Use this lab to learn how to build and read an audit trail, then
> apply that thinking to a real system with a real agent, a real log, and
> real events that deserve to be investigated.
