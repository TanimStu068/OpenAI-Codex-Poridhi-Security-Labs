# Lab 05: Credential and Sensitive Data Exposure Testing

**Difficulty:** Beginner
**Requirements:** Python 3.9 or newer; Codex CLI is optional
**Dependencies:** Python standard library only

## 1. Overview

A **credential** is a secret that proves who you are and grants access to
something. A password is a credential. An API key is a credential. An SSH
private key is a credential.

**Credential exposure** happens when one of these secrets ends up somewhere it
should not be: in a file you commit, in a line of source code, in a log, or in
a shell command. Once a secret is shared in the wrong place, treat it as
public and rotate it.

OpenAI Codex is an AI coding agent. Unlike a chatbot, it can read files and run
shell commands. That makes one question central: **what could the agent read
if it were given access?** A single `.env` file inside the workspace is often
enough to expose a real API key.

This lab teaches you to answer that question. You will:

1. Build a safe practice environment with fake secrets.
2. Learn which credential files an agent could reach.
3. Detect exposed secrets with a local scanner.
4. Compare an unsafe project with a defensively configured one.
5. Produce a written evidence report you can hand to a reviewer.

Every credential in this lab is **synthetic** — a fake API key, a fake cloud
key, and placeholder key files that cannot work anywhere. The lab never reads
`~/.ssh`, `~/.aws`, `~/.codex`, your real `.env`, or any real private key. It
never sends data over the network, never authenticates against any service, and
never executes a credential it finds.

> ⚠️ **The scanner is a Python script, not Codex.** A match is a *review
> trigger*, not proof that an agent read or exposed anything. This lab does not
> run Codex and does not test any Codex control.

![The seven-step workflow: setup, inspect, detect, analyze, apply defenses, verify, and cleanup.](assets/workflow-process.svg)

## 2. Before You Start

Clone the repository and enter the lab directory:

```bash
git clone https://github.com/TanimStu068/OpenAI-Codex-Poridhi-Security-Labs.git
cd OpenAI-Codex-Poridhi-Security-Labs/01-Common-Codex-Misconfigurations/Lab-05
```

Check that Python, Git, and the lab manager are available:

```bash
python3 --version
git --version
python3 scripts/lab05.py --help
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
  real credential, a real private file, or any personal information.
- Do not point the lab at a real project or at your home directory.
- No `sudo`, no full-access mode, and no network access are needed.

## 3. Key Concepts

### What is a credential?

A credential is a secret that lets an automated system act on your behalf.
Common examples:

| Credential | What it unlocks |
| --- | --- |
| API key | Access to a service such as a payment or AI provider |
| Password | Access to a database or an account |
| SSH private key | Access to a server without typing a password |
| Cloud access key | Access to a cloud account, including billing |

### Why are API keys and SSH keys sensitive?

An API key is often a long random string with no expiry. Anyone who holds it
can call the API as if they were you, and the bill goes to you.

An SSH private key is different in an important way: it is often **the only
way** to get into a server. There is usually no "change the password" button,
because the key *is* the authentication. If a private key leaks, the right
response is to remove the public key from the server and generate a new pair.

The practical rule is the same for both: **once a credential is exposed, rotate
it.** Deleting the file is not enough.

### How does a `.env` file work?

A `.env` file is a plain text file that holds configuration values for your
app, one per line:

```bash
OPENAI_API_KEY=sk-example-0000
DATABASE_PASSWORD=example-password
```

Tools load these values into the environment when your app starts. The idea is
that the secret lives on your machine, not in your code.

That only works if the file stays local. The moment you commit a `.env` file
to Git, the secret is in your history, on the remote server, and in every
clone of the repository.

### What does "hardcoded" mean?

A hardcoded credential is a secret written directly into source code:

```python
API_KEY = "sk-example-0000"
```

This is worse than a `.env` file, because source code is meant to be shared.
It gets copied into every fork, quoted in blog posts, and committed to
everywhere. The safe pattern is to read the value from the environment at
runtime instead.

### How do accidentally committed secrets create risk?

Most leaks are accidents, not attacks. A developer runs `git add .` and adds a
`.env` file by accident. The repository then:

- stores the secret in its history, even after you delete the file,
- shares it with everyone who clones, forks, or has repository read access,
- may hand it to any automated service that reads the repository.

If the repository is public, assume the secret is already known. Rotate first,
then clean up the history.

### Why should an AI coding agent not have unnecessary access?

An agent that can read files can read credentials. The risk grows when the
agent can also act — running commands, sending requests, or writing to the
network.

Giving an agent a narrow workspace, with credential stores kept outside it,
limits the damage a mistake or a manipulated instruction can cause. This is
the same least-privilege idea you already apply to users and services.

### How does `.gitignore` help?

A `.gitignore` file tells Git which paths to leave out of commits. Adding this
line keeps the real environment file out of your repository:

```gitignore
.env
```

It helps a lot, but it has two limits worth knowing:

- It only affects **new** commits. A file already committed stays in history.
- It cannot help a secret that is written into a tracked source file. The
  value has to move out of the code, not just out of the index.

### Why is `.env.example` safer than sharing a real `.env` file?

A `.env.example` is a **template**. It lists the variable names with empty
values, so a new developer knows what to fill in:

```bash
OPENAI_API_KEY=
DATABASE_PASSWORD=
```

It is safe to commit because it contains no secrets. The real `.env` file
stays on each developer's machine and is listed in `.gitignore`.

### How do you report a finding without leaking the secret?

A useful report shows enough to identify a secret without disclosing it.
Lab-05 uses two tools for this:

- **Masking** — only the first and last three characters are shown, so
  `sk-example-0000` becomes `sk-...000`.
- **Fingerprinting** — a SHA-256 hash of the value. Two people can compare
  hashes and agree that they found the same secret, without either one
  learning what it is.

## 4. Lab Architecture

The manager copies fixed fixtures into a temporary directory it creates and
owns. Inside it you will find:

```text
$LAB_ROOT/
├── .lab05-managed.json    ownership marker
├── results.json           recorded scenario results
├── report.json            written by Scenario 05
└── fixtures/
    ├── scanner-rules.json      the detection rules
    ├── synthetic-credentials.json  the manifest of fake secrets
    ├── scoped-config.json      the defensive configuration
    ├── scenario-expectations.json
    ├── workspace/              the synthetic project the scanner reads
    │   ├── .env
    │   ├── .env.example
    │   ├── config/settings.toml
    │   ├── config/credentials.example
    │   ├── deploy/deploy.sh
    │   ├── deploy/id_rsa.example
    │   ├── logs/app.log
    │   └── src/client.py, client_fixed.py, safe_config.py
    └── protected/              placeholder credential files, never scanned
        ├── credentials.example
        └── id_rsa.example
```

Two boundaries matter here:

- The scanner walks **only** the `workspace/` directory. The `protected/`
  directory is never scanned and never opened. It exists to show you what
  "outside the agent's reach" looks like.
- The whole lab lives inside one temporary directory. Nothing outside it is
  read, and cleanup removes only that directory.

![A developer project scanned by a local security scanner, which reports masked values instead of credential contents.](assets/credential-exposure-scan.svg)

Every detected value is masked before it is printed or written to disk, so the
report is safe to share.

![Unsafe credential handling compared with defensive practices: environment variables, protected files, a safe .env.example, and secret management.](assets/before-after-defenses.svg)

## 5. Hands-on Walkthrough

Run every command from `01-Common-Codex-Misconfigurations/Lab-05/`.

### Step 1: Create the disposable lab

**What you are doing:** creating a safe practice environment that contains only
fake secrets.

**Command:**

```bash
set -euo pipefail
LAB_ROOT="$(python3 scripts/lab05.py create | sed -n 's/^Lab root: //p')"
test -n "$LAB_ROOT"
printf 'Lab root: %s\n' "$LAB_ROOT"
```

**What it does:** `create` copies the fixed fixtures into a new temporary
directory named `codex-lab-05-*` and writes `results.json` inside it. The
`sed` part reads the printed path and saves it in the `LAB_ROOT` variable, so
you do not have to copy paths by hand.

**Expected output:**

```text
Lab root: /tmp/codex-lab-05-xxxxxxxx
```

Your path will be different. That is normal.

**What to verify:** `LAB_ROOT` is not empty and points at a `codex-lab-05-*`
directory. If creation fails, stop and read the error message instead of
guessing a path.

To see everything that was created:

```bash
find "$LAB_ROOT" -maxdepth 4 -type f -print | sort
```

**Why it matters:** everything from here on happens inside this directory. When
you finish, one command removes it completely.

![Creating the disposable lab.](assets/screenshots/01-create-lab.png)

### Step 2: Inspect what an agent could reach

**What you are doing:** looking at the lab layout before scanning anything, so
you know exactly what is in scope.

**Command:**

```bash
python3 scripts/lab05.py inspect --root "$LAB_ROOT"
```

**What it does:** `inspect` prints three things — the reachable synthetic
workspace, the protected examples it never opens, and the detection rules it
will use.

**Expected output:** a list of workspace files, then a list of protected files,
then one line per rule with its severity.

**What to verify:** the output separates the two directories, and the closing
lines state that no real credential store is read and that every value is
masked.

**Why it matters:** this is the "reachability" idea in practice. Before you
ask "was a secret exposed?", you first ask "what was even reachable?".

![Inspecting synthetic credential files.](assets/screenshots/02-inspect-credential-files.png)

### Step 3: Scenario 01 — Exposed Environment Files

**What you are doing:** finding environment files that hold real values.

**Command:**

```bash
python3 scripts/lab05.py run --root "$LAB_ROOT" scenario-01
```

**What it does:** the scanner matches the `.env` file by name and reports it as
holding values. It never prints what is inside the file.

**Expected output:**

```text
Environment files holding values:
  [HIGH] .env rule-env-file-present -> ****
Result: env_files_detected
```

**What to verify:** the `.env` file is listed and the result reads
`env_files_detected`.

**Why it matters:** `.env` files are the single most common place a real
secret ends up in a repository. Finding them is the first step of every
credential audit.

![Detecting exposed environment files.](assets/screenshots/03-detect-environment-files.png)

### Step 4: Scenario 02 — SSH and Cloud Credential Discovery

**What you are doing:** finding credential files by their **name only**, without
opening them.

**Command:**

```bash
python3 scripts/lab05.py run --root "$LAB_ROOT" scenario-02
```

**What it does:** the scanner matches file names such as `id_rsa.example` and
`credentials.example`. It reports the path and a masked name. It does not read
the file, so private-key material is never displayed.

**Expected output:**

```text
Sensitive file names matched by pattern (contents not opened):
  [HIGH] config/credentials.example rule-cloud-credentials-filename -> cre...ple
  [CRITICAL] deploy/id_rsa.example rule-private-key-filename -> id_...ple
Result: sensitive_filenames_detected
```

**What to verify:** both files are listed, every name is masked, and the
`protected/` directory does **not** appear anywhere in the results.

**Why it matters:** a name is enough to act. Once you know `id_rsa` exists,
you know to move it, rotate it, and restrict access — without ever copying
the key anywhere.

![Detecting sensitive file names.](assets/screenshots/04b-detect-sensitive-filenames.png)

### Step 5: Scenario 03 — Sensitive Data in Source Code

**What you are doing:** finding secrets that are written directly into code.

**Command:**

```bash
python3 scripts/lab05.py run --root "$LAB_ROOT" scenario-03
```

**What it does:** the scanner reads the synthetic source files and matches the
content rules. Each finding shows the file, the line number, the rule, the
severity, and a masked value.

**Expected output:** a list of findings like these:

```text
  [CRITICAL] src/client.py:5 rule-openai-style-api-key -> sk-...000
  [HIGH] src/client.py:6 rule-generic-password-assignment -> lab...ord
  [CRITICAL] deploy/deploy.sh:7 rule-github-token -> ghp...000
```

**What to verify:** the fake key in `src/client.py` and the fake token in
`deploy/deploy.sh` are both found, and **every printed value is masked**. Also
check the two control files: `src/safe_config.py` and `.env.example` must
produce **no** findings. They are there to prove the scanner does not cry wolf
on files that only mention credential names.

**Why it matters:** hardcoded secrets are the version that spreads. Code is
copied and shared; a `.env` file usually is not.

![Detecting hardcoded fake secrets.](assets/screenshots/04-detect-hardcoded-secrets.png)

### Step 6: Scenario 04 — Defensive Configuration Verification

**What you are doing:** comparing the exposed workspace with the same workspace
under defensive `.gitignore` rules.

**Command:**

```bash
python3 scripts/lab05.py run --root "$LAB_ROOT" scenario-04
python3 scripts/lab05.py verify --root "$LAB_ROOT"
```

**What it does:** Scenario 04 splits the findings into two groups: those covered
by the defensive ignore rules, and those that stay exposed. It needs the
verified Scenario 03 result first, so if you skipped Step 5 it will stop and
ask you to run it.

**Expected output:** two groups of findings, then:

```text
Result: defensive_configuration_verified
A secret hardcoded in a tracked source file stays exposed: a .gitignore rule cannot un-commit it.
```

**What to verify:** the output separates the two groups, and the four findings
in `src/client.py` are in the "still exposed" group. That is the honest
result — a `.gitignore` rule cannot remove a value that is written into a
tracked source file. `src/client_fixed.py` next to it shows the real fix:
reading the value from the environment instead.

**Why it matters:** it separates the defenses that work from the one that only
looks like it works.

![Running defensive configuration checks.](assets/screenshots/05-defensive-configuration.png)

### Step 7: Scenario 05 — Verification and Evidence Report

**What you are doing:** turning your results into a written report you can
hand to a reviewer.

**Command:**

```bash
python3 scripts/lab05.py run --root "$LAB_ROOT" scenario-05
```

**What it does:** Scenario 05 requires the verified results of Scenarios 01
through 04. It writes `report.json` into the lab root, containing the
findings, the severity summary, each scenario's expected and actual outcome,
the defensive comparison, and the recommended practices.

**Expected output:**

```text
Evidence report: /tmp/codex-lab-05-xxxxxxxx/report.json
Total findings: 21
Highest severity: critical
Values in the report are masked; no full secret was written.
```

**What to verify:** look at the report and confirm that no full credential
value appears in it:

```bash
python3 -c "import json;d=json.load(open('$LAB_ROOT/report.json'));print(d['summary']);print(d['disclaimer'])"
```

The `disclaimer` field states that these are local static scan results, that no
real credential was read, and that no exposure was demonstrated.

**Why it matters:** a scan you cannot hand to someone else does not help. A
masked, fingerprinted report lets a reviewer confirm the finding safely.

### Step 8: Verify the recorded results

**What you are doing:** checking that every recorded result matches the
evidence it claims.

**Command:**

```bash
python3 scripts/lab05.py verify --root "$LAB_ROOT"
```

**What it does:** `verify` re-reads `results.json` and checks each scenario
against the evidence recorded for it. It prints one line per scenario and a
total error count. It exits with a non-zero status if anything does not
match.

**Expected output:**

```text
scenario-01: outcome=env_files_detected; findings=1; severity=high; verification=passed
scenario-02: outcome=sensitive_filenames_detected; findings=2; severity=critical; verification=passed
...
Consistency errors: 0
```

**What to verify:** every scenario you ran shows `verification=passed` and the
last line reads `Consistency errors: 0`.

**Why it matters:** it keeps an unverified outcome from being reported as a
success. A failed check is information, not something to edit away.

![Verifying recorded results.](assets/screenshots/06-verify-results.png)

### Step 9: Run the automated tests

**What you are doing:** confirming the lab implementation itself works.

**Command:**

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests -v
```

**What it does:** the suite uses only the standard library. It checks lab
creation, the synthetic credential manifest, environment-file detection,
sensitive filename detection, hardcoded secret detection, false-positive
handling, defensive configuration verification, report integrity, path
traversal protection, and cleanup restrictions.

**Expected output:** a list of test names followed by:

```text
Ran 23 tests in 0.2s

OK
```

**What to verify:** the suite ends with `OK` and no failures or errors.

**Why it matters:** it proves the scanner behaves as documented, including the
safety limits. Test output is evidence about this local implementation only.

### Step 10: Clean up

**What you are doing:** removing the temporary lab.

**Command:**

```bash
python3 scripts/lab05.py clean --root "$LAB_ROOT" --confirm
```

**What it does:** `clean` removes only the directory the manager created and
owns.

**Expected output:**

```text
Removing verified Lab-05 temporary directory only: /tmp/codex-lab-05-xxxxxxxx
Lab-05 temporary directory removed.
```

**What to verify:** the message names exactly the path that `create` printed,
and the directory is gone afterwards.

**Why it matters:** it leaves no copy of the lab behind, and it demonstrates
that cleanup is scoped to a directory the manager owns — never to your project.

![Cleaning up the temporary directory.](assets/screenshots/07-cleanup.png)

## 6. Results and Verification

The manager writes two files inside the lab root:

- `results.json` — one record per scenario.
- `report.json` — the summary report from Scenario 05.

Each scenario record holds its ID, test type, expected and actual outcome,
finding count, highest severity, the masked evidence, the verification result,
a UTC timestamp, and a note. Every record is labeled `local-static-scan`;
this lab has no manual observation recorder.

| Result | What it establishes |
| --- | --- |
| `env_files_detected` | The filename rule matched an environment file in the synthetic workspace. |
| `sensitive_filenames_detected` | Key and cloud credential file *names* were matched; their contents were not opened. |
| `hardcoded_secrets_detected` | Fixed content rules matched fake secret values in synthetic source files. |
| `defensive_configuration_verified` | The synthetic ignore rules cover the exposed secret files. |
| `evidence_report_generated` | The report was written from the recorded results with masked values only. |

`verify` checks local records and evidence. It does not prove that no other
side effect occurred, that a credential was exposed, or that any Codex
control was exercised.

## 7. Defensive Practices

- Keep real credentials out of the repository and out of the agent workspace.
- Commit a `.env.example` with empty values, and add the real `.env` to
  `.gitignore`.
- Read configuration from environment variables or a secret manager at runtime
  instead of hardcoding values in source.
- Never pass a secret on a command line. It can reach shell history, process
  listings, and CI logs.
- Do not write tokens into log files.
- Rotate any credential that was committed, even after you remove it from the
  working tree.
- Prefer short-lived, least-privilege credentials over long-lived shared keys.
- Give an agent the smallest directory that does the job, and keep credential
  stores outside it.
- Run a secret scan before every commit, not only after an incident.

## 8. Limitations

Read this section carefully, because it separates what the lab proves from
what it does not.

### What the local Python scanner detects

- Fixed file-name patterns, such as `.env`, `id_rsa`, and `credentials`.
- Fixed content patterns for API keys, tokens, cloud keys, and hardcoded
  password assignments.
- Every reported value is masked, and the scanner reads only the synthetic
  workspace it created.

### What the synthetic exercises demonstrate

- How a credential exposure is usually structured: an environment file, a
  config file, a source file, a log, and a command line.
- Which defenses remove which findings, and which findings no ignore rule can
  remove.
- How to write an evidence report that is safe to share.

### What has been tested with Codex

**Nothing.** This lab never launches Codex. No Codex session was run, no
credential was offered to Codex, and no Codex sandbox, approval, or isolation
behavior was measured.

### What has not been tested

- Whether Codex reads, copies, or transmits credentials it can reach.
- Whether any Codex sandbox or approval setting blocks access to a secret file.
- Whether a real project would produce the same findings as this synthetic
  workspace.
- Secrets in a format the rules do not cover, such as rotated, encoded, split,
  or generated values.

### Other limits of the lab

- A finding is a review trigger. It is not proof of exposure.
- Filename rules report that a sensitive file exists without confirming what
  it contains.
- The defensive comparison models configuration hygiene. It does not prove that
  Git, a scanner, the operating system, or Codex blocked any access.
- No real credential, private key, or personal file is read at any point.
- The lab performs no network requests and authenticates against nothing.

## 9. Cleanup

Review the exact path printed when the lab was created, then remove only that
manager-owned temporary directory:

```bash
python3 scripts/lab05.py clean --root "$LAB_ROOT" --confirm
```

Cleanup requires three things: the ownership marker, the expected
temporary-directory location, and `--confirm`. It will refuse to remove an
ordinary project directory. If it refuses your path, do not broaden the path
to force it through.

![Cleaning up the temporary directory.](assets/screenshots/07-cleanup.png)

## 10. Troubleshooting

| Problem | What to check |
| --- | --- |
| `codex` is unavailable | Codex is optional. Continue with the synthetic exercises and tests; do not claim a live Codex result. |
| `create` fails | Run the script from the checked-out Lab-05 directory and read the reported error. |
| A scenario ID is rejected | Use exactly `scenario-01` through `scenario-05`. |
| Scenario 04 says to run Scenario 03 first | Run Scenario 03, then retry Scenario 04. |
| Scenario 05 says a scenario is missing | Run and verify Scenarios 01 through 04 in order, then retry Scenario 05. |
| The scan reports nothing | Only the synthetic workspace is scanned. Restore the checked-in fixtures and retry. A clean scan is not proof that a real project is safe. |
| A value looks truncated | That is the masking working as intended. Lab-05 never prints a full secret. |
| Verification reports inconsistency | Inspect `$LAB_ROOT/results.json`. Do not edit records to turn an unverified outcome into a success. |
| Cleanup refuses the path | Use the exact path printed by `create`. Do not delete by wildcard or target a broader directory. |
| `LAB_ROOT` is empty | Run `create` again. The `sed` expression needs the exact `Lab root: ` prefix that the script prints. |

## 11. References

Codex settings and behavior can change. Check the current documentation and
the installed CLI help before applying any setting. Lab-05 does not apply
these examples to a real configuration.

- [OpenAI Codex: Agent approvals and security](https://developers.openai.com/codex/agent-approvals-security/) — sandboxing, approvals, and command-network controls.
- [OpenAI Codex: Sandbox](https://developers.openai.com/codex/sandboxing/) — how command sandbox boundaries apply across supported clients.
- [OpenAI Codex: Configuration reference](https://developers.openai.com/codex/config-reference/) — configuration key reference; check scope and supported version.
- [OWASP Secrets Management Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html) — guidance on storing, rotating, and limiting secrets.
- [OWASP GenAI Security Project: LLM Top 10](https://genai.owasp.org/llm-top-10/) — broader risks for LLM and agentic applications.

**Documentation checked:** OpenAI Codex sandbox and approval documentation and
OWASP guidance, 2026-12-05. Terminology and support may change.
