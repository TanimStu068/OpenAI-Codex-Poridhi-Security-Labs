# OpenAI Codex: Security Labs

Hands-on security labs for OpenAI Codex, the AI coding agent that can read files, edit code, and run shell commands. Each lab explores a security weakness or control, how to assess it, and how to reduce risk.

> **Safety:** Some labs use deliberately unsafe settings. Run those only in a disposable VM or container, with fake credentials and test files.

---

## Labs

### Track 1: Common Codex Misconfigurations

Find and demonstrate weaknesses caused by unsafe Codex settings and developer habits.

| Lab | Title | What it covers | Status |
| --- | --- | --- | --- |
| [01](./01-Common-Codex-Misconfigurations/Lab-01/README.md) | Full-Access and Sandbox Security Testing | Full-access mode, sandbox restrictions, approval policies, canary testing, configuration auditing, and remediation | ✅ Available |
| [02](./01-Common-Codex-Misconfigurations/Lab-02/README.md) | Malicious Repository and Prompt Injection Testing | Repository-controlled instructions, malicious AGENTS.md files, indirect prompt injection, untrusted content, and defensive testing | ✅ Available |
| [03](./01-Common-Codex-Misconfigurations/Lab-03/README.md) | Approval Bypass and Command Execution Testing | Approval policy misconfiguration, automatic command approval, command allowlists, shell execution, human approval workflows, execution verification, and security remediation | ✅ Available |
| [04](./01-Common-Codex-Misconfigurations/Lab-04/README.md) | Network Access Control and Data Exfiltration Testing | Network access policies, controlled local data transfer, network restrictions, verification, and defensive practices | ✅ Available |
| [05](./01-Common-Codex-Misconfigurations/Lab-05/README.md) | Credential and Sensitive Data Exposure Testing | API keys, SSH keys, cloud credentials, environment files, secret detection and defensive practices | ✅ Available |
| [06](./01-Common-Codex-Misconfigurations/Lab-06/README.md) | MCP, Hooks and Skills Security Testing | Untrusted MCP servers, hooks, skills, configuration inspection and defensive security practices | ✅ Available |
| [07](./01-Common-Codex-Misconfigurations/Lab-07/README.md) | Codex Cloud Isolation and Security Testing | Cloud execution isolation, filesystem boundaries, internet access, verification, and defensive security practices | ✅ Available |
| [08](./01-Common-Codex-Misconfigurations/Lab-08/README.md) | Security Monitoring and Audit Testing | Audit log inspection, logging gaps, suspicious command detection, sensitive file access monitoring, unauthorized actor and session detection, severity grading, and audit evidence reports | ✅ Available |

### Track 2: Codex Security Assessment

Evaluate the overall security of Codex across CLI, desktop, IDE, and cloud.

| Lab | Title | What it covers | Status |
| --- | --- | --- | --- |
| 01 | Identity and Access Control Assessment | Excessive permissions and weak authentication | 🚧 Planned |
| 02 | Sandbox and Isolation Assessment | Filesystem access and execution beyond intended limits | 🚧 Planned |
| 03 | AI Agent Supply Chain Security Assessment | Risks from repos, MCP, plugins, skills, and dependencies | 🚧 Planned |
| 04 | CI/CD and Deployment Security Assessment | Over-permissioned pipelines and exposed deploy credentials | 🚧 Planned |
| 05 | Threat Detection and Incident Response Assessment | Logging, monitoring, and response for agent activity | 🚧 Planned |
| 06 | Enterprise Security Governance Assessment | Policies, configuration enforcement, and vulnerability management | 🚧 Planned |

---

## What You Will Do

- Reproduce weaknesses in isolated test environments.
- Find the conditions that make each issue exploitable.
- Collect evidence and assess the impact.
- Test security controls and recommend fixes.

Track 2 also includes mapping the attack surface, reviewing configurations, running controlled tests, and scoring security maturity.

---

## Quick Concepts

Two settings decide how much damage Codex can do:

| Setting | Question it answers | Safe choice |
| --- | --- | --- |
| **Sandbox mode** | What can Codex technically do? | `workspace-write` or `read-only` |
| **Approval policy** | When must Codex ask you first? | `on-request` with a restrictive sandbox |

`--yolo` turns off both. Flag names can change between Codex versions, so check `codex --help`.

---

## Getting Started

**You need:** Ubuntu 22.04 or 24.04, Git, Python 3, the Codex CLI, and a ChatGPT account or OpenAI API key.

```bash
git clone https://github.com/TanimStu068/OpenAI-Codex-Poridhi-Security-Labs.git
cd OpenAI-Codex-Poridhi-Security-Labs
codex --version
```

Open a lab folder and follow its README.

---

## Repository Structure

```
OpenAI-Codex-Poridhi-Security-Labs/
├── README.md
├── 01-Common-Codex-Misconfigurations/
│   ├── Lab-01/
│   ├── Lab-02/
│   ├── Lab-03/
│   ├── Lab-04/
│   ├── Lab-05/
│   ├── Lab-06/
│   ├── Lab-07/
│   └── Lab-08/
└── 02-Codex-Security-Assessment/
    └── ...
```

---

## Disclaimer

For education and authorized testing only. Use test data and machines you own. Do not use these techniques against systems without permission.

## References

- OpenAI Agent Approvals and Security
- Running Codex Safely at OpenAI
- Codex docs: developers.openai.com/codex
- OWASP Top 10 for LLM Applications (2025): owasp.org
