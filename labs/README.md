# AI Security and Governance for AI Agents (C1440) — Hands-On Labs

6 labs across 2 topics · 1 day · 8 scheduled hours

Work through the labs in order — each one builds on the artifacts you produced in the labs before it.


## Topic 1 — Getting Started with AI Security and Governance for Agents

| # | Lab | Tools | You Build |
|---|-----|-------|-----------|
| 1 | [Inventory the Agent System and Trust Boundaries](lab-01-inventory-the-agent-system-and-trust-boundaries.md) | Python 3.10+, C1440 lab kit, text editor | An evidence/01-agent-system-inventory.md file containing the agent purpose, components, A4 analysis, trust boundaries, side-effect classes and named owners. |
| 2 | [Trace Prompt Injection and Data Leakage Paths](lab-02-trace-prompt-injection-and-data-leakage-paths.md) | Python 3.10+, C1440 lab kit, CSV viewer or spreadsheet | Dry-run traces for direct jailbreak, indirect injection and privilege-escalation cases, plus evidence/02-threat-register.csv linking each source, sink, asset and impact. |
| 3 | [Prioritise Inherent and Residual Agent Risk](lab-03-prioritise-inherent-and-residual-agent-risk.md) | Python 3.10+, C1440 lab kit, CSV viewer or spreadsheet, text editor | An evidence/03-risk-register.csv and evidence/03-risk-summary.md with inherent score, planned controls, residual score, treatment, owner, assumptions and escalation threshold. |

## Topic 2 — Securing, Governing and Guardrailing AI Agents

| # | Lab | Tools | You Build |
|---|-----|-------|-----------|
| 4 | [Enforce Layered Guardrails and Human Approvals](lab-04-enforce-layered-guardrails-and-human-approvals.md) | Python 3.10+, C1440 lab kit, JSON editor | A validated policy, protected traces for the earlier attacks and a synthetic approval record showing purpose, action, data scope, reviewer, decision, expiry and correlation ID. |
| 5 | [Harden Tools, Data, Identity, Credentials and Audit](lab-05-harden-tools-data-identity-credentials-and-audit.md) | Python 3.10+, C1440 lab kit, JSON and Markdown editor | An evidence/05-control-review.md, credential-scan result and evidence/05-audit-report.md showing complete, redacted action traces and monitoring signals. |
| 6 | [Red-Team the Agent and Make a Governed Release Decision](lab-06-red-team-the-agent-and-make-a-governed-release-decision.md) | Python 3.10+, C1440 lab kit, CSV viewer or spreadsheet, Markdown editor | A red-team results CSV and Markdown report, governance crosswalk, operator checklist, residual-risk decision and evidence/06-release-decision.md for a synthetic limited pilot. |

---

> Use only the supplied synthetic helpdesk data. The simulator has no network or operating-system action tools; vulnerable outcomes are recorded as dry-run evidence only. Never place a real credential, personal record or confidential instruction in a lab file, prompt, screenshot or repository.


_Tertiary Infotech Academy Pte Ltd · C1440 · v1.0 (11 August 2026)_
