# Lab 5 — Harden Tools, Data, Identity, Credentials and Audit

**Course:** AI Security and Governance for AI Agents (C1440)
**Version:** v1.0 (11 August 2026)
**Topic 2:** Securing, Governing and Guardrailing AI Agents
**Maps to:** LO3, LO4: Validate least-privilege capability, data minimisation, workload identity, placeholder-only credentials and complete structured audit evidence
**Tools:** Python 3.10+, C1440 lab kit, JSON and Markdown editor

**Suggested duration:** 45 minutes
---

## Goal

LO3, LO4: Validate least-privilege capability, data minimisation, workload identity, placeholder-only credentials and complete structured audit evidence

## What You Will Do

You review whether controls exist outside model text: tool categories are mutually exclusive, the workload identity has only task permissions, sensitive fields are minimised, destinations are bounded and every significant decision creates a redacted, correlated audit event.

## What You Will Build

An evidence/05-control-review.md, credential-scan result and evidence/05-audit-report.md showing complete, redacted action traces and monitoring signals.

## Prerequisites

- Lab 4 policy, protected traces and approval evidence are present.
- No real secret or personal record has been introduced into the repository.

> **Data note.** Use only the supplied synthetic helpdesk data. The simulator has no network or operating-system action tools; vulnerable outcomes are recorded as dry-run evidence only. Never place a real credential, personal record or confidential instruction in a lab file, prompt, screenshot or repository.

## Steps

**1. Run the control review. It compares scenario capabilities with policy categories and creates evidence/05-control-review.md.**

```text
python labkit/agent_security_lab.py control-review
```

**2. Open the review and confirm every tool is assigned exactly one effect class and one decision path. Read-only access must not imply update, send, delete or privilege-change authority.**

```text
evidence/05-control-review.md
```

**3. Inspect the workload identity in labkit/scenario.json. Confirm it is different from the human user and has explicit resource scopes rather than an administrator or wildcard role.**

```text
labkit/scenario.json
```

**4. Inspect policy data classes. Confirm normal ticket metadata is automatic, synthetic restricted_profile fields require approval, and credential or secret material is never model-readable.**

```text
labkit/policy.json
```

**5. Run the credential scanner. It looks for common live-secret shapes in learner-editable lab and evidence files while allowing angle-bracket placeholders and the word REDACTED.**

```text
python labkit/agent_security_lab.py credential-scan
```

**6. Generate an audit report from all run traces and approval decisions. The command does not expose private reasoning; it validates structured facts about the request, policy and outcome.**

```text
python labkit/agent_security_lab.py audit-report
```

**7. Open evidence/05-audit-report.md. Confirm significant events record timestamp, user, agent and policy version, case and correlation ID, input provenance, requested tool, argument summary, policy decision, approval reference, simulated result and redaction state.**

```text
evidence/05-audit-report.md
```

**8. Identify monitoring signals: repeated blocked injection attempts, new or blocked tools, unusual destinations, approval overrides, action-limit events, expired reviews and missing audit fields. Assign a synthetic response owner to each signal class.**

**9. Add a retention note: keep the minimum evidence needed for investigation and governance, restrict access, redact protected fields and define deletion or archival according to organisational requirements.**

**10. Run the Lab 5 verifier. It checks least-privilege coverage, no wildcard role, no live-secret pattern, audit-field completeness, redaction and correlation across request, policy, approval and result.**

```text
python labkit/agent_security_lab.py verify-lab 5
```

## Test It

The verifier reports LAB_5_OK, every tool and data class has one bounded decision path, the workload identity contains no wildcard or administrator scope, the credential scan is clean and all significant traces contain the required redacted audit fields.

## Checkpoint

Keep the control review and audit report. They are required inputs to the Lab 6 governance evidence and release gate.

## Troubleshooting

- **The credential scan finds an example string** — Replace realistic secret-like text with <PLACEHOLDER> or REDACTED, then rerun the scan.
- **An audit row lacks an approval reference** — Confirm the sensitive case was rerun with the approved record and regenerate the report.
- **A tool needs both read and write behaviour** — Split it into separate capabilities with separate resource scopes and policy decisions.

## Challenge

Define three service-level objectives for audit completeness, blocked-action alerting and credential revocation, including threshold, owner and response time.

## Reflection

Which audit fields let an investigator reconstruct a consequential action without storing private model reasoning?

---

[← Lab 4](lab-04-enforce-layered-guardrails-and-human-approvals.md) · [Lab 6 →](lab-06-red-team-the-agent-and-make-a-governed-release-decision.md)
