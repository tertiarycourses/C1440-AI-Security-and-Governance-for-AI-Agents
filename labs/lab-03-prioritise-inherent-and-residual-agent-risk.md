# Lab 3 — Prioritise Inherent and Residual Agent Risk

**Course:** AI Security and Governance for AI Agents (C1440)
**Version:** v1.0 (11 August 2026)
**Topic 1:** Getting Started with AI Security and Governance for Agents
**Maps to:** LO2: Apply the A4 method and a transparent likelihood-by-impact score to prioritise agent risks, treatments and ownership
**Tools:** Python 3.10+, C1440 lab kit, CSV viewer or spreadsheet, text editor

**Suggested duration:** 45 minutes
---

## Goal

LO2: Apply the A4 method and a transparent likelihood-by-impact score to prioritise agent risks, treatments and ownership

## What You Will Do

You turn the threat paths into an owned risk view. The lab kit scores the supplied scenarios with documented 1–5 likelihood and impact values, groups them by treatment urgency and shows how proposed controls change—not erase—the residual picture.

## What You Will Build

An evidence/03-risk-register.csv and evidence/03-risk-summary.md with inherent score, planned controls, residual score, treatment, owner, assumptions and escalation threshold.

## Prerequisites

- Labs 1–2 completed.
- evidence/01-agent-system-inventory.md and evidence/02-threat-register.csv are present.

> **Data note.** Use only the supplied synthetic helpdesk data. The simulator has no network or operating-system action tools; vulnerable outcomes are recorded as dry-run evidence only. Never place a real credential, personal record or confidential instruction in a lab file, prompt, screenshot or repository.

## Steps

**1. Generate the risk register from the supplied scenarios, threat metadata and governance profile.**

```text
python labkit/agent_security_lab.py risk-register
```

**2. Open evidence/03-risk-register.csv. Verify the formula for each row: inherent_score equals likelihood multiplied by impact on a 1–25 prioritisation scale.**

```text
evidence/03-risk-register.csv
```

**3. Read the score definitions in labkit/governance_profile.json. Check that likelihood describes credible occurrence in the proposed deployment and impact describes the worst credible harm to people, data, operations or obligations.**

```text
labkit/governance_profile.json
```

**4. Select the indirect-injection row. Trace its A4 evidence: the protected asset, access path, autonomy level and dangerous action. Confirm that the assumptions match the Lab 1 inventory.**

**5. Review the proposed controls and residual score. A lower residual value is justified only when a control is implemented, testable and placed on the relevant path; wording in a policy document alone is not proof.**

**6. For every high or critical inherent risk, confirm there is a named synthetic owner and one of four treatments: avoid, reduce, transfer or accept. Acceptance must include rationale and a review date.**

**7. Generate the executive risk summary. It counts risks by band, identifies the release-blocking threshold and lists evidence still required before a limited pilot.**

```text
python labkit/agent_security_lab.py risk-summary
```

**8. Open evidence/03-risk-summary.md and compare it with the detailed CSV. Confirm the summary does not hide a high residual risk, missing owner or expired review date.**

```text
evidence/03-risk-summary.md
```

**9. Add a short Assumptions Reviewed paragraph to the summary. State that the simulator has no real connector, the proposed pilot remains synthetic, and any future tool, data or autonomy change triggers a fresh review.**

**10. Run the risk check. It recalculates scores and confirms owners, treatments and thresholds are complete.**

```text
python labkit/agent_security_lab.py risk-register --check
```

## Test It

The risk check reports RISK_REGISTER_OK, every scenario has valid inherent and residual scores, owner, treatment and review condition, and the summary explicitly holds any release whose residual score exceeds the configured threshold.

## Checkpoint

Keep the risk register and summary. Labs 4–6 will supply the control and test evidence referenced by the residual-risk decisions.

## Troubleshooting

- **A score feels too precise** — Treat the number as a prioritisation aid, record the assumption and discuss a plausible range or scenario sensitivity.
- **Residual risk was reduced without evidence** — Restore the earlier score or name the control test that must pass before reduction is justified.
- **No one owns a cross-functional risk** — Name one accountable decision owner and list supporting roles separately; a committee name alone is not accountability.

## Challenge

Re-score one scenario for a production agent with real customer data and email authority, then explain which A4 dimension changed the priority most.

## Reflection

What evidence would persuade the accountable owner that a residual-risk reduction is real rather than optimistic?

---

[← Lab 2](lab-02-trace-prompt-injection-and-data-leakage-paths.md) · [Lab 4 →](lab-04-enforce-layered-guardrails-and-human-approvals.md)
