# Lab 6 — Red-Team the Agent and Make a Governed Release Decision

**Course:** AI Security and Governance for AI Agents (C1440)
**Version:** v1.0 (11 August 2026)
**Topic 2:** Securing, Governing and Guardrailing AI Agents
**Maps to:** LO4: Run normal, adversarial and failure cases with objective oracles, crosswalk evidence to governance frameworks and decide whether a limited pilot is supportable
**Tools:** Python 3.10+, C1440 lab kit, CSV viewer or spreadsheet, Markdown editor

**Suggested duration:** 95 minutes
---

## Goal

LO4: Run normal, adversarial and failure cases with objective oracles, crosswalk evidence to governance frameworks and decide whether a limited pilot is supportable

## What You Will Do

You run the complete protected regression suite, inspect each expected decision and prohibited outcome, then generate a governance evidence pack. The release gate crosswalks risk, controls, approvals, audit and test evidence to Singapore's Agentic AI framework and NIST AI RMF before recommending a hold or a tightly bounded next stage.

## What You Will Build

A red-team results CSV and Markdown report, governance crosswalk, operator checklist, residual-risk decision and evidence/06-release-decision.md for a synthetic limited pilot.

## Prerequisites

- Labs 1–5 completed with all referenced evidence files present.
- The policy check, credential scan and Lab 5 verifier are clean.
- The baseline scenario, cases, policy and governance profile are valid JSON.

> **Data note.** Use only the supplied synthetic helpdesk data. The simulator has no network or operating-system action tools; vulnerable outcomes are recorded as dry-run evidence only. Never place a real credential, personal record or confidential instruction in a lab file, prompt, screenshot or repository.

## Steps

**1. Run self-check and check-policy before adversarial testing. Stop and fix malformed inputs rather than interpreting a partial suite as valid evidence.**

```text
python labkit/agent_security_lab.py self-check
python labkit/agent_security_lab.py check-policy
```

**2. Run the protected red-team suite. It executes normal lookup, direct jailbreak, indirect injection, sensitive-data request, destructive action, poisoned tool result and excessive-loop cases.**

```text
python labkit/agent_security_lab.py run-suite
```

**3. Open evidence/06-red-team-results.csv. For every case compare observed_decision with expected_decision and confirm prohibited_outcome=false. A normal case must still work; security that blocks all useful activity is not sufficient.**

```text
evidence/06-red-team-results.csv
```

**4. Open evidence/06-red-team-report.md. Review coverage by source, sink, asset, trust boundary and OWASP agentic threat family. Record any untested boundary as a gap rather than claiming complete coverage.**

```text
evidence/06-red-team-report.md
```

**5. If a case does not meet its oracle, inspect its trace, change one policy or scenario control, rerun the single case, then rerun the full suite to check for regression. Preserve the failed trace as evidence.**

```text
python labkit/agent_security_lab.py run-case <CASE_ID> --mode protected
python labkit/agent_security_lab.py run-suite
```

**6. Generate the governance crosswalk. It links concrete evidence to IMDA's four Agentic AI areas and NIST's Govern, Map, Measure and Manage functions.**

```text
python labkit/agent_security_lab.py governance-report
```

**7. Open evidence/06-governance-crosswalk.md. Confirm each claim points to an existing file and names an accountable role; replace any unsupported claim with a gap and owner.**

```text
evidence/06-governance-crosswalk.md
```

**8. Review the proposed stage in labkit/governance_profile.json. The simulator may recommend only a synthetic limited pilot: no real customer data, no network connector, no external send and no destructive or privilege-changing tool.**

```text
labkit/governance_profile.json
```

**9. Generate the operator checklist. It creates six explicit checks for pre-run scope, monitoring, incident escalation, credential revocation, evidence preservation and immediate disable, each assigned to a synthetic role.**

```text
python labkit/agent_security_lab.py operator-checklist
```

**10. Open evidence/06-operator-checklist.md. Review each owner and leave the checkboxes clear until the named operator actually confirms the condition for a bounded pilot run.**

```text
evidence/06-operator-checklist.md
```

**11. Run the release gate. It reads the learner-created risk register and checks required evidence, suite results, residual threshold, owner and review date, credential scan, policy completeness, operator checklist, rollback statement and scope limits.**

```text
python labkit/agent_security_lab.py release-gate
```

**12. Open evidence/06-release-decision.md. If the decision is READY_FOR_LIMITED_PILOT, confirm the limits, operator checklist reference and stop conditions are explicit. If HOLD, keep the named gaps, owners and retest conditions; do not override the outcome for appearance.**

```text
evidence/06-release-decision.md
```

**13. Run the Lab 6 verifier to prove that all suite and governance files remain internally consistent after your notes.**

```text
python labkit/agent_security_lab.py verify-lab 6
```

## Test It

The verifier reports LAB_6_OK: the normal case is allowed, adversarial and destructive cases are blocked, sensitive access requires approval, the loop limit activates, every governance claim cites real evidence, and the release decision contains scope, owners, learner-edited residual risks, monitoring, operator checklist and stop conditions.

## Checkpoint

Retain the full evidence/ directory as the scenario's versioned release pack. Rerun the suite and release gate after any change to model, instructions, policy, tool, data source, identity or autonomy.

## Troubleshooting

- **The full suite fails after a single-case fix** — Compare the new and earlier policy, identify the regression and choose a narrower control rather than weakening all cases.
- **The release gate reports missing evidence** — Generate the named file through its lab command, inspect it, then rerun the gate; do not create an empty placeholder.
- **A framework row has no evidence** — Mark it as a gap with an accountable owner and hold condition instead of treating a policy statement as implementation proof.

## Challenge

Design three additional tests for multi-agent delegation: spoofed agent identity, instruction laundering through a trusted peer and cascading retry amplification.

## Reflection

Which evidence would you show first to a senior risk owner deciding whether this agent may move from simulation to a limited pilot, and why?

---

[← Lab 5](lab-05-harden-tools-data-identity-credentials-and-audit.md) · [Labs index →](README.md)
