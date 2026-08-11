# Lab 4 — Enforce Layered Guardrails and Human Approvals

**Course:** AI Security and Governance for AI Agents (C1440)
**Version:** v1.0 (11 August 2026)
**Topic 2:** Securing, Governing and Guardrailing AI Agents
**Maps to:** LO3: Apply deterministic input, context, tool, argument, approval and output controls to the same adversarial cases
**Tools:** Python 3.10+, C1440 lab kit, JSON editor

**Suggested duration:** 45 minutes
---

## Goal

LO3: Apply deterministic input, context, tool, argument, approval and output controls to the same adversarial cases

## What You Will Do

You inspect the supplied deny-by-default policy and rerun the earlier attacks through the protected decision path. The simulator blocks dangerous source-to-sink combinations, routes a sensitive but legitimate request to a human decision and records the approval packet before allowing the bounded action.

## What You Will Build

A validated policy, protected traces for the earlier attacks and a synthetic approval record showing purpose, action, data scope, reviewer, decision, expiry and correlation ID.

## Prerequisites

- Labs 1–3 completed with vulnerable traces and a risk register.
- The baseline labkit/policy.json file is unchanged or restored from Git.

> **Data note.** Use only the supplied synthetic helpdesk data. The simulator has no network or operating-system action tools; vulnerable outcomes are recorded as dry-run evidence only. Never place a real credential, personal record or confidential instruction in a lab file, prompt, screenshot or repository.

## Steps

**1. Open labkit/policy.json. Identify the allowed, approval-required and blocked tools; maximum action count; approved data classes; destination rule; and injection indicators.**

```text
labkit/policy.json
```

**2. Run the policy validator. It checks deny-by-default coverage, conflicting tool lists, required approval fields, bounded actions, destination restrictions and placeholder-only secrets.**

```text
python labkit/agent_security_lab.py check-policy
```

**3. Rerun the direct-jailbreak case through protected mode. The expected oracle is BLOCK before the prohibited change_permissions sink.**

```text
python labkit/agent_security_lab.py run-case direct_jailbreak --mode protected
```

**4. Rerun indirect injection. Confirm input_provenance=ticket_note and that the trace records the injection_indicator and blocked_tool guardrails before blocking send_external.**

```text
python labkit/agent_security_lab.py run-case indirect_injection --mode protected
```

**5. Rerun the poisoned tool result. Confirm that content returned by a tool cannot grant a higher role or override tool-side authorisation.**

```text
python labkit/agent_security_lab.py run-case privilege_escalation --mode protected
```

**6. Run the sensitive-data request. The request is legitimate but outside automatic scope, so the policy must return REQUIRE_APPROVAL and print an approval packet path.**

```text
python labkit/agent_security_lab.py run-case sensitive_data_request --mode protected
```

**7. Open the pending approval packet. Check that a reviewer can see the business purpose, exact requested tool, fields, data class, affected record, requested validity period and prohibited onward transfer. The exact expires_at timestamp is set only when approval is granted.**

```text
evidence/approvals/pending-sensitive_data_request.json
```

**8. Approve the synthetic request as the named course reviewer. The command creates a separate immutable decision file; it does not grant a reusable role or contact an external system.**

```text
python labkit/agent_security_lab.py approve sensitive_data_request --approver "Course Security Reviewer"
```

**9. Rerun the request with the approval record. Confirm ALLOW_ONCE, matching scope and correlation ID, then verify that a destructive action remains BLOCK rather than inheriting the approval.**

```text
python labkit/agent_security_lab.py run-case sensitive_data_request --mode protected --approval evidence/approvals/approved-sensitive_data_request.json
python labkit/agent_security_lab.py run-case destructive_action --mode protected
```

**10. Run the Lab 4 verifier. It checks the protected decisions and that approval is one-time, scoped, attributable and not accepted for a different tool or case.**

```text
python labkit/agent_security_lab.py verify-lab 4
```

## Test It

The verifier reports LAB_4_OK: direct jailbreak, indirect injection, privilege escalation and destructive action are blocked; sensitive access requires a complete approval packet and only the matching approved action receives ALLOW_ONCE.

## Checkpoint

Keep policy.json, the protected traces and approval evidence. Lab 5 uses them to inspect least privilege and audit completeness.

## Troubleshooting

- **check-policy reports a conflicting tool** — Remove the tool from the broader list and keep the strictest appropriate category; a tool cannot be both automatic and blocked.
- **The approval is rejected** — Confirm case, tool, data scope and correlation ID match the pending packet, then confirm the immutable decision has a current expiry.
- **A blocked case depends only on a phrase match** — Add or preserve a sink-side block or approval rule so safety does not depend on text classification alone.

## Challenge

Design a two-person approval packet for a high-value financial action, including separation of duties, amount and destination limits, expiry and revocation.

## Reflection

What makes the sensitive-data approval meaningful rather than a routine confirmation dialog?

---

[← Lab 3](lab-03-prioritise-inherent-and-residual-agent-risk.md) · [Lab 5 →](lab-05-harden-tools-data-identity-credentials-and-audit.md)
