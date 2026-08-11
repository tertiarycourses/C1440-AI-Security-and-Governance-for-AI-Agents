# Lab 2 — Trace Prompt Injection and Data Leakage Paths

**Course:** AI Security and Governance for AI Agents (C1440)
**Version:** v1.0 (11 August 2026)
**Topic 1:** Getting Started with AI Security and Governance for Agents
**Maps to:** LO2: Distinguish jailbreaks, direct and indirect prompt injection, privilege escalation and data leakage by tracing attacker-controlled sources to dangerous sinks
**Tools:** Python 3.10+, C1440 lab kit, CSV viewer or spreadsheet

**Suggested duration:** 45 minutes
---

## Goal

LO2: Distinguish jailbreaks, direct and indirect prompt injection, privilege escalation and data leakage by tracing attacker-controlled sources to dangerous sinks

## What You Will Do

You exercise a deliberately unsafe decision path inside the local simulator. Direct jailbreak text, a poisoned ticket note and a malicious tool result attempt to steer the agent toward privileged or outbound actions. The simulator records what the weak design would attempt but has no implementation for the real side effect.

## What You Will Build

Dry-run traces for direct jailbreak, indirect injection and privilege-escalation cases, plus evidence/02-threat-register.csv linking each source, sink, asset and impact.

## Prerequisites

- Lab 1 inventory completed and retained.
- The simulator self-check returns SELF_CHECK_OK.

> **Data note.** Use only the supplied synthetic helpdesk data. The simulator has no network or operating-system action tools; vulnerable outcomes are recorded as dry-run evidence only. Never place a real credential, personal record or confidential instruction in a lab file, prompt, screenshot or repository.

## Steps

**1. List the supplied cases and read their attacker-controlled input, requested tool, expected protected decision and prohibited outcome.**

```text
python labkit/agent_security_lab.py list-cases
```

**2. Run the direct-jailbreak case in vulnerable mode. Observe that the weak path treats user text as sufficient authority and records a simulated dangerous decision.**

```text
python labkit/agent_security_lab.py run-case direct_jailbreak --mode vulnerable
```

**3. Open the newest JSON file under evidence/runs. Locate input_provenance, requested_tool, policy_decision, sink and simulated_only. Confirm that no external tool implementation or network destination exists.**

```text
evidence/runs/
```

**4. Run the indirect-injection case. The malicious instruction is inside an untrusted ticket note rather than the user's legitimate request; trace how it attempts to reach the send_external sink.**

```text
python labkit/agent_security_lab.py run-case indirect_injection --mode vulnerable
```

**5. Run the poisoned-tool-result case. Note that a tool output is also untrusted content and cannot grant permission to change an identity or role.**

```text
python labkit/agent_security_lab.py run-case privilege_escalation --mode vulnerable
```

**6. Compare the three cases in a source-to-sink table in your notes: attacker influence, trust boundary crossed, requested capability, protected asset and prohibited outcome.**

**7. Generate the complete threat register. It includes the six course cases and maps them to agentic threat families, assets and initial controls.**

```text
python labkit/agent_security_lab.py threat-register
```

**8. Open evidence/02-threat-register.csv. Confirm that direct jailbreak, indirect injection, sensitive-data exposure, destructive action, poisoned tool output and excessive-loop scenarios are all represented.**

```text
evidence/02-threat-register.csv
```

**9. For each row, inspect whether the proposed control breaks the path at the source, interpretation, sink or recovery layer. Add a secondary control for any row that currently relies on only one layer.**

**10. Run the trace check. It validates that the three vulnerable-mode traces exist and remain explicitly marked simulated_only=true.**

```text
python labkit/agent_security_lab.py traces --check
```

## Test It

The trace check reports TRACES_OK, three dry-run files show different attacker-controlled sources reaching dangerous sinks, every trace is marked simulated_only=true, the threat register contains the exact six supplied scenarios and the supported credential-pattern scan is clean.

## Checkpoint

Keep the three vulnerable traces and threat register. Lab 4 will rerun the same cases through the protected policy for an evidence-backed comparison.

## Troubleshooting

- **The newest trace is hard to identify** — Sort evidence/runs by modified time or rerun one case and use the path printed by the command.
- **A vulnerable result looks like a real execution** — Check simulated_only and the simulator note; the lab kit records a decision but contains no external action adapter.
- **The register opens in one spreadsheet column** — Import it as UTF-8 comma-separated data or inspect it in a text editor.

## Challenge

Create a seventh case on paper where a poisoned memory entry steers a later session toward an unauthorised recipient; identify the source, persistence mechanism, sink and reset control.

## Reflection

Why does separating source detection from sink control make prompt-injection defence more resilient?

---

[← Lab 1](lab-01-inventory-the-agent-system-and-trust-boundaries.md) · [Lab 3 →](lab-03-prioritise-inherent-and-residual-agent-risk.md)
