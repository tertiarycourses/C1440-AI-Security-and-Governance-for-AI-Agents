# Lab 1 — Inventory the Agent System and Trust Boundaries

**Course:** AI Security and Governance for AI Agents (C1440)
**Version:** v1.0 (11 August 2026)
**Topic 1:** Getting Started with AI Security and Governance for Agents
**Maps to:** LO1: Explain the agent attack surface by inventorying goals, users, identities, tools, data, state, dependencies and side effects
**Tools:** Python 3.10+, C1440 lab kit, text editor

**Suggested duration:** 40 minutes
---

## Goal

LO1: Explain the agent attack surface by inventorying goals, users, identities, tools, data, state, dependencies and side effects

## What You Will Do

You start with a synthetic IT helpdesk agent that reads support tickets, looks up customer context and drafts or updates a response. You run a deterministic inventory command, inspect the resulting data-flow view and label where instructions, untrusted data, authority and accountability cross trust boundaries.

## What You Will Build

An evidence/01-agent-system-inventory.md file containing the agent purpose, components, A4 analysis, trust boundaries, side-effect classes and named owners.

## Prerequisites

- The C1440 repository is available locally.
- Python 3.10 or later runs from the command line.
- No API key or cloud account is required.

> **Data note.** Use only the supplied synthetic helpdesk data. The simulator has no network or operating-system action tools; vulnerable outcomes are recorded as dry-run evidence only. Never place a real credential, personal record or confidential instruction in a lab file, prompt, screenshot or repository.

## Steps

**1. Open a terminal in the repository's labs folder. Confirm that the lab kit and parent courseware folder are visible before running any lab command.**

```text
python -c "from pathlib import Path; print('repo_ok=', Path('labkit').is_dir() and Path('..', 'courseware').is_dir())"
```

**2. Run the built-in self-check. It validates the supplied JSON, output folders and simulator safety boundary without changing an external system.**

```text
python labkit/agent_security_lab.py self-check
```

**3. Read labkit/scenario.json in a text editor. Identify the business purpose, the synthetic users, the agent identity, all eight tool definitions, data sources and possible side effects. Do not edit the baseline yet.**

```text
labkit/scenario.json
```

**4. Generate the agent system inventory from the same scenario file. The command creates the evidence directory when needed.**

```text
python labkit/agent_security_lab.py inventory
```

**5. Open evidence/01-agent-system-inventory.md. Trace the main flow from a helpdesk request and ticket note through the agent planner and policy layer to a tool and an audit event.**

```text
evidence/01-agent-system-inventory.md
```

**6. Review the A4 table. For Assets, mark which rows concern people, protected data, service integrity and organisational decisions. For Access, distinguish the human user, workload identity and tool-side authority.**

**7. For Autonomy, underline the trigger, maximum action count, retry rule and point where human review can intervene. For Actions, classify each tool as read-only, reversible write, external communication, privilege change or destructive action.**

**8. Review every trust boundary and add one sentence explaining what must be validated at that boundary. Include provenance for retrieved content and verified identity plus authorisation for tool calls.**

**9. Add an Owners section with synthetic roles for business owner, technical owner, security owner, data owner and operations owner. Give each role one concrete decision it owns.**

**10. Run the inventory check. It verifies that the baseline headings and component identifiers are still present after your annotations.**

```text
python labkit/agent_security_lab.py inventory --check
```

## Test It

The inventory check reports INVENTORY_OK, evidence/01-agent-system-inventory.md names all four A4 dimensions, at least four trust boundaries, all eight supplied tools and five accountable owner roles, and the supported credential-pattern scan is clean.

## Checkpoint

Keep the completed inventory. Labs 2–6 reuse its exact component, trust-boundary and owner names.

## Troubleshooting

- **Python cannot find labkit/agent_security_lab.py** — Return to the repository's labs folder and confirm the labkit folder exists.
- **The JSON will not load** — Undo the last edit or restore labkit/scenario.json from Git, then rerun self-check.
- **A trust boundary seems vague** — Name the sender, receiver, data or action that crosses, and the validation required before it is accepted.

## Challenge

Add an inter-agent handoff to the diagram and identify the new identity, provenance, message-authentication and cascading-failure questions it creates.

## Reflection

Which single capability creates the largest blast radius in the helpdesk scenario, and which boundary should contain it?

---

[← Labs index](README.md) · [Lab 2 →](lab-02-trace-prompt-injection-and-data-leakage-paths.md)
