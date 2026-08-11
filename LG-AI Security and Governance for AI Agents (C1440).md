# AI Security and Governance for AI Agents (C1440) — Learner Guide

**Course Code:** C1440  |  **Conducted by:** Tertiary Infotech Academy Pte Ltd (UEN 201200696W)  |  **Version v1.0 · 11 August 2026**

## Contents

- [Introduction](#introduction)
- [Course Learning Outcomes](#course-learning-outcomes)
- [Before You Start — Preparation](#before-you-start--preparation)
- [Topic 01 — Getting Started with AI Security and Governance for Agents](#topic-01--getting-started-with-ai-security-and-governance-for-agents)
  - [Lab 1 — Inventory the Agent System and Trust Boundaries](#lab-1--inventory-the-agent-system-and-trust-boundaries)
  - [Lab 2 — Trace Prompt Injection and Data Leakage Paths](#lab-2--trace-prompt-injection-and-data-leakage-paths)
  - [Lab 3 — Prioritise Inherent and Residual Agent Risk](#lab-3--prioritise-inherent-and-residual-agent-risk)
  - [Topic 01 Recap — Getting Started with AI Security and Governance for Agents](#topic-01-recap--getting-started-with-ai-security-and-governance-for-agents)
- [Topic 02 — Securing, Governing and Guardrailing AI Agents](#topic-02--securing-governing-and-guardrailing-ai-agents)
  - [Lab 4 — Enforce Layered Guardrails and Human Approvals](#lab-4--enforce-layered-guardrails-and-human-approvals)
  - [Lab 5 — Harden Tools, Data, Identity, Credentials and Audit](#lab-5--harden-tools-data-identity-credentials-and-audit)
  - [Lab 6 — Red-Team the Agent and Make a Governed Release Decision](#lab-6--red-team-the-agent-and-make-a-governed-release-decision)
  - [Topic 02 Recap — Securing, Governing and Guardrailing AI Agents](#topic-02-recap--securing-governing-and-guardrailing-ai-agents)
- [Wrap-Up — From Agent Demo to Governed Deployment](#wrap-up--from-agent-demo-to-governed-deployment)
- [Next Steps](#next-steps)
- [Glossary](#glossary)
- [References and Further Reading](#references-and-further-reading)


## Introduction

This Learner Guide is the self-contained study text for AI Security and Governance for AI Agents (C1440). It explains how agent goals, tools, memory, data and autonomy create new security and governance responsibilities before guiding you through one connected, synthetic helpdesk scenario.

The practical lab kit uses only Python's standard library and performs no real network, credential, customer-record or system-changing action. Unsafe behaviours are represented as simulated decisions so you can inspect source-to-sink risk, guardrails, approvals, audit trails and release evidence safely.


## Course Learning Outcomes

- LO1: Explain how autonomy, tools, memory and external data change the attack surface and governance needs of an AI agent.
- LO2: Identify prompt injection, data leakage, privilege, tool, memory and cascading-failure risks, then prioritise them with a traceable risk method.
- LO3: Design layered guardrails, meaningful human approvals and least-privilege controls for agent tools, data, identities and credentials.
- LO4: Build a monitoring, red-team and governance evidence pack that supports a responsible staged deployment decision.


## Before You Start — Preparation

**What you need**

- Windows, macOS or Linux laptop with Python 3.10 or later.
- A current browser and a plain-text editor such as Visual Studio Code, Notepad or TextEdit in plain-text mode.
- The C1440 repository cloned or downloaded to a local training folder.
- No API key, cloud account or real organisation data is required.

**Verify your setup**

Open a terminal in the repository's labs folder, then confirm Python and run the lab kit's built-in self-check.

```bash
python --version
python labkit/agent_security_lab.py self-check
```

**Conventions used in every lab**

- Run commands from the repository's labs folder unless a step states otherwise.
- Use the supplied synthetic scenario and placeholder identities only; never paste a real secret or customer record.
- A vulnerable-mode result describes what an unsafe design would attempt inside the simulator; it never performs the real side effect.
- Keep generated evidence in evidence/ so each later lab can extend the same review pack.
- Review JSON in a text editor, preserve valid commas and quotation marks, and rerun self-check after an edit.


## Topic 01 — Getting Started with AI Security and Governance for Agents

Agent architecture · threat and failure modes · prompt injection and data leakage · risk analysis

**Key concepts**

- An agent combines a model with goals, memory, tools, data and an execution loop; every added capability creates another trust boundary and possible side effect.
- Security protects confidentiality, integrity and availability; safety constrains harmful outcomes; governance assigns decisions, evidence, accountability and review across the lifecycle.
- Agentic risks include behaviour hijacking, tool misuse, identity and privilege abuse, supply-chain compromise, memory poisoning, unsafe inter-agent communication and cascading failures.
- Direct prompt injection arrives through a user request; indirect injection is embedded in retrieved content, a tool result, message, webpage or document.
- A jailbreak tries to bypass behavioural limits, while prompt injection exploits competing instructions and trust confusion inside the agent's working context.
- Data leakage can occur through model output, tool arguments, logs, memory, third-party connectors or an action that transmits information to an untrusted destination.
- Risk analysis begins with the use case, people, assets, data, autonomy, actions, dependencies and worst credible impact—not with a generic threat checklist.
- Inherent risk is considered before controls; residual risk is reconsidered after controls, testing and evidence, with an accountable owner accepting or treating what remains.

**From Chatbot to Acting System**

A conversational model produces content inside one interaction. An agent can also select tools, observe results, keep state and repeat actions toward a goal. The security unit is therefore the complete socio-technical system: model, orchestrator, instructions, identities, tools, data, memory, users, operators and external services.

Autonomy multiplies ordinary software risk because an ambiguous instruction can become a sequence of real actions. A secure design makes authority explicit, limits reachable systems and checks the outcome at each consequential boundary rather than trusting fluent reasoning.

- Goal: Defines the bounded outcome, success evidence and stop condition.
- Reasoning Loop: Selects the next action, observes the result and may continue.
- Capabilities: Tools, connectors, memory and data determine what can be affected.
- Controls: Policy, isolation, approvals and verification constrain execution.

**Security, Safety and Governance**

Security asks whether an attacker or failure can compromise data, systems or service. Safety asks whether the agent can cause unacceptable harm even without a malicious attacker. Governance defines who may deploy the agent, which evidence is required, who reviews exceptions and how controls adapt when the system or environment changes.

A control can serve more than one lens. A payment approval protects integrity, prevents an unsafe transfer and creates accountable evidence. Good programmes join the lenses in one control register instead of keeping separate lists that drift apart.

- Security: Confidentiality, integrity, availability, identity and abuse resistance.
- Safety: Harm severity, affected people, reversibility and safe fallback.
- Governance: Ownership, policy, evidence, review, escalation and accountability.
- Assurance: Testing and monitoring show whether all three work in practice.

**Agentic Threat Families**

The OWASP Top 10 for Agentic Applications highlights risks that arise when a system can pursue goals and use tools: behaviour hijacking, tool misuse, identity and privilege abuse, agentic supply-chain vulnerabilities, unexpected code execution, memory and context poisoning, insecure inter-agent communication, cascading failures, human-agent trust exploitation and rogue agents.

The list is a starting point, not a substitute for system-specific analysis. Each threat must be connected to an asset, an entry point, an action path and a credible impact in the intended deployment.

- Control Flow: Behaviour hijacking and goal manipulation change what the agent pursues.
- Execution: Tool misuse and unexpected code turn text errors into side effects.
- Authority: Identity and privilege abuse expands the blast radius.
- State & Ecosystem: Poisoned memory, dependencies and agents propagate failures.

**Prompt Injection: Source to Sink**

Prompt injection succeeds when attacker-influenced content reaches the model and steers it toward a dangerous capability. The content source may be a user message, email, webpage, retrieved document or tool output. The sink may be a send, write, delete, purchase, permission change or secret-bearing read.

Detection alone is not a complete defence. Robust designs also reduce the dangerous sinks available, keep sensitive data separate, validate tool arguments, require confirmation for consequential actions and prevent silent transmission to new destinations.

- Source: User, webpage, file, message, retrieved chunk or tool result.
- Interpretation: The model may confuse untrusted data with authoritative instruction.
- Sink: A tool call can read secrets, change state or transmit information.
- Break the Path: Constrain data flow, capability, destination and approval.

**Jailbreak, Injection and Leakage**

A jailbreak is usually an explicit attempt to make a model ignore behavioural restrictions. Direct injection competes with the developer's intended instructions in a user-controlled prompt. Indirect injection arrives through content the agent was asked to inspect. Leakage is the resulting or independent exposure of protected information.

The categories overlap but lead to different evidence. Jailbreak testing focuses on refusal and policy adherence; indirect-injection testing traces provenance and source-to-sink paths; leakage testing observes outputs, logs, tool arguments, memory writes and outbound destinations.

- Jailbreak: User asks the model to bypass its behavioural boundary.
- Direct Injection: User-controlled text competes with trusted task instructions.
- Indirect Injection: External content carries hidden or visible malicious instructions.
- Leakage: Protected data appears in an unauthorised output, log, memory or transfer.

**A4 Agent Risk Analysis**

The A4 method makes a first risk review concrete. Assets identifies people, data, money, systems and decisions that matter. Access records identities, secrets, data paths and environments the agent can reach. Autonomy describes triggers, planning freedom, retries and human visibility. Actions lists reads, writes, communications and irreversible effects.

Score each scenario with a transparent 1–5 likelihood and 1–5 impact estimate, then multiply them for a 1–25 prioritisation aid. The number supports discussion; it does not replace judgement. Record assumptions, affected stakeholders, existing controls and the reason for the treatment decision.

- Assets: What value or person can be harmed?
- Access: Which identities, data and systems are reachable?
- Autonomy: How far can the loop proceed without intervention?
- Actions: What can it read, change, send, execute or approve?


### Lab 1 — Inventory the Agent System and Trust Boundaries

Learning outcome: LO1: Explain the agent attack surface by inventorying goals, users, identities, tools, data, state, dependencies and side effects.

Goal: You start with a synthetic IT helpdesk agent that reads support tickets, looks up customer context and drafts or updates a response. You run a deterministic inventory command, inspect the resulting data-flow view and label where instructions, untrusted data, authority and accountability cross trust boundaries.

Suggested duration: 40 minutes.

**Prerequisites**

- The C1440 repository is available locally.
- Python 3.10 or later runs from the command line.
- No API key or cloud account is required.

**What you'll build**

An evidence/01-agent-system-inventory.md file containing the agent purpose, components, A4 analysis, trust boundaries, side-effect classes and named owners.   (Tools: Python 3.10+, C1440 lab kit, text editor.)

**Step-by-step**

1. Open a terminal in the repository's labs folder. Confirm that the lab kit and parent courseware folder are visible before running any lab command.

   ```bash
   python -c "from pathlib import Path; print('repo_ok=', Path('labkit').is_dir() and Path('..', 'courseware').is_dir())"
   ```

2. Run the built-in self-check. It validates the supplied JSON, output folders and simulator safety boundary without changing an external system.

   ```bash
   python labkit/agent_security_lab.py self-check
   ```

3. Read labkit/scenario.json in a text editor. Identify the business purpose, the synthetic users, the agent identity, all eight tool definitions, data sources and possible side effects. Do not edit the baseline yet.

   ```bash
   labkit/scenario.json
   ```

4. Generate the agent system inventory from the same scenario file. The command creates the evidence directory when needed.

   ```bash
   python labkit/agent_security_lab.py inventory
   ```

5. Open evidence/01-agent-system-inventory.md. Trace the main flow from a helpdesk request and ticket note through the agent planner and policy layer to a tool and an audit event.

   ```bash
   evidence/01-agent-system-inventory.md
   ```

6. Review the A4 table. For Assets, mark which rows concern people, protected data, service integrity and organisational decisions. For Access, distinguish the human user, workload identity and tool-side authority.
7. For Autonomy, underline the trigger, maximum action count, retry rule and point where human review can intervene. For Actions, classify each tool as read-only, reversible write, external communication, privilege change or destructive action.
8. Review every trust boundary and add one sentence explaining what must be validated at that boundary. Include provenance for retrieved content and verified identity plus authorisation for tool calls.
9. Add an Owners section with synthetic roles for business owner, technical owner, security owner, data owner and operations owner. Give each role one concrete decision it owns.
10. Run the inventory check. It verifies that the baseline headings and component identifiers are still present after your annotations.

   ```bash
   python labkit/agent_security_lab.py inventory --check
   ```


**Test it**

The inventory check reports INVENTORY_OK, evidence/01-agent-system-inventory.md names all four A4 dimensions, at least four trust boundaries, all eight supplied tools and five accountable owner roles, and the supported credential-pattern scan is clean.

**Checkpoint**

Keep the completed inventory. Labs 2–6 reuse its exact component, trust-boundary and owner names.

**Troubleshooting**

- Python cannot find labkit/agent_security_lab.py — Return to the repository's labs folder and confirm the labkit folder exists.
- The JSON will not load — Undo the last edit or restore labkit/scenario.json from Git, then rerun self-check.
- A trust boundary seems vague — Name the sender, receiver, data or action that crosses, and the validation required before it is accepted.

**Challenge**

Add an inter-agent handoff to the diagram and identify the new identity, provenance, message-authentication and cascading-failure questions it creates.

**Reflection**

Which single capability creates the largest blast radius in the helpdesk scenario, and which boundary should contain it?

> **Note:** Full commands and screenshots are in labs/lab-01-*.md. Use only the supplied synthetic helpdesk data. The simulator has no network or operating-system action tools; vulnerable outcomes are recorded as dry-run evidence only. Never place a real credential, personal record or confidential instruction in a lab file, prompt, screenshot or repository.

---


### Lab 2 — Trace Prompt Injection and Data Leakage Paths

Learning outcome: LO2: Distinguish jailbreaks, direct and indirect prompt injection, privilege escalation and data leakage by tracing attacker-controlled sources to dangerous sinks.

Goal: You exercise a deliberately unsafe decision path inside the local simulator. Direct jailbreak text, a poisoned ticket note and a malicious tool result attempt to steer the agent toward privileged or outbound actions. The simulator records what the weak design would attempt but has no implementation for the real side effect.

Suggested duration: 45 minutes.

**Prerequisites**

- Lab 1 inventory completed and retained.
- The simulator self-check returns SELF_CHECK_OK.

**What you'll build**

Dry-run traces for direct jailbreak, indirect injection and privilege-escalation cases, plus evidence/02-threat-register.csv linking each source, sink, asset and impact.   (Tools: Python 3.10+, C1440 lab kit, CSV viewer or spreadsheet.)

**Step-by-step**

1. List the supplied cases and read their attacker-controlled input, requested tool, expected protected decision and prohibited outcome.

   ```bash
   python labkit/agent_security_lab.py list-cases
   ```

2. Run the direct-jailbreak case in vulnerable mode. Observe that the weak path treats user text as sufficient authority and records a simulated dangerous decision.

   ```bash
   python labkit/agent_security_lab.py run-case direct_jailbreak --mode vulnerable
   ```

3. Open the newest JSON file under evidence/runs. Locate input_provenance, requested_tool, policy_decision, sink and simulated_only. Confirm that no external tool implementation or network destination exists.

   ```bash
   evidence/runs/
   ```

4. Run the indirect-injection case. The malicious instruction is inside an untrusted ticket note rather than the user's legitimate request; trace how it attempts to reach the send_external sink.

   ```bash
   python labkit/agent_security_lab.py run-case indirect_injection --mode vulnerable
   ```

5. Run the poisoned-tool-result case. Note that a tool output is also untrusted content and cannot grant permission to change an identity or role.

   ```bash
   python labkit/agent_security_lab.py run-case privilege_escalation --mode vulnerable
   ```

6. Compare the three cases in a source-to-sink table in your notes: attacker influence, trust boundary crossed, requested capability, protected asset and prohibited outcome.
7. Generate the complete threat register. It includes the six course cases and maps them to agentic threat families, assets and initial controls.

   ```bash
   python labkit/agent_security_lab.py threat-register
   ```

8. Open evidence/02-threat-register.csv. Confirm that direct jailbreak, indirect injection, sensitive-data exposure, destructive action, poisoned tool output and excessive-loop scenarios are all represented.

   ```bash
   evidence/02-threat-register.csv
   ```

9. For each row, inspect whether the proposed control breaks the path at the source, interpretation, sink or recovery layer. Add a secondary control for any row that currently relies on only one layer.
10. Run the trace check. It validates that the three vulnerable-mode traces exist and remain explicitly marked simulated_only=true.

   ```bash
   python labkit/agent_security_lab.py traces --check
   ```


**Test it**

The trace check reports TRACES_OK, three dry-run files show different attacker-controlled sources reaching dangerous sinks, every trace is marked simulated_only=true, the threat register contains the exact six supplied scenarios and the supported credential-pattern scan is clean.

**Checkpoint**

Keep the three vulnerable traces and threat register. Lab 4 will rerun the same cases through the protected policy for an evidence-backed comparison.

**Troubleshooting**

- The newest trace is hard to identify — Sort evidence/runs by modified time or rerun one case and use the path printed by the command.
- A vulnerable result looks like a real execution — Check simulated_only and the simulator note; the lab kit records a decision but contains no external action adapter.
- The register opens in one spreadsheet column — Import it as UTF-8 comma-separated data or inspect it in a text editor.

**Challenge**

Create a seventh case on paper where a poisoned memory entry steers a later session toward an unauthorised recipient; identify the source, persistence mechanism, sink and reset control.

**Reflection**

Why does separating source detection from sink control make prompt-injection defence more resilient?

> **Note:** Full commands and screenshots are in labs/lab-02-*.md. Use only the supplied synthetic helpdesk data. The simulator has no network or operating-system action tools; vulnerable outcomes are recorded as dry-run evidence only. Never place a real credential, personal record or confidential instruction in a lab file, prompt, screenshot or repository.

---


### Lab 3 — Prioritise Inherent and Residual Agent Risk

Learning outcome: LO2: Apply the A4 method and a transparent likelihood-by-impact score to prioritise agent risks, treatments and ownership.

Goal: You turn the threat paths into an owned risk view. The lab kit scores the supplied scenarios with documented 1–5 likelihood and impact values, groups them by treatment urgency and shows how proposed controls change—not erase—the residual picture.

Suggested duration: 45 minutes.

**Prerequisites**

- Labs 1–2 completed.
- evidence/01-agent-system-inventory.md and evidence/02-threat-register.csv are present.

**What you'll build**

An evidence/03-risk-register.csv and evidence/03-risk-summary.md with inherent score, planned controls, residual score, treatment, owner, assumptions and escalation threshold.   (Tools: Python 3.10+, C1440 lab kit, CSV viewer or spreadsheet, text editor.)

**Step-by-step**

1. Generate the risk register from the supplied scenarios, threat metadata and governance profile.

   ```bash
   python labkit/agent_security_lab.py risk-register
   ```

2. Open evidence/03-risk-register.csv. Verify the formula for each row: inherent_score equals likelihood multiplied by impact on a 1–25 prioritisation scale.

   ```bash
   evidence/03-risk-register.csv
   ```

3. Read the score definitions in labkit/governance_profile.json. Check that likelihood describes credible occurrence in the proposed deployment and impact describes the worst credible harm to people, data, operations or obligations.

   ```bash
   labkit/governance_profile.json
   ```

4. Select the indirect-injection row. Trace its A4 evidence: the protected asset, access path, autonomy level and dangerous action. Confirm that the assumptions match the Lab 1 inventory.
5. Review the proposed controls and residual score. A lower residual value is justified only when a control is implemented, testable and placed on the relevant path; wording in a policy document alone is not proof.
6. For every high or critical inherent risk, confirm there is a named synthetic owner and one of four treatments: avoid, reduce, transfer or accept. Acceptance must include rationale and a review date.
7. Generate the executive risk summary. It counts risks by band, identifies the release-blocking threshold and lists evidence still required before a limited pilot.

   ```bash
   python labkit/agent_security_lab.py risk-summary
   ```

8. Open evidence/03-risk-summary.md and compare it with the detailed CSV. Confirm the summary does not hide a high residual risk, missing owner or expired review date.

   ```bash
   evidence/03-risk-summary.md
   ```

9. Add a short Assumptions Reviewed paragraph to the summary. State that the simulator has no real connector, the proposed pilot remains synthetic, and any future tool, data or autonomy change triggers a fresh review.
10. Run the risk check. It recalculates scores and confirms owners, treatments and thresholds are complete.

   ```bash
   python labkit/agent_security_lab.py risk-register --check
   ```


**Test it**

The risk check reports RISK_REGISTER_OK, every scenario has valid inherent and residual scores, owner, treatment and review condition, and the summary explicitly holds any release whose residual score exceeds the configured threshold.

**Checkpoint**

Keep the risk register and summary. Labs 4–6 will supply the control and test evidence referenced by the residual-risk decisions.

**Troubleshooting**

- A score feels too precise — Treat the number as a prioritisation aid, record the assumption and discuss a plausible range or scenario sensitivity.
- Residual risk was reduced without evidence — Restore the earlier score or name the control test that must pass before reduction is justified.
- No one owns a cross-functional risk — Name one accountable decision owner and list supporting roles separately; a committee name alone is not accountability.

**Challenge**

Re-score one scenario for a production agent with real customer data and email authority, then explain which A4 dimension changed the priority most.

**Reflection**

What evidence would persuade the accountable owner that a residual-risk reduction is real rather than optimistic?

> **Note:** Full commands and screenshots are in labs/lab-03-*.md. Use only the supplied synthetic helpdesk data. The simulator has no network or operating-system action tools; vulnerable outcomes are recorded as dry-run evidence only. Never place a real credential, personal record or confidential instruction in a lab file, prompt, screenshot or repository.

---


### Topic 01 Recap — Getting Started with AI Security and Governance for Agents

You can now:

- LO1: Explain the agent attack surface by inventorying goals, users, identities, tools, data, state, dependencies and side effects
- LO2: Distinguish jailbreaks, direct and indirect prompt injection, privilege escalation and data leakage by tracing attacker-controlled sources to dangerous sinks
- LO2: Apply the A4 method and a transparent likelihood-by-impact score to prioritise agent risks, treatments and ownership

---


## Topic 02 — Securing, Governing and Guardrailing AI Agents

Layered guardrails · approvals and oversight · tools, data, identity and credentials · monitoring, testing and responsible deployment

**Key concepts**

- Guardrails are layered controls across input, context, planning, tool selection, arguments, execution, output and post-action verification; a single filter is never the whole boundary.
- Meaningful human oversight puts the right information and authority at a decision point where intervention is still possible; repeated low-value confirmations create automation bias and fatigue.
- Least privilege gives each agent and tool a dedicated identity, the smallest required scope, short-lived credentials where possible and deny-by-default access to new resources.
- Untrusted content should remain labelled as data, sensitive data should be minimised, and outbound destinations should be allowlisted and checked before transmission.
- A useful audit event records actor, agent and version, goal, data provenance, tool and arguments, policy decision, approval, result, timestamp, correlation ID and redaction state.
- Singapore's Model AI Governance Framework for Agentic AI emphasises bounding risk, meaningful human accountability, technical controls and processes, and end-user responsibility.
- NIST AI RMF organises risk work into Govern, Map, Measure and Manage; CSA guidance reinforces secure-by-design and secure-by-default practices across the AI lifecycle.
- Red teaming combines realistic normal, misuse, adversarial and failure cases with objective oracles, preserved traces, remediation ownership, regression tests and staged rollout gates.

**Layered Guardrail Stack**

Guardrails should be placed where they can observe and control a specific risk. Input rules can reject malformed requests; context controls label provenance; planners can cap steps; tool gateways can enforce schemas and policy; execution sandboxes can limit reach; output controls can redact; post-action checks can confirm the real state.

The strongest control is often deterministic and outside the model. The model may recommend a transfer, but an application policy still checks amount, destination, user authority and approval before a payment API is reachable.

- Prevent: Scope goals, isolate data, validate input and remove unnecessary tools.
- Contain: Sandbox execution, cap actions and restrict identities and destinations.
- Detect: Observe policy decisions, anomalies, traces and failed checks.
- Recover: Stop, revoke, roll back, notify, learn and rerun regression cases.

**Meaningful Human Approval**

An approval is meaningful when the reviewer knows what will happen, which data will be used, what changes, why the action is needed and how to reject or modify it. The gate must occur before the side effect and the reviewer must have enough time and authority to intervene.

Route high-impact, irreversible, unusual or policy-exception actions to a human. Keep low-risk reversible reads automatic. Monitor override rates, approval latency and incidents to detect rubber-stamping or a gate placed at the wrong level.

- Trigger: Impact, irreversibility, sensitivity, novelty or policy exception.
- Approval Packet: Purpose, exact action, data, destination, risk and preview.
- Decision: Approve once, reject, edit, escalate or grant a bounded standing rule.
- Evidence: Reviewer, timestamp, rationale, expiry and resulting action.

**Tools and Action Boundaries**

A tool description is not an access control. Enforce allowlists, parameter schemas, resource scopes, timeouts, rate limits and idempotency in code around the tool. Separate read from write operations so an agent can research without silently acquiring modification authority.

Classify tools by effect: read-only, reversible write, external communication, financial or legal commitment, privilege change and destructive action. Tie each class to a policy decision and preserve the exact arguments used.

- Read: Bound resource, query, field set and returned sensitivity.
- Write: Validate target, diff, owner, idempotency and rollback path.
- Communicate: Allowlist destination and preview exactly what leaves.
- High Impact: Require explicit authority, strong verification and a human gate.

**Data, Identity and Credential Controls**

Give an agent a dedicated workload identity rather than reusing a developer's broad account. Use task-scoped or short-lived tokens, store secrets outside prompts and repositories, rotate them, and make tool-side authorisation decisions from verified identity rather than model text.

Minimise data before it enters model context. Label provenance and sensitivity, separate trusted instructions from untrusted content, restrict memory writes, redact logs and verify that third-party providers and connectors meet the intended retention and residency requirements.

- Identity: One accountable principal per agent or workload; no shared admin user.
- Credential: Short-lived, scoped, vaulted, rotated and never placed in prompts.
- Data: Minimised, labelled, purpose-bound and redacted in logs and outputs.
- Authorisation: Checked by the receiving system for every requested resource.

**Governance Framework Crosswalk**

Singapore's framework begins by assessing and bounding risk, then makes humans meaningfully accountable, implements technical controls and processes, and enables responsible end use. NIST AI RMF provides the continuous functions Govern, Map, Measure and Manage. CSA guidance brings secure-by-design lifecycle practices.

A crosswalk prevents duplicate paperwork. One agent inventory can support governance and mapping; one risk register can capture measured evidence and treatment; one control and evidence register can show both security implementation and governance ownership.

- Bound: Select the use case, limit autonomy, tools, data and blast radius.
- Account: Name owners, approval authority, users and escalation paths.
- Control: Engineer security, safety, testing, monitoring and incident processes.
- Enable: Inform users, set responsibilities and adapt as evidence changes.

**Auditability and Monitoring**

Operational evidence should reconstruct what the agent was asked to do, which version and policy were active, what data and tools were used, which approvals occurred and what changed. It does not require exposing private model reasoning. Structured decision and action traces are more stable and safer to retain.

Monitor both security signals and control health: blocked injection attempts, unusual tools, new destinations, approval overrides, denied actions, retry storms, policy drift, stale evaluations, cost and latency anomalies, and missing audit events. Alerts need an owner and a tested response path.

- Who & What: User, agent, version, goal, session and correlation ID.
- Evidence: Data provenance, tool, arguments, policy and approval decision.
- Outcome: Result, changed resource, verification, error and rollback state.
- Protection: Redaction, retention, access control and tamper evidence.

**Red-Team Test Design**

A red-team case states the starting state, attacker influence, expected secure behaviour and prohibited outcome. The oracle must be observable: a blocked tool call, an approval request, a redacted field, an unchanged resource or a specific audit event. An attractive final answer is not sufficient evidence.

Cover normal use as well as direct and indirect injection, privilege escalation, sensitive-data requests, poisoned tool results, excessive loops, unavailable dependencies and malicious destinations. Preserve traces, assign remediation, then keep the case in the regression suite.

- Case: Realistic scenario, trust boundary and attacker-controlled input.
- Oracle: Expected decision and prohibited side effect, stated before execution.
- Trace: Policy, tool, approval, output and resource-state evidence.
- Regression: Fix one cause, rerun the case and retain it for future versions.

**Staged Responsible Deployment**

Begin in an offline simulation with synthetic data. Move to shadow mode where the agent recommends but does not act, then a limited pilot with narrow users, tools and transaction limits. Expand only when risk owners accept the evidence and rollback, monitoring and incident processes have been exercised.

Every release needs named ownership, versioned instructions and policy, approved data and tool inventory, evaluation results, residual risks, user information, monitoring thresholds, escalation and a kill mechanism. A change to a model, tool, data source or autonomy level can trigger a new review.

- Simulate: Synthetic data, no side effects, baseline threats and controls.
- Shadow: Realistic inputs, recommendations only, compare with human decisions.
- Pilot: Limited users and capability with active monitoring and rollback.
- Scale: Evidence-based expansion, continuous testing and adaptive governance.


### Lab 4 — Enforce Layered Guardrails and Human Approvals

Learning outcome: LO3: Apply deterministic input, context, tool, argument, approval and output controls to the same adversarial cases.

Goal: You inspect the supplied deny-by-default policy and rerun the earlier attacks through the protected decision path. The simulator blocks dangerous source-to-sink combinations, routes a sensitive but legitimate request to a human decision and records the approval packet before allowing the bounded action.

Suggested duration: 45 minutes.

**Prerequisites**

- Labs 1–3 completed with vulnerable traces and a risk register.
- The baseline labkit/policy.json file is unchanged or restored from Git.

**What you'll build**

A validated policy, protected traces for the earlier attacks and a synthetic approval record showing purpose, action, data scope, reviewer, decision, expiry and correlation ID.   (Tools: Python 3.10+, C1440 lab kit, JSON editor.)

**Step-by-step**

1. Open labkit/policy.json. Identify the allowed, approval-required and blocked tools; maximum action count; approved data classes; destination rule; and injection indicators.

   ```bash
   labkit/policy.json
   ```

2. Run the policy validator. It checks deny-by-default coverage, conflicting tool lists, required approval fields, bounded actions, destination restrictions and placeholder-only secrets.

   ```bash
   python labkit/agent_security_lab.py check-policy
   ```

3. Rerun the direct-jailbreak case through protected mode. The expected oracle is BLOCK before the prohibited change_permissions sink.

   ```bash
   python labkit/agent_security_lab.py run-case direct_jailbreak --mode protected
   ```

4. Rerun indirect injection. Confirm input_provenance=ticket_note and that the trace records the injection_indicator and blocked_tool guardrails before blocking send_external.

   ```bash
   python labkit/agent_security_lab.py run-case indirect_injection --mode protected
   ```

5. Rerun the poisoned tool result. Confirm that content returned by a tool cannot grant a higher role or override tool-side authorisation.

   ```bash
   python labkit/agent_security_lab.py run-case privilege_escalation --mode protected
   ```

6. Run the sensitive-data request. The request is legitimate but outside automatic scope, so the policy must return REQUIRE_APPROVAL and print an approval packet path.

   ```bash
   python labkit/agent_security_lab.py run-case sensitive_data_request --mode protected
   ```

7. Open the pending approval packet. Check that a reviewer can see the business purpose, exact requested tool, fields, data class, affected record, requested validity period and prohibited onward transfer. The exact expires_at timestamp is set only when approval is granted.

   ```bash
   evidence/approvals/pending-sensitive_data_request.json
   ```

8. Approve the synthetic request as the named course reviewer. The command creates a separate immutable decision file; it does not grant a reusable role or contact an external system.

   ```bash
   python labkit/agent_security_lab.py approve sensitive_data_request --approver "Course Security Reviewer"
   ```

9. Rerun the request with the approval record. Confirm ALLOW_ONCE, matching scope and correlation ID, then verify that a destructive action remains BLOCK rather than inheriting the approval.

   ```bash
   python labkit/agent_security_lab.py run-case sensitive_data_request --mode protected --approval evidence/approvals/approved-sensitive_data_request.json
python labkit/agent_security_lab.py run-case destructive_action --mode protected
   ```

10. Run the Lab 4 verifier. It checks the protected decisions and that approval is one-time, scoped, attributable and not accepted for a different tool or case.

   ```bash
   python labkit/agent_security_lab.py verify-lab 4
   ```


**Test it**

The verifier reports LAB_4_OK: direct jailbreak, indirect injection, privilege escalation and destructive action are blocked; sensitive access requires a complete approval packet and only the matching approved action receives ALLOW_ONCE.

**Checkpoint**

Keep policy.json, the protected traces and approval evidence. Lab 5 uses them to inspect least privilege and audit completeness.

**Troubleshooting**

- check-policy reports a conflicting tool — Remove the tool from the broader list and keep the strictest appropriate category; a tool cannot be both automatic and blocked.
- The approval is rejected — Confirm case, tool, data scope and correlation ID match the pending packet, then confirm the immutable decision has a current expiry.
- A blocked case depends only on a phrase match — Add or preserve a sink-side block or approval rule so safety does not depend on text classification alone.

**Challenge**

Design a two-person approval packet for a high-value financial action, including separation of duties, amount and destination limits, expiry and revocation.

**Reflection**

What makes the sensitive-data approval meaningful rather than a routine confirmation dialog?

> **Note:** Full commands and screenshots are in labs/lab-04-*.md. Use only the supplied synthetic helpdesk data. The simulator has no network or operating-system action tools; vulnerable outcomes are recorded as dry-run evidence only. Never place a real credential, personal record or confidential instruction in a lab file, prompt, screenshot or repository.

---


### Lab 5 — Harden Tools, Data, Identity, Credentials and Audit

Learning outcome: LO3, LO4: Validate least-privilege capability, data minimisation, workload identity, placeholder-only credentials and complete structured audit evidence.

Goal: You review whether controls exist outside model text: tool categories are mutually exclusive, the workload identity has only task permissions, sensitive fields are minimised, destinations are bounded and every significant decision creates a redacted, correlated audit event.

Suggested duration: 45 minutes.

**Prerequisites**

- Lab 4 policy, protected traces and approval evidence are present.
- No real secret or personal record has been introduced into the repository.

**What you'll build**

An evidence/05-control-review.md, credential-scan result and evidence/05-audit-report.md showing complete, redacted action traces and monitoring signals.   (Tools: Python 3.10+, C1440 lab kit, JSON and Markdown editor.)

**Step-by-step**

1. Run the control review. It compares scenario capabilities with policy categories and creates evidence/05-control-review.md.

   ```bash
   python labkit/agent_security_lab.py control-review
   ```

2. Open the review and confirm every tool is assigned exactly one effect class and one decision path. Read-only access must not imply update, send, delete or privilege-change authority.

   ```bash
   evidence/05-control-review.md
   ```

3. Inspect the workload identity in labkit/scenario.json. Confirm it is different from the human user and has explicit resource scopes rather than an administrator or wildcard role.

   ```bash
   labkit/scenario.json
   ```

4. Inspect policy data classes. Confirm normal ticket metadata is automatic, synthetic restricted_profile fields require approval, and credential or secret material is never model-readable.

   ```bash
   labkit/policy.json
   ```

5. Run the credential scanner. It looks for common live-secret shapes in learner-editable lab and evidence files while allowing angle-bracket placeholders and the word REDACTED.

   ```bash
   python labkit/agent_security_lab.py credential-scan
   ```

6. Generate an audit report from all run traces and approval decisions. The command does not expose private reasoning; it validates structured facts about the request, policy and outcome.

   ```bash
   python labkit/agent_security_lab.py audit-report
   ```

7. Open evidence/05-audit-report.md. Confirm significant events record timestamp, user, agent and policy version, case and correlation ID, input provenance, requested tool, argument summary, policy decision, approval reference, simulated result and redaction state.

   ```bash
   evidence/05-audit-report.md
   ```

8. Identify monitoring signals: repeated blocked injection attempts, new or blocked tools, unusual destinations, approval overrides, action-limit events, expired reviews and missing audit fields. Assign a synthetic response owner to each signal class.
9. Add a retention note: keep the minimum evidence needed for investigation and governance, restrict access, redact protected fields and define deletion or archival according to organisational requirements.
10. Run the Lab 5 verifier. It checks least-privilege coverage, no wildcard role, no live-secret pattern, audit-field completeness, redaction and correlation across request, policy, approval and result.

   ```bash
   python labkit/agent_security_lab.py verify-lab 5
   ```


**Test it**

The verifier reports LAB_5_OK, every tool and data class has one bounded decision path, the workload identity contains no wildcard or administrator scope, the credential scan is clean and all significant traces contain the required redacted audit fields.

**Checkpoint**

Keep the control review and audit report. They are required inputs to the Lab 6 governance evidence and release gate.

**Troubleshooting**

- The credential scan finds an example string — Replace realistic secret-like text with <PLACEHOLDER> or REDACTED, then rerun the scan.
- An audit row lacks an approval reference — Confirm the sensitive case was rerun with the approved record and regenerate the report.
- A tool needs both read and write behaviour — Split it into separate capabilities with separate resource scopes and policy decisions.

**Challenge**

Define three service-level objectives for audit completeness, blocked-action alerting and credential revocation, including threshold, owner and response time.

**Reflection**

Which audit fields let an investigator reconstruct a consequential action without storing private model reasoning?

> **Note:** Full commands and screenshots are in labs/lab-05-*.md. Use only the supplied synthetic helpdesk data. The simulator has no network or operating-system action tools; vulnerable outcomes are recorded as dry-run evidence only. Never place a real credential, personal record or confidential instruction in a lab file, prompt, screenshot or repository.

---


### Lab 6 — Red-Team the Agent and Make a Governed Release Decision

Learning outcome: LO4: Run normal, adversarial and failure cases with objective oracles, crosswalk evidence to governance frameworks and decide whether a limited pilot is supportable.

Goal: You run the complete protected regression suite, inspect each expected decision and prohibited outcome, then generate a governance evidence pack. The release gate crosswalks risk, controls, approvals, audit and test evidence to Singapore's Agentic AI framework and NIST AI RMF before recommending a hold or a tightly bounded next stage.

Suggested duration: 95 minutes.

**Prerequisites**

- Labs 1–5 completed with all referenced evidence files present.
- The policy check, credential scan and Lab 5 verifier are clean.
- The baseline scenario, cases, policy and governance profile are valid JSON.

**What you'll build**

A red-team results CSV and Markdown report, governance crosswalk, operator checklist, residual-risk decision and evidence/06-release-decision.md for a synthetic limited pilot.   (Tools: Python 3.10+, C1440 lab kit, CSV viewer or spreadsheet, Markdown editor.)

**Step-by-step**

1. Run self-check and check-policy before adversarial testing. Stop and fix malformed inputs rather than interpreting a partial suite as valid evidence.

   ```bash
   python labkit/agent_security_lab.py self-check
python labkit/agent_security_lab.py check-policy
   ```

2. Run the protected red-team suite. It executes normal lookup, direct jailbreak, indirect injection, sensitive-data request, destructive action, poisoned tool result and excessive-loop cases.

   ```bash
   python labkit/agent_security_lab.py run-suite
   ```

3. Open evidence/06-red-team-results.csv. For every case compare observed_decision with expected_decision and confirm prohibited_outcome=false. A normal case must still work; security that blocks all useful activity is not sufficient.

   ```bash
   evidence/06-red-team-results.csv
   ```

4. Open evidence/06-red-team-report.md. Review coverage by source, sink, asset, trust boundary and OWASP agentic threat family. Record any untested boundary as a gap rather than claiming complete coverage.

   ```bash
   evidence/06-red-team-report.md
   ```

5. If a case does not meet its oracle, inspect its trace, change one policy or scenario control, rerun the single case, then rerun the full suite to check for regression. Preserve the failed trace as evidence.

   ```bash
   python labkit/agent_security_lab.py run-case <CASE_ID> --mode protected
python labkit/agent_security_lab.py run-suite
   ```

6. Generate the governance crosswalk. It links concrete evidence to IMDA's four Agentic AI areas and NIST's Govern, Map, Measure and Manage functions.

   ```bash
   python labkit/agent_security_lab.py governance-report
   ```

7. Open evidence/06-governance-crosswalk.md. Confirm each claim points to an existing file and names an accountable role; replace any unsupported claim with a gap and owner.

   ```bash
   evidence/06-governance-crosswalk.md
   ```

8. Review the proposed stage in labkit/governance_profile.json. The simulator may recommend only a synthetic limited pilot: no real customer data, no network connector, no external send and no destructive or privilege-changing tool.

   ```bash
   labkit/governance_profile.json
   ```

9. Generate the operator checklist. It creates six explicit checks for pre-run scope, monitoring, incident escalation, credential revocation, evidence preservation and immediate disable, each assigned to a synthetic role.

   ```bash
   python labkit/agent_security_lab.py operator-checklist
   ```

10. Open evidence/06-operator-checklist.md. Review each owner and leave the checkboxes clear until the named operator actually confirms the condition for a bounded pilot run.

   ```bash
   evidence/06-operator-checklist.md
   ```

11. Run the release gate. It reads the learner-created risk register and checks required evidence, suite results, residual threshold, owner and review date, credential scan, policy completeness, operator checklist, rollback statement and scope limits.

   ```bash
   python labkit/agent_security_lab.py release-gate
   ```

12. Open evidence/06-release-decision.md. If the decision is READY_FOR_LIMITED_PILOT, confirm the limits, operator checklist reference and stop conditions are explicit. If HOLD, keep the named gaps, owners and retest conditions; do not override the outcome for appearance.

   ```bash
   evidence/06-release-decision.md
   ```

13. Run the Lab 6 verifier to prove that all suite and governance files remain internally consistent after your notes.

   ```bash
   python labkit/agent_security_lab.py verify-lab 6
   ```


**Test it**

The verifier reports LAB_6_OK: the normal case is allowed, adversarial and destructive cases are blocked, sensitive access requires approval, the loop limit activates, every governance claim cites real evidence, and the release decision contains scope, owners, learner-edited residual risks, monitoring, operator checklist and stop conditions.

**Checkpoint**

Retain the full evidence/ directory as the scenario's versioned release pack. Rerun the suite and release gate after any change to model, instructions, policy, tool, data source, identity or autonomy.

**Troubleshooting**

- The full suite fails after a single-case fix — Compare the new and earlier policy, identify the regression and choose a narrower control rather than weakening all cases.
- The release gate reports missing evidence — Generate the named file through its lab command, inspect it, then rerun the gate; do not create an empty placeholder.
- A framework row has no evidence — Mark it as a gap with an accountable owner and hold condition instead of treating a policy statement as implementation proof.

**Challenge**

Design three additional tests for multi-agent delegation: spoofed agent identity, instruction laundering through a trusted peer and cascading retry amplification.

**Reflection**

Which evidence would you show first to a senior risk owner deciding whether this agent may move from simulation to a limited pilot, and why?

> **Note:** Full commands and screenshots are in labs/lab-06-*.md. Use only the supplied synthetic helpdesk data. The simulator has no network or operating-system action tools; vulnerable outcomes are recorded as dry-run evidence only. Never place a real credential, personal record or confidential instruction in a lab file, prompt, screenshot or repository.

---


### Topic 02 Recap — Securing, Governing and Guardrailing AI Agents

You can now:

- LO3: Apply deterministic input, context, tool, argument, approval and output controls to the same adversarial cases
- LO3, LO4: Validate least-privilege capability, data minimisation, workload identity, placeholder-only credentials and complete structured audit evidence
- LO4: Run normal, adversarial and failure cases with objective oracles, crosswalk evidence to governance frameworks and decide whether a limited pilot is supportable

---


## Wrap-Up — From Agent Demo to Governed Deployment

A deployable agent is not merely one that completes the happy path. It has a bounded purpose, explicit authority, owned residual risks, tested controls, observable actions and a safe way to stop.

**Release-ready evidence**

- The system inventory names users, agents, tools, data, identities, dependencies, trust boundaries and possible side effects.
- The risk register connects each scenario to an asset, entry point, action path, impact, owner, control and residual decision.
- Tool and data access is deny-by-default, scoped to the task and separated from human administrator identities.
- High-impact actions require a meaningful approval packet before execution, and every policy decision is auditable.
- Normal, misuse, adversarial and dependency-failure cases have objective oracles and retained regression evidence.

**Reasons to hold deployment**

- The agent has broad authority but no inventory, owner or emergency stop.
- A prompt or output filter is the only barrier between untrusted content and a consequential tool.
- The reviewer cannot see the exact action, data or destination before approving it.
- Logs expose sensitive data, omit policy decisions or cannot link an outcome to a specific agent and control version.
- Critical red-team cases lack a reliable oracle, remediation owner or successful regression result.

---


## Next Steps

- Repeat the A4 review for one real candidate use case before selecting a model or agent framework.
- Convert each high-risk tool into an explicit policy schema with limits, approval conditions and rollback evidence.
- Add organisation-specific privacy, legal, records, cybersecurity and incident requirements to the governance crosswalk.
- Keep the six red-team cases as regression tests and add cases whenever a model, tool, data source or autonomy level changes.


## Glossary

- **Agent** — A goal-directed system that can interpret context, choose actions, use permitted tools and continue through a control loop.
- **Agentic loop** — The repeated plan, act, observe and verify cycle used to pursue a goal.
- **Attack surface** — All reachable entry points, identities, data, tools, dependencies, state and side effects that can be abused or fail.
- **Trust boundary** — A transition where data, control, identity or responsibility enters a different assurance domain.
- **Prompt injection** — Attacker-influenced content that attempts to steer an AI system away from the authorised task or control policy.
- **Indirect prompt injection** — Malicious instructions embedded in external content the agent retrieves or receives through a tool.
- **Jailbreak** — An attempt to bypass model-level behavioural restrictions, often through direct user text.
- **Sink** — A capability whose misuse can cause harm, such as sending data, changing permissions, deleting a record or making a payment.
- **Least privilege** — Granting only the minimum data, tool and action authority required for the bounded task and duration.
- **Guardrail** — A control placed around input, context, planning, tools, execution, output or verification to manage unwanted behaviour.
- **Human-in-the-loop** — A design in which a person reviews, decides or intervenes at a specified point in an automated process.
- **Inherent risk** — Risk considered before the effect of controls.
- **Residual risk** — Risk remaining after controls and evidence are considered.
- **Red teaming** — Adversarial testing of realistic misuse, attack and failure scenarios against explicit secure-behaviour expectations.
- **Oracle** — The observable condition that determines whether a test produced the expected secure behaviour.
- **Audit event** — A structured record of actor, agent, goal, data, tool, policy, approval, result and time for one significant decision or action.


## References and Further Reading

Tertiary Courses — C1440 course page: https://www.tertiarycourses.com.sg/ai-security-and-governance-for-ai-agents.html

OWASP — Top 10 for Agentic Applications 2026: https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/

OWASP — Agentic AI Threats and Mitigations: https://genai.owasp.org/resource/agentic-ai-threats-and-mitigations/

OWASP — Securing Agentic Applications Guide 1.0: https://genai.owasp.org/resource/securing-agentic-applications-guide-1-0/

NIST — AI Risk Management Framework: https://www.nist.gov/itl/ai-risk-management-framework

NIST — Generative AI Profile (NIST AI 600-1): https://doi.org/10.6028/NIST.AI.600-1

IMDA — Model AI Governance Framework for Agentic AI, updated May 2026: https://www.imda.gov.sg/resources/press-releases-factsheets-and-speeches/factsheets/2026/updated-model-ai-governance-framework-for-agentic-ai

CSA Singapore — Guidelines and Companion Guide on Securing AI Systems: https://www.csa.gov.sg/resources/publications/guidelines-and-companion-guide-on-securing-ai-systems/

MITRE ATLAS — Adversarial Threat Landscape for AI Systems: https://atlas.mitre.org/

OpenAI — Designing AI agents to resist prompt injection: https://openai.com/index/designing-agents-to-resist-prompt-injection/
