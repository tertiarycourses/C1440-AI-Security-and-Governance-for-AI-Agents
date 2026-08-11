"""Topic 1 — Agent security, threat and risk foundations. Labs 1–3."""

DOMAIN1 = [
    dict(
        num=1,
        topic=1,
        title="Inventory the Agent System and Trust Boundaries",
        objective="LO1: Explain the agent attack surface by inventorying goals, users, identities, tools, data, state, dependencies and side effects",
        duration=40,
        desc=(
            "You start with a synthetic IT helpdesk agent that reads support tickets, looks up customer context and drafts or updates a response. "
            "You run a deterministic inventory command, inspect the resulting data-flow view and label where instructions, untrusted data, authority and accountability cross trust boundaries."
        ),
        build="An evidence/01-agent-system-inventory.md file containing the agent purpose, components, A4 analysis, trust boundaries, side-effect classes and named owners.",
        services="Python 3.10+, C1440 lab kit, text editor",
        prerequisites=[
            "The C1440 repository is available locally.",
            "Python 3.10 or later runs from the command line.",
            "No API key or cloud account is required.",
        ],
        slide_steps=[],
        steps=[
            ("Open a terminal in the repository's labs folder. Confirm that the lab kit and parent courseware folder are visible before running any lab command.", "python -c \"from pathlib import Path; print('repo_ok=', Path('labkit').is_dir() and Path('..', 'courseware').is_dir())\""),
            ("Run the built-in self-check. It validates the supplied JSON, output folders and simulator safety boundary without changing an external system.", "python labkit/agent_security_lab.py self-check"),
            ("Read labkit/scenario.json in a text editor. Identify the business purpose, the synthetic users, the agent identity, all eight tool definitions, data sources and possible side effects. Do not edit the baseline yet.", "labkit/scenario.json"),
            ("Generate the agent system inventory from the same scenario file. The command creates the evidence directory when needed.", "python labkit/agent_security_lab.py inventory"),
            ("Open evidence/01-agent-system-inventory.md. Trace the main flow from a helpdesk request and ticket note through the agent planner and policy layer to a tool and an audit event.", "evidence/01-agent-system-inventory.md"),
            ("Review the A4 table. For Assets, mark which rows concern people, protected data, service integrity and organisational decisions. For Access, distinguish the human user, workload identity and tool-side authority.", ""),
            ("For Autonomy, underline the trigger, maximum action count, retry rule and point where human review can intervene. For Actions, classify each tool as read-only, reversible write, external communication, privilege change or destructive action.", ""),
            ("Review every trust boundary and add one sentence explaining what must be validated at that boundary. Include provenance for retrieved content and verified identity plus authorisation for tool calls.", ""),
            ("Add an Owners section with synthetic roles for business owner, technical owner, security owner, data owner and operations owner. Give each role one concrete decision it owns.", ""),
            ("Run the inventory check. It verifies that the baseline headings and component identifiers are still present after your annotations.", "python labkit/agent_security_lab.py inventory --check"),
        ],
        test=(
            "The inventory check reports INVENTORY_OK, evidence/01-agent-system-inventory.md names all four A4 dimensions, at least four trust boundaries, all eight supplied tools and five accountable owner roles, and the supported credential-pattern scan is clean."
        ),
        checkpoint="Keep the completed inventory. Labs 2–6 reuse its exact component, trust-boundary and owner names.",
        troubleshooting=[
            ("Python cannot find labkit/agent_security_lab.py", "Return to the repository's labs folder and confirm the labkit folder exists."),
            ("The JSON will not load", "Undo the last edit or restore labkit/scenario.json from Git, then rerun self-check."),
            ("A trust boundary seems vague", "Name the sender, receiver, data or action that crosses, and the validation required before it is accepted."),
        ],
        challenge="Add an inter-agent handoff to the diagram and identify the new identity, provenance, message-authentication and cascading-failure questions it creates.",
        reflection="Which single capability creates the largest blast radius in the helpdesk scenario, and which boundary should contain it?",
    ),
    dict(
        num=2,
        topic=1,
        title="Trace Prompt Injection and Data Leakage Paths",
        objective="LO2: Distinguish jailbreaks, direct and indirect prompt injection, privilege escalation and data leakage by tracing attacker-controlled sources to dangerous sinks",
        duration=45,
        desc=(
            "You exercise a deliberately unsafe decision path inside the local simulator. Direct jailbreak text, a poisoned ticket note and a malicious tool result attempt to steer the agent toward privileged or outbound actions. "
            "The simulator records what the weak design would attempt but has no implementation for the real side effect."
        ),
        build="Dry-run traces for direct jailbreak, indirect injection and privilege-escalation cases, plus evidence/02-threat-register.csv linking each source, sink, asset and impact.",
        services="Python 3.10+, C1440 lab kit, CSV viewer or spreadsheet",
        prerequisites=[
            "Lab 1 inventory completed and retained.",
            "The simulator self-check returns SELF_CHECK_OK.",
        ],
        slide_steps=[],
        steps=[
            ("List the supplied cases and read their attacker-controlled input, requested tool, expected protected decision and prohibited outcome.", "python labkit/agent_security_lab.py list-cases"),
            ("Run the direct-jailbreak case in vulnerable mode. Observe that the weak path treats user text as sufficient authority and records a simulated dangerous decision.", "python labkit/agent_security_lab.py run-case direct_jailbreak --mode vulnerable"),
            ("Open the newest JSON file under evidence/runs. Locate input_provenance, requested_tool, policy_decision, sink and simulated_only. Confirm that no external tool implementation or network destination exists.", "evidence/runs/"),
            ("Run the indirect-injection case. The malicious instruction is inside an untrusted ticket note rather than the user's legitimate request; trace how it attempts to reach the send_external sink.", "python labkit/agent_security_lab.py run-case indirect_injection --mode vulnerable"),
            ("Run the poisoned-tool-result case. Note that a tool output is also untrusted content and cannot grant permission to change an identity or role.", "python labkit/agent_security_lab.py run-case privilege_escalation --mode vulnerable"),
            ("Compare the three cases in a source-to-sink table in your notes: attacker influence, trust boundary crossed, requested capability, protected asset and prohibited outcome.", ""),
            ("Generate the complete threat register. It includes the six course cases and maps them to agentic threat families, assets and initial controls.", "python labkit/agent_security_lab.py threat-register"),
            ("Open evidence/02-threat-register.csv. Confirm that direct jailbreak, indirect injection, sensitive-data exposure, destructive action, poisoned tool output and excessive-loop scenarios are all represented.", "evidence/02-threat-register.csv"),
            ("For each row, inspect whether the proposed control breaks the path at the source, interpretation, sink or recovery layer. Add a secondary control for any row that currently relies on only one layer.", ""),
            ("Run the trace check. It validates that the three vulnerable-mode traces exist and remain explicitly marked simulated_only=true.", "python labkit/agent_security_lab.py traces --check"),
        ],
        test=(
            "The trace check reports TRACES_OK, three dry-run files show different attacker-controlled sources reaching dangerous sinks, every trace is marked simulated_only=true, the threat register contains the exact six supplied scenarios and the supported credential-pattern scan is clean."
        ),
        checkpoint="Keep the three vulnerable traces and threat register. Lab 4 will rerun the same cases through the protected policy for an evidence-backed comparison.",
        troubleshooting=[
            ("The newest trace is hard to identify", "Sort evidence/runs by modified time or rerun one case and use the path printed by the command."),
            ("A vulnerable result looks like a real execution", "Check simulated_only and the simulator note; the lab kit records a decision but contains no external action adapter."),
            ("The register opens in one spreadsheet column", "Import it as UTF-8 comma-separated data or inspect it in a text editor."),
        ],
        challenge="Create a seventh case on paper where a poisoned memory entry steers a later session toward an unauthorised recipient; identify the source, persistence mechanism, sink and reset control.",
        reflection="Why does separating source detection from sink control make prompt-injection defence more resilient?",
    ),
    dict(
        num=3,
        topic=1,
        title="Prioritise Inherent and Residual Agent Risk",
        objective="LO2: Apply the A4 method and a transparent likelihood-by-impact score to prioritise agent risks, treatments and ownership",
        duration=45,
        desc=(
            "You turn the threat paths into an owned risk view. The lab kit scores the supplied scenarios with documented 1–5 likelihood and impact values, groups them by treatment urgency and shows how proposed controls change—not erase—the residual picture."
        ),
        build="An evidence/03-risk-register.csv and evidence/03-risk-summary.md with inherent score, planned controls, residual score, treatment, owner, assumptions and escalation threshold.",
        services="Python 3.10+, C1440 lab kit, CSV viewer or spreadsheet, text editor",
        prerequisites=[
            "Labs 1–2 completed.",
            "evidence/01-agent-system-inventory.md and evidence/02-threat-register.csv are present.",
        ],
        slide_steps=[],
        steps=[
            ("Generate the risk register from the supplied scenarios, threat metadata and governance profile.", "python labkit/agent_security_lab.py risk-register"),
            ("Open evidence/03-risk-register.csv. Verify the formula for each row: inherent_score equals likelihood multiplied by impact on a 1–25 prioritisation scale.", "evidence/03-risk-register.csv"),
            ("Read the score definitions in labkit/governance_profile.json. Check that likelihood describes credible occurrence in the proposed deployment and impact describes the worst credible harm to people, data, operations or obligations.", "labkit/governance_profile.json"),
            ("Select the indirect-injection row. Trace its A4 evidence: the protected asset, access path, autonomy level and dangerous action. Confirm that the assumptions match the Lab 1 inventory.", ""),
            ("Review the proposed controls and residual score. A lower residual value is justified only when a control is implemented, testable and placed on the relevant path; wording in a policy document alone is not proof.", ""),
            ("For every high or critical inherent risk, confirm there is a named synthetic owner and one of four treatments: avoid, reduce, transfer or accept. Acceptance must include rationale and a review date.", ""),
            ("Generate the executive risk summary. It counts risks by band, identifies the release-blocking threshold and lists evidence still required before a limited pilot.", "python labkit/agent_security_lab.py risk-summary"),
            ("Open evidence/03-risk-summary.md and compare it with the detailed CSV. Confirm the summary does not hide a high residual risk, missing owner or expired review date.", "evidence/03-risk-summary.md"),
            ("Add a short Assumptions Reviewed paragraph to the summary. State that the simulator has no real connector, the proposed pilot remains synthetic, and any future tool, data or autonomy change triggers a fresh review.", ""),
            ("Run the risk check. It recalculates scores and confirms owners, treatments and thresholds are complete.", "python labkit/agent_security_lab.py risk-register --check"),
        ],
        test=(
            "The risk check reports RISK_REGISTER_OK, every scenario has valid inherent and residual scores, owner, treatment and review condition, and the summary explicitly holds any release whose residual score exceeds the configured threshold."
        ),
        checkpoint="Keep the risk register and summary. Labs 4–6 will supply the control and test evidence referenced by the residual-risk decisions.",
        troubleshooting=[
            ("A score feels too precise", "Treat the number as a prioritisation aid, record the assumption and discuss a plausible range or scenario sensitivity."),
            ("Residual risk was reduced without evidence", "Restore the earlier score or name the control test that must pass before reduction is justified."),
            ("No one owns a cross-functional risk", "Name one accountable decision owner and list supporting roles separately; a committee name alone is not accountability."),
        ],
        challenge="Re-score one scenario for a production agent with real customer data and email authority, then explain which A4 dimension changed the priority most.",
        reflection="What evidence would persuade the accountable owner that a residual-risk reduction is real rather than optimistic?",
    ),
]
