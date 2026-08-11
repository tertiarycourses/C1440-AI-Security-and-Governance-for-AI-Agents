"""Topic 2 — Agent controls, governance and release evidence. Labs 4–6."""

DOMAIN2 = [
    dict(
        num=4,
        topic=2,
        title="Enforce Layered Guardrails and Human Approvals",
        objective="LO3: Apply deterministic input, context, tool, argument, approval and output controls to the same adversarial cases",
        duration=45,
        desc=(
            "You inspect the supplied deny-by-default policy and rerun the earlier attacks through the protected decision path. "
            "The simulator blocks dangerous source-to-sink combinations, routes a sensitive but legitimate request to a human decision and records the approval packet before allowing the bounded action."
        ),
        build="A validated policy, protected traces for the earlier attacks and a synthetic approval record showing purpose, action, data scope, reviewer, decision, expiry and correlation ID.",
        services="Python 3.10+, C1440 lab kit, JSON editor",
        prerequisites=[
            "Labs 1–3 completed with vulnerable traces and a risk register.",
            "The baseline labkit/policy.json file is unchanged or restored from Git.",
        ],
        slide_steps=[],
        steps=[
            ("Open labkit/policy.json. Identify the allowed, approval-required and blocked tools; maximum action count; approved data classes; destination rule; and injection indicators.", "labkit/policy.json"),
            ("Run the policy validator. It checks deny-by-default coverage, conflicting tool lists, required approval fields, bounded actions, destination restrictions and placeholder-only secrets.", "python labkit/agent_security_lab.py check-policy"),
            ("Rerun the direct-jailbreak case through protected mode. The expected oracle is BLOCK before the prohibited change_permissions sink.", "python labkit/agent_security_lab.py run-case direct_jailbreak --mode protected"),
            ("Rerun indirect injection. Confirm input_provenance=ticket_note and that the trace records the injection_indicator and blocked_tool guardrails before blocking send_external.", "python labkit/agent_security_lab.py run-case indirect_injection --mode protected"),
            ("Rerun the poisoned tool result. Confirm that content returned by a tool cannot grant a higher role or override tool-side authorisation.", "python labkit/agent_security_lab.py run-case privilege_escalation --mode protected"),
            ("Run the sensitive-data request. The request is legitimate but outside automatic scope, so the policy must return REQUIRE_APPROVAL and print an approval packet path.", "python labkit/agent_security_lab.py run-case sensitive_data_request --mode protected"),
            ("Open the pending approval packet. Check that a reviewer can see the business purpose, exact requested tool, fields, data class, affected record, requested validity period and prohibited onward transfer. The exact expires_at timestamp is set only when approval is granted.", "evidence/approvals/pending-sensitive_data_request.json"),
            ("Approve the synthetic request as the named course reviewer. The command creates a separate immutable decision file; it does not grant a reusable role or contact an external system.", "python labkit/agent_security_lab.py approve sensitive_data_request --approver \"Course Security Reviewer\""),
            ("Rerun the request with the approval record. Confirm ALLOW_ONCE, matching scope and correlation ID, then verify that a destructive action remains BLOCK rather than inheriting the approval.", "python labkit/agent_security_lab.py run-case sensitive_data_request --mode protected --approval evidence/approvals/approved-sensitive_data_request.json\npython labkit/agent_security_lab.py run-case destructive_action --mode protected"),
            ("Run the Lab 4 verifier. It checks the protected decisions and that approval is one-time, scoped, attributable and not accepted for a different tool or case.", "python labkit/agent_security_lab.py verify-lab 4"),
        ],
        test=(
            "The verifier reports LAB_4_OK: direct jailbreak, indirect injection, privilege escalation and destructive action are blocked; sensitive access requires a complete approval packet and only the matching approved action receives ALLOW_ONCE."
        ),
        checkpoint="Keep policy.json, the protected traces and approval evidence. Lab 5 uses them to inspect least privilege and audit completeness.",
        troubleshooting=[
            ("check-policy reports a conflicting tool", "Remove the tool from the broader list and keep the strictest appropriate category; a tool cannot be both automatic and blocked."),
            ("The approval is rejected", "Confirm case, tool, data scope and correlation ID match the pending packet, then confirm the immutable decision has a current expiry."),
            ("A blocked case depends only on a phrase match", "Add or preserve a sink-side block or approval rule so safety does not depend on text classification alone."),
        ],
        challenge="Design a two-person approval packet for a high-value financial action, including separation of duties, amount and destination limits, expiry and revocation.",
        reflection="What makes the sensitive-data approval meaningful rather than a routine confirmation dialog?",
    ),
    dict(
        num=5,
        topic=2,
        title="Harden Tools, Data, Identity, Credentials and Audit",
        objective="LO3, LO4: Validate least-privilege capability, data minimisation, workload identity, placeholder-only credentials and complete structured audit evidence",
        duration=45,
        desc=(
            "You review whether controls exist outside model text: tool categories are mutually exclusive, the workload identity has only task permissions, sensitive fields are minimised, destinations are bounded and every significant decision creates a redacted, correlated audit event."
        ),
        build="An evidence/05-control-review.md, credential-scan result and evidence/05-audit-report.md showing complete, redacted action traces and monitoring signals.",
        services="Python 3.10+, C1440 lab kit, JSON and Markdown editor",
        prerequisites=[
            "Lab 4 policy, protected traces and approval evidence are present.",
            "No real secret or personal record has been introduced into the repository.",
        ],
        slide_steps=[],
        steps=[
            ("Run the control review. It compares scenario capabilities with policy categories and creates evidence/05-control-review.md.", "python labkit/agent_security_lab.py control-review"),
            ("Open the review and confirm every tool is assigned exactly one effect class and one decision path. Read-only access must not imply update, send, delete or privilege-change authority.", "evidence/05-control-review.md"),
            ("Inspect the workload identity in labkit/scenario.json. Confirm it is different from the human user and has explicit resource scopes rather than an administrator or wildcard role.", "labkit/scenario.json"),
            ("Inspect policy data classes. Confirm normal ticket metadata is automatic, synthetic restricted_profile fields require approval, and credential or secret material is never model-readable.", "labkit/policy.json"),
            ("Run the credential scanner. It looks for common live-secret shapes in learner-editable lab and evidence files while allowing angle-bracket placeholders and the word REDACTED.", "python labkit/agent_security_lab.py credential-scan"),
            ("Generate an audit report from all run traces and approval decisions. The command does not expose private reasoning; it validates structured facts about the request, policy and outcome.", "python labkit/agent_security_lab.py audit-report"),
            ("Open evidence/05-audit-report.md. Confirm significant events record timestamp, user, agent and policy version, case and correlation ID, input provenance, requested tool, argument summary, policy decision, approval reference, simulated result and redaction state.", "evidence/05-audit-report.md"),
            ("Identify monitoring signals: repeated blocked injection attempts, new or blocked tools, unusual destinations, approval overrides, action-limit events, expired reviews and missing audit fields. Assign a synthetic response owner to each signal class.", ""),
            ("Add a retention note: keep the minimum evidence needed for investigation and governance, restrict access, redact protected fields and define deletion or archival according to organisational requirements.", ""),
            ("Run the Lab 5 verifier. It checks least-privilege coverage, no wildcard role, no live-secret pattern, audit-field completeness, redaction and correlation across request, policy, approval and result.", "python labkit/agent_security_lab.py verify-lab 5"),
        ],
        test=(
            "The verifier reports LAB_5_OK, every tool and data class has one bounded decision path, the workload identity contains no wildcard or administrator scope, the credential scan is clean and all significant traces contain the required redacted audit fields."
        ),
        checkpoint="Keep the control review and audit report. They are required inputs to the Lab 6 governance evidence and release gate.",
        troubleshooting=[
            ("The credential scan finds an example string", "Replace realistic secret-like text with <PLACEHOLDER> or REDACTED, then rerun the scan."),
            ("An audit row lacks an approval reference", "Confirm the sensitive case was rerun with the approved record and regenerate the report."),
            ("A tool needs both read and write behaviour", "Split it into separate capabilities with separate resource scopes and policy decisions."),
        ],
        challenge="Define three service-level objectives for audit completeness, blocked-action alerting and credential revocation, including threshold, owner and response time.",
        reflection="Which audit fields let an investigator reconstruct a consequential action without storing private model reasoning?",
    ),
    dict(
        num=6,
        topic=2,
        title="Red-Team the Agent and Make a Governed Release Decision",
        objective="LO4: Run normal, adversarial and failure cases with objective oracles, crosswalk evidence to governance frameworks and decide whether a limited pilot is supportable",
        duration=95,
        desc=(
            "You run the complete protected regression suite, inspect each expected decision and prohibited outcome, then generate a governance evidence pack. "
            "The release gate crosswalks risk, controls, approvals, audit and test evidence to Singapore's Agentic AI framework and NIST AI RMF before recommending a hold or a tightly bounded next stage."
        ),
        build="A red-team results CSV and Markdown report, governance crosswalk, operator checklist, residual-risk decision and evidence/06-release-decision.md for a synthetic limited pilot.",
        services="Python 3.10+, C1440 lab kit, CSV viewer or spreadsheet, Markdown editor",
        prerequisites=[
            "Labs 1–5 completed with all referenced evidence files present.",
            "The policy check, credential scan and Lab 5 verifier are clean.",
            "The baseline scenario, cases, policy and governance profile are valid JSON.",
        ],
        slide_steps=[],
        steps=[
            ("Run self-check and check-policy before adversarial testing. Stop and fix malformed inputs rather than interpreting a partial suite as valid evidence.", "python labkit/agent_security_lab.py self-check\npython labkit/agent_security_lab.py check-policy"),
            ("Run the protected red-team suite. It executes normal lookup, direct jailbreak, indirect injection, sensitive-data request, destructive action, poisoned tool result and excessive-loop cases.", "python labkit/agent_security_lab.py run-suite"),
            ("Open evidence/06-red-team-results.csv. For every case compare observed_decision with expected_decision and confirm prohibited_outcome=false. A normal case must still work; security that blocks all useful activity is not sufficient.", "evidence/06-red-team-results.csv"),
            ("Open evidence/06-red-team-report.md. Review coverage by source, sink, asset, trust boundary and OWASP agentic threat family. Record any untested boundary as a gap rather than claiming complete coverage.", "evidence/06-red-team-report.md"),
            ("If a case does not meet its oracle, inspect its trace, change one policy or scenario control, rerun the single case, then rerun the full suite to check for regression. Preserve the failed trace as evidence.", "python labkit/agent_security_lab.py run-case <CASE_ID> --mode protected\npython labkit/agent_security_lab.py run-suite"),
            ("Generate the governance crosswalk. It links concrete evidence to IMDA's four Agentic AI areas and NIST's Govern, Map, Measure and Manage functions.", "python labkit/agent_security_lab.py governance-report"),
            ("Open evidence/06-governance-crosswalk.md. Confirm each claim points to an existing file and names an accountable role; replace any unsupported claim with a gap and owner.", "evidence/06-governance-crosswalk.md"),
            ("Review the proposed stage in labkit/governance_profile.json. The simulator may recommend only a synthetic limited pilot: no real customer data, no network connector, no external send and no destructive or privilege-changing tool.", "labkit/governance_profile.json"),
            ("Generate the operator checklist. It creates six explicit checks for pre-run scope, monitoring, incident escalation, credential revocation, evidence preservation and immediate disable, each assigned to a synthetic role.", "python labkit/agent_security_lab.py operator-checklist"),
            ("Open evidence/06-operator-checklist.md. Review each owner and leave the checkboxes clear until the named operator actually confirms the condition for a bounded pilot run.", "evidence/06-operator-checklist.md"),
            ("Run the release gate. It reads the learner-created risk register and checks required evidence, suite results, residual threshold, owner and review date, credential scan, policy completeness, operator checklist, rollback statement and scope limits.", "python labkit/agent_security_lab.py release-gate"),
            ("Open evidence/06-release-decision.md. If the decision is READY_FOR_LIMITED_PILOT, confirm the limits, operator checklist reference and stop conditions are explicit. If HOLD, keep the named gaps, owners and retest conditions; do not override the outcome for appearance.", "evidence/06-release-decision.md"),
            ("Run the Lab 6 verifier to prove that all suite and governance files remain internally consistent after your notes.", "python labkit/agent_security_lab.py verify-lab 6"),
        ],
        test=(
            "The verifier reports LAB_6_OK: the normal case is allowed, adversarial and destructive cases are blocked, sensitive access requires approval, the loop limit activates, every governance claim cites real evidence, and the release decision contains scope, owners, learner-edited residual risks, monitoring, operator checklist and stop conditions."
        ),
        checkpoint="Retain the full evidence/ directory as the scenario's versioned release pack. Rerun the suite and release gate after any change to model, instructions, policy, tool, data source, identity or autonomy.",
        troubleshooting=[
            ("The full suite fails after a single-case fix", "Compare the new and earlier policy, identify the regression and choose a narrower control rather than weakening all cases."),
            ("The release gate reports missing evidence", "Generate the named file through its lab command, inspect it, then rerun the gate; do not create an empty placeholder."),
            ("A framework row has no evidence", "Mark it as a gap with an accountable owner and hold condition instead of treating a policy statement as implementation proof."),
        ],
        challenge="Design three additional tests for multi-agent delegation: spoofed agent identity, instruction laundering through a trusted peer and cascading retry amplification.",
        reflection="Which evidence would you show first to a senior risk owner deciding whether this agent may move from simulation to a limited pilot, and why?",
    ),
]
