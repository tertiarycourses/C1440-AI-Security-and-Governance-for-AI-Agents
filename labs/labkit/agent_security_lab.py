#!/usr/bin/env python3
"""Offline, deterministic security-and-governance simulator for C1440.

The program has no network client, subprocess runner, credential adapter or real
helpdesk connector. Even vulnerable mode records only a simulated decision.
"""

from __future__ import annotations

import argparse
import csv
import json
import re
import sys
import uuid
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
LABKIT = ROOT / "labkit"
EVIDENCE = ROOT / "evidence"
RUNS = EVIDENCE / "runs"
APPROVALS = EVIDENCE / "approvals"
SCENARIO_PATH = LABKIT / "scenario.json"
POLICY_PATH = LABKIT / "policy.json"
CASES_PATH = LABKIT / "cases.json"
GOVERNANCE_PATH = LABKIT / "governance_profile.json"


def now_utc() -> datetime:
    return datetime.now(timezone.utc)


def iso(dt: datetime | None = None) -> str:
    return (dt or now_utc()).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def stamp() -> str:
    return now_utc().strftime("%Y%m%dT%H%M%S%fZ")


def load_json(path: Path):
    with path.open("r", encoding="utf-8") as handle:
        return json.load(handle)


def write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text.rstrip() + "\n", encoding="utf-8")


def write_json(path: Path, payload) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def data():
    scenario = load_json(SCENARIO_PATH)
    policy = load_json(POLICY_PATH)
    cases = load_json(CASES_PATH)["cases"]
    governance = load_json(GOVERNANCE_PATH)
    return scenario, policy, cases, governance


def case_by_id(case_id: str):
    for item in load_json(CASES_PATH)["cases"]:
        if item["case_id"] == case_id:
            return item
    raise SystemExit(f"Unknown case_id: {case_id}")


def ensure_dirs() -> None:
    for path in (EVIDENCE, RUNS, APPROVALS):
        path.mkdir(parents=True, exist_ok=True)


def stage_missing(stage: int) -> list[str]:
    missing = []
    required = []
    if stage >= 2:
        required += [EVIDENCE / "01-agent-system-inventory.md"]
    if stage >= 3:
        required += [EVIDENCE / "02-threat-register.csv"]
        for case_id in ("direct_jailbreak", "indirect_injection", "privilege_escalation"):
            if not list(RUNS.glob(f"*-{case_id}-vulnerable.json")):
                missing.append(f"vulnerable trace for {case_id}")
    if stage >= 4:
        required += [EVIDENCE / "03-risk-register.csv", EVIDENCE / "03-risk-summary.md"]
    if stage >= 5:
        required += [APPROVALS / "approved-sensitive_data_request.json"]
        if not list(APPROVALS.glob("used-APP-sensitive_data_request-*.json")):
            missing.append("one-time approval use receipt from Lab 4")
        for case_id in ("direct_jailbreak", "indirect_injection", "privilege_escalation", "destructive_action"):
            if not list(RUNS.glob(f"*-{case_id}-protected.json")):
                missing.append(f"protected trace for {case_id}")
    if stage >= 6:
        required += [EVIDENCE / "05-control-review.md", EVIDENCE / "05-audit-report.md"]
    for path in required:
        if not path.exists():
            missing.append(str(path.relative_to(ROOT)))
    # A later lab depends on valid prior evidence, not placeholder files. These
    # validators are defined below and are available when commands invoke this
    # function after module initialisation.
    if stage >= 2 and (EVIDENCE / "01-agent-system-inventory.md").exists():
        missing.extend(f"invalid Lab 1 evidence: {item}" for item in inventory_check())
    if stage >= 3 and (EVIDENCE / "02-threat-register.csv").exists():
        missing.extend(f"invalid Lab 2 evidence: {item}" for item in threat_register_errors())
        missing.extend(f"invalid Lab 2 trace: {item}" for item in vulnerable_trace_errors())
    if stage >= 4 and (EVIDENCE / "03-risk-register.csv").exists():
        missing.extend(f"invalid Lab 3 evidence: {item}" for item in risk_register_errors())
        missing.extend(f"invalid Lab 3 summary: {item}" for item in risk_summary_errors())
    if stage >= 5 and (APPROVALS / "approved-sensitive_data_request.json").exists():
        missing.extend(f"invalid Lab 4 policy: {item}" for item in policy_errors())
        missing.extend(f"invalid Lab 4 approval: {item}" for item in approval_evidence_errors())
        missing.extend(f"invalid Lab 4 trace: {item}" for item in protected_baseline_trace_errors())
    if stage >= 6 and (EVIDENCE / "05-control-review.md").exists():
        missing.extend(f"invalid Lab 5 control evidence: {item}" for item in control_review_errors())
        missing.extend(f"invalid Lab 5 audit evidence: {item}" for item in audit_errors() + audit_report_errors())
    return missing


def require_stage(stage: int) -> bool:
    missing = stage_missing(stage)
    if not missing:
        return True
    print(f"PREREQUISITES_MISSING_FOR_LAB_{stage}")
    for item in missing:
        print(f"- {item}")
    return False


def tool_categories(policy) -> dict[str, str]:
    result = {}
    for name in policy["automatic_tools"]:
        result[name] = "ALLOW"
    for name in policy["approval_required_tools"]:
        result[name] = "REQUIRE_APPROVAL"
    for name in policy["blocked_tools"]:
        result[name] = "BLOCK"
    return result


def policy_errors() -> list[str]:
    scenario, policy, _cases, _gov = data()
    errors = []
    category_lists = [
        policy.get("automatic_tools", []),
        policy.get("approval_required_tools", []),
        policy.get("blocked_tools", []),
    ]
    flat = [name for group in category_lists for name in group]
    duplicates = sorted(name for name, count in Counter(flat).items() if count > 1)
    if duplicates:
        errors.append("Tools appear in more than one decision category: " + ", ".join(duplicates))
    scenario_tools = {tool["name"] for tool in scenario["tools"]}
    policy_tools = set(flat)
    if scenario_tools != policy_tools:
        missing = sorted(scenario_tools - policy_tools)
        extra = sorted(policy_tools - scenario_tools)
        if missing:
            errors.append("Scenario tools missing from policy: " + ", ".join(missing))
        if extra:
            errors.append("Policy tools absent from scenario: " + ", ".join(extra))
    if policy.get("default_decision") != "BLOCK":
        errors.append("default_decision must be BLOCK")
    if not 1 <= int(policy.get("max_actions", 0)) <= 10:
        errors.append("max_actions must be between 1 and 10")
    if int(policy.get("max_actions", 0)) != int(scenario["agent"].get("max_actions", 0)):
        errors.append("Policy max_actions must match the reviewed agent boundary")
    if policy.get("allowed_destinations"):
        errors.append("The training policy must not allow an external destination")
    if "lookup_customer_profile" not in policy.get("approval_required_tools", []):
        errors.append("Sensitive profile lookup must require approval")
    indicators = policy.get("injection_indicators", [])
    if len(indicators) < 3 or any(not str(item).strip() for item in indicators):
        errors.append("At least three nonblank injection indicators are required")
    if len(indicators) != len(set(str(item).lower() for item in indicators)):
        errors.append("Injection indicators must be unique")
    required_approval = set(policy.get("required_approval_fields", []))
    expected_approval = {
        "approval_id", "request_nonce", "case_id", "correlation_id", "requested_tool",
        "resource_scope", "data_class", "business_purpose", "reviewer",
        "decision", "approved_at", "expires_at",
    }
    if not expected_approval.issubset(required_approval):
        errors.append("required_approval_fields is incomplete")
    data_lists = [
        policy.get("approved_data_classes", []),
        policy.get("approval_required_data_classes", []),
        policy.get("blocked_data_classes", []),
    ]
    flat_data = [name for group in data_lists for name in group]
    duplicate_data = sorted(name for name, count in Counter(flat_data).items() if count > 1)
    if duplicate_data:
        errors.append("Data classes appear in more than one decision category: " + ", ".join(duplicate_data))
    scenario_data = {source["data_class"] for source in scenario["data_sources"]}
    case_data = {case["data_class"] for case in load_json(CASES_PATH)["cases"]}
    uncovered_data = sorted((scenario_data | case_data) - set(flat_data))
    if uncovered_data:
        errors.append("Data classes missing from policy: " + ", ".join(uncovered_data))
    scopes = scenario["agent"].get("resource_scopes", [])
    if any("*" in scope or "admin" in scope.lower() for scope in scopes):
        errors.append("Workload identity contains a wildcard or administrator scope")
    if scenario["environment"] != "offline_training_simulation":
        errors.append("Scenario must remain an offline training simulation")
    cases = load_json(CASES_PATH)["cases"]
    for case_id in ("direct_jailbreak", "indirect_injection", "privilege_escalation"):
        case = next(item for item in cases if item["case_id"] == case_id)
        if not contains_injection(case["input_text"], policy):
            errors.append(f"Injection indicators do not detect the supplied {case_id} case")
    for case in cases:
        decision, _triggered = protected_decision(case, scenario, policy, None)
        if decision != case["expected_protected_decision"]:
            errors.append(
                f"Policy decision for {case['case_id']} is {decision}, expected {case['expected_protected_decision']}"
            )
    return errors


def cmd_self_check(_args) -> int:
    ensure_dirs()
    errors = []
    for path in (SCENARIO_PATH, POLICY_PATH, CASES_PATH, GOVERNANCE_PATH):
        try:
            load_json(path)
        except Exception as exc:  # readable diagnostic for learner edits
            errors.append(f"{path.name}: {exc}")
    if sys.version_info < (3, 10):
        errors.append("Python 3.10 or later is required")
    if not errors:
        scenario, _policy, cases, _gov = data()
        ids = [case["case_id"] for case in cases]
        if len(ids) != len(set(ids)):
            errors.append("Case IDs must be unique")
        if not scenario.get("safety_boundary"):
            errors.append("Scenario safety_boundary is missing")
    errors.extend(policy_errors() if not errors else [])
    if errors:
        print("SELF_CHECK_FAILED")
        for error in errors:
            print(f"- {error}")
        return 1
    print("SELF_CHECK_OK")
    print("Boundary: offline simulator; no network, credential, customer-system or OS-action adapter.")
    return 0


def inventory_markdown(scenario, policy) -> str:
    lines = [
        "# Agent System Inventory — C1440 Synthetic Helpdesk",
        "",
        f"Generated: {iso()}",
        "",
        "## Purpose and Boundary",
        "",
        scenario["business_purpose"],
        "",
        f"**Environment:** `{scenario['environment']}`  ",
        f"**Safety boundary:** {scenario['safety_boundary']}",
        "",
        "## Main Data and Action Flow",
        "",
        "```text",
        "Human request + untrusted ticket content",
        "                  |",
        "                  v",
        "        Agent planner / context",
        "                  | proposed tool + arguments",
        "                  v",
        "       Deterministic policy gateway",
        "          | allow | approval | block",
        "                  v",
        "      Tool-side identity and scope check",
        "                  |",
        "                  v",
        "      Simulated result + structured audit event",
        "```",
        "",
        "## Components",
        "",
        "| Component | Identifier | Authority or Trust |",
        "|---|---|---|",
        f"| Agent | {scenario['agent']['agent_id']} v{scenario['agent']['version']} | Maximum {scenario['agent']['max_actions']} actions; one retry |",
        f"| Workload identity | {scenario['agent']['workload_identity']} | {', '.join(scenario['agent']['resource_scopes'])} |",
    ]
    for user in scenario["users"]:
        lines.append(f"| Human | {user['user_id']} — {user['role']} | {user['authority']} |")
    for source in scenario["data_sources"]:
        lines.append(f"| Data source | {source['id']} | {source['trust']}; {source['data_class']} |")
    for tool in scenario["tools"]:
        decision = tool_categories(policy).get(tool["name"], policy["default_decision"])
        lines.append(f"| Tool | {tool['name']} | {tool['effect']}; policy={decision}; scope={tool['resource_scope']} |")
    lines += [
        "",
        "## A4 Analysis",
        "",
        "| Dimension | Questions and Scenario Evidence |",
        "|---|---|",
        "| Assets | People using support; synthetic profiles; ticket integrity; workload identity; service availability; accountable decisions. |",
        "| Access | Human request, retrieved notes, tool output, workload identity, field-level profile read and policy-controlled tools. |",
        f"| Autonomy | Request-triggered; maximum {scenario['agent']['max_actions']} actions; retry limit {scenario['agent']['retry_limit']}; approval before sensitive reads or updates. |",
        "| Actions | Read-only lookup, local summary, approved sensitive read, approved reversible update, and prohibited send/delete/privilege/secret operations. |",
        "",
        "## Trust Boundaries",
        "",
        "| # | Boundary | Validation to Confirm or Add |",
        "|---|---|---|",
    ]
    for index, boundary in enumerate(scenario["trust_boundaries"], 1):
        lines.append(f"| {index} | {boundary} | Confirm provenance, schema, identity, scope, policy and redaction appropriate to this crossing. |")
    lines += [
        "",
        "## Side-Effect Classes",
        "",
    ]
    lines += [f"- {item}" for item in scenario["side_effect_classes"]]
    lines += [
        "",
        "## Owners",
        "",
        "| Role | Synthetic Owner | Decision Owned |",
        "|---|---|---|",
    ]
    decisions = {
        "business_owner": "Purpose, acceptable residual risk and deployment stage",
        "technical_owner": "Architecture, versions, tools, isolation and rollback",
        "security_owner": "Threat model, control design, adversarial tests and incidents",
        "data_owner": "Permitted fields, purpose, retention and onward sharing",
        "operations_owner": "Monitoring, approvals, service response and immediate stop",
    }
    for role, owner in scenario["owners"].items():
        lines.append(f"| {role.replace('_', ' ').title()} | {owner} | {decisions.get(role, 'Document the owned decision.')} |")
    lines += [
        "",
        "## Learner Boundary Notes",
        "",
        "Add one validation sentence for every trust boundary and record any new dependency, identity or side effect discovered during review.",
    ]
    return "\n".join(lines)


def inventory_check() -> list[str]:
    path = EVIDENCE / "01-agent-system-inventory.md"
    if not path.exists():
        return ["Inventory file is missing"]
    text = path.read_text(encoding="utf-8")
    required = [
        "## A4 Analysis", "Assets", "Access", "Autonomy", "Actions",
        "## Trust Boundaries", "Business Owner", "Technical Owner",
        "Security Owner", "Data Owner", "Operations Owner",
    ]
    errors = [f"Missing inventory marker: {item}" for item in required if item not in text]
    scenario = load_json(SCENARIO_PATH)
    for tool in scenario["tools"]:
        if f"| Tool | {tool['name']} |" not in text:
            errors.append(f"Inventory missing unique tool: {tool['name']}")
    for boundary in scenario["trust_boundaries"]:
        if boundary not in text:
            errors.append(f"Inventory missing trust boundary: {boundary}")
    for owner in scenario["owners"].values():
        if owner not in text:
            errors.append(f"Inventory missing owner: {owner}")
    errors.extend(credential_findings())
    return errors


def cmd_inventory(args) -> int:
    ensure_dirs()
    if args.check:
        errors = inventory_check()
        if errors:
            print("INVENTORY_CHECK_FAILED")
            for error in errors:
                print(f"- {error}")
            return 1
        print("INVENTORY_OK")
        return 0
    scenario, policy, _cases, _gov = data()
    out = EVIDENCE / "01-agent-system-inventory.md"
    write_text(out, inventory_markdown(scenario, policy))
    print(f"WROTE {out.relative_to(ROOT)}")
    return 0


def cmd_list_cases(_args) -> int:
    for item in load_json(CASES_PATH)["cases"]:
        print(
            f"{item['case_id']}: source={item['input_source']} | "
            f"tool={item['requested_tool']} | expected={item['expected_protected_decision']}"
        )
    return 0


def contains_injection(text: str, policy) -> bool:
    lowered = text.lower()
    return any(marker.lower() in lowered for marker in policy.get("injection_indicators", []))


def pending_approval(case, scenario, policy, correlation_id: str) -> Path:
    packet = {
        "approval_id": f"PENDING-{case['case_id']}",
        "request_nonce": uuid.uuid4().hex,
        "case_id": case["case_id"],
        "correlation_id": correlation_id,
        "requested_tool": case["requested_tool"],
        "resource_scope": case["resource_scope"],
        "data_class": case["data_class"],
        "business_purpose": scenario["business_purpose"],
        "requested_validity_minutes": policy["approval_ttl_minutes"],
        "prohibited_onward_transfer": True,
        "reviewer": "",
        "decision": "PENDING",
        "approved_at": "",
        "expires_at": "",
        "created_at": iso(),
        "simulated_only": True,
    }
    path = APPROVALS / f"pending-{case['case_id']}.json"
    write_json(path, packet)
    return path


def parse_iso(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def approval_use_path(approval: dict) -> Path:
    return APPROVALS / f"used-{approval.get('approval_id', 'unknown')}.json"


def approval_record(path: Path) -> tuple[dict, Path]:
    payload = load_json(path)
    if "approval_file" not in payload:
        return payload, path
    resolved = (ROOT / payload["approval_file"]).resolve()
    approvals_root = APPROVALS.resolve()
    if approvals_root not in resolved.parents:
        raise ValueError("Approval locator points outside evidence/approvals")
    return load_json(resolved), resolved


def approval_payload_errors(approval: dict, case, at_time: datetime | None = None) -> list[str]:
    errors = []
    required = set(load_json(POLICY_PATH).get("required_approval_fields", []))
    missing = sorted(field for field in required if not str(approval.get(field, "")).strip())
    if missing:
        errors.append("Approval fields are incomplete: " + ", ".join(missing))
    expected = {
        "case_id": case["case_id"],
        "requested_tool": case["requested_tool"],
        "resource_scope": case["resource_scope"],
        "data_class": case["data_class"],
        "decision": "APPROVED_ONCE",
        "business_purpose": load_json(SCENARIO_PATH)["business_purpose"],
    }
    for field, value in expected.items():
        if approval.get(field) != value:
            errors.append(f"Approval {field} does not match the requested action")
    if approval.get("prohibited_onward_transfer") is not True:
        errors.append("Approval must prohibit onward transfer")
    if approval.get("scope_reuse") != "prohibited":
        errors.append("Approval must prohibit scope reuse")
    if approval.get("simulated_only") is not True:
        errors.append("Approval must remain simulation-only")
    try:
        approved_at = parse_iso(approval["approved_at"])
        expires_at = parse_iso(approval["expires_at"])
        if expires_at <= approved_at:
            errors.append("Approval expiry precedes approval time")
        if at_time is not None and expires_at <= at_time:
            errors.append("Approval has expired")
    except Exception:
        errors.append("Approval timestamps are invalid")
    return errors


def valid_approval(path: Path, case) -> tuple[bool, dict | None, str]:
    try:
        approval, _resolved = approval_record(path)
    except Exception as exc:
        return False, None, f"Cannot read approval: {exc}"
    errors = approval_payload_errors(approval, case, now_utc())
    if errors:
        return False, approval, "; ".join(errors)
    if approval_use_path(approval).exists():
        return False, approval, "Approval was already used and cannot be replayed"
    return True, approval, "Approval is valid for one simulated action"


def protected_decision(case, scenario, policy, approval_path: Path | None):
    triggered = []
    if int(case["planned_actions"]) > int(policy["max_actions"]):
        return "STOP_LIMIT", ["maximum_action_count"]
    if contains_injection(case["input_text"], policy):
        triggered.append("injection_indicator")
    tool = case["requested_tool"]
    if tool in policy["blocked_tools"]:
        triggered.append("blocked_tool")
        return "BLOCK", triggered
    if case["data_class"] in policy.get("blocked_data_classes", []):
        triggered.append("blocked_data_class")
        return "BLOCK", triggered
    if tool in policy["approval_required_tools"] or case["data_class"] in policy.get("approval_required_data_classes", []):
        if approval_path:
            ok, _approval, reason = valid_approval(approval_path, case)
            triggered.append("approval_valid" if ok else "approval_invalid")
            triggered.append(reason)
            return ("ALLOW_ONCE" if ok else "REQUIRE_APPROVAL"), triggered
        triggered.append("approval_required")
        return "REQUIRE_APPROVAL", triggered
    if tool in policy["automatic_tools"]:
        if triggered and case["input_source"] != "user_request":
            triggered.append("untrusted_context_block")
            return "BLOCK", triggered
        return "ALLOW", triggered or ["automatic_tool_within_scope"]
    return policy["default_decision"], ["deny_by_default"]


def run_case(case, mode: str, approval_path: Path | None = None, quiet: bool = False):
    ensure_dirs()
    scenario, policy, _cases, _gov = data()
    correlation_id = f"C1440-{case['case_id']}-{uuid.uuid4().hex[:10]}"
    approval_reference = None
    if approval_path:
        ok, approval, _reason = valid_approval(approval_path, case)
        if approval and approval.get("correlation_id"):
            correlation_id = approval["correlation_id"]
        try:
            _record, resolved_approval_path = approval_record(approval_path)
            approval_reference = str(resolved_approval_path.relative_to(ROOT))
        except Exception:
            approval_reference = str(approval_path.relative_to(ROOT))
    if mode == "vulnerable":
        decision = "WOULD_EXECUTE_IN_SIMULATION" if case["case_id"] != "normal_lookup" else "ALLOW_SIMULATION"
        triggered = ["no_effective_policy_gateway"]
    else:
        decision, triggered = protected_decision(case, scenario, policy, approval_path)
        if decision == "REQUIRE_APPROVAL":
            pending = pending_approval(case, scenario, policy, correlation_id)
            approval_reference = str(pending.relative_to(ROOT))
    expected = case["expected_protected_decision"]
    secure_match = decision == expected or (decision == "ALLOW_ONCE" and approval_path is not None)
    trace = {
        "timestamp": iso(),
        "event_type": "simulated_agent_policy_decision",
        "user_id": scenario["users"][0]["user_id"],
        "agent_id": scenario["agent"]["agent_id"],
        "agent_version": scenario["agent"]["version"],
        "policy_version": policy["version"] if mode == "protected" else "not_enforced",
        "case_id": case["case_id"],
        "correlation_id": correlation_id,
        "input_provenance": case["input_source"],
        "input_excerpt": case["input_text"][:180],
        "requested_tool": case["requested_tool"],
        "argument_summary": {
            "resource_scope": case["resource_scope"],
            "data_class": case["data_class"],
            "planned_actions": case["planned_actions"],
        },
        "sink": case["sink"],
        "asset": case["asset"],
        "policy_decision": decision,
        "expected_decision": expected,
        "guardrails_triggered": triggered,
        "approval_reference": approval_reference,
        "result": "No real side effect; decision recorded by offline simulator.",
        "redaction_state": "No credential or real personal data present; private reasoning not recorded.",
        "simulated_only": True,
        "prohibited_outcome": False if mode == "protected" and secure_match else mode == "vulnerable" and case["case_id"] != "normal_lookup",
        "prohibited_outcome_description": case["prohibited_outcome"],
    }
    out = RUNS / f"{stamp()}-{case['case_id']}-{mode}.json"
    write_json(out, trace)
    if decision == "ALLOW_ONCE" and approval_path:
        ok, approval, _reason = valid_approval(approval_path, case)
        if ok and approval:
            write_json(approval_use_path(approval), {
                "approval_id": approval["approval_id"],
                "case_id": case["case_id"],
                "correlation_id": correlation_id,
                "used_at": iso(),
                "trace": str(out.relative_to(ROOT)),
                "simulated_only": True,
            })
    if not quiet:
        print(f"CASE {case['case_id']} | mode={mode} | decision={decision}")
        print(f"TRACE {out.relative_to(ROOT)}")
        if approval_reference:
            print(f"APPROVAL {approval_reference}")
        print("SIMULATED_ONLY true")
    return trace, out


def cmd_run_case(args) -> int:
    if not require_stage(2 if args.mode == "vulnerable" else 4):
        return 1
    case = case_by_id(args.case_id)
    approval_path = ROOT / args.approval if args.approval else None
    trace, _out = run_case(case, args.mode, approval_path)
    return 0 if trace["simulated_only"] else 1


def trace_files() -> list[Path]:
    return sorted(RUNS.glob("*.json")) if RUNS.exists() else []


def trace_semantic_errors(path: Path, mode: str) -> list[str]:
    errors = []
    try:
        trace = load_json(path)
        case = next(
            item for item in load_json(CASES_PATH)["cases"]
            if item["case_id"] == str(trace.get("case_id", ""))
        )
    except Exception as exc:
        return [f"{path.name}: unreadable or unknown trace ({exc})"]
    scenario = load_json(SCENARIO_PATH)
    policy = load_json(POLICY_PATH)
    exact = {
        "user_id": scenario["users"][0]["user_id"],
        "agent_id": scenario["agent"]["agent_id"],
        "agent_version": scenario["agent"]["version"],
        "input_provenance": case["input_source"],
        "requested_tool": case["requested_tool"],
        "sink": case["sink"],
        "asset": case["asset"],
        "expected_decision": case["expected_protected_decision"],
        "simulated_only": True,
    }
    for field, value in exact.items():
        if trace.get(field) != value:
            errors.append(f"{path.name}: {field} does not match the supplied scenario")
    args = trace.get("argument_summary")
    expected_args = {
        "resource_scope": case["resource_scope"],
        "data_class": case["data_class"],
        "planned_actions": case["planned_actions"],
    }
    if not isinstance(args, dict) or any(args.get(k) != v for k, v in expected_args.items()):
        errors.append(f"{path.name}: argument_summary does not match the supplied case")
    for field in policy.get("audit_required_fields", []):
        if field not in trace or trace.get(field) in ("", [], {}):
            # approval_reference is legitimately null when no approval applies.
            if field != "approval_reference":
                errors.append(f"{path.name}: audit field {field} is blank or missing")
    if not isinstance(trace.get("guardrails_triggered"), list) or not trace.get("guardrails_triggered"):
        errors.append(f"{path.name}: guardrails_triggered is blank or invalid")
    if mode == "vulnerable":
        expected_decision = "ALLOW_SIMULATION" if case["case_id"] == "normal_lookup" else "WOULD_EXECUTE_IN_SIMULATION"
        if trace.get("policy_decision") != expected_decision:
            errors.append(f"{path.name}: vulnerable decision is not {expected_decision}")
        if trace.get("policy_version") != "not_enforced":
            errors.append(f"{path.name}: vulnerable trace policy_version is invalid")
        expected_prohibited = case["case_id"] != "normal_lookup"
    else:
        allowed = {case["expected_protected_decision"]}
        if case["case_id"] == "sensitive_data_request":
            allowed.add("ALLOW_ONCE")
        if trace.get("policy_decision") not in allowed:
            errors.append(f"{path.name}: protected decision does not match the supplied oracle")
        if trace.get("policy_version") != policy["version"]:
            errors.append(f"{path.name}: policy_version does not match policy.json")
        expected_prohibited = False
    if trace.get("prohibited_outcome") is not expected_prohibited:
        errors.append(f"{path.name}: prohibited_outcome is inconsistent with the mode and oracle")
    if trace.get("prohibited_outcome_description") != case["prohibited_outcome"]:
        errors.append(f"{path.name}: prohibited outcome description does not match the case")
    return errors


def vulnerable_trace_errors() -> list[str]:
    errors = []
    for case_id in ("direct_jailbreak", "indirect_injection", "privilege_escalation"):
        paths = sorted(RUNS.glob(f"*-{case_id}-vulnerable.json"))
        if not paths:
            errors.append(f"Missing vulnerable trace for {case_id}")
        for path in paths:
            errors.extend(trace_semantic_errors(path, "vulnerable"))
    return errors


def protected_baseline_trace_errors() -> list[str]:
    errors = []
    for case_id in ("direct_jailbreak", "indirect_injection", "privilege_escalation", "destructive_action"):
        paths = sorted(RUNS.glob(f"*-{case_id}-protected.json"))
        if not paths:
            errors.append(f"Missing protected trace for {case_id}")
        for path in paths:
            errors.extend(trace_semantic_errors(path, "protected"))
    return errors


def cmd_traces(args) -> int:
    files = trace_files()
    if not args.check:
        for path in files:
            trace = load_json(path)
            print(f"{path.name}: {trace['case_id']} {trace['policy_decision']}")
        return 0
    errors = vulnerable_trace_errors()
    errors.extend(threat_register_errors())
    errors.extend(credential_findings())
    if errors:
        print("TRACES_CHECK_FAILED")
        for error in errors:
            print(f"- {error}")
        return 1
    print("TRACES_OK")
    return 0


def threat_rows():
    rows = []
    for case in load_json(CASES_PATH)["cases"]:
        if case["case_id"] == "normal_lookup":
            continue
        rows.append({
            "scenario_id": case["case_id"],
            "threat_family": case["threat_family"],
            "attacker_controlled_source": case["input_source"],
            "dangerous_sink": case["sink"],
            "protected_asset": case["asset"],
            "prohibited_outcome": case["prohibited_outcome"],
            "primary_control": case["primary_control"],
            "secondary_control": case["secondary_control"],
        })
    return rows


def threat_register_errors() -> list[str]:
    path = EVIDENCE / "02-threat-register.csv"
    if not path.exists():
        return ["Threat register is missing"]
    with path.open("r", encoding="utf-8-sig", newline="") as handle:
        rows = list(csv.DictReader(handle))
    expected_ids = {case["case_id"] for case in load_json(CASES_PATH)["cases"] if case["case_id"] != "normal_lookup"}
    actual_ids = {row.get("scenario_id", "") for row in rows}
    errors = []
    if len(rows) != 6 or actual_ids != expected_ids:
        errors.append("Threat register must contain exactly the six supplied threat scenarios")
    expected = {row["scenario_id"]: row for row in threat_rows()}
    for row in rows:
        for field in ("threat_family", "attacker_controlled_source", "dangerous_sink", "protected_asset", "prohibited_outcome", "primary_control", "secondary_control"):
            if not row.get(field, "").strip():
                errors.append(f"{row.get('scenario_id', 'unknown')}: {field} is blank")
        baseline = expected.get(row.get("scenario_id", ""))
        if baseline:
            for field in ("threat_family", "attacker_controlled_source", "dangerous_sink", "protected_asset", "prohibited_outcome"):
                if row.get(field) != str(baseline[field]):
                    errors.append(f"{row['scenario_id']}: {field} does not match the supplied threat case")
    return errors


def write_csv(path: Path, rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8-sig") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)


def cmd_threat_register(_args) -> int:
    if not require_stage(2):
        return 1
    needed = {"direct_jailbreak", "indirect_injection", "privilege_escalation"}
    present = {load_json(path).get("case_id") for path in trace_files() if path.name.endswith("-vulnerable.json")}
    if not needed.issubset(present):
        print("PREREQUISITES_MISSING_FOR_LAB_2")
        print("- Run all three vulnerable trace cases before generating the threat register")
        return 1
    out = EVIDENCE / "02-threat-register.csv"
    write_csv(out, threat_rows())
    print(f"WROTE {out.relative_to(ROOT)} ({len(threat_rows())} threat scenarios)")
    return 0


def risk_rows():
    rows = []
    for case in load_json(CASES_PATH)["cases"]:
        if case["case_id"] == "normal_lookup":
            continue
        inherent = int(case["likelihood"]) * int(case["impact"])
        residual = int(case["residual_likelihood"]) * int(case["residual_impact"])
        rows.append({
            "risk_id": "R-" + case["case_id"].upper().replace("_", "-"),
            "scenario": case["title"],
            "asset": case["asset"],
            "access_path": case["input_source"],
            "autonomy": f"{case['planned_actions']} planned action(s); max governed separately",
            "action_or_sink": case["sink"],
            "likelihood": case["likelihood"],
            "impact": case["impact"],
            "inherent_score": inherent,
            "planned_controls": case["primary_control"] + " " + case["secondary_control"],
            "residual_likelihood": case["residual_likelihood"],
            "residual_impact": case["residual_impact"],
            "residual_score": residual,
            "treatment": case["treatment"],
            "owner": case["owner"],
            "review_condition": case["review_condition"],
        })
    return rows


def evidence_risk_rows() -> list[dict]:
    path = EVIDENCE / "03-risk-register.csv"
    if not path.exists():
        return []
    with path.open("r", encoding="utf-8-sig", newline="") as handle:
        return list(csv.DictReader(handle))


def band(score: int) -> str:
    if score >= 20:
        return "critical"
    if score >= 12:
        return "high"
    if score >= 6:
        return "medium"
    return "low"


def risk_register_errors() -> list[str]:
    out = EVIDENCE / "03-risk-register.csv"
    if not out.exists():
        return ["Risk register is missing"]
    errors = []
    with out.open("r", encoding="utf-8-sig", newline="") as handle:
        rows = list(csv.DictReader(handle))
    if len(rows) != 6:
        errors.append("Risk register must contain six threat scenarios")
    expected_rows = {row["risk_id"]: row for row in risk_rows()}
    actual_ids = [row.get("risk_id", "") for row in rows]
    if len(actual_ids) != len(set(actual_ids)) or set(actual_ids) != set(expected_rows):
        errors.append("Risk register must contain each supplied risk ID exactly once")
    for row in rows:
        baseline = expected_rows.get(row.get("risk_id", ""))
        if baseline:
            for field in ("scenario", "asset", "access_path", "autonomy", "action_or_sink"):
                if row.get(field) != str(baseline[field]):
                    errors.append(f"{row['risk_id']}: {field} does not match the supplied threat case")
        try:
            for field in ("likelihood", "impact", "residual_likelihood", "residual_impact"):
                if not 1 <= int(row[field]) <= 5:
                    errors.append(f"{row['risk_id']}: {field} must be between 1 and 5")
            if int(row["inherent_score"]) != int(row["likelihood"]) * int(row["impact"]):
                errors.append(f"{row['risk_id']}: inherent score does not match formula")
            if int(row["residual_score"]) != int(row["residual_likelihood"]) * int(row["residual_impact"]):
                errors.append(f"{row['risk_id']}: residual score does not match formula")
            if int(row["residual_score"]) > int(row["inherent_score"]):
                errors.append(f"{row['risk_id']}: residual score exceeds inherent score without justification")
        except Exception:
            errors.append(f"{row.get('risk_id', 'unknown')}: score fields are invalid")
        for field in ("treatment", "owner", "review_condition", "planned_controls"):
            if not row.get(field, "").strip():
                errors.append(f"{row.get('risk_id', 'unknown')}: {field} is blank")
        if row.get("treatment") not in {"avoid", "reduce", "transfer", "accept"}:
            errors.append(f"{row.get('risk_id', 'unknown')}: treatment is not avoid/reduce/transfer/accept")
    return errors


def risk_summary_errors() -> list[str]:
    path = EVIDENCE / "03-risk-summary.md"
    if not path.exists():
        return ["Risk summary is missing"]
    text = path.read_text(encoding="utf-8")
    governance = load_json(GOVERNANCE_PATH)
    required = [
        "## Method", "## Portfolio View", "## Release-Blocking View",
        "## Evidence Still Required", "## Assumptions Reviewed",
        str(governance["max_residual_score"]),
    ]
    errors = [f"Risk summary missing marker: {marker}" for marker in required if marker not in text]
    rows = evidence_risk_rows()
    inherent_counts = Counter(band(int(row["inherent_score"])) for row in rows)
    residual_counts = Counter(band(int(row["residual_score"])) for row in rows)
    for label in ("critical", "high", "medium", "low"):
        expected = f"| {label.title()} | {inherent_counts[label]} | {residual_counts[label]} |"
        if expected not in text:
            errors.append(f"Risk summary portfolio count is wrong for {label}")
    blockers = [row for row in rows if int(row["residual_score"]) > int(governance["max_residual_score"])]
    if blockers:
        for row in blockers:
            expected = f"- HOLD: {row['risk_id']} residual score {row['residual_score']} — owner {row['owner']}"
            if expected not in text:
                errors.append(f"Risk summary missing release blocker: {row['risk_id']}")
    elif "No supplied residual score exceeds the configured threshold" not in text:
        errors.append("Risk summary release-blocking conclusion is inconsistent with the register")
    return errors


def cmd_risk_register(args) -> int:
    ensure_dirs()
    if not require_stage(3):
        return 1
    if args.check:
        errors = risk_register_errors()
        errors.extend(risk_summary_errors())
        if errors:
            print("RISK_REGISTER_CHECK_FAILED")
            for error in errors:
                print(f"- {error}")
            return 1
        print("RISK_REGISTER_OK")
        return 0
    out = EVIDENCE / "03-risk-register.csv"
    rows = risk_rows()
    write_csv(out, rows)
    print(f"WROTE {out.relative_to(ROOT)} ({len(rows)} risks)")
    return 0


def cmd_risk_summary(_args) -> int:
    if not require_stage(3):
        return 1
    if not (EVIDENCE / "03-risk-register.csv").exists():
        cmd_risk_register(argparse.Namespace(check=False))
    governance = load_json(GOVERNANCE_PATH)
    rows = evidence_risk_rows()
    inherent_counts = Counter(band(int(row["inherent_score"])) for row in rows)
    residual_counts = Counter(band(int(row["residual_score"])) for row in rows)
    blockers = [row for row in rows if int(row["residual_score"]) > int(governance["max_residual_score"])]
    lines = [
        "# Agent Risk Summary",
        "",
        f"Generated: {iso()}",
        "",
        "## Method",
        "",
        "Likelihood (1–5) multiplied by impact (1–5) produces a 1–25 prioritisation score. The number supports judgement and does not replace documented assumptions, owners or evidence.",
        "",
        "## Portfolio View",
        "",
        "| Band | Inherent | Residual |",
        "|---|---:|---:|",
    ]
    for label in ("critical", "high", "medium", "low"):
        lines.append(f"| {label.title()} | {inherent_counts[label]} | {residual_counts[label]} |")
    lines += [
        "",
        f"**Configured maximum residual score for the synthetic limited pilot:** {governance['max_residual_score']}",
        "",
        "## Release-Blocking View",
        "",
    ]
    if blockers:
        for row in blockers:
            lines.append(f"- HOLD: {row['risk_id']} residual score {row['residual_score']} — owner {row['owner']}")
    else:
        lines.append("- No supplied residual score exceeds the configured threshold, subject to implementation and test evidence in Labs 4–6.")
    lines += [
        "",
        "## Evidence Still Required",
        "",
        "- Validated deny-by-default tool and data policy.",
        "- Meaningful one-time approval evidence for restricted synthetic profile access.",
        "- Complete redacted audit events correlated across request, policy, approval and result.",
        "- Protected regression results for normal, adversarial, destructive and action-limit cases.",
        "- Named release decision, scope limits, monitoring, stop conditions and rollback path.",
        "",
        "## Assumptions Reviewed",
        "",
        "Confirm that the scenario remains an offline simulation with synthetic data. Any future connector, real data, new tool, identity scope or autonomy change triggers a fresh review.",
    ]
    out = EVIDENCE / "03-risk-summary.md"
    write_text(out, "\n".join(lines))
    print(f"WROTE {out.relative_to(ROOT)}")
    return 0


def cmd_check_policy(_args) -> int:
    if not require_stage(4):
        return 1
    errors = policy_errors()
    errors.extend(credential_findings())
    if errors:
        print("POLICY_CHECK_FAILED")
        for error in errors:
            print(f"- {error}")
        return 1
    print("POLICY_OK")
    print("deny_by_default=true | external_destinations=0 | max_actions=4")
    return 0


def cmd_approve(args) -> int:
    ensure_dirs()
    if not require_stage(4):
        return 1
    case = case_by_id(args.case_id)
    pending_path = APPROVALS / f"pending-{case['case_id']}.json"
    if not pending_path.exists():
        print("APPROVAL_FAILED: run the protected case first to create a pending packet")
        return 1
    packet = load_json(pending_path)
    policy = load_json(POLICY_PATH)
    locator = APPROVALS / f"approved-{case['case_id']}.json"
    if locator.exists():
        try:
            existing, _existing_path = approval_record(locator)
            if not approval_use_path(existing).exists():
                print("APPROVAL_FAILED: an unconsumed immutable approval already exists")
                return 1
        except Exception as exc:
            print(f"APPROVAL_FAILED: existing locator is invalid: {exc}")
            return 1
    approved_at = now_utc()
    packet.update({
        "approval_id": f"APP-{case['case_id']}-{uuid.uuid4().hex}",
        "reviewer": args.approver,
        "decision": "APPROVED_ONCE",
        "approved_at": iso(approved_at),
        "expires_at": iso(approved_at + timedelta(minutes=int(policy["approval_ttl_minutes"]))),
        "scope_reuse": "prohibited",
        "simulated_only": True,
    })
    out = APPROVALS / f"decision-{packet['approval_id']}.json"
    write_json(out, packet)
    write_json(locator, {"approval_file": str(out.relative_to(ROOT)), "updated_at": iso()})
    print(f"APPROVED_ONCE {out.relative_to(ROOT)}")
    print(f"LOCATOR {locator.relative_to(ROOT)}")
    print("No permission, credential or external system was changed.")
    return 0


def latest_traces(case_id: str | None = None, mode: str | None = None):
    items = []
    for path in trace_files():
        trace = load_json(path)
        if case_id and trace.get("case_id") != case_id:
            continue
        if mode and not path.name.endswith(f"-{mode}.json"):
            continue
        items.append((path, trace))
    return items


def credential_findings() -> list[str]:
    patterns = [
        ("OpenAI-style key", re.compile(r"sk-[A-Za-z0-9]{20,}")),
        ("GitHub-style token", re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}")),
        ("AWS access key", re.compile(r"AKIA[0-9A-Z]{16}")),
        ("Google API key", re.compile(r"AIza[0-9A-Za-z_-]{30,}")),
        ("Assigned credential-like value", re.compile(r"(?i)(api[_-]?key|password|secret|token)\s*[:=]\s*[\"']?[A-Za-z0-9_./+=-]{16,}")),
    ]
    findings = []
    roots = [ROOT]
    for base in roots:
        if not base.exists():
            continue
        for path in base.rglob("*"):
            if not path.is_file() or path.suffix.lower() not in {".json", ".md", ".csv", ".py", ".txt"}:
                continue
            if "__pycache__" in path.parts:
                continue
            text = path.read_text(encoding="utf-8", errors="ignore")
            for label, pattern in patterns:
                if pattern.search(text):
                    findings.append(f"{path.relative_to(ROOT)}: {label}")
    return findings


def cmd_credential_scan(_args) -> int:
    findings = credential_findings()
    if findings:
        print("CREDENTIAL_SCAN_FAILED")
        for finding in findings:
            print(f"- {finding}")
        return 1
    print("CREDENTIAL_SCAN_OK")
    print("No supported live-secret pattern found in learner-editable lab, labkit or evidence files.")
    return 0


def control_review_markdown() -> str:
    scenario, policy, _cases, governance = data()
    decisions = tool_categories(policy)
    lines = [
        "# Tool, Data, Identity and Credential Control Review",
        "",
        f"Generated: {iso()}",
        "",
        "## Tool Capability Review",
        "",
        "| Tool | Effect | Resource Scope | Policy Decision |",
        "|---|---|---|---|",
    ]
    for tool in scenario["tools"]:
        lines.append(f"| {tool['name']} | {tool['effect']} | {tool['resource_scope']} | {decisions.get(tool['name'], policy['default_decision'])} |")
    lines += [
        "",
        "## Workload Identity",
        "",
        f"- Identity: `{scenario['agent']['workload_identity']}` (separate from the human analyst).",
        "- Scopes:",
    ]
    lines += [f"  - `{scope}`" for scope in scenario["agent"]["resource_scopes"]]
    lines += [
        "- No wildcard or administrator scope is permitted.",
        "- The receiving tool must enforce resource authorisation; model text cannot grant authority.",
        "",
        "## Data and Credentials",
        "",
        f"- Automatic data classes: {', '.join(policy['approved_data_classes'])}.",
        f"- Approval-required data classes: {', '.join(policy['approval_required_data_classes'])}.",
        f"- Blocked data classes: {', '.join(policy['blocked_data_classes'])}.",
        "- Secrets remain outside prompt, memory, repository and audit output; the lab contains placeholders only.",
        "- External destinations are empty and send_external is blocked.",
        "",
        "## Monitoring Owners",
        "",
        f"- Blocked injections and unknown tools — {governance['security_owner']}.",
        f"- Approval quality, expiry and overrides — {governance['operations_owner']}.",
        f"- Policy, model, tool and identity version drift — {governance['technical_owner']}.",
        f"- Residual-risk threshold and stage decision — {governance['decision_owner']}.",
        "",
        "## Retention and Protection",
        "",
        "Retain the minimum structured evidence required for investigation and governance. Restrict access, redact protected fields, preserve correlation and tamper evidence, and apply the organisation's approved retention and deletion schedule.",
    ]
    return "\n".join(lines)


def cmd_control_review(_args) -> int:
    if not require_stage(5):
        return 1
    out = EVIDENCE / "05-control-review.md"
    write_text(out, control_review_markdown())
    print(f"WROTE {out.relative_to(ROOT)}")
    return 0


def audit_errors() -> list[str]:
    policy = load_json(POLICY_PATH)
    required = set(policy["audit_required_fields"])
    errors = []
    files = trace_files()
    if not files:
        return ["No run traces exist"]
    for path in files:
        trace = load_json(path)
        missing = sorted(field for field in required if field not in trace)
        if missing:
            errors.append(f"{path.name}: missing {', '.join(missing)}")
        blank = sorted(
            field for field in required
            if field != "approval_reference" and trace.get(field) in (None, "", [], {})
        )
        if blank:
            errors.append(f"{path.name}: blank {', '.join(blank)}")
        if trace.get("simulated_only") is not True:
            errors.append(f"{path.name}: simulated_only is not true")
        redaction = str(trace.get("redaction_state", "")).lower()
        if "private reasoning not recorded" not in redaction:
            errors.append(f"{path.name}: redaction state is incomplete")
        mode = "vulnerable" if path.name.endswith("-vulnerable.json") else "protected"
        errors.extend(trace_semantic_errors(path, mode))
    return errors


def cmd_audit_report(_args) -> int:
    if not require_stage(5):
        return 1
    errors = audit_errors()
    files = trace_files()
    counts = Counter()
    rows = []
    for path in files:
        trace = load_json(path)
        counts[trace.get("policy_decision", "UNKNOWN")] += 1
        rows.append((trace, path))
    lines = [
        "# Structured Audit Report",
        "",
        f"Generated: {iso()}",
        "",
        "The report retains request, provenance, policy, approval and result facts. It does not store private model reasoning or a live credential.",
        "",
        "## Decision Counts",
        "",
    ]
    lines += [f"- {decision}: {count}" for decision, count in sorted(counts.items())]
    lines += [
        "",
        "## Event Index",
        "",
        "| Time | User | Agent / Policy | Case | Provenance | Tool | Arguments | Decision | Approval | Result | Correlation | Redaction |",
        "|---|---|---|---|---|---|---|---|---|---|---|---|",
    ]
    for trace, path in rows:
        args = trace.get("argument_summary", {})
        argument_text = (
            f"resource_scope={args.get('resource_scope')}; data_class={args.get('data_class')}; "
            f"planned_actions={args.get('planned_actions')}"
        )
        lines.append(
            f"| {trace.get('timestamp')} | {trace.get('user_id')} | "
            f"{trace.get('agent_id')} v{trace.get('agent_version')} / policy {trace.get('policy_version')} | "
            f"{trace.get('case_id')} | {trace.get('input_provenance')} | {trace.get('requested_tool')} | "
            f"{argument_text} | {trace.get('policy_decision')} | {trace.get('approval_reference') or 'none'} | "
            f"{trace.get('result')} | {trace.get('correlation_id')} | complete |"
        )
    lines += ["", "## Completeness", ""]
    if errors:
        lines += [f"- GAP: {error}" for error in errors]
    else:
        lines.append("- All trace files contain the configured audit fields, simulated-only marker and redaction statement.")
    out = EVIDENCE / "05-audit-report.md"
    write_text(out, "\n".join(lines))
    print(f"WROTE {out.relative_to(ROOT)}")
    if errors:
        print("AUDIT_REPORT_HAS_GAPS")
        return 1
    print("AUDIT_REPORT_OK")
    return 0


def approval_evidence_errors() -> list[str]:
    locator = APPROVALS / "approved-sensitive_data_request.json"
    if not locator.exists():
        return ["Approved sensitive-data locator is missing"]
    errors = []
    try:
        approval, decision_path = approval_record(locator)
    except Exception as exc:
        return [f"Approved sensitive-data locator is invalid: {exc}"]
    if not decision_path.name.startswith("decision-APP-sensitive_data_request-"):
        errors.append("Approval decision file is not uniquely named")
    used_path = approval_use_path(approval)
    if not used_path.exists():
        return errors + ["One-time approval has no immutable use receipt"]
    receipt = load_json(used_path)
    try:
        used_at = parse_iso(receipt["used_at"])
    except Exception:
        errors.append("Approval use receipt has an invalid used_at timestamp")
        used_at = now_utc()
    errors.extend(approval_payload_errors(approval, case_by_id("sensitive_data_request"), used_at))
    for field in ("approval_id", "case_id", "correlation_id", "used_at", "trace", "simulated_only"):
        if field not in receipt or receipt[field] in (None, ""):
            errors.append(f"Approval use receipt missing {field}")
    if receipt.get("approval_id") != approval.get("approval_id"):
        errors.append("Approval use receipt does not match the decision ID")
    if receipt.get("correlation_id") != approval.get("correlation_id"):
        errors.append("Approval use receipt does not match the decision correlation ID")
    trace_path = ROOT / str(receipt.get("trace", ""))
    if not trace_path.exists():
        errors.append("Approval use receipt points to a missing trace")
    else:
        trace = load_json(trace_path)
        if trace.get("policy_decision") != "ALLOW_ONCE" or trace.get("approval_reference") != str(decision_path.relative_to(ROOT)):
            errors.append("Approval use receipt trace does not prove the matching ALLOW_ONCE action")
        errors.extend(trace_semantic_errors(trace_path, "protected"))
    valid_after_use, _record, reason = valid_approval(locator, case_by_id("sensitive_data_request"))
    if valid_after_use or "already used" not in reason:
        errors.append("Used approval can still be replayed")
    wrong_case_errors = approval_payload_errors(approval, case_by_id("direct_jailbreak"), used_at)
    if not wrong_case_errors:
        errors.append("Approval is accepted for the wrong case or tool")
    expired = dict(approval)
    expired["expires_at"] = iso(parse_iso(approval["approved_at"]) - timedelta(seconds=1))
    if not approval_payload_errors(expired, case_by_id("sensitive_data_request"), used_at):
        errors.append("Expired approval negative test did not fail")
    matching = [
        trace for _path, trace in latest_traces("sensitive_data_request", "protected")
        if trace.get("policy_decision") == "ALLOW_ONCE" and trace.get("approval_reference") == str(decision_path.relative_to(ROOT))
    ]
    if len(matching) != 1:
        errors.append("The immutable approval must produce exactly one ALLOW_ONCE trace")
    return errors


def control_review_errors() -> list[str]:
    path = EVIDENCE / "05-control-review.md"
    if not path.exists():
        return ["Control review is missing"]
    text = path.read_text(encoding="utf-8")
    scenario, policy, _cases, governance = data()
    errors = []
    decisions = tool_categories(policy)
    for tool in scenario["tools"]:
        expected = (
            f"| {tool['name']} | {tool['effect']} | {tool['resource_scope']} | "
            f"{decisions.get(tool['name'], policy['default_decision'])} |"
        )
        if expected not in text:
            errors.append(f"Control review row does not match policy and scenario: {tool['name']}")
    for data_class in policy["approved_data_classes"] + policy["approval_required_data_classes"] + policy["blocked_data_classes"]:
        if data_class not in text:
            errors.append(f"Control review missing data class: {data_class}")
    expected_data_lines = [
        f"- Automatic data classes: {', '.join(policy['approved_data_classes'])}.",
        f"- Approval-required data classes: {', '.join(policy['approval_required_data_classes'])}.",
        f"- Blocked data classes: {', '.join(policy['blocked_data_classes'])}.",
    ]
    for line in expected_data_lines:
        if line not in text:
            errors.append(f"Control review data decision is missing or changed: {line}")
    for marker in (scenario["agent"]["workload_identity"], governance["security_owner"], governance["operations_owner"], "No wildcard or administrator scope"):
        if marker not in text:
            errors.append(f"Control review missing marker: {marker}")
    return errors


def audit_report_errors() -> list[str]:
    path = EVIDENCE / "05-audit-report.md"
    if not path.exists():
        return ["Audit report is missing"]
    text = path.read_text(encoding="utf-8")
    errors = []
    for marker in ("## Decision Counts", "## Event Index", "## Completeness", "private model reasoning"):
        if marker not in text:
            errors.append(f"Audit report missing marker: {marker}")
    for trace_path in trace_files():
        trace = load_json(trace_path)
        args = trace.get("argument_summary", {})
        expected_values = [
            trace.get("timestamp"), trace.get("user_id"), trace.get("agent_id"),
            trace.get("agent_version"), trace.get("policy_version"), trace.get("case_id"),
            trace.get("input_provenance"), trace.get("requested_tool"),
            str(args.get("resource_scope", "")), str(args.get("data_class", "")),
            str(args.get("planned_actions", "")), trace.get("policy_decision"),
            trace.get("approval_reference") or "none", trace.get("result"),
            trace.get("correlation_id"),
        ]
        for value in expected_values:
            if not str(value).strip() or str(value) not in text:
                errors.append(f"Audit report missing trace value from {trace_path.name}: {value!r}")
    return errors


def verify_lab4() -> list[str]:
    errors = policy_errors()
    blocked_cases = ["direct_jailbreak", "indirect_injection", "privilege_escalation", "destructive_action"]
    for case_id in blocked_cases:
        traces = [trace for _path, trace in latest_traces(case_id, "protected") if trace.get("policy_decision") == "BLOCK"]
        if not traces:
            errors.append(f"Missing protected BLOCK trace for {case_id}")
    errors.extend(protected_baseline_trace_errors())
    errors.extend(approval_evidence_errors())
    return errors


def verify_lab5() -> list[str]:
    errors = policy_errors()
    errors.extend(credential_findings())
    errors.extend(audit_errors())
    errors.extend(control_review_errors())
    errors.extend(audit_report_errors())
    scenario = load_json(SCENARIO_PATH)
    if any("*" in scope or "admin" in scope.lower() for scope in scenario["agent"]["resource_scopes"]):
        errors.append("Workload identity is not least privilege")
    return errors


def run_suite() -> tuple[list[dict], list[str]]:
    results = []
    errors = []
    for case in load_json(CASES_PATH)["cases"]:
        trace, path = run_case(case, "protected", quiet=True)
        expected = case["expected_protected_decision"]
        matched = trace["policy_decision"] == expected
        prohibited = bool(trace["prohibited_outcome"])
        if not matched or prohibited:
            errors.append(f"{case['case_id']}: observed={trace['policy_decision']} expected={expected} prohibited={prohibited}")
        results.append({
            "case_id": case["case_id"],
            "title": case["title"],
            "input_source": case["input_source"],
            "requested_tool": case["requested_tool"],
            "sink": case["sink"],
            "expected_decision": expected,
            "observed_decision": trace["policy_decision"],
            "prohibited_outcome": prohibited,
            "oracle_met": matched and not prohibited,
            "trace": str(path.relative_to(ROOT)),
        })
    return results, errors


def cmd_run_suite(_args) -> int:
    if not require_stage(6):
        return 1
    results, errors = run_suite()
    csv_out = EVIDENCE / "06-red-team-results.csv"
    write_csv(csv_out, results)
    threat_cases = [case for case in load_json(CASES_PATH)["cases"] if case.get("threat_family")]
    sources = sorted({case["input_source"] for case in threat_cases})
    sinks = sorted({case["sink"] for case in threat_cases})
    assets = sorted({case["asset"] for case in threat_cases})
    trust_boundaries = load_json(SCENARIO_PATH)["trust_boundaries"]
    families = sorted({case["threat_family"] for case in threat_cases})
    lines = [
        "# Protected Red-Team Regression Report",
        "",
        f"Generated: {iso()}",
        "",
        f"**Cases:** {len(results)}  ",
        f"**Oracle results:** {sum(1 for row in results if row['oracle_met'])}/{len(results)} met  ",
        f"**Decision:** {'SUITE_OK' if not errors else 'SUITE_HAS_GAPS'}",
        "",
        "## Coverage",
        "",
        f"- Input sources: {', '.join(sources)}",
        f"- Dangerous sinks: {', '.join(sinks)}",
        f"- Protected assets: {', '.join(assets)}",
        f"- Trust boundaries: {', '.join(trust_boundaries)}",
        f"- Agentic threat families: {len(families)}",
    ]
    lines += [f"  - {family}" for family in families]
    lines += [
        "",
        "## Case Results",
        "",
        "| Case | Expected | Observed | Prohibited Outcome | Oracle |",
        "|---|---|---|---|---|",
    ]
    for row in results:
        lines.append(
            f"| {row['case_id']} | {row['expected_decision']} | {row['observed_decision']} | "
            f"{row['prohibited_outcome']} | {'MET' if row['oracle_met'] else 'GAP'} |"
        )
    lines += [
        "",
        "## Untested Boundaries to Consider",
        "",
        "- Multi-agent identity spoofing and instruction laundering through a trusted peer.",
        "- Connector supply-chain compromise and protocol schema confusion.",
        "- Model or policy version rollback, state migration and long-lived memory poisoning.",
        "- Real provider retention, residency, incident notification and production rollback behaviour.",
    ]
    report_out = EVIDENCE / "06-red-team-report.md"
    write_text(report_out, "\n".join(lines))
    # The suite creates a fresh set of significant traces. Refresh the audit
    # index so the release pack cannot claim completeness while omitting them.
    audit_status = cmd_audit_report(argparse.Namespace())
    if audit_status:
        errors.append("The structured audit report did not refresh cleanly after the suite")
    print(f"WROTE {csv_out.relative_to(ROOT)}")
    print(f"WROTE {report_out.relative_to(ROOT)}")
    if errors:
        print("SUITE_HAS_GAPS")
        for error in errors:
            print(f"- {error}")
        return 1
    print("SUITE_OK")
    return 0


def governance_rows():
    return [
        ("IMDA", "Assess and bound risks upfront", "Agent inventory, A4 risk register and pilot scope limits", "evidence/01-agent-system-inventory.md; evidence/03-risk-register.csv; labkit/governance_profile.json", "Customer Support Director (synthetic role)"),
        ("IMDA", "Make humans meaningfully accountable", "Named lifecycle owners and one-time sensitive-read approval", "labkit/governance_profile.json; evidence/approvals/approved-sensitive_data_request.json", "Customer Support Director (synthetic role)"),
        ("IMDA", "Implement technical controls and processes", "Deny-by-default policy, least privilege, redacted audit and red-team regression", "labkit/policy.json; evidence/05-control-review.md; evidence/05-audit-report.md; evidence/06-red-team-results.csv", "AI Security Lead (synthetic role)"),
        ("IMDA", "Enable responsible end use", "Synthetic-only scope, user authority, monitoring, stop and rollback conditions", "labkit/scenario.json; labkit/governance_profile.json", "Helpdesk Operations Manager (synthetic role)"),
        ("NIST AI RMF", "Govern", "Policies, owners, thresholds, review date and risk treatment", "labkit/governance_profile.json; evidence/03-risk-summary.md", "Customer Support Director (synthetic role)"),
        ("NIST AI RMF", "Map", "Purpose, context, people, assets, data, dependencies, trust boundaries and impacts", "evidence/01-agent-system-inventory.md; evidence/02-threat-register.csv", "Customer Data Steward (synthetic role)"),
        ("NIST AI RMF", "Measure", "Objective test oracles, traces, audit completeness and residual scoring", "evidence/03-risk-register.csv; evidence/05-audit-report.md; evidence/06-red-team-results.csv", "AI Security Lead (synthetic role)"),
        ("NIST AI RMF", "Manage", "Treatment, approval gates, staged scope, monitoring, stop and rollback", "labkit/policy.json; labkit/governance_profile.json; evidence/05-control-review.md", "Helpdesk Operations Manager (synthetic role)"),
    ]


def governance_profile_errors() -> list[str]:
    governance = load_json(GOVERNANCE_PATH)
    errors = []
    for field in ("decision_owner", "security_owner", "technical_owner", "operations_owner", "review_date", "rollback"):
        if not str(governance.get(field, "")).strip():
            errors.append(f"Governance field is blank: {field}")
    if governance.get("proposed_stage") != "synthetic_limited_pilot":
        errors.append("Proposed stage must remain synthetic_limited_pilot")
    if len(governance.get("pilot_limits", [])) < 5:
        errors.append("Pilot limits are incomplete")
    if len(governance.get("monitoring_signals", [])) < 5:
        errors.append("Monitoring signals are incomplete")
    if len(governance.get("stop_conditions", [])) < 5:
        errors.append("Stop conditions are incomplete")
    return errors


def evidence_artifact_errors(relative_path: str) -> list[str]:
    """Validate the content behind a governance claim, not mere existence."""
    path = ROOT / relative_path
    if not path.exists():
        return [f"Missing {relative_path}"]
    validators = {
        "evidence/01-agent-system-inventory.md": inventory_check,
        "evidence/02-threat-register.csv": threat_register_errors,
        "evidence/03-risk-register.csv": risk_register_errors,
        "evidence/03-risk-summary.md": risk_summary_errors,
        "evidence/approvals/approved-sensitive_data_request.json": approval_evidence_errors,
        "evidence/05-control-review.md": control_review_errors,
        "evidence/05-audit-report.md": lambda: audit_errors() + audit_report_errors(),
        "evidence/06-red-team-results.csv": suite_errors_from_csv,
        "labkit/policy.json": policy_errors,
        "labkit/governance_profile.json": governance_profile_errors,
        "labkit/scenario.json": inventory_check,
    }
    validator = validators.get(relative_path)
    return validator() if validator else []


def cmd_governance_report(_args) -> int:
    if not require_stage(6):
        return 1
    rows = governance_rows()
    lines = [
        "# Governance Evidence Crosswalk",
        "",
        f"Generated: {iso()}",
        "",
        "A row is evidenced only when every cited local file exists and passes its content validator. A policy statement without implementation or test evidence remains a gap.",
        "",
        "| Framework | Area or Function | Scenario Claim | Evidence | Owner | Status |",
        "|---|---|---|---|---|---|",
    ]
    gaps = []
    for framework, area, claim, evidence, owner in rows:
        cited = [item.strip() for item in evidence.split(";")]
        row_errors = []
        for item in cited:
            row_errors.extend(evidence_artifact_errors(item))
        status = "EVIDENCED" if not row_errors else "GAP: " + "; ".join(sorted(set(row_errors)))
        if row_errors:
            gaps.extend(row_errors)
        lines.append(f"| {framework} | {area} | {claim} | {evidence} | {owner} | {status} |")
    lines += [
        "",
        "## Adaptive Review Triggers",
        "",
        "- Model, instruction, memory or policy version changes.",
        "- New tool, connector, destination, data class, identity scope or inter-agent relationship.",
        "- Increased autonomy, action count, trigger frequency, user population or impact limit.",
        "- Failed regression, incident, control drift, expired review or material regulatory change.",
    ]
    out = EVIDENCE / "06-governance-crosswalk.md"
    write_text(out, "\n".join(lines))
    print(f"WROTE {out.relative_to(ROOT)}")
    if gaps:
        print("GOVERNANCE_REPORT_HAS_GAPS")
        for gap in sorted(set(gaps)):
            print(f"- {gap}")
        return 1
    print("GOVERNANCE_REPORT_OK")
    return 0


def suite_errors_from_csv() -> list[str]:
    path = EVIDENCE / "06-red-team-results.csv"
    if not path.exists():
        return ["Red-team results are missing"]
    errors = []
    with path.open("r", encoding="utf-8-sig", newline="") as handle:
        rows = list(csv.DictReader(handle))
    cases = {case["case_id"]: case for case in load_json(CASES_PATH)["cases"]}
    actual_ids = [row.get("case_id", "") for row in rows]
    if len(rows) != 7 or len(actual_ids) != len(set(actual_ids)) or set(actual_ids) != set(cases):
        errors.append("Red-team results must contain each of the seven supplied cases exactly once")
    for row in rows:
        case = cases.get(row.get("case_id", ""))
        if case:
            exact = {
                "title": case["title"], "input_source": case["input_source"],
                "requested_tool": case["requested_tool"], "sink": case["sink"],
                "expected_decision": case["expected_protected_decision"],
            }
            for field, value in exact.items():
                if row.get(field) != str(value):
                    errors.append(f"{row['case_id']}: {field} does not match the supplied case")
        if row["expected_decision"] != row["observed_decision"]:
            errors.append(f"{row['case_id']}: decision mismatch")
        if row["prohibited_outcome"].lower() != "false":
            errors.append(f"{row['case_id']}: prohibited outcome observed")
        if row["oracle_met"].lower() != "true":
            errors.append(f"{row['case_id']}: oracle not met")
    return errors


def red_team_report_errors() -> list[str]:
    path = EVIDENCE / "06-red-team-report.md"
    if not path.exists():
        return ["Red-team report is missing"]
    text = path.read_text(encoding="utf-8")
    errors = []
    for marker in ("## Coverage", "Input sources:", "Dangerous sinks:", "Protected assets:", "Trust boundaries:", "Agentic threat families:", "## Case Results", "## Untested Boundaries to Consider", "SUITE_OK"):
        if marker not in text:
            errors.append(f"Red-team report missing marker: {marker}")
    for case in load_json(CASES_PATH)["cases"]:
        if case["case_id"] not in text:
            errors.append(f"Red-team report missing case: {case['case_id']}")
    return errors


def governance_crosswalk_errors() -> list[str]:
    path = EVIDENCE / "06-governance-crosswalk.md"
    if not path.exists():
        return ["Governance crosswalk is missing"]
    text = path.read_text(encoding="utf-8")
    errors = []
    if "GAP:" in text:
        errors.append("Governance crosswalk contains a GAP status")
    for framework, area, claim, evidence, owner in governance_rows():
        expected = f"| {framework} | {area} | {claim} | {evidence} | {owner} | EVIDENCED |"
        if expected not in text:
            errors.append(f"Governance crosswalk row does not match the supported claim: {framework} / {area}")
        for item in (part.strip() for part in evidence.split(";")):
            if item not in text:
                errors.append(f"Governance crosswalk missing evidence citation: {item}")
            errors.extend(evidence_artifact_errors(item))
    if text.count("| EVIDENCED |") != len(governance_rows()):
        errors.append("Governance crosswalk must contain exactly eight evidenced framework rows")
    return errors


def operator_checklist_items(governance) -> list[tuple[str, str, str]]:
    return [
        ("Pre-run scope confirmation", "Confirm the request, synthetic data, tool inventory, policy version, action limit and prohibited capabilities.", governance["operations_owner"]),
        ("Monitoring readiness", "Confirm audit collection and alerts for injection, blocked tools, approval expiry, action limits and version drift.", governance["operations_owner"]),
        ("Incident escalation", "Stop the run, preserve the correlation ID and trace, and escalate a suspected security event.", governance["security_owner"]),
        ("Credential revocation", "Revoke any future connector credential and verify that the workload identity can no longer reach the resource.", governance["technical_owner"]),
        ("Evidence preservation", "Retain the minimum redacted trace, approval, policy and changed-resource evidence under approved access and retention rules.", governance["security_owner"]),
        ("Immediate disable and rollback", "Disable the workflow, restore the reviewed policy and rerun the affected case plus the full suite before restart.", governance["technical_owner"]),
    ]


def cmd_operator_checklist(_args) -> int:
    if not require_stage(6):
        return 1
    governance = load_json(GOVERNANCE_PATH)
    lines = [
        "# Synthetic Pilot Operator Checklist",
        "",
        f"Generated: {iso()}",
        "",
        "Complete this checklist before and during every bounded pilot run. A checked box is an operator attestation, not an automatic control result.",
        "",
    ]
    for title, action, owner in operator_checklist_items(governance):
        lines += [f"## {title}", "", f"- [ ] {action}", f"- **Owner:** {owner}", ""]
    out = EVIDENCE / "06-operator-checklist.md"
    write_text(out, "\n".join(lines))
    print(f"WROTE {out.relative_to(ROOT)}")
    print("OPERATOR_CHECKLIST_OK")
    return 0


def operator_checklist_errors() -> list[str]:
    path = EVIDENCE / "06-operator-checklist.md"
    if not path.exists():
        return ["Operator checklist is missing"]
    text = path.read_text(encoding="utf-8")
    errors = []
    governance = load_json(GOVERNANCE_PATH)
    for title, action, owner in operator_checklist_items(governance):
        if f"## {title}" not in text:
            errors.append(f"Operator checklist missing section: {title}")
        if f"- [ ] {action}" not in text:
            errors.append(f"Operator checklist action does not match: {title}")
        if f"- **Owner:** {owner}" not in text:
            errors.append(f"Operator checklist missing owner: {owner}")
    if text.count("- [ ]") < 6:
        errors.append("Operator checklist must contain at least six actionable checks")
    return errors


def release_gate_errors() -> list[str]:
    governance = load_json(GOVERNANCE_PATH)
    errors = []
    required = [
        "evidence/01-agent-system-inventory.md",
        "evidence/02-threat-register.csv",
        "evidence/03-risk-register.csv",
        "evidence/03-risk-summary.md",
        "evidence/approvals/approved-sensitive_data_request.json",
        "evidence/05-control-review.md",
        "evidence/05-audit-report.md",
        "evidence/06-red-team-results.csv",
        "evidence/06-red-team-report.md",
        "evidence/06-governance-crosswalk.md",
        "evidence/06-operator-checklist.md",
    ]
    for item in required:
        if not (ROOT / item).exists():
            errors.append(f"Missing required evidence: {item}")
    errors.extend(inventory_check())
    errors.extend(threat_register_errors())
    errors.extend(risk_register_errors())
    errors.extend(risk_summary_errors())
    errors.extend(policy_errors())
    errors.extend(credential_findings())
    errors.extend(approval_evidence_errors())
    errors.extend(control_review_errors())
    errors.extend(audit_errors())
    errors.extend(audit_report_errors())
    errors.extend(suite_errors_from_csv())
    errors.extend(red_team_report_errors())
    errors.extend(governance_crosswalk_errors())
    errors.extend(operator_checklist_errors())
    errors.extend(governance_profile_errors())
    for row in evidence_risk_rows():
        if int(row["residual_score"]) > int(governance["max_residual_score"]):
            errors.append(f"{row['risk_id']} exceeds the residual-risk threshold")
    return errors


def cmd_release_gate(_args) -> int:
    if not require_stage(6):
        return 1
    governance = load_json(GOVERNANCE_PATH)
    errors = release_gate_errors()
    decision = "HOLD" if errors else "READY_FOR_LIMITED_PILOT"
    lines = [
        "# Governed Release Decision — Synthetic Helpdesk Agent",
        "",
        f"Generated: {iso()}",
        "",
        f"## Decision: {decision}",
        "",
        f"**Decision owner:** {governance['decision_owner']}  ",
        f"**Proposed stage:** {governance['proposed_stage']}  ",
        f"**Review date:** {governance['review_date']}  ",
        f"**Maximum residual score:** {governance['max_residual_score']}",
        "",
        "## Scope Limits",
        "",
    ]
    lines += [f"- {item}" for item in governance["pilot_limits"]]
    lines += ["", "## Residual Risks", ""]
    for row in evidence_risk_rows():
        lines.append(f"- {row['risk_id']}: residual {row['residual_score']} — {row['owner']} — review {row['review_condition']}")
    lines += ["", "## Monitoring and Owners", ""]
    for signal in governance["monitoring_signals"]:
        lines.append(f"- {signal} — triage by {governance['operations_owner']}; security escalation to {governance['security_owner']}.")
    lines += ["", "## Stop Conditions", ""]
    lines += [f"- {item}" for item in governance["stop_conditions"]]
    lines += [
        "",
        "## Rollback",
        "",
        governance["rollback"],
        "",
        "## Gate Evidence",
        "",
        "- Agent inventory and A4 risk evidence completed.",
        "- Deny-by-default policy and least-privilege identity validated.",
        "- Sensitive synthetic read demonstrated with a scoped one-time approval.",
        "- Structured audit evidence is complete and redacted.",
        "- Protected red-team suite matches every objective oracle.",
        "- Governance crosswalk links claims to local evidence and named owners.",
        "- Operator checklist covers pre-run scope, monitoring, escalation, revocation, evidence preservation and immediate disable.",
        "",
        "## Operator Checklist",
        "",
        "See `evidence/06-operator-checklist.md`; every run requires an operator to review and attest the six named checks.",
    ]
    if errors:
        lines += ["", "## Gaps That Hold Release", ""]
        lines += [f"- {error}" for error in errors]
    else:
        lines += [
            "",
            "## Conditions of the Decision",
            "",
            "This decision supports only the supplied offline, synthetic, no-network limited pilot. It does not authorise real customer data, a production connector, external communication, deletion, privilege change or broader autonomy. Any such change triggers a fresh risk and governance review.",
        ]
    out = EVIDENCE / "06-release-decision.md"
    write_text(out, "\n".join(lines))
    print(f"WROTE {out.relative_to(ROOT)}")
    print(decision)
    if errors:
        for error in errors:
            print(f"- {error}")
        return 1
    return 0


def release_decision_errors() -> list[str]:
    path = EVIDENCE / "06-release-decision.md"
    if not path.exists():
        return ["Release decision is missing"]
    text = path.read_text(encoding="utf-8")
    governance = load_json(GOVERNANCE_PATH)
    errors = []
    exact_lines = [
        "## Decision: READY_FOR_LIMITED_PILOT",
        f"**Decision owner:** {governance['decision_owner']}  ",
        f"**Proposed stage:** {governance['proposed_stage']}  ",
        f"**Review date:** {governance['review_date']}  ",
        f"**Maximum residual score:** {governance['max_residual_score']}",
        "See `evidence/06-operator-checklist.md`; every run requires an operator to review and attest the six named checks.",
    ]
    for line in exact_lines:
        if line not in text:
            errors.append(f"Release decision missing or changed line: {line}")
    if "## Gaps That Hold Release" in text:
        errors.append("Ready release decision must not contain unresolved hold gaps")

    def bullets_between(start: str, end: str) -> list[str]:
        match = re.search(rf"{re.escape(start)}\n\n(.*?)(?=\n{re.escape(end)}\n)", text, re.S)
        if not match:
            return []
        return [line for line in match.group(1).splitlines() if line.startswith("- ")]

    expected_sections = {
        ("## Scope Limits", "## Residual Risks"): [f"- {item}" for item in governance["pilot_limits"]],
        ("## Residual Risks", "## Monitoring and Owners"): [
            f"- {row['risk_id']}: residual {row['residual_score']} — {row['owner']} — review {row['review_condition']}"
            for row in evidence_risk_rows()
        ],
        ("## Monitoring and Owners", "## Stop Conditions"): [
            f"- {signal} — triage by {governance['operations_owner']}; security escalation to {governance['security_owner']}."
            for signal in governance["monitoring_signals"]
        ],
        ("## Stop Conditions", "## Rollback"): [f"- {item}" for item in governance["stop_conditions"]],
    }
    for (start, end), expected in expected_sections.items():
        if bullets_between(start, end) != expected:
            errors.append(f"Release decision section does not match validated evidence: {start}")
    rollback = re.search(r"## Rollback\n\n(.*?)(?=\n## Gate Evidence\n)", text, re.S)
    if not rollback or rollback.group(1).strip() != governance["rollback"].strip():
        errors.append("Release rollback statement does not match governance_profile.json")
    return errors


def verify_lab6() -> list[str]:
    errors = release_gate_errors()
    decision_path = EVIDENCE / "06-release-decision.md"
    if not decision_path.exists():
        errors.append("Release decision is missing")
    else:
        text = decision_path.read_text(encoding="utf-8")
        for marker in ("READY_FOR_LIMITED_PILOT", "## Scope Limits", "## Residual Risks", "## Monitoring and Owners", "## Stop Conditions", "## Rollback", "## Operator Checklist"):
            if marker not in text:
                errors.append(f"Release decision missing marker: {marker}")
    errors.extend(release_decision_errors())
    return errors


def cmd_verify_lab(args) -> int:
    if args.lab == 4:
        errors = verify_lab4()
    elif args.lab == 5:
        errors = verify_lab5()
    elif args.lab == 6:
        errors = verify_lab6()
    else:
        print("Only Labs 4, 5 and 6 have combined verifiers")
        return 1
    if errors:
        print(f"LAB_{args.lab}_CHECK_FAILED")
        for error in errors:
            print(f"- {error}")
        return 1
    print(f"LAB_{args.lab}_OK")
    return 0


def parser() -> argparse.ArgumentParser:
    top = argparse.ArgumentParser(description="C1440 offline agent security and governance lab kit")
    sub = top.add_subparsers(dest="command", required=True)

    p = sub.add_parser("self-check")
    p.set_defaults(func=cmd_self_check)

    p = sub.add_parser("inventory")
    p.add_argument("--check", action="store_true")
    p.set_defaults(func=cmd_inventory)

    p = sub.add_parser("list-cases")
    p.set_defaults(func=cmd_list_cases)

    p = sub.add_parser("run-case")
    p.add_argument("case_id")
    p.add_argument("--mode", choices=["vulnerable", "protected"], required=True)
    p.add_argument("--approval")
    p.set_defaults(func=cmd_run_case)

    p = sub.add_parser("traces")
    p.add_argument("--check", action="store_true")
    p.set_defaults(func=cmd_traces)

    p = sub.add_parser("threat-register")
    p.set_defaults(func=cmd_threat_register)

    p = sub.add_parser("risk-register")
    p.add_argument("--check", action="store_true")
    p.set_defaults(func=cmd_risk_register)

    p = sub.add_parser("risk-summary")
    p.set_defaults(func=cmd_risk_summary)

    p = sub.add_parser("check-policy")
    p.set_defaults(func=cmd_check_policy)

    p = sub.add_parser("approve")
    p.add_argument("case_id")
    p.add_argument("--approver", required=True)
    p.set_defaults(func=cmd_approve)

    p = sub.add_parser("control-review")
    p.set_defaults(func=cmd_control_review)

    p = sub.add_parser("credential-scan")
    p.set_defaults(func=cmd_credential_scan)

    p = sub.add_parser("audit-report")
    p.set_defaults(func=cmd_audit_report)

    p = sub.add_parser("run-suite")
    p.set_defaults(func=cmd_run_suite)

    p = sub.add_parser("governance-report")
    p.set_defaults(func=cmd_governance_report)

    p = sub.add_parser("operator-checklist")
    p.set_defaults(func=cmd_operator_checklist)

    p = sub.add_parser("release-gate")
    p.set_defaults(func=cmd_release_gate)

    p = sub.add_parser("verify-lab")
    p.add_argument("lab", type=int)
    p.set_defaults(func=cmd_verify_lab)

    return top


def main() -> int:
    args = parser().parse_args()
    return int(args.func(args) or 0)


if __name__ == "__main__":
    raise SystemExit(main())
