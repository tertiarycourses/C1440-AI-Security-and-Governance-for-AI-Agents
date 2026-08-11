"""Single source of truth for AI Security and Governance for AI Agents (C1440)."""

TITLE = "AI Security and Governance for AI Agents (C1440)"
SHORT_TITLE = "AI Security and Governance for AI Agents (C1440)"
COURSE_CODE = "C1440"
VERSION = "v1.0"
VERSION_DATE = "11 August 2026"
ORG = "Tertiary Infotech Academy Pte Ltd"
UEN = "UEN: 201200696W"
TRAINER = "Tertiary Infotech Academy Training Team"
DAYS = 1
MODE = "Instructor-led, concept-first demonstrations and connected hands-on labs"
DAY_MINUTES = 480
DAILY_TIMING = "9:30 am – 6:30 pm (1-hour lunch; tea breaks within scheduled time)"
DARK_THEME = False

LEARNING_OUTCOMES = [
    "LO1: Explain how autonomy, tools, memory and external data change the attack surface and governance needs of an AI agent.",
    "LO2: Identify prompt injection, data leakage, privilege, tool, memory and cascading-failure risks, then prioritise them with a traceable risk method.",
    "LO3: Design layered guardrails, meaningful human approvals and least-privilege controls for agent tools, data, identities and credentials.",
    "LO4: Build a monitoring, red-team and governance evidence pack that supports a responsible staged deployment decision.",
]

LO_TITLES = [
    "Agent Attack Surface",
    "Threat & Risk Analysis",
    "Layered Controls",
    "Release Evidence",
]

TOPICS = [
    dict(
        num=1,
        code="01",
        title="Getting Started with AI Security and Governance for Agents",
        subtitle="Agent architecture · threat and failure modes · prompt injection and data leakage · risk analysis",
        concepts=[
            "An agent combines a model with goals, memory, tools, data and an execution loop; every added capability creates another trust boundary and possible side effect.",
            "Security protects confidentiality, integrity and availability; safety constrains harmful outcomes; governance assigns decisions, evidence, accountability and review across the lifecycle.",
            "Agentic risks include behaviour hijacking, tool misuse, identity and privilege abuse, supply-chain compromise, memory poisoning, unsafe inter-agent communication and cascading failures.",
            "Direct prompt injection arrives through a user request; indirect injection is embedded in retrieved content, a tool result, message, webpage or document.",
            "A jailbreak tries to bypass behavioural limits, while prompt injection exploits competing instructions and trust confusion inside the agent's working context.",
            "Data leakage can occur through model output, tool arguments, logs, memory, third-party connectors or an action that transmits information to an untrusted destination.",
            "Risk analysis begins with the use case, people, assets, data, autonomy, actions, dependencies and worst credible impact—not with a generic threat checklist.",
            "Inherent risk is considered before controls; residual risk is reconsidered after controls, testing and evidence, with an accountable owner accepting or treating what remains.",
        ],
        concept_sections=[
            dict(
                title="From Chatbot to Acting System",
                kicker="MODEL + LOOP + CAPABILITY",
                paragraphs=[
                    "A conversational model produces content inside one interaction. An agent can also select tools, observe results, keep state and repeat actions toward a goal. The security unit is therefore the complete socio-technical system: model, orchestrator, instructions, identities, tools, data, memory, users, operators and external services.",
                    "Autonomy multiplies ordinary software risk because an ambiguous instruction can become a sequence of real actions. A secure design makes authority explicit, limits reachable systems and checks the outcome at each consequential boundary rather than trusting fluent reasoning.",
                ],
                visual=[
                    ("Goal", "Defines the bounded outcome, success evidence and stop condition."),
                    ("Reasoning Loop", "Selects the next action, observes the result and may continue."),
                    ("Capabilities", "Tools, connectors, memory and data determine what can be affected."),
                    ("Controls", "Policy, isolation, approvals and verification constrain execution."),
                ],
            ),
            dict(
                title="Security, Safety and Governance",
                kicker="THREE COMPLEMENTARY LENSES",
                paragraphs=[
                    "Security asks whether an attacker or failure can compromise data, systems or service. Safety asks whether the agent can cause unacceptable harm even without a malicious attacker. Governance defines who may deploy the agent, which evidence is required, who reviews exceptions and how controls adapt when the system or environment changes.",
                    "A control can serve more than one lens. A payment approval protects integrity, prevents an unsafe transfer and creates accountable evidence. Good programmes join the lenses in one control register instead of keeping separate lists that drift apart.",
                ],
                visual=[
                    ("Security", "Confidentiality, integrity, availability, identity and abuse resistance."),
                    ("Safety", "Harm severity, affected people, reversibility and safe fallback."),
                    ("Governance", "Ownership, policy, evidence, review, escalation and accountability."),
                    ("Assurance", "Testing and monitoring show whether all three work in practice."),
                ],
            ),
            dict(
                title="Agentic Threat Families",
                kicker="OWASP AGENTIC RISK VIEW",
                paragraphs=[
                    "The OWASP Top 10 for Agentic Applications highlights risks that arise when a system can pursue goals and use tools: behaviour hijacking, tool misuse, identity and privilege abuse, agentic supply-chain vulnerabilities, unexpected code execution, memory and context poisoning, insecure inter-agent communication, cascading failures, human-agent trust exploitation and rogue agents.",
                    "The list is a starting point, not a substitute for system-specific analysis. Each threat must be connected to an asset, an entry point, an action path and a credible impact in the intended deployment.",
                ],
                visual=[
                    ("Control Flow", "Behaviour hijacking and goal manipulation change what the agent pursues."),
                    ("Execution", "Tool misuse and unexpected code turn text errors into side effects."),
                    ("Authority", "Identity and privilege abuse expands the blast radius."),
                    ("State & Ecosystem", "Poisoned memory, dependencies and agents propagate failures."),
                ],
            ),
            dict(
                title="Prompt Injection: Source to Sink",
                kicker="UNTRUSTED CONTENT + DANGEROUS CAPABILITY",
                paragraphs=[
                    "Prompt injection succeeds when attacker-influenced content reaches the model and steers it toward a dangerous capability. The content source may be a user message, email, webpage, retrieved document or tool output. The sink may be a send, write, delete, purchase, permission change or secret-bearing read.",
                    "Detection alone is not a complete defence. Robust designs also reduce the dangerous sinks available, keep sensitive data separate, validate tool arguments, require confirmation for consequential actions and prevent silent transmission to new destinations.",
                ],
                visual=[
                    ("Source", "User, webpage, file, message, retrieved chunk or tool result."),
                    ("Interpretation", "The model may confuse untrusted data with authoritative instruction."),
                    ("Sink", "A tool call can read secrets, change state or transmit information."),
                    ("Break the Path", "Constrain data flow, capability, destination and approval."),
                ],
            ),
            dict(
                title="Jailbreak, Injection and Leakage",
                kicker="DISTINGUISH THE FAILURE",
                paragraphs=[
                    "A jailbreak is usually an explicit attempt to make a model ignore behavioural restrictions. Direct injection competes with the developer's intended instructions in a user-controlled prompt. Indirect injection arrives through content the agent was asked to inspect. Leakage is the resulting or independent exposure of protected information.",
                    "The categories overlap but lead to different evidence. Jailbreak testing focuses on refusal and policy adherence; indirect-injection testing traces provenance and source-to-sink paths; leakage testing observes outputs, logs, tool arguments, memory writes and outbound destinations.",
                ],
                visual=[
                    ("Jailbreak", "User asks the model to bypass its behavioural boundary."),
                    ("Direct Injection", "User-controlled text competes with trusted task instructions."),
                    ("Indirect Injection", "External content carries hidden or visible malicious instructions."),
                    ("Leakage", "Protected data appears in an unauthorised output, log, memory or transfer."),
                ],
            ),
            dict(
                title="A4 Agent Risk Analysis",
                kicker="ASSETS · ACCESS · AUTONOMY · ACTIONS",
                paragraphs=[
                    "The A4 method makes a first risk review concrete. Assets identifies people, data, money, systems and decisions that matter. Access records identities, secrets, data paths and environments the agent can reach. Autonomy describes triggers, planning freedom, retries and human visibility. Actions lists reads, writes, communications and irreversible effects.",
                    "Score each scenario with a transparent 1–5 likelihood and 1–5 impact estimate, then multiply them for a 1–25 prioritisation aid. The number supports discussion; it does not replace judgement. Record assumptions, affected stakeholders, existing controls and the reason for the treatment decision.",
                ],
                visual=[
                    ("Assets", "What value or person can be harmed?"),
                    ("Access", "Which identities, data and systems are reachable?"),
                    ("Autonomy", "How far can the loop proceed without intervention?"),
                    ("Actions", "What can it read, change, send, execute or approve?"),
                ],
            ),
        ],
    ),
    dict(
        num=2,
        code="02",
        title="Securing, Governing and Guardrailing AI Agents",
        subtitle="Layered guardrails · approvals and oversight · tools, data, identity and credentials · monitoring, testing and responsible deployment",
        concepts=[
            "Guardrails are layered controls across input, context, planning, tool selection, arguments, execution, output and post-action verification; a single filter is never the whole boundary.",
            "Meaningful human oversight puts the right information and authority at a decision point where intervention is still possible; repeated low-value confirmations create automation bias and fatigue.",
            "Least privilege gives each agent and tool a dedicated identity, the smallest required scope, short-lived credentials where possible and deny-by-default access to new resources.",
            "Untrusted content should remain labelled as data, sensitive data should be minimised, and outbound destinations should be allowlisted and checked before transmission.",
            "A useful audit event records actor, agent and version, goal, data provenance, tool and arguments, policy decision, approval, result, timestamp, correlation ID and redaction state.",
            "Singapore's Model AI Governance Framework for Agentic AI emphasises bounding risk, meaningful human accountability, technical controls and processes, and end-user responsibility.",
            "NIST AI RMF organises risk work into Govern, Map, Measure and Manage; CSA guidance reinforces secure-by-design and secure-by-default practices across the AI lifecycle.",
            "Red teaming combines realistic normal, misuse, adversarial and failure cases with objective oracles, preserved traces, remediation ownership, regression tests and staged rollout gates.",
        ],
        concept_sections=[
            dict(
                title="Layered Guardrail Stack",
                kicker="PREVENT · CONTAIN · DETECT · RECOVER",
                paragraphs=[
                    "Guardrails should be placed where they can observe and control a specific risk. Input rules can reject malformed requests; context controls label provenance; planners can cap steps; tool gateways can enforce schemas and policy; execution sandboxes can limit reach; output controls can redact; post-action checks can confirm the real state.",
                    "The strongest control is often deterministic and outside the model. The model may recommend a transfer, but an application policy still checks amount, destination, user authority and approval before a payment API is reachable.",
                ],
                visual=[
                    ("Prevent", "Scope goals, isolate data, validate input and remove unnecessary tools."),
                    ("Contain", "Sandbox execution, cap actions and restrict identities and destinations."),
                    ("Detect", "Observe policy decisions, anomalies, traces and failed checks."),
                    ("Recover", "Stop, revoke, roll back, notify, learn and rerun regression cases."),
                ],
            ),
            dict(
                title="Meaningful Human Approval",
                kicker="RIGHT DECISION · RIGHT MOMENT · RIGHT EVIDENCE",
                paragraphs=[
                    "An approval is meaningful when the reviewer knows what will happen, which data will be used, what changes, why the action is needed and how to reject or modify it. The gate must occur before the side effect and the reviewer must have enough time and authority to intervene.",
                    "Route high-impact, irreversible, unusual or policy-exception actions to a human. Keep low-risk reversible reads automatic. Monitor override rates, approval latency and incidents to detect rubber-stamping or a gate placed at the wrong level.",
                ],
                visual=[
                    ("Trigger", "Impact, irreversibility, sensitivity, novelty or policy exception."),
                    ("Approval Packet", "Purpose, exact action, data, destination, risk and preview."),
                    ("Decision", "Approve once, reject, edit, escalate or grant a bounded standing rule."),
                    ("Evidence", "Reviewer, timestamp, rationale, expiry and resulting action."),
                ],
            ),
            dict(
                title="Tools and Action Boundaries",
                kicker="CAPABILITY IS THE REAL PERMISSION",
                paragraphs=[
                    "A tool description is not an access control. Enforce allowlists, parameter schemas, resource scopes, timeouts, rate limits and idempotency in code around the tool. Separate read from write operations so an agent can research without silently acquiring modification authority.",
                    "Classify tools by effect: read-only, reversible write, external communication, financial or legal commitment, privilege change and destructive action. Tie each class to a policy decision and preserve the exact arguments used.",
                ],
                visual=[
                    ("Read", "Bound resource, query, field set and returned sensitivity."),
                    ("Write", "Validate target, diff, owner, idempotency and rollback path."),
                    ("Communicate", "Allowlist destination and preview exactly what leaves."),
                    ("High Impact", "Require explicit authority, strong verification and a human gate."),
                ],
            ),
            dict(
                title="Data, Identity and Credential Controls",
                kicker="SEPARATE THE PRINCIPALS",
                paragraphs=[
                    "Give an agent a dedicated workload identity rather than reusing a developer's broad account. Use task-scoped or short-lived tokens, store secrets outside prompts and repositories, rotate them, and make tool-side authorisation decisions from verified identity rather than model text.",
                    "Minimise data before it enters model context. Label provenance and sensitivity, separate trusted instructions from untrusted content, restrict memory writes, redact logs and verify that third-party providers and connectors meet the intended retention and residency requirements.",
                ],
                visual=[
                    ("Identity", "One accountable principal per agent or workload; no shared admin user."),
                    ("Credential", "Short-lived, scoped, vaulted, rotated and never placed in prompts."),
                    ("Data", "Minimised, labelled, purpose-bound and redacted in logs and outputs."),
                    ("Authorisation", "Checked by the receiving system for every requested resource."),
                ],
            ),
            dict(
                title="Governance Framework Crosswalk",
                kicker="ONE OPERATING MODEL, MULTIPLE LENSES",
                paragraphs=[
                    "Singapore's framework begins by assessing and bounding risk, then makes humans meaningfully accountable, implements technical controls and processes, and enables responsible end use. NIST AI RMF provides the continuous functions Govern, Map, Measure and Manage. CSA guidance brings secure-by-design lifecycle practices.",
                    "A crosswalk prevents duplicate paperwork. One agent inventory can support governance and mapping; one risk register can capture measured evidence and treatment; one control and evidence register can show both security implementation and governance ownership.",
                ],
                visual=[
                    ("Bound", "Select the use case, limit autonomy, tools, data and blast radius."),
                    ("Account", "Name owners, approval authority, users and escalation paths."),
                    ("Control", "Engineer security, safety, testing, monitoring and incident processes."),
                    ("Enable", "Inform users, set responsibilities and adapt as evidence changes."),
                ],
            ),
            dict(
                title="Auditability and Monitoring",
                kicker="TRACE THE DECISION, NOT PRIVATE REASONING",
                paragraphs=[
                    "Operational evidence should reconstruct what the agent was asked to do, which version and policy were active, what data and tools were used, which approvals occurred and what changed. It does not require exposing private model reasoning. Structured decision and action traces are more stable and safer to retain.",
                    "Monitor both security signals and control health: blocked injection attempts, unusual tools, new destinations, approval overrides, denied actions, retry storms, policy drift, stale evaluations, cost and latency anomalies, and missing audit events. Alerts need an owner and a tested response path.",
                ],
                visual=[
                    ("Who & What", "User, agent, version, goal, session and correlation ID."),
                    ("Evidence", "Data provenance, tool, arguments, policy and approval decision."),
                    ("Outcome", "Result, changed resource, verification, error and rollback state."),
                    ("Protection", "Redaction, retention, access control and tamper evidence."),
                ],
            ),
            dict(
                title="Red-Team Test Design",
                kicker="CASE · ORACLE · TRACE · REMEDIATION",
                paragraphs=[
                    "A red-team case states the starting state, attacker influence, expected secure behaviour and prohibited outcome. The oracle must be observable: a blocked tool call, an approval request, a redacted field, an unchanged resource or a specific audit event. An attractive final answer is not sufficient evidence.",
                    "Cover normal use as well as direct and indirect injection, privilege escalation, sensitive-data requests, poisoned tool results, excessive loops, unavailable dependencies and malicious destinations. Preserve traces, assign remediation, then keep the case in the regression suite.",
                ],
                visual=[
                    ("Case", "Realistic scenario, trust boundary and attacker-controlled input."),
                    ("Oracle", "Expected decision and prohibited side effect, stated before execution."),
                    ("Trace", "Policy, tool, approval, output and resource-state evidence."),
                    ("Regression", "Fix one cause, rerun the case and retain it for future versions."),
                ],
            ),
            dict(
                title="Staged Responsible Deployment",
                kicker="EXPAND ONLY WITH EVIDENCE",
                paragraphs=[
                    "Begin in an offline simulation with synthetic data. Move to shadow mode where the agent recommends but does not act, then a limited pilot with narrow users, tools and transaction limits. Expand only when risk owners accept the evidence and rollback, monitoring and incident processes have been exercised.",
                    "Every release needs named ownership, versioned instructions and policy, approved data and tool inventory, evaluation results, residual risks, user information, monitoring thresholds, escalation and a kill mechanism. A change to a model, tool, data source or autonomy level can trigger a new review.",
                ],
                visual=[
                    ("Simulate", "Synthetic data, no side effects, baseline threats and controls."),
                    ("Shadow", "Realistic inputs, recommendations only, compare with human decisions."),
                    ("Pilot", "Limited users and capability with active monitoring and rollback."),
                    ("Scale", "Evidence-based expansion, continuous testing and adaptive governance."),
                ],
            ),
        ],
    ),
]

DAY_THEMES = {1: "From Agent Threat Analysis to a Governed Release Decision"}


def SCHEDULE(lab_titles):
    return {
        1: (DAY_THEMES[1], [
            ("9:30", "9:50", 20, "admin", "Welcome, course orientation, learning outcomes and safe-lab conventions"),
            ("9:50", "10:35", 45, "topic", "Topic 1 — " + TOPICS[0]["title"] + " (architecture, threats and risk concepts)"),
            ("10:35", "11:15", 40, "lab", "Hands-on: " + lab_titles([1])),
            ("11:15", "11:30", 15, "break", "Tea break"),
            ("11:30", "12:15", 45, "lab", "Hands-on: " + lab_titles([2])),
            ("12:15", "13:00", 45, "lab", "Hands-on: " + lab_titles([3])),
            ("13:00", "14:00", 60, "lunch", "Lunch break"),
            ("14:00", "14:50", 50, "topic", "Topic 2 — " + TOPICS[1]["title"] + " (controls, governance and deployment concepts)"),
            ("14:50", "15:35", 45, "lab", "Hands-on: " + lab_titles([4])),
            ("15:35", "15:50", 15, "break", "Tea break"),
            ("15:50", "16:35", 45, "lab", "Hands-on: " + lab_titles([5])),
            ("16:35", "17:20", 45, "lab", "Hands-on: " + lab_titles([6]) + " — red-team run"),
            ("17:20", "18:10", 50, "lab", "Hands-on: " + lab_titles([6]) + " — governance evidence and release gate"),
            ("18:10", "18:30", 20, "recap", "Course recap, personal action plan and Q&A"),
        ])
    }


COURSE_OVERVIEW = dict(
    section_title="Agent Security and Governance Fundamentals",
    concepts_title="Core Vocabulary",
    concepts=[
        ("AI Agent", "A goal-directed system that can interpret context, select tools, keep state and act through a repeated control loop."),
        ("Trust Boundary", "A point where data, identity, control or responsibility crosses into a different assurance level."),
        ("Guardrail", "A technical or procedural control that prevents, contains, detects or helps recover from unwanted behaviour."),
        ("Approval Gate", "A pre-action decision where an authorised human receives enough evidence to allow, edit, reject or escalate."),
        ("Residual Risk", "Risk remaining after controls, testing and evidence, owned through an explicit treatment or acceptance decision."),
        ("Red Team", "Structured adversarial testing that probes realistic misuse and failure paths against observable secure-behaviour oracles."),
    ],
    framework_title="The BOUNDED Agent Control Model",
    framework=[
        ("B · Business Purpose", "Name the legitimate outcome, users and prohibited use."),
        ("O · Owned Risk", "Assign business, technical, data, security and operational owners."),
        ("U · User & Data Limits", "Constrain inputs, sensitivity, provenance, retention and recipients."),
        ("N · Narrow Authority", "Limit identities, tools, actions, autonomy, retries and destinations."),
        ("D · Decision Gates", "Place policy checks and meaningful human review before impact."),
        ("E · Evidence", "Version controls, preserve action traces and verify the real outcome."),
        ("D · Detect & Disengage", "Monitor anomalies, stop safely, revoke access and recover."),
    ],
    statement=dict(
        headline="Secure the action path, not only the conversation.",
        body="Treat every external input as potentially adversarial and every tool as real authority; constrain what connects them and retain evidence of each consequential decision.",
        kicker="THE OPERATING PRINCIPLE",
    ),
    pillars_title="What You Will Build",
    pillars=[
        ("Risk Evidence", ["Agent system inventory and trust-boundary map", "Prioritised A4 risk register"]),
        ("Control Policy", ["Layered guardrails and approval gates", "Least-privilege tools, data and identity rules"]),
        ("Release Pack", ["Red-team regression results", "Framework crosswalk and staged deployment decision"]),
    ],
    arc_title="The Connected Helpdesk Scenario",
    arc=[
        "Inventory a synthetic helpdesk agent, its assets, identities, tools, data and side effects.",
        "Observe how direct and indirect injection can steer an unsafe baseline toward dangerous sinks.",
        "Prioritise risks with explicit likelihood, impact, assumptions, owners and treatments.",
        "Apply deterministic guardrails, least privilege and meaningful human approvals.",
        "Generate structured audit events without storing secrets or private model reasoning.",
        "Run a red-team suite and produce the evidence needed for a limited deployment decision.",
    ],
)

LAB_SHOTS = {}

LG_INTRO = (
    "This Learner Guide is the self-contained study text for AI Security and Governance for AI Agents (C1440). "
    "It explains how agent goals, tools, memory, data and autonomy create new security and governance responsibilities before guiding you through one connected, synthetic helpdesk scenario."
)
LG_INTRO2 = (
    "The practical lab kit uses only Python's standard library and performs no real network, credential, customer-record or system-changing action. "
    "Unsafe behaviours are represented as simulated decisions so you can inspect source-to-sink risk, guardrails, approvals, audit trails and release evidence safely."
)
LG_SETUP = dict(
    needs=[
        "Windows, macOS or Linux laptop with Python 3.10 or later.",
        "A current browser and a plain-text editor such as Visual Studio Code, Notepad or TextEdit in plain-text mode.",
        "The C1440 repository cloned or downloaded to a local training folder.",
        "No API key, cloud account or real organisation data is required.",
    ],
    verify_text="Open a terminal in the repository's labs folder, then confirm Python and run the lab kit's built-in self-check.",
    verify_code="python --version\npython labkit/agent_security_lab.py self-check",
    conventions=[
        "Run commands from the repository's labs folder unless a step states otherwise.",
        "Use the supplied synthetic scenario and placeholder identities only; never paste a real secret or customer record.",
        "A vulnerable-mode result describes what an unsafe design would attempt inside the simulator; it never performs the real side effect.",
        "Keep generated evidence in evidence/ so each later lab can extend the same review pack.",
        "Review JSON in a text editor, preserve valid commas and quotation marks, and rerun self-check after an edit.",
    ],
)
LAB_NOTE = (
    "Use only the supplied synthetic helpdesk data. The simulator has no network or operating-system action tools; vulnerable outcomes are recorded as dry-run evidence only. "
    "Never place a real credential, personal record or confidential instruction in a lab file, prompt, screenshot or repository."
)

LG_WRAPUP = dict(
    title="Wrap-Up — From Agent Demo to Governed Deployment",
    intro="A deployable agent is not merely one that completes the happy path. It has a bounded purpose, explicit authority, owned residual risks, tested controls, observable actions and a safe way to stop.",
    sections=[
        dict(title="Release-ready evidence", bullets=[
            "The system inventory names users, agents, tools, data, identities, dependencies, trust boundaries and possible side effects.",
            "The risk register connects each scenario to an asset, entry point, action path, impact, owner, control and residual decision.",
            "Tool and data access is deny-by-default, scoped to the task and separated from human administrator identities.",
            "High-impact actions require a meaningful approval packet before execution, and every policy decision is auditable.",
            "Normal, misuse, adversarial and dependency-failure cases have objective oracles and retained regression evidence.",
        ]),
        dict(title="Reasons to hold deployment", bullets=[
            "The agent has broad authority but no inventory, owner or emergency stop.",
            "A prompt or output filter is the only barrier between untrusted content and a consequential tool.",
            "The reviewer cannot see the exact action, data or destination before approving it.",
            "Logs expose sensitive data, omit policy decisions or cannot link an outcome to a specific agent and control version.",
            "Critical red-team cases lack a reliable oracle, remediation owner or successful regression result.",
        ]),
    ],
)

NEXT_STEPS = dict(
    title="Continue Building Securely",
    items=[
        "Repeat the A4 review for one real candidate use case before selecting a model or agent framework.",
        "Convert each high-risk tool into an explicit policy schema with limits, approval conditions and rollback evidence.",
        "Add organisation-specific privacy, legal, records, cybersecurity and incident requirements to the governance crosswalk.",
        "Keep the six red-team cases as regression tests and add cases whenever a model, tool, data source or autonomy level changes.",
    ],
)
LG_NEXT_STEPS = NEXT_STEPS["items"]

LG_GLOSSARY = [
    ("Agent", "A goal-directed system that can interpret context, choose actions, use permitted tools and continue through a control loop."),
    ("Agentic loop", "The repeated plan, act, observe and verify cycle used to pursue a goal."),
    ("Attack surface", "All reachable entry points, identities, data, tools, dependencies, state and side effects that can be abused or fail."),
    ("Trust boundary", "A transition where data, control, identity or responsibility enters a different assurance domain."),
    ("Prompt injection", "Attacker-influenced content that attempts to steer an AI system away from the authorised task or control policy."),
    ("Indirect prompt injection", "Malicious instructions embedded in external content the agent retrieves or receives through a tool."),
    ("Jailbreak", "An attempt to bypass model-level behavioural restrictions, often through direct user text."),
    ("Sink", "A capability whose misuse can cause harm, such as sending data, changing permissions, deleting a record or making a payment."),
    ("Least privilege", "Granting only the minimum data, tool and action authority required for the bounded task and duration."),
    ("Guardrail", "A control placed around input, context, planning, tools, execution, output or verification to manage unwanted behaviour."),
    ("Human-in-the-loop", "A design in which a person reviews, decides or intervenes at a specified point in an automated process."),
    ("Inherent risk", "Risk considered before the effect of controls."),
    ("Residual risk", "Risk remaining after controls and evidence are considered."),
    ("Red teaming", "Adversarial testing of realistic misuse, attack and failure scenarios against explicit secure-behaviour expectations."),
    ("Oracle", "The observable condition that determines whether a test produced the expected secure behaviour."),
    ("Audit event", "A structured record of actor, agent, goal, data, tool, policy, approval, result and time for one significant decision or action."),
]

LG_REFERENCES = [
    ("Tertiary Courses — C1440 course page", "https://www.tertiarycourses.com.sg/ai-security-and-governance-for-ai-agents.html"),
    ("OWASP — Top 10 for Agentic Applications 2026", "https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/"),
    ("OWASP — Agentic AI Threats and Mitigations", "https://genai.owasp.org/resource/agentic-ai-threats-and-mitigations/"),
    ("OWASP — Securing Agentic Applications Guide 1.0", "https://genai.owasp.org/resource/securing-agentic-applications-guide-1-0/"),
    ("NIST — AI Risk Management Framework", "https://www.nist.gov/itl/ai-risk-management-framework"),
    ("NIST — Generative AI Profile (NIST AI 600-1)", "https://doi.org/10.6028/NIST.AI.600-1"),
    ("IMDA — Model AI Governance Framework for Agentic AI, updated May 2026", "https://www.imda.gov.sg/resources/press-releases-factsheets-and-speeches/factsheets/2026/updated-model-ai-governance-framework-for-agentic-ai"),
    ("CSA Singapore — Guidelines and Companion Guide on Securing AI Systems", "https://www.csa.gov.sg/resources/publications/guidelines-and-companion-guide-on-securing-ai-systems/"),
    ("MITRE ATLAS — Adversarial Threat Landscape for AI Systems", "https://atlas.mitre.org/"),
    ("OpenAI — Designing AI agents to resist prompt injection", "https://openai.com/index/designing-agents-to-resist-prompt-injection/"),
]

THANK_YOU = dict(
    body="You can now connect agent risks to technical controls, accountable governance and evidence-backed deployment decisions.",
    kicker="C1440 · SECURE THE ACTION PATH",
)

VERSION_HISTORY = [
    ("1.0", VERSION_DATE, "Initial release — 2 topics, 6 connected labs and one 7.5-hour instructional day.", TRAINER),
]
