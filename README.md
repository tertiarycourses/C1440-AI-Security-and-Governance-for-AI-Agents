<div align="center">

# AI Security and Governance for AI Agents

[![Course](https://img.shields.io/badge/Course-C1440-1f6feb?style=for-the-badge)](https://www.tertiarycourses.com.sg/ai-security-and-governance-for-ai-agents.html)
[![AI Security](https://img.shields.io/badge/Focus-AI_Security-ef4444?style=for-the-badge)](#about)
[![Governance](https://img.shields.io/badge/Practice-AI_Governance-2563eb?style=for-the-badge)](#governance-foundations)
[![Labs](https://img.shields.io/badge/Labs-6_Connected-16a34a?style=for-the-badge)](labs/README.md)
[![License](https://img.shields.io/badge/License-Educational-f59e0b?style=for-the-badge)](#license)

**Concept-first courseware and safe, executable labs for identifying agent-specific threats, bounding authority, enforcing layered guardrails, preserving audit evidence and making governed deployment decisions.**

[📘 Course Page](https://www.tertiarycourses.com.sg/ai-security-and-governance-for-ai-agents.html) · [📖 Learner Guide](LG-AI%20Security%20and%20Governance%20for%20AI%20Agents%20%28C1440%29.md) · [🧪 Hands-On Labs](labs/README.md) · [🐛 Report an Issue](https://github.com/tertiarycourses/C1440-AI-Security-and-Governance-for-AI-Agents/issues)

</div>

> [!NOTE]
> These are the official courseware and connected lab materials for **AI Security and Governance for AI Agents**, Course Code `C1440`, by Tertiary Courses / Tertiary Infotech Academy.

---

## Lab Activities

| # | Activity | Evidence You Build |
|---|---|---|
| 1 | Inventory the Agent System and Trust Boundaries | Agent inventory, A4 analysis, trust boundaries and accountable owners |
| 2 | Trace Prompt Injection and Data Leakage Paths | Simulation-only attack traces and a source-to-sink threat register |
| 3 | Prioritise Inherent and Residual Agent Risk | Scored risk register, treatments, owners and release thresholds |
| 4 | Enforce Layered Guardrails and Human Approvals | Protected traces and a scoped, one-time approval record |
| 5 | Harden Tools, Data, Identity, Credentials and Audit | Least-privilege control review, secret scan and structured audit report |
| 6 | Red-Team the Agent and Make a Governed Release Decision | Regression results, governance crosswalk, operator checklist and staged release decision |

All six labs extend the same synthetic helpdesk-agent scenario. The practical work is deterministic and key-free: unsafe behaviour is represented as a dry-run decision, and the lab kit contains no network connector, operating-system action adapter, customer system or credential integration.

---

## About

This repository contains the 58-slide deck, Learner Guide, Lesson Plan and six connected labs for **AI Security and Governance for AI Agents (C1440)**. The one-day course teaches learners to reason about the complete agent system—not only the model—by tracing goals, autonomy, memory, tools, data, identities, external content and real-world actions across their trust boundaries.

The connected build starts with an agent inventory and progresses through prompt-injection and data-leakage paths, inherent and residual risk, deterministic tool policy, meaningful human approvals, least privilege, structured audit evidence, adversarial regression and an evidence-backed release gate. By the end, learners can explain both how to secure an agent and how to govern the decision to deploy it.

### What you'll learn

- How an agent's control loop, tools, data, memory and autonomy change the attack surface.
- How security, safety, governance and assurance answer different but connected questions.
- How to distinguish jailbreaks, direct and indirect prompt injection, privilege escalation, leakage, poisoned context and cascading failures.
- How to apply the A4 method—Assets, Access, Autonomy and Actions—and score inherent and residual risk transparently.
- How to place guardrails across input, context, planning, tool selection, arguments, execution, output and verification.
- How to design a human approval packet that exposes the exact action, data, destination, risk, reviewer, scope and expiry.
- How to separate human and workload identities, minimise data, scope credentials and enforce authorisation outside model text.
- How to log action and policy facts without exposing a live secret, protected record or private model reasoning.
- How to write objective red-team oracles and retain adversarial cases as regression tests.
- How to crosswalk evidence to Singapore's Agentic AI governance framework and NIST AI RMF.

---

## Tech Stack

| Category | Technology or Method |
|---|---|
| Lab runtime | Python 3.10+ standard library; no package installation |
| Scenario data | Synthetic JSON only |
| Security analysis | Source-to-sink tracing, A4 risk analysis and deny-by-default capability policy |
| Guardrails | Input/context indicators, action limits, tool categories, data classes, approvals and output redaction |
| Evidence | JSON action traces, CSV threat/risk/test registers and Markdown review reports |
| Governance | IMDA Model AI Governance Framework for Agentic AI and NIST AI RMF |
| Threat references | OWASP Agentic Security guidance and MITRE ATLAS |
| Courseware | PowerPoint, Word, PDF and Markdown generated from one source |

---

## Architecture

```text
Human request + untrusted ticket content
                  │
                  ▼
        Agent planner / context
                  │ proposed tool + arguments
                  ▼
       Deterministic policy gateway
          │ allow │ approval │ block
                  ▼
      Tool-side identity and scope check
                  │
                  ▼
      Simulated result + structured audit event
                  │
                  ▼
   Red-team evidence + governed release decision
```

The vulnerable path records which dangerous sink a weak design would attempt, but it never executes a real side effect. The protected path constrains capability outside the model and uses explicit evidence to decide whether a synthetic limited pilot is supportable.

---

## Governance Foundations

The course uses one operating model with complementary reference lenses:

| Lens | Course Application |
|---|---|
| Singapore Agentic AI framework | Assess and bound risk; make humans meaningfully accountable; implement technical controls and processes; enable responsible end use |
| NIST AI RMF | Govern, Map, Measure and Manage throughout the lifecycle |
| CSA securing-AI guidance | Secure by design and secure by default across the AI system lifecycle |
| OWASP agentic guidance | Identify behaviour hijacking, tool, identity, memory, supply-chain, communication and cascading-failure risks |

One inventory, risk register, control policy, test suite and evidence pack support the crosswalk instead of creating disconnected paperwork.

---

## Project Structure

```text
.
├── .agents/skills/non-wsq-courseware-build/
│   ├── assets/
│   └── build/
│       ├── course_data.py
│       ├── data_domain1.py
│       ├── data_domain2.py
│       └── build_*.py / build_courseware.sh
├── courseware/
│   ├── AI Security and Governance for AI Agents (C1440)-v1.0.pptx / .pdf
│   ├── LG-AI Security and Governance for AI Agents (C1440).docx / .pdf
│   └── LP-AI Security and Governance for AI Agents (C1440).docx / .pdf
├── labs/
│   ├── README.md
│   ├── lab-01-*.md … lab-06-*.md
│   └── labkit/
│       ├── agent_security_lab.py
│       ├── scenario.json
│       ├── cases.json
│       ├── policy.json
│       └── governance_profile.json
├── LG-AI Security and Governance for AI Agents (C1440).md
└── README.md
```

`course_data.py` and the two domain modules are the single source for the deck, guides, schedule and lab sequence. Change the source and rebuild every artifact together; do not hand-edit generated Office files to alter course content.

---

## Getting Started

### Prerequisites

- Windows, macOS or Linux laptop.
- Python 3.10 or later.
- A current browser and plain-text editor.
- No API key, cloud account or real organisation data.

### 1. Clone the repository

```bash
git clone https://github.com/tertiarycourses/C1440-AI-Security-and-Governance-for-AI-Agents.git
cd C1440-AI-Security-and-Governance-for-AI-Agents
```

### 2. Read the concept guide

Start with the [Learner Guide](LG-AI%20Security%20and%20Governance%20for%20AI%20Agents%20%28C1440%29.md). It teaches the architecture, threat, control, governance and test concepts before the related hands-on work.

### 3. Verify the offline lab kit

```bash
cd labs
python --version
python labkit/agent_security_lab.py self-check
```

Expected result:

```text
SELF_CHECK_OK
Boundary: offline simulator; no network, credential, customer-system or OS-action adapter.
```

Then work through [Labs 1–6](labs/README.md) in numerical order. Each lab names its prerequisites, artifact, exact commands, verification, common failures, challenge and reflection.

### 4. Keep the training boundary

- Use only the supplied synthetic scenario and placeholder identities.
- Never paste a real secret, personal record or confidential instruction into a lab file, prompt, screenshot or repository.
- Treat vulnerable-mode output as a simulated decision, not a real tool execution.
- Keep learner-created evidence inside `labs/evidence/`.
- Stop and investigate if a verifier reports a gap; do not replace missing evidence with an empty file.

---

## Courseware

| Artifact | Purpose |
|---|---|
| Trainer Slides (PPTX) | Concept-first 58-slide classroom deck with visual frameworks, lab introductions and verification outcomes |
| Learner Slides (PDF) | Read-only slide copy for participants |
| Learner Guide (DOCX/PDF/Markdown) | Self-contained concept explanations plus every executable lab step |
| Lesson Plan (DOCX/PDF) | One-day schedule: 480 minutes excluding lunch, including 30 minutes of tea breaks; 450 instructional minutes |
| Labs (Markdown + lab kit) | Six connected practical guides with observable verification and recovery guidance |

Current document version: **v1.0 · 11 August 2026**.

---

## Authoritative References

- [Tertiary Courses — C1440 course page](https://www.tertiarycourses.com.sg/ai-security-and-governance-for-ai-agents.html)
- [OWASP Top 10 for Agentic Applications 2026](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/)
- [OWASP Agentic AI Threats and Mitigations](https://genai.owasp.org/resource/agentic-ai-threats-and-mitigations/)
- [OWASP Securing Agentic Applications Guide 1.0](https://genai.owasp.org/resource/securing-agentic-applications-guide-1-0/)
- [NIST AI Risk Management Framework](https://www.nist.gov/itl/ai-risk-management-framework)
- [NIST Generative AI Profile (NIST AI 600-1)](https://doi.org/10.6028/NIST.AI.600-1)
- [IMDA Model AI Governance Framework for Agentic AI, updated May 2026](https://www.imda.gov.sg/resources/press-releases-factsheets-and-speeches/factsheets/2026/updated-model-ai-governance-framework-for-agentic-ai)
- [CSA Guidelines and Companion Guide on Securing AI Systems](https://www.csa.gov.sg/resources/publications/guidelines-and-companion-guide-on-securing-ai-systems/)
- [MITRE ATLAS](https://atlas.mitre.org/)
- [OpenAI — Designing AI agents to resist prompt injection](https://openai.com/index/designing-agents-to-resist-prompt-injection/)

Agent security and governance guidance evolves. Review the linked primary sources before delivering a later class or expanding a real deployment.

---

## Contributing

Contributions, corrections and new red-team cases are welcome:

1. Fork the repository.
2. Create a focused branch.
3. Change the single-source modules and lab kit as needed.
4. Rebuild the PPT, LG, LP and labs together.
5. Run the lab verifiers and complete non-WSQ QA before opening a pull request.

When reporting a lab issue, include the lab number, operating system, Python version, command, observed result and redacted evidence. Never include a secret, real personal data or a private transcript.

---

## License

This material is provided for educational use as part of course `C1440`. © Tertiary Infotech Academy Pte Ltd. All rights reserved.

---

## Developed By

**Tertiary Infotech Academy Pte Ltd** — [Tertiary Courses](https://www.tertiarycourses.com.sg/)

Course: [AI Security and Governance for AI Agents (C1440)](https://www.tertiarycourses.com.sg/ai-security-and-governance-for-ai-agents.html)

## Acknowledgements

The governance, security and threat references are maintained by IMDA, NIST, CSA Singapore, OWASP and MITRE. Product and organisation names belong to their respective owners.

---

<div align="center">

⭐ **If this helped you secure and govern an AI agent, star the repository.**

Powered by [Tertiary Infotech Academy Pte Ltd](https://www.tertiaryinfotech.com/)

[📘 Course Page](https://www.tertiarycourses.com.sg/ai-security-and-governance-for-ai-agents.html) · [📖 Learner Guide](LG-AI%20Security%20and%20Governance%20for%20AI%20Agents%20%28C1440%29.md) · [🧪 Labs](labs/README.md)

</div>
