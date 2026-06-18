# ShadowMind

```
╔══════════════════════════════════════════════════════════════════════════════╗
║  ⚠️  FOR AUTHORIZED SECURITY TESTING ONLY  ⚠️                               ║
║  Unauthorized use of this tool against individuals or organizations          ║
║  without explicit written authorization is illegal and unethical.            ║
║  See ETHICS.md and the Authorization Framework before proceeding.            ║
╚══════════════════════════════════════════════════════════════════════════════╝
```

**ShadowMind** is an AI-powered social engineering simulation and security awareness intelligence platform designed exclusively for **authorized** penetration testing, red team exercises, and organizational security awareness programs.

---

## Mission Statement

ShadowMind exists to help organizations understand their human attack surface *before* real adversaries exploit it. By generating realistic, AI-personalized phishing and vishing simulations under strict authorization controls, ShadowMind empowers security teams to measure, analyze, and reduce human risk — the #1 vector in modern breaches.

> "The best defense is understanding your vulnerabilities through controlled, ethical simulation — not waiting for real attackers to teach you."

---

## Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                         ShadowMind Platform                      │
├─────────────────────────────────────────────────────────────────┤
│                                                                   │
│  ┌──────────────────┐     ┌──────────────────────────────────┐  │
│  │  Authorization   │────▶│         Campaign Pipeline         │  │
│  │   Framework      │     │                                  │  │
│  │  (auth_token     │     │  ┌────────────┐  ┌───────────┐  │  │
│  │   required)      │     │  │  Profiling │  │Generation │  │  │
│  └──────────────────┘     │  │  ─────────│  │ ─────────│  │  │
│                            │  │  OSINT    │  │  Claude   │  │  │
│                            │  │  Collector│  │  LLM API  │  │  │
│                            │  │  Target   │  │  Content  │  │  │
│                            │  │  Profiler │  │ Personaliz│  │  │
│                            │  └─────┬─────┘  └─────┬─────┘  │  │
│                            │        └───────┬────────┘        │  │
│                            │        ┌───────▼──────┐          │  │
│                            │        │  Simulation   │          │  │
│                            │        │  ───────────│          │  │
│                            │        │  Campaign     │          │  │
│                            │        │  Manager      │          │  │
│                            │        │  Response     │          │  │
│                            │        │  Tracker      │          │  │
│                            │        └───────┬───────┘          │  │
│                            └────────────────┼───────────────────┘  │
│                                             │                       │
│  ┌──────────────────────────────────────────▼──────────────────┐  │
│  │                    Analytics & Reporting                      │  │
│  │  Behavioral Analyzer → Risk Scorer → Executive/Tech Reports  │  │
│  └──────────────────────────────────────────────────────────────┘  │
│                                                                   │
│  ┌──────────────────────────────────────────────────────────────┐  │
│  │              Flask Dashboard (localhost:5000)                  │  │
│  └──────────────────────────────────────────────────────────────┘  │
└─────────────────────────────────────────────────────────────────┘
```

---

## Key Features

- **AI-Personalized Content Generation** — Uses Anthropic Claude to craft highly contextualized phishing emails and vishing scripts tailored to target role, industry, and behavioral profile
- **Multi-Vector Simulation** — Email phishing, vishing (voice), and SMS pretexting in a single platform
- **Ethics-First Authorization** — Cryptographically-signed authorization tokens required before any campaign can run; no token = no campaign
- **Behavioral Risk Intelligence** — Statistical analysis of response patterns, time-to-click, departmental susceptibility, and positive behaviors (reporting)
- **Industry Benchmark Comparison** — Compare your organization's human risk score against 10 industry verticals
- **Executive + Technical Reports** — Dual-format HTML reports with SVG visualizations, no external dependencies
- **Full Demo Mode** — Runs completely offline with mock data — no API key required for evaluation
- **Audit Trail** — Every action is logged with authorization token reference for compliance

---

## Prerequisites

Before using ShadowMind you **must** have:

1. **Written authorization** from the target organization's CISO or equivalent security authority
2. **Defined scope** — which departments, email domains, and campaign types are permitted
3. **Disclosure commitment** — a plan to inform all tested employees within 30 days
4. **Legal review** for your jurisdiction (see ETHICS.md)

---

## Quick Start

### Installation

```bash
git clone https://github.com/yourorg/shadowmind.git
cd shadowmind
python -m venv venv
source venv/bin/activate   # Windows: venv\Scripts\activate
pip install -r requirements.txt
cp .env.example .env
# Edit .env with your Anthropic API key (optional for demo mode)
```

### Run the Full Demo (No API Key Required)

```bash
python scripts/run_demo.py
```

This creates a complete simulation for the fictional organization "AcmeCorp", generates campaigns, runs a simulated response, and produces executive + technical reports in `./demo_output/`.

### Launch the Dashboard

```bash
python dashboard/app.py
# Open http://localhost:5000
```

### CLI Workflow

**Step 1 — Create an authorization token:**
```bash
python scripts/create_campaign.py \
  --org "AcmeCorp" \
  --officer "Jane Smith" \
  --email "jsmith@acmecorp.com" \
  --scope "Q1 2025 Security Awareness Test" \
  --types email vishing \
  --start 2025-01-01 \
  --end 2025-03-31 \
  --disclosure-days 14
```

**Step 2 — Generate a report:**
```bash
python scripts/generate_report.py \
  --campaign-id <id> \
  --format both \
  --output ./reports/
```

---

## Authorization System

ShadowMind uses a **cryptographic authorization token** system as a mandatory gate before any campaign can execute.

### How It Works

1. A security officer creates an `AuthorizationToken` specifying:
   - Organization name and authorizing officer identity
   - Campaign scope, target domains/departments
   - Valid date range and campaign types permitted
   - Disclosure commitment (max 30 days to inform employees)

2. The token is signed with a SHA-256 hash of all its fields, creating an immutable proof of intent

3. Every campaign creation call **must** present a valid, non-expired token with the target in scope

4. All actions are logged with the token ID for compliance audit trails

### Token Validation Rules

| Check | Requirement |
|-------|-------------|
| Expiry | `end_date` must be in the future |
| Disclosure | Must commit to disclosure within 30 days |
| Scope | Each target must match authorized domains/departments |
| Prohibited types | `health_emergency`, `family_crisis` scenarios are always blocked |
| Org identity | Organization name and email must be non-empty |

---

## How Campaign Generation Works

```
Target Role + Department
         │
         ▼
   OSINT Collector (public data + mock enrichment)
         │
         ▼
   Target Profiler (susceptibility analysis)
         │
         ▼
   Campaign Generator (Claude LLM or template fallback)
         │
         ▼
   Content Personalizer (role/industry-specific tuning)
         │
         ▼
   Simulated Delivery + Synthetic Response Generation
         │
         ▼
   Behavioral Analyzer + Risk Scorer
         │
         ▼
   Executive Report + Technical Report
```

---

## Sample Risk Report Output

```
╔══════════════════════════════════════════════════╗
║         SHADOWMIND HUMAN RISK SCORE REPORT        ║
╠══════════════════════════════════════════════════╣
║  Organization:    AcmeCorp                        ║
║  Campaign:        Q1 Phishing Simulation          ║
║  Assessment Date: 2025-01-15                      ║
╠══════════════════════════════════════════════════╣
║  OVERALL HUMAN RISK SCORE:   62 / 100             ║
║  Risk Level:                 HIGH                 ║
╠══════════════════════════════════════════════════╣
║  Department Breakdown:                            ║
║    Finance:      78 (CRITICAL)                    ║
║    IT:           55 (HIGH)                        ║
║    HR:           60 (HIGH)                        ║
║    Executive:    45 (MEDIUM)                      ║
║    Sales:        72 (HIGH)                        ║
╠══════════════════════════════════════════════════╣
║  Key Metrics:                                     ║
║    Click Rate:       31%                          ║
║    Submission Rate:  15%                          ║
║    Report Rate:      20% ✓ (positive behavior)    ║
║    Ignore Rate:      34%                          ║
╠══════════════════════════════════════════════════╣
║  Industry Benchmark (Financial Services): 34%     ║
║  Your Click Rate:                         31%     ║
║  Performance vs Benchmark:                Better  ║
╚══════════════════════════════════════════════════╝
```

---

## Responsible Disclosure

If you discover a vulnerability in ShadowMind itself, please report it to: security@yourorg.com

Please do **not** publish vulnerability details publicly for 90 days to allow for remediation.

---

## Legal Disclaimer

ShadowMind is provided for **authorized security testing only**. The authors and contributors:

- Accept **no liability** for unauthorized or illegal use
- Require users to comply with all applicable laws including the Computer Fraud and Abuse Act (CFAA), GDPR, and equivalent statutes in your jurisdiction
- Strongly recommend legal review before conducting any security simulation

Use of this tool against individuals or organizations without explicit written authorization **is illegal** in most jurisdictions and may result in civil and criminal penalties.

---

## License

MIT License — see LICENSE file.

Copyright (c) 2025 ShadowMind Contributors

Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files, to deal in the Software without restriction, subject to the conditions that: (1) authorized use only, (2) the above copyright notice is preserved, (3) the software is not used to harm individuals.
