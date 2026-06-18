# ShadowMind Ethics Framework

> This document is not optional reading. Every person who operates ShadowMind must understand and agree to these principles before use.

---

## Table of Contents

1. [Purpose and Guiding Philosophy](#1-purpose-and-guiding-philosophy)
2. [Intended Use Cases](#2-intended-use-cases)
3. [Prohibited Uses](#3-prohibited-uses)
4. [The Authorization Framework — Why It Exists](#4-the-authorization-framework--why-it-exists)
5. [Data Handling and Privacy Principles](#5-data-handling-and-privacy-principles)
6. [Disclosure Requirements](#6-disclosure-requirements)
7. [Legal Considerations by Jurisdiction](#7-legal-considerations-by-jurisdiction)
8. [Comparison to Existing Authorized Pen Testing Tools](#8-comparison-to-existing-authorized-pen-testing-tools)
9. [Psychological Safety of Participants](#9-psychological-safety-of-participants)
10. [How to Responsibly Report Misuse](#10-how-to-responsibly-report-misuse)
11. [Operator Responsibilities](#11-operator-responsibilities)
12. [Ethical Review Checklist](#12-ethical-review-checklist)

---

## 1. Purpose and Guiding Philosophy

Social engineering is responsible for **over 70% of successful data breaches** (Verizon DBIR). Traditional technical security controls — firewalls, EDR, MFA — cannot stop a well-crafted phishing email sent to a psychologically receptive employee. The only effective defense is **human security awareness**: teaching people to recognize manipulation before it succeeds.

ShadowMind exists to serve this defensive goal. The platform generates realistic social engineering simulations so that organizations can:

- Measure where their human risk is highest
- Identify which departments and roles need the most training
- Produce evidence-based recommendations for security awareness programs
- Demonstrate risk reduction over time to leadership and boards

**The core ethical principle of ShadowMind is proportionality**: the discomfort of a controlled simulation is proportionate to — and justified by — the harm prevented when employees learn to recognize real attacks.

This is identical in principle to fire drills, red team exercises, and penetration testing — all of which are widely accepted, legally recognized defensive practices.

---

## 2. Intended Use Cases

ShadowMind is designed for the following authorized contexts:

### 2.1 Authorized Penetration Testing
Security consultants engaged by an organization to assess their human attack surface, with a signed Statement of Work and explicit written authorization from the CISO or equivalent.

### 2.2 Internal Security Awareness Programs
An organization's own security team running periodic phishing simulations for their employees as part of an ongoing security culture initiative. (Example: quarterly phishing tests for all staff, with mandatory training for those who click.)

### 2.3 Red Team Exercises
Full-scope red team engagements where social engineering is an explicitly authorized attack vector, typically as part of a broader adversary simulation.

### 2.4 Security Awareness Training Development
Creating realistic example content for use in security training programs, where the content is clearly labeled as training material and never deployed deceptively.

### 2.5 Academic Security Research
Studying social engineering effectiveness patterns in a controlled research environment with appropriate IRB approval and informed consent frameworks.

---

## 3. Prohibited Uses

The following uses of ShadowMind are explicitly prohibited and may constitute criminal offenses:

### 3.1 Unauthorized Use Against Any Individual or Organization
Using ShadowMind against any person or organization without their explicit written authorization. This includes:
- Employees of organizations you do not have authorization to test
- Competitors, ex-employees, or individuals with whom you have a dispute
- Public figures or private individuals
- Any target not listed in a valid, signed AuthorizationToken

### 3.2 Financial Fraud
Using generated content to actually solicit money, cryptocurrency, gift cards, or financial credentials from real people. This is wire fraud and carries severe criminal penalties.

### 3.3 Emotionally Manipulative Scenarios
Deploying scenarios that exploit genuine personal trauma, including:
- Health emergencies or medical crises ("your family member is in the hospital")
- Death notifications or grief exploitation
- Family safety threats
- Romantic manipulation or relationship exploitation
- Exploitation of addiction or mental health vulnerabilities

ShadowMind's authorization system **hard-blocks** these scenario types. They are never acceptable, even in authorized testing.

### 3.4 Targeted Harassment
Using the platform to harass, intimidate, or humiliate specific individuals, regardless of claimed authorization.

### 3.5 Competitive Intelligence Gathering
Using social engineering simulations as a pretext to actually gather real competitive intelligence from employees of other organizations.

### 3.6 Stalking or Surveillance
Using OSINT collection features to build profiles of individuals for surveillance, stalking, or any purpose unrelated to authorized security testing.

### 3.7 Bypassing the Authorization System
Attempting to modify, circumvent, or forge authorization tokens. The cryptographic signature on tokens exists precisely to prevent this.

---

## 4. The Authorization Framework — Why It Exists

Every security simulation tool faces the same fundamental problem: the techniques required to test security are identical to the techniques used to attack it. A phishing email generated for training purposes is, technically, a phishing email.

The AuthorizationToken system is ShadowMind's answer to this problem. It creates:

### 4.1 Proof of Intent
When a security officer creates an authorization token, they provide:
- Their name and organizational email (accountability)
- A written scope description (clarity of purpose)
- A defined date range (prevents indefinite use)
- A disclosure commitment (ensures employees will learn)

This information is hashed into a cryptographic signature. The token cannot be modified without invalidating the signature, creating an immutable record of the authorization at the time it was created.

### 4.2 Scope Enforcement
The token lists specific authorized targets (email domains, department names). Campaign creation is blocked for any target not in this list. This prevents "scope creep" — a common failure mode in penetration testing where testers exceed their authorization.

### 4.3 Temporal Boundaries
Tokens have explicit start and end dates. Expired tokens are rejected. This ensures authorizations are refreshed and reviewed periodically rather than persisting indefinitely.

### 4.4 Disclosure Accountability
The token requires a commitment to disclose simulation results to tested employees within a maximum of 30 days. This is a core ethical requirement: employees have a right to know they were tested and to learn from the experience. Simulations with no disclosure are punitive, not educational.

### 4.5 Audit Trail
Every campaign action is logged with the authorization token ID, creating a compliance-ready audit trail that documents who authorized what, when, and for what purpose.

---

## 5. Data Handling and Privacy Principles

### 5.1 Minimum Necessary Data
ShadowMind collects only the data necessary to run the simulation. Target profiles are used for simulation purposes only and are not retained beyond the campaign lifecycle.

### 5.2 No Real Credential Capture
ShadowMind simulates phishing but never captures or stores real credentials. Simulated "credential submission" events are tracked as behavioral data only (binary: submitted or not). Actual credential values are never recorded.

### 5.3 Demo Mode Uses Only Synthetic Data
The default demo mode uses entirely fictional, clearly labeled mock data. No real personal information is used in demonstrations.

### 5.4 Data Retention
Organizations using ShadowMind should define a data retention policy. Recommended: delete individual-level response data after generating aggregate reports, typically within 90 days of campaign completion.

### 5.5 GDPR and Privacy Law Compliance
If operating in the EU or with EU employees, organizations must ensure their use of ShadowMind complies with GDPR Article 6 (lawful basis for processing). The most appropriate basis is typically "legitimate interests" (Article 6(1)(f)) — improving organizational security — balanced against employee privacy interests. A Data Protection Impact Assessment (DPIA) is recommended.

### 5.6 Employee Data Segregation
Individual-level response data (who clicked, who reported) should be accessible only to security personnel with a need to know. This data should not be shared with line managers for performance purposes.

---

## 6. Disclosure Requirements

Disclosure is not optional. It is an ethical and, in many jurisdictions, legal requirement.

### 6.1 Minimum Disclosure Standard
All employees who participated in a simulated campaign **must** be informed:
- That a simulation occurred
- What the purpose was (improving security awareness)
- What the aggregate results showed
- What training resources are available

This disclosure must occur within the timeframe committed to in the authorization token (maximum 30 days).

### 6.2 Individual Feedback
Best practice (strongly recommended) is to provide each employee who interacted with a simulation with individual feedback explaining what the simulated attack looked like, what the red flags were, and how to recognize similar attacks in the future.

### 6.3 No "Shaming" Disclosure
Individual results (who clicked) should never be shared publicly, posted in team meetings, or used in ways that humiliate or shame employees. The goal is learning, not punishment.

### 6.4 Leadership Disclosure
The CISO and relevant senior leadership should receive the executive risk report showing aggregate results, departmental breakdown, and risk score.

---

## 7. Legal Considerations by Jurisdiction

This section provides general guidance only. It is not legal advice. Consult a qualified attorney before conducting security simulations.

### 7.1 United States
- **Computer Fraud and Abuse Act (CFAA)**: Unauthorized access to computer systems is federal criminal. Written authorization from the organization is essential. The authorization token system is designed to document this.
- **State laws**: Many states have additional computer fraud and impersonation statutes. California Penal Code 502, for example.
- **Employment law**: Phishing simulations are generally lawful employer security practices but should be disclosed in acceptable use policies.

### 7.2 European Union
- **GDPR**: Employee monitoring and behavioral data collection require a lawful basis. Legitimate interests is the most common basis, but requires a balancing test. A DPIA is recommended.
- **NIS2 Directive**: Requires organizations to implement security awareness programs — ShadowMind-style testing directly supports NIS2 compliance.
- **Country-specific laws**: Germany's Betriebsverfassungsgesetz (Works Constitution Act) may require works council consultation before employee monitoring.

### 7.3 United Kingdom
- **Computer Misuse Act 1990**: Unauthorized computer access is criminal. Written authorization required.
- **UK GDPR**: Similar to EU GDPR requirements post-Brexit.
- **Employment law**: Employer monitoring is lawful but must be disclosed in employment policies.

### 7.4 Canada
- **Criminal Code s.342.1**: Unauthorized use of computer systems is criminal.
- **PIPEDA/provincial privacy laws**: Personal information processing for security purposes is generally permitted with appropriate notice.

### 7.5 Australia
- **Criminal Code Act 1995**: Unauthorized access offenses.
- **Privacy Act 1988**: Employee records have specific exemptions but notification principles still apply.

### 7.6 General International Guidance
Regardless of jurisdiction, the following practices reduce legal risk:
1. Always have written authorization signed by a senior officer of the target organization
2. Define scope precisely in writing before any simulation begins
3. Maintain detailed audit logs of all actions
4. Commit to disclosure in writing before beginning
5. Engage local legal counsel for any cross-border testing

---

## 8. Comparison to Existing Authorized Pen Testing Tools

ShadowMind is not unique in its purpose — it stands alongside a well-established ecosystem of authorized security testing tools:

| Tool | Category | Key Similarity | Key Difference |
|------|----------|----------------|----------------|
| GoPhish | Email phishing simulation | Authorized phishing campaigns | ShadowMind adds AI personalization and risk scoring |
| Cobalt Strike | Red team C2 | Authorized adversary simulation | ShadowMind focuses on social engineering, not technical exploitation |
| Social Engineer Toolkit (SET) | Social engineering | Multi-vector SE attacks | ShadowMind prioritizes ethics framework and analytics |
| KnowBe4 | Security awareness platform | Phishing simulation + training | ShadowMind is open-source and AI-native |
| Metasploit | Penetration testing | Authorized security testing | ShadowMind does not exploit technical vulnerabilities |
| PhishMe/Cofense | Phishing simulation | Authorized phishing + awareness | ShadowMind adds LLM-based personalization |

Like all of these tools, ShadowMind's legitimacy derives entirely from authorized use. The same techniques used in authorized testing, used without authorization, constitute criminal attacks.

---

## 9. Psychological Safety of Participants

Security simulations can cause genuine psychological distress if conducted carelessly. Operators must:

### 9.1 Avoid Traumatic Scenarios
Never simulate:
- Death or serious injury notifications
- Health emergencies involving the target or their family
- Threats to employment outside of authorized HR scenario testing
- Any scenario exploiting known personal vulnerabilities of the target

### 9.2 Create a Learning Culture, Not a Fear Culture
The framing of simulation programs matters enormously. Best practice is to:
- Communicate to employees (without revealing timing) that phishing simulations may occur
- Frame simulations as learning opportunities, not tests to fail
- Celebrate employees who report simulations (positive reinforcement)
- Treat clicking as a learning moment, not a disciplinary offense

### 9.3 Provide Immediate Positive Learning
When a simulated email is clicked, best practice is to immediately show the employee a "You were phished" training page explaining the red flags and what to look for next time. ShadowMind's campaign manager can be configured to trigger this.

---

## 10. How to Responsibly Report Misuse

If you observe or suspect ShadowMind is being used outside its authorized context:

### 10.1 Internal Reporting
If the misuse is within your organization:
- Report to your CISO or security leadership immediately
- Document what you observed with timestamps
- Do not attempt to interfere with ongoing unauthorized activity yourself — report it

### 10.2 External Reporting
If you believe an external party is using ShadowMind to target your organization:
- Report to your incident response team
- Preserve all evidence (email headers, content, links)
- Report to law enforcement if financial fraud or criminal activity is involved
- Contact us at: abuse@shadowmind-project.example.com

### 10.3 Vulnerability Disclosure
If you find a vulnerability in ShadowMind itself that could enable misuse:
- Email: security@shadowmind-project.example.com
- PGP key available at: [link]
- Please allow 90 days for remediation before public disclosure
- We commit to acknowledging all reports within 48 hours

---

## 11. Operator Responsibilities

By using ShadowMind, you accept the following responsibilities:

1. **You are responsible for ensuring you have proper authorization** before any campaign. "I thought I had authorization" is not a defense.

2. **You are responsible for the conduct of your campaigns**. If a campaign causes harm, the authorization token system documents your role as operator.

3. **You are responsible for disclosure**. If you committed to a 14-day disclosure window in your authorization token, you must disclose within 14 days.

4. **You must not share authorization tokens with unauthorized parties**. Token files contain your organization's security commitments — treat them as confidential.

5. **You must report misuse** if you observe it, to the appropriate parties.

6. **You must keep the platform up to date** with security patches.

---

## 12. Ethical Review Checklist

Before running any ShadowMind campaign, confirm all of the following:

- [ ] I have written authorization signed by the CISO or equivalent officer of the target organization
- [ ] The authorization explicitly names the campaign types and target scope I intend to use
- [ ] The authorization has a defined end date
- [ ] I have committed to disclosing results to employees within 30 days
- [ ] I have reviewed the applicable laws in my jurisdiction and the target organization's jurisdiction
- [ ] The scenarios I plan to use do not exploit health emergencies, family crises, or personal trauma
- [ ] Individual response data will be kept confidential and not used punitively
- [ ] A disclosure and training plan is in place for after the campaign
- [ ] Audit logs will be retained for compliance purposes
- [ ] I understand and accept the operator responsibilities in Section 11

---

*This ethics framework was last updated: 2025. It is a living document — as the threat landscape and legal environment evolve, so will these guidelines.*
