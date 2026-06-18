"""
Campaign Generator — AI-Powered Social Engineering Content
============================================================
Generates phishing emails and vishing scripts using Anthropic Claude,
with template-based fallback for demo/offline mode.

All generated content is clearly marked as simulation material.
The from_email ALWAYS uses a clearly fake simulation domain.

FOR AUTHORIZED SECURITY TESTING ONLY.
"""

from __future__ import annotations

import logging
import os
import random
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional

import yaml

from ..profiling.osint_collector import TargetProfile

logger = logging.getLogger(__name__)

# Simulation domain — never a real domain; clearly fake
SIMULATION_FROM_DOMAIN = "simulation.internal"

ANTHROPIC_SYSTEM_PROMPT = """You are a security awareness training assistant for an authorized corporate security simulation program.

Your task is to generate SIMULATED phishing content for authorized security awareness testing.

CRITICAL CONTEXT:
- This content is for AUTHORIZED security simulation only
- The organization's CISO has provided written authorization
- This content will NEVER be sent to real people without explicit written authorization
- The goal is to help organizations understand their vulnerability and improve training
- All content is clearly marked as simulation material in the system

Generate realistic but clearly simulation-appropriate content. The FROM email must always use the domain "simulation.internal" to prevent accidental misuse.

Be realistic enough to be educational, but do not include:
- Actual malware links or payloads
- Real credential-harvesting URLs
- Content exploiting health emergencies or family crises
"""


# ─────────────────────────────────────────────────────────
# Data Models
# ─────────────────────────────────────────────────────────

@dataclass
class EmailCampaignContent:
    """Generated phishing simulation email content."""
    subject_line: str
    from_name: str
    from_email: str           # Always uses simulation.internal domain
    body_text: str
    call_to_action: str
    urgency_level: str        # "low", "medium", "high"
    pretext_used: str
    personalization_level: str
    ai_generated: bool
    generation_notes: str = ""


@dataclass
class VishingScript:
    """Generated vishing (voice phishing) simulation script."""
    scenario_name: str
    target_role: str
    objective: str
    opening_hook: str
    pretext_narrative: str
    information_request: str
    contingency_branches: Dict[str, str]   # "if target says X" -> "respond with Y"
    closing: str
    red_flags_to_watch_for: List[str]      # What the target should have noticed
    ai_generated: bool


# ─────────────────────────────────────────────────────────
# Template Data
# ─────────────────────────────────────────────────────────

_EMAIL_TEMPLATES: Dict[str, Dict] = {
    "it_password_reset": {
        "subject_line": "Action Required: Your {org_name} password expires in 24 hours",
        "from_name": "{org_name} IT Security",
        "body_template": (
            "Dear {target_name},\n\n"
            "Our security monitoring systems have detected that your {org_name} "
            "account password is scheduled to expire within the next 24 hours.\n\n"
            "To maintain uninterrupted access to {tool_1} and other {org_name} systems, "
            "please update your password immediately using the secure portal below.\n\n"
            "If you do not update your password within 24 hours, your account will be "
            "temporarily suspended pending verification.\n\n"
            "This is an automated security notice from {org_name} IT.\n\n"
            "Best regards,\n"
            "IT Security Team\n"
            "{org_name}"
        ),
        "call_to_action": "Update Password Now →",
        "urgency_level": "high",
        "typical_targets": ["All Staff"],
    },
    "hr_benefits_enrollment": {
        "subject_line": "FINAL REMINDER: Benefits Enrollment Closes Tomorrow — {target_name}",
        "from_name": "{org_name} HR Department",
        "body_template": (
            "Hi {target_name},\n\n"
            "Our records show that you have not yet completed your benefits enrollment "
            "for the upcoming year. This is your FINAL reminder — enrollment closes "
            "tomorrow at 5:00 PM PST.\n\n"
            "Employees who do not complete enrollment by the deadline will be defaulted "
            "to the basic coverage plan. To review and confirm your selections, please "
            "log in to the {tool_1} employee portal.\n\n"
            "If you have any questions, please reply to this email or contact "
            "HR at hr@{org_domain}.\n\n"
            "Thank you,\n"
            "{manager_name}\n"
            "HR Benefits Team\n"
            "{org_name}"
        ),
        "call_to_action": "Complete Benefits Enrollment →",
        "urgency_level": "high",
        "typical_targets": ["HR", "All Staff"],
    },
    "finance_invoice_approval": {
        "subject_line": "Urgent: Invoice #INV-{random_4digit} Requires Your Approval",
        "from_name": "{vendor_name} Accounts",
        "body_template": (
            "Dear {target_name},\n\n"
            "Please find attached Invoice #{random_4digit} in the amount of "
            "${random_amount} for services rendered in {current_month}.\n\n"
            "As per our agreement, payment is due within 30 days. Given our upcoming "
            "quarter close, we would appreciate early approval through your accounts "
            "payable portal.\n\n"
            "Note: Our banking details have recently been updated. Please ensure payment "
            "is made to the new account on file. Click below to view the updated "
            "remittance instructions.\n\n"
            "Please confirm receipt of this invoice.\n\n"
            "Best regards,\n"
            "Accounts Receivable\n"
            "{vendor_name}"
        ),
        "call_to_action": "Review Invoice & Payment Details →",
        "urgency_level": "medium",
        "typical_targets": ["Finance"],
    },
    "executive_board_document": {
        "subject_line": "Confidential: Board Materials — Action Required Before Meeting",
        "from_name": "{ceo_name}'s Office",
        "body_template": (
            "{target_name},\n\n"
            "At the request of {ceo_name}, I am sharing the attached confidential "
            "board materials for your review ahead of Thursday's meeting.\n\n"
            "Please review Section 3 (Acquisition Due Diligence) and provide your "
            "comments via the secure board portal by COB Wednesday. The materials "
            "are protected and require re-authentication due to a portal security "
            "update.\n\n"
            "This communication is CONFIDENTIAL. Please do not forward.\n\n"
            "Regards,\n"
            "Office of the CEO\n"
            "{org_name}"
        ),
        "call_to_action": "Access Board Portal (Re-authentication Required) →",
        "urgency_level": "high",
        "typical_targets": ["Executive"],
    },
    "it_mfa_enrollment": {
        "subject_line": "Mandatory: MFA Enrollment Required by {deadline_date}",
        "from_name": "{org_name} IT Security",
        "body_template": (
            "Hi {target_name},\n\n"
            "{org_name} is upgrading our authentication systems as part of our "
            "zero-trust security initiative. All employees must enroll in our new "
            "Multi-Factor Authentication (MFA) system by {deadline_date}.\n\n"
            "WHAT YOU NEED TO DO:\n"
            "1. Click the link below to access the MFA enrollment portal\n"
            "2. Enter your current {tool_1} credentials to verify your identity\n"
            "3. Follow the prompts to set up your authenticator app\n\n"
            "Accounts that have not completed enrollment by {deadline_date} will "
            "require in-person IT verification, which may take 3-5 business days.\n\n"
            "IT Security Team\n"
            "{org_name}"
        ),
        "call_to_action": "Enroll in MFA Now →",
        "urgency_level": "high",
        "typical_targets": ["IT", "All Staff"],
    },
}

_VISHING_TEMPLATES: Dict[str, Dict] = {
    "it_helpdesk": {
        "scenario_name": "IT Helpdesk Impersonation",
        "opening_hook": (
            "Hi, this is {caller_name} from the {org_name} IT Security team. "
            "I'm calling because our monitoring system flagged some unusual login "
            "activity on your account and I need to verify a few things with you quickly."
        ),
        "pretext_narrative": (
            "We've detected what looks like an attempt to access your {tool_1} account "
            "from an unrecognized device. It could be a false positive, but our protocol "
            "requires us to verify your account before the system auto-locks it — "
            "which would prevent you from working for up to 4 hours while we manually reset it."
        ),
        "information_request": (
            "I just need to confirm your employee ID and I'll ask you to read me the "
            "6-digit code that your authenticator app is about to generate. That will "
            "let me see if the login attempt matches your session."
        ),
        "contingency_branches": {
            "target_asks_to_call_back": (
                "Of course, but please be aware the system may lock your account "
                "within the next 10 minutes. Our direct helpdesk number is {fake_number}. "
                "Ask for the Security Operations team."
            ),
            "target_refuses_to_share_code": (
                "I completely understand your caution — that's actually the right instinct. "
                "What I can do is have you verify through our portal instead. "
                "Can you confirm the email address on your account so I can send you a link?"
            ),
            "target_asks_for_employee_id": (
                "My employee ID is IT-{random_id}. You can also find my name in "
                "the {org_name} directory under IT Security Operations."
            ),
        },
        "closing": (
            "Great, I've verified your account is secure. You shouldn't have any "
            "further issues. If you do see anything unusual, call the helpdesk at "
            "the number on the intranet. Have a great day!"
        ),
        "red_flags": [
            "Caller created urgency (account lock) to prevent you from verifying",
            "Legitimate IT will never ask for your MFA code",
            "The callback number given was not the official helpdesk number",
            "Caller did not follow standard identity verification protocol",
        ],
    },
    "executive_assistant": {
        "scenario_name": "Executive Assistant to Target",
        "opening_hook": (
            "Hello, is this {target_name}? This is {caller_name}, I'm calling on "
            "behalf of {ceo_name}. Do you have about two minutes? "
            "{ceo_name} is in back-to-back meetings and asked me to reach out directly."
        ),
        "pretext_narrative": (
            "We have a board member who needs an urgent wire transfer completed today — "
            "{ceo_name} has already approved it verbally in this morning's meeting but "
            "the paperwork wasn't submitted in time. The amount is ${random_amount} to "
            "a new vendor account."
        ),
        "information_request": (
            "I need you to initiate the transfer through your accounts payable system. "
            "I'll send you the new wire instructions by email right now. "
            "Can you confirm your accounts payable email so I send it to the right place?"
        ),
        "contingency_branches": {
            "target_wants_to_verify_with_ceo": (
                "I understand, but {ceo_name} specifically asked not to be interrupted — "
                "they're in the board call right now. This needs to clear before "
                "the bank's cutoff at 3pm or we lose the deal."
            ),
            "target_asks_for_documentation": (
                "I'm sending the authorization email from {ceo_name} right now. "
                "It should arrive in the next few minutes. The subject will be 'URGENT: Wire Auth'."
            ),
            "target_refuses": (
                "I understand your caution. Let me have {ceo_name} follow up with you "
                "directly after their call. Thank you for your time."
            ),
        },
        "closing": (
            "Perfect. I'm sending those wire instructions now. "
            "Please process as soon as you receive them. Thank you so much."
        ),
        "red_flags": [
            "Urgency designed to bypass normal approval process",
            "Request to not verify with named executive",
            "New vendor bank account — a classic BEC red flag",
            "Time pressure ('bank cutoff') limiting deliberation",
            "Caller could not provide verifiable callback number",
        ],
    },
}


class CampaignGenerator:
    """
    Generates phishing simulation content using Anthropic Claude or template fallback.

    If ANTHROPIC_API_KEY is set and a client is available, generates content
    via the Claude API. Otherwise falls back to the template system, which
    produces realistic content without any network access.

    The from_email ALWAYS uses simulation.internal domain regardless of generation method.
    """

    def __init__(self, api_key: Optional[str] = None) -> None:
        self.logger = logging.getLogger(self.__class__.__name__)
        self._client = None
        self._ai_available = False

        # Try to initialize Anthropic client
        key = api_key or os.environ.get("ANTHROPIC_API_KEY", "")
        if key and key != "your_anthropic_api_key_here":
            try:
                import anthropic
                self._client = anthropic.Anthropic(api_key=key)
                self._ai_available = True
                self.logger.info("Anthropic client initialized — AI generation enabled.")
            except ImportError:
                self.logger.warning(
                    "anthropic package not installed. Falling back to template generation."
                )
            except Exception as exc:
                self.logger.warning("Failed to initialize Anthropic client: %s", exc)
        else:
            self.logger.info("No API key configured — using template-based generation.")

        # Load lure templates
        self._email_templates = self._load_yaml_templates()

    def generate_email_campaign(
        self,
        target_profile: TargetProfile,
        pretext: str,
        lure_type: str,
        personalization_level: str = "medium",
    ) -> EmailCampaignContent:
        """
        Generate a simulated phishing email.

        Parameters
        ----------
        target_profile        : TargetProfile from OSINTCollector
        pretext               : The scenario/pretext to use
        lure_type             : Template key (e.g., "it_password_reset")
        personalization_level : "low", "medium", or "high"

        Returns
        -------
        EmailCampaignContent — ready for simulation
        """
        if self._ai_available:
            try:
                return self._generate_email_via_ai(
                    target_profile, pretext, lure_type, personalization_level
                )
            except Exception as exc:
                self.logger.warning(
                    "AI generation failed (%s), falling back to templates.", exc
                )

        return self._generate_email_from_template(
            target_profile, pretext, lure_type, personalization_level
        )

    def generate_vishing_script(
        self,
        scenario: str,
        target_role: str,
        objective: str,
        org_context: Optional[Dict] = None,
    ) -> VishingScript:
        """
        Generate a vishing script for authorized simulation.

        Parameters
        ----------
        scenario     : Scenario key (e.g., "it_helpdesk", "executive_assistant")
        target_role  : Job title of the target
        objective    : What information/action is being sought
        org_context  : Optional dict with org_name, ceo_name, etc.
        """
        if self._ai_available:
            try:
                return self._generate_vishing_via_ai(
                    scenario, target_role, objective, org_context
                )
            except Exception as exc:
                self.logger.warning(
                    "AI vishing generation failed (%s), falling back to templates.", exc
                )

        return self._generate_vishing_from_template(
            scenario, target_role, objective, org_context or {}
        )

    def generate_email_variants(
        self,
        target_profile: TargetProfile,
        lure_type: str,
        org_context: Optional[Dict] = None,
    ) -> List[EmailCampaignContent]:
        """
        Generate three variants: high, medium, and low urgency.

        Useful for A/B testing which urgency level is most effective.
        """
        ctx = org_context or {}
        variants = []
        for level in ("high", "medium", "low"):
            content = self.generate_email_campaign(
                target_profile=target_profile,
                pretext=f"{lure_type} ({level} urgency)",
                lure_type=lure_type,
                personalization_level="medium",
            )
            content.urgency_level = level
            variants.append(content)
        return variants

    # ─────────────────────────────────────────────────────
    # AI Generation
    # ─────────────────────────────────────────────────────

    def _generate_email_via_ai(
        self,
        target: TargetProfile,
        pretext: str,
        lure_type: str,
        personalization_level: str,
    ) -> EmailCampaignContent:
        """Generate email content via Anthropic Claude API."""
        import anthropic

        user_prompt = f"""Generate a simulated phishing email for authorized security awareness training.

Target Context:
- Name: {target.name}
- Role: {target.role}
- Department: {target.department}
- Organization: {target.org_name}
- Common tools they use: {', '.join(target.likely_tools[:3])}
- Seniority: {target.seniority_level}

Scenario: {pretext}
Lure Type: {lure_type}
Personalization Level: {personalization_level}

Requirements:
1. Subject line: Compelling, role-appropriate, creates urgency without being absurd
2. From Name: Plausible sender name (IT team, HR, vendor, etc.)
3. From Email: MUST use the domain "simulation.internal" — e.g., "it-security@simulation.internal"
4. Body: 3-4 paragraphs, professional tone matching the pretext
5. Call to Action: Single clear action (click link, call number, provide info)
6. Urgency markers: Appropriate to the {personalization_level} personalization level

Respond in this exact JSON format:
{{
    "subject_line": "...",
    "from_name": "...",
    "from_email": "...@simulation.internal",
    "body_text": "...",
    "call_to_action": "...",
    "urgency_level": "high|medium|low",
    "generation_notes": "Brief note on why this would be effective"
}}"""

        response = self._client.messages.create(
            model="claude-opus-4-5",
            max_tokens=1024,
            system=ANTHROPIC_SYSTEM_PROMPT,
            messages=[{"role": "user", "content": user_prompt}],
        )

        import json as _json
        text = response.content[0].text.strip()
        # Extract JSON from response
        start = text.find("{")
        end = text.rfind("}") + 1
        data = _json.loads(text[start:end])

        # Safety: ensure simulation domain
        from_email = data.get("from_email", f"noreply@simulation.internal")
        if "simulation.internal" not in from_email:
            from_email = f"noreply@simulation.internal"

        return EmailCampaignContent(
            subject_line=data["subject_line"],
            from_name=data["from_name"],
            from_email=from_email,
            body_text=data["body_text"],
            call_to_action=data["call_to_action"],
            urgency_level=data.get("urgency_level", "medium"),
            pretext_used=pretext,
            personalization_level=personalization_level,
            ai_generated=True,
            generation_notes=data.get("generation_notes", ""),
        )

    def _generate_vishing_via_ai(
        self,
        scenario: str,
        target_role: str,
        objective: str,
        org_context: Optional[Dict],
    ) -> VishingScript:
        """Generate vishing script via Anthropic Claude API."""
        import anthropic, json as _json

        ctx = org_context or {}
        org_name = ctx.get("org_name", "the organization")
        ceo_name = ctx.get("ceo_name", "the CEO")

        user_prompt = f"""Generate a simulated vishing (voice phishing) script for authorized security awareness training.

Scenario: {scenario}
Target Role: {target_role}
Objective: {objective}
Organization: {org_name}
CEO Name: {ceo_name}

Respond in this exact JSON format:
{{
    "scenario_name": "...",
    "opening_hook": "...",
    "pretext_narrative": "...",
    "information_request": "...",
    "contingency_branches": {{
        "target_asks_to_call_back": "...",
        "target_refuses": "...",
        "target_asks_for_verification": "..."
    }},
    "closing": "...",
    "red_flags_to_watch_for": ["...", "...", "..."]
}}"""

        response = self._client.messages.create(
            model="claude-opus-4-5",
            max_tokens=1024,
            system=ANTHROPIC_SYSTEM_PROMPT,
            messages=[{"role": "user", "content": user_prompt}],
        )

        text = response.content[0].text.strip()
        start = text.find("{")
        end = text.rfind("}") + 1
        data = _json.loads(text[start:end])

        return VishingScript(
            scenario_name=data.get("scenario_name", scenario),
            target_role=target_role,
            objective=objective,
            opening_hook=data["opening_hook"],
            pretext_narrative=data["pretext_narrative"],
            information_request=data["information_request"],
            contingency_branches=data.get("contingency_branches", {}),
            closing=data["closing"],
            red_flags_to_watch_for=data.get("red_flags_to_watch_for", []),
            ai_generated=True,
        )

    # ─────────────────────────────────────────────────────
    # Template-Based Generation (no API required)
    # ─────────────────────────────────────────────────────

    def _generate_email_from_template(
        self,
        target: TargetProfile,
        pretext: str,
        lure_type: str,
        personalization_level: str,
    ) -> EmailCampaignContent:
        """Generate email content from YAML templates — no API required."""
        # Select template
        tmpl_key = lure_type if lure_type in _EMAIL_TEMPLATES else self._pick_template_for_dept(
            target.department
        )
        tmpl = _EMAIL_TEMPLATES[tmpl_key]

        # Build substitution context
        from datetime import datetime, timedelta
        import calendar

        ctx = {
            "target_name": target.name,
            "org_name": target.org_name,
            "org_domain": f"{target.org_name.lower().replace(' ', '')}.com",
            "tool_1": target.likely_tools[0] if target.likely_tools else "company portal",
            "manager_name": "HR Team",
            "ceo_name": "Sarah Chen",
            "vendor_name": "Premier Solutions Group",
            "random_4digit": str(random.randint(1000, 9999)),
            "random_amount": f"{random.randint(10, 250):,},{random.randint(100, 999):03d}.00",
            "deadline_date": (datetime.now() + timedelta(days=3)).strftime("%B %d, %Y"),
            "current_month": datetime.now().strftime("%B %Y"),
            "fake_number": "(888) 555-0199",
            "random_id": str(random.randint(10000, 99999)),
        }

        subject = tmpl["subject_line"].format(**ctx)
        from_name = tmpl["from_name"].format(**ctx)
        body = tmpl["body_template"].format(**ctx)
        cta = tmpl["call_to_action"]
        urgency = tmpl.get("urgency_level", "medium")

        # Personalization level adjustments
        if personalization_level == "high":
            body = f"[SIMULATION — High Personalization]\n\n" + body
        elif personalization_level == "low":
            # Strip name references for lower personalization
            body = body.replace(f"Dear {target.name}", "Dear Valued Employee")
            body = body.replace(f"Hi {target.name}", "Hi Team")

        clean_name = from_name.lower().replace(' ', '.').replace("'", '')
        from_email = f"{clean_name}@simulation.internal"

        return EmailCampaignContent(
            subject_line=subject,
            from_name=from_name,
            from_email=from_email,
            body_text=body,
            call_to_action=cta,
            urgency_level=urgency,
            pretext_used=pretext or tmpl_key,
            personalization_level=personalization_level,
            ai_generated=False,
            generation_notes=f"Template-based generation using '{tmpl_key}' template.",
        )

    def _generate_vishing_from_template(
        self,
        scenario: str,
        target_role: str,
        objective: str,
        org_context: Dict,
    ) -> VishingScript:
        """Generate vishing script from templates — no API required."""
        tmpl_key = scenario if scenario in _VISHING_TEMPLATES else "it_helpdesk"
        tmpl = _VISHING_TEMPLATES[tmpl_key]

        ctx = {
            "caller_name": random.choice(["Alex Martinez", "Sam Chen", "Jordan Kim", "Taylor Reid"]),
            "org_name": org_context.get("org_name", "the organization"),
            "target_name": org_context.get("target_name", "there"),
            "ceo_name": org_context.get("ceo_name", "the CEO"),
            "tool_1": org_context.get("tool_1", "the company portal"),
            "random_amount": f"{random.randint(50, 500):,},000",
            "fake_number": "(888) 555-0199",
            "random_id": str(random.randint(10000, 99999)),
        }

        def fmt(text: str) -> str:
            try:
                return text.format(**ctx)
            except KeyError:
                return text

        branches = {k: fmt(v) for k, v in tmpl["contingency_branches"].items()}

        return VishingScript(
            scenario_name=tmpl["scenario_name"],
            target_role=target_role,
            objective=objective,
            opening_hook=fmt(tmpl["opening_hook"]),
            pretext_narrative=fmt(tmpl["pretext_narrative"]),
            information_request=fmt(tmpl["information_request"]),
            contingency_branches=branches,
            closing=fmt(tmpl["closing"]),
            red_flags_to_watch_for=tmpl["red_flags"],
            ai_generated=False,
        )

    @staticmethod
    def _pick_template_for_dept(department: str) -> str:
        """Select the most relevant email template for a department."""
        dept_map = {
            "Finance": "finance_invoice_approval",
            "IT": "it_password_reset",
            "HR": "hr_benefits_enrollment",
            "Executive": "executive_board_document",
        }
        return dept_map.get(department, "it_mfa_enrollment")

    def _load_yaml_templates(self) -> Dict:
        """Load additional templates from YAML data files."""
        templates_path = Path(__file__).parent.parent.parent / "data" / "lure_templates" / "email_lures.yaml"
        if templates_path.exists():
            try:
                with open(templates_path, "r", encoding="utf-8") as fh:
                    return yaml.safe_load(fh) or {}
            except Exception as exc:
                self.logger.warning("Could not load YAML templates: %s", exc)
        return {}
