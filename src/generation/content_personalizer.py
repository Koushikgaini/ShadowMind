"""
Content Personalizer
====================
Takes generated campaign content and enriches it with
target-specific and organization-specific context.

FOR AUTHORIZED SECURITY TESTING ONLY.
"""

from __future__ import annotations

import logging
import random
import re
from dataclasses import dataclass
from typing import Dict, List, Optional

from ..profiling.osint_collector import OrgProfile, TargetProfile
from .campaign_generator import EmailCampaignContent

logger = logging.getLogger(__name__)

# Tone adjustments by seniority / department
_TONE_ADJUSTMENTS: Dict[str, str] = {
    "executive": "formal and concise — executives receive many high-stakes communications",
    "senior": "professional and respectful — acknowledges their authority",
    "mid": "collegial and task-focused",
    "junior": "directive and helpful — junior staff follow instructions",
}

_DEPT_TONE: Dict[str, str] = {
    "Finance": "precise, numbers-focused, references deadlines and amounts",
    "IT": "technical, references specific systems and procedures",
    "HR": "warm but official, references employee wellbeing and policy",
    "Executive": "formal, confidential, high-stakes framing",
    "Sales": "energetic, opportunity-focused, action-oriented",
    "Marketing": "creative but professional, brand-aware",
    "Legal": "precise, formal, compliance-focused",
    "Engineering": "technical, specific, peer-to-peer",
}

# Mock manager name lookup by department
_MOCK_MANAGERS: Dict[str, str] = {
    "Finance": "Marcus Webb (CFO)",
    "IT": "David Thornton (CTO)",
    "HR": "Amanda Reyes (CHRO)",
    "Executive": "Board of Directors",
    "Sales": "James Okoro (VP Sales)",
    "Marketing": "Marketing Director",
    "Legal": "Lisa Kaufmann (General Counsel)",
    "default": "Department Head",
}

# Mock current project by department
_MOCK_PROJECTS: Dict[str, List[str]] = {
    "Finance": [
        "Q4 financial close",
        "ERP migration to SAP S/4HANA",
        "Annual audit preparation",
        "Budget planning cycle",
    ],
    "IT": [
        "Zero-trust network rollout",
        "Cloud migration to AWS",
        "ServiceNow upgrade project",
        "Annual vulnerability assessment",
    ],
    "HR": [
        "Annual open enrollment",
        "New HRIS implementation",
        "Employee engagement survey",
        "Return-to-office policy update",
    ],
    "Executive": [
        "Strategic planning for FY2026",
        "Board governance review",
        "M&A due diligence",
        "Investor relations roadshow",
    ],
    "default": [
        "Q4 initiatives",
        "Year-end planning",
        "System upgrades",
    ],
}


@dataclass
class PersonalizationContext:
    """Context used to personalize campaign content."""
    target_name: str
    target_role: str
    target_department: str
    target_seniority: str
    org_name: str
    org_domain: str
    manager_name: str
    current_project: str
    recent_news_hook: Optional[str]
    tool_reference: str
    tone_guidance: str
    personalization_markers: List[str]  # Things that make this convincing


class ContentPersonalizer:
    """
    Enriches generated campaign content with target-specific personalization.

    Operates entirely on mock/simulated data — does not access real personal
    information beyond what is in the authorized TargetProfile.
    """

    def __init__(self) -> None:
        self.logger = logging.getLogger(self.__class__.__name__)

    def build_personalization_context(
        self,
        target: TargetProfile,
        org: OrgProfile,
    ) -> PersonalizationContext:
        """Build a personalization context from target and org profiles."""
        dept = target.department
        seniority = target.seniority_level

        manager = _MOCK_MANAGERS.get(dept, _MOCK_MANAGERS["default"])
        projects = _MOCK_PROJECTS.get(dept, _MOCK_PROJECTS["default"])
        current_project = random.choice(projects)

        # Pick a recent news hook if available
        recent_news_hook = org.recent_news[0] if org.recent_news else None

        # Tool reference — most likely tool for this dept
        tool = target.likely_tools[0] if target.likely_tools else "company systems"

        # Compose tone guidance
        seniority_tone = _TONE_ADJUSTMENTS.get(seniority, _TONE_ADJUSTMENTS["mid"])
        dept_tone = _DEPT_TONE.get(dept, "professional and relevant")
        tone_guidance = f"{seniority_tone}; {dept_tone}"

        # List personalization markers (why this content would be convincing)
        markers = [
            f"Target's name: {target.name}",
            f"Department-specific tool reference: {tool}",
            f"Current project hook: {current_project}",
            f"Manager authority chain: {manager}",
        ]
        if recent_news_hook:
            markers.append(f"Recent org news hook: {recent_news_hook}")
        if org.tech_stack_hints:
            markers.append(f"Tech stack reference: {org.tech_stack_hints[0]}")

        return PersonalizationContext(
            target_name=target.name,
            target_role=target.role,
            target_department=dept,
            target_seniority=seniority,
            org_name=target.org_name,
            org_domain=org.domain,
            manager_name=manager,
            current_project=current_project,
            recent_news_hook=recent_news_hook,
            tool_reference=tool,
            tone_guidance=tone_guidance,
            personalization_markers=markers,
        )

    def personalize_email(
        self,
        content: EmailCampaignContent,
        ctx: PersonalizationContext,
    ) -> EmailCampaignContent:
        """
        Apply personalization context to generated email content.

        Returns a new EmailCampaignContent with substitutions applied.
        Does not modify the original.
        """
        body = content.body_text
        subject = content.subject_line

        # Apply substitutions
        substitutions = {
            "{target_name}": ctx.target_name,
            "{org_name}": ctx.org_name,
            "{org_domain}": ctx.org_domain,
            "{manager_name}": ctx.manager_name,
            "{current_project}": ctx.current_project,
            "{tool_reference}": ctx.tool_reference,
            "{target_role}": ctx.target_role,
            "{target_department}": ctx.target_department,
        }

        for placeholder, value in substitutions.items():
            body = body.replace(placeholder, value)
            subject = subject.replace(placeholder, value)

        # Apply tone adjustments
        body = self._apply_tone(body, ctx)

        # Inject news hook if high personalization opportunity
        if ctx.recent_news_hook and "high" in content.personalization_level:
            news_injection = (
                f"\n\nAs you may have seen, {ctx.org_name} recently "
                f"{ctx.recent_news_hook.lower()} — "
                f"this update is part of the related systems adjustment."
            )
            # Insert before the closing
            lines = body.rsplit("\n\n", 2)
            if len(lines) >= 2:
                body = "\n\n".join(lines[:-2]) + news_injection + "\n\n" + "\n\n".join(lines[-2:])

        # Build updated content
        import dataclasses
        updated = dataclasses.replace(
            content,
            subject_line=subject,
            body_text=body,
            generation_notes=(
                content.generation_notes
                + f" | Personalized for {ctx.target_name} ({ctx.target_role}, {ctx.target_department})"
            ),
        )

        self.logger.debug(
            "Personalized content for %s — %d markers applied",
            ctx.target_name,
            len(ctx.personalization_markers),
        )
        return updated

    def _apply_tone(self, text: str, ctx: PersonalizationContext) -> str:
        """Apply department/seniority tone adjustments to body text."""
        dept = ctx.target_department
        seniority = ctx.target_seniority

        # Executive tone: strip casual openers
        if seniority == "executive":
            text = text.replace("Hi ", "")
            text = text.replace("Hey ", "")
            text = re.sub(r"^Hi,?\s*", "", text, flags=re.MULTILINE)

        # Finance tone: emphasize amounts and deadlines
        if dept == "Finance":
            # Bold-style marker (for HTML rendering)
            text = re.sub(
                r"\$[\d,]+\.?\d*",
                lambda m: f"**{m.group()}**",
                text
            )

        # IT tone: add technical legitimacy markers
        if dept == "IT":
            if "ticket" not in text.lower() and "incident" not in text.lower():
                text += f"\n\nReference: INC-{random.randint(100000, 999999)} | Priority: High"

        return text

    def explain_personalization(
        self, ctx: PersonalizationContext
    ) -> str:
        """
        Generate a human-readable explanation of what makes this content
        personalized, for use in training feedback.
        """
        lines = [
            f"Why this simulation targeted {ctx.target_name} effectively:",
            "",
        ]
        for i, marker in enumerate(ctx.personalization_markers, 1):
            lines.append(f"  {i}. {marker}")

        lines += [
            "",
            f"Tone used: {ctx.tone_guidance}",
            "",
            "In a real attack, adversaries use this level of research to make their",
            "messages appear legitimate. Always verify unexpected requests through",
            "a known, trusted channel — not by replying to the suspicious message.",
        ]
        return "\n".join(lines)
