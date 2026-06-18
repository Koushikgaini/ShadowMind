"""
Target Profiler — Susceptibility Analysis
==========================================
Converts raw OSINT profiles into actionable susceptibility assessments
for each role/department combination.

FOR AUTHORIZED SECURITY TESTING ONLY.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Dict, List, Optional

from .osint_collector import OrgProfile, TargetProfile

logger = logging.getLogger(__name__)


@dataclass
class SusceptibilityProfile:
    """
    A detailed susceptibility assessment for one target role.

    Produced by TargetProfiler from a TargetProfile. Used by
    CampaignGenerator to select the most effective attack scenario.
    """
    target_name: str
    role: str
    department: str
    seniority_level: str

    # Attack vector rankings (higher = more likely to succeed)
    vector_rankings: Dict[str, float]    # {"email": 0.85, "vishing": 0.60, "sms": 0.40}

    # Recommended pretext scenarios, in priority order
    recommended_pretexts: List[str]

    # Optimal timing recommendations
    optimal_timing: List[str]

    # Personalization opportunities (what makes this role uniquely targetable)
    personalization_opportunities: List[str]

    # Estimated susceptibility score (0.0 - 1.0)
    baseline_susceptibility: float

    # Specific risk explanation for this role
    risk_narrative: str


# ─────────────────────────────────────────────────────────
# Susceptibility Knowledge Base
# ─────────────────────────────────────────────────────────

_VECTOR_WEIGHTS: Dict[str, Dict[str, float]] = {
    "Finance": {"email": 0.85, "vishing": 0.75, "sms": 0.45},
    "IT": {"email": 0.70, "vishing": 0.65, "sms": 0.35},
    "HR": {"email": 0.80, "vishing": 0.60, "sms": 0.50},
    "Executive": {"email": 0.65, "vishing": 0.70, "sms": 0.40},
    "Sales": {"email": 0.75, "vishing": 0.65, "sms": 0.55},
    "Marketing": {"email": 0.78, "vishing": 0.55, "sms": 0.60},
    "Legal": {"email": 0.72, "vishing": 0.58, "sms": 0.38},
    "Operations": {"email": 0.73, "vishing": 0.62, "sms": 0.48},
    "Engineering": {"email": 0.60, "vishing": 0.55, "sms": 0.30},
    "default": {"email": 0.70, "vishing": 0.60, "sms": 0.40},
}

_OPTIMAL_TIMING: Dict[str, List[str]] = {
    "Finance": [
        "End of quarter (Q-close pressure increases urgency compliance)",
        "Month-end (invoice and payment processing peaks)",
        "Monday morning 8-10am (catching up on weekend backlog)",
        "Friday afternoon (reduced vigilance, eager to clear inbox)",
    ],
    "IT": [
        "Monday morning (patch Tuesday aftermath, lots of system tasks)",
        "After-hours (on-call pattern — IT responds to any alert)",
        "During known outages (helpdesk overwhelm reduces scrutiny)",
        "System migration periods (credential requests seem normal)",
    ],
    "HR": [
        "Benefits enrollment periods (October-November)",
        "Annual review season (January-February)",
        "New hire onboarding waves (September)",
        "Friday afternoon (clearing tasks before weekend)",
    ],
    "Executive": [
        "Board meeting periods (high stress, many external communications)",
        "M&A activity periods (confidential communications expected)",
        "Early morning 7-8am (executives often respond before full staff arrives)",
        "Travel periods (mobile device, less scrutiny)",
    ],
    "Sales": [
        "End of quarter (Q-close urgency, any lead looks attractive)",
        "Monday morning (catching up on weekend pipeline)",
        "After a trade show or conference (expecting new contacts)",
    ],
    "default": [
        "Monday morning 9-10am",
        "Tuesday-Thursday (mid-week attentiveness)",
        "End of month",
    ],
}

_PERSONALIZATION_OPPS: Dict[str, List[str]] = {
    "Finance": [
        "Reference specific vendor names from public procurement records",
        "Use current quarter's financial calendar dates",
        "Mention CFO name (public) in email chain",
        "Reference real bank names used by company (public contracts/job posts)",
    ],
    "IT": [
        "Reference specific technologies from public job postings",
        "Use actual IT helpdesk ticket format (gleaned from job descriptions)",
        "Mention known IT projects from LinkedIn posts or press releases",
        "Reference real vendor names from tech stack",
    ],
    "HR": [
        "Reference actual employee count from public sources",
        "Mention current open roles (public job board)",
        "Use real benefits provider names (often in job postings)",
        "Reference actual office locations",
    ],
    "Executive": [
        "Reference board members by name (SEC filings / company website)",
        "Mention recent press release topics",
        "Reference real investors or partners",
        "Use current company initiatives (annual report language)",
    ],
    "default": [
        "Reference organization's real name and domain",
        "Use current date for urgency",
        "Mention common tools/platforms",
    ],
}

_RISK_NARRATIVES: Dict[str, str] = {
    "Finance": (
        "Finance personnel are high-value targets because they have direct authority "
        "to approve payments and wire transfers. Business Email Compromise (BEC) attacks "
        "targeting CFOs and accounts payable staff cost organizations billions annually. "
        "Finance staff also handle high volumes of external vendor communications, "
        "making plausible sender impersonation easier."
    ),
    "IT": (
        "IT staff are uniquely vulnerable because they are accustomed to receiving "
        "credential requests, password reset notifications, and vendor access requests "
        "as part of their normal workflow. Attackers exploit this 'helpdesk mindset' "
        "to obtain privileged credentials that provide broad system access."
    ),
    "HR": (
        "HR personnel hold keys to the employee kingdom: payroll systems, PII databases, "
        "bank account details, and the ability to make changes that affect all employees. "
        "They also receive high volumes of external documents and are culturally oriented "
        "toward being helpful, which attackers exploit."
    ),
    "Executive": (
        "Executives are high-value spear phishing targets (whaling) due to their financial "
        "authority and access to sensitive business intelligence. Their identities are also "
        "used to impersonate in CEO fraud schemes targeting their own finance teams. "
        "Executive busyness and travel can reduce security vigilance."
    ),
    "Sales": (
        "Sales personnel are particularly vulnerable because external communication with "
        "strangers is their core job function. Their motivation to respond quickly to "
        "'hot leads' can override security skepticism. CRM credential theft gives "
        "attackers access to the full customer database."
    ),
    "default": (
        "General employees represent the broadest attack surface. Without role-specific "
        "security awareness training, they may not recognize phishing indicators "
        "tailored to their work context."
    ),
}

_BASELINE_SUSCEPTIBILITY: Dict[str, Dict[str, float]] = {
    "Finance": {"junior": 0.52, "mid": 0.42, "senior": 0.35, "executive": 0.38},
    "IT": {"junior": 0.40, "mid": 0.32, "senior": 0.28, "executive": 0.30},
    "HR": {"junior": 0.50, "mid": 0.45, "senior": 0.38, "executive": 0.35},
    "Executive": {"junior": 0.45, "mid": 0.42, "senior": 0.35, "executive": 0.40},
    "Sales": {"junior": 0.55, "mid": 0.48, "senior": 0.40, "executive": 0.38},
    "Marketing": {"junior": 0.52, "mid": 0.45, "senior": 0.38, "executive": 0.35},
    "Engineering": {"junior": 0.38, "mid": 0.30, "senior": 0.25, "executive": 0.28},
    "default": {"junior": 0.48, "mid": 0.40, "senior": 0.35, "executive": 0.35},
}


class TargetProfiler:
    """
    Converts OrgProfile + target role definitions into SusceptibilityProfile objects.

    Usage
    -----
        profiler = TargetProfiler()
        profiles = profiler.build_susceptibility_profiles(
            org_profile=org,
            target_profiles=[tp1, tp2, tp3],
        )
        for p in profiles:
            print(p.recommended_pretexts[0])
    """

    def __init__(self) -> None:
        self.logger = logging.getLogger(self.__class__.__name__)

    def build_susceptibility_profiles(
        self,
        org_profile: OrgProfile,
        target_profiles: List[TargetProfile],
    ) -> List[SusceptibilityProfile]:
        """
        Generate a SusceptibilityProfile for each TargetProfile.

        Parameters
        ----------
        org_profile     : Organization context (industry, tech stack, recent news)
        target_profiles : List of TargetProfile objects from OSINTCollector

        Returns
        -------
        List[SusceptibilityProfile] in the same order as target_profiles
        """
        profiles: List[SusceptibilityProfile] = []

        for tp in target_profiles:
            profile = self._assess_susceptibility(tp, org_profile)
            profiles.append(profile)
            self.logger.debug(
                "Susceptibility profile built for %s (%s, %s) — baseline=%.2f",
                tp.name, tp.role, tp.department, profile.baseline_susceptibility
            )

        return profiles

    def _assess_susceptibility(
        self,
        target: TargetProfile,
        org: OrgProfile,
    ) -> SusceptibilityProfile:
        """Build a susceptibility assessment for a single target."""
        dept = target.department
        seniority = target.seniority_level

        # Vector rankings
        vectors = _VECTOR_WEIGHTS.get(dept, _VECTOR_WEIGHTS["default"]).copy()

        # Adjust vectors based on seniority
        seniority_multiplier = {
            "junior": 1.15,    # More susceptible
            "mid": 1.00,
            "senior": 0.85,    # More experienced
            "executive": 0.90, # High value but also more targeted/trained
        }.get(seniority, 1.0)

        vectors = {k: min(1.0, v * seniority_multiplier) for k, v in vectors.items()}

        # Recommended pretexts with org context injected
        pretexts = self._build_pretexts(target, org)

        # Timing recommendations
        timing = _OPTIMAL_TIMING.get(dept, _OPTIMAL_TIMING["default"])

        # Personalization opportunities
        personalization = _PERSONALIZATION_OPPS.get(dept, _PERSONALIZATION_OPPS["default"])

        # Add org-specific personalization opportunities
        if org.recent_news:
            personalization = [f"Reference recent news: '{org.recent_news[0]}'"] + personalization

        if org.tech_stack_hints:
            tech_opp = f"Reference known tech stack: {', '.join(org.tech_stack_hints[:2])}"
            personalization.append(tech_opp)

        # Baseline susceptibility
        dept_scores = _BASELINE_SUSCEPTIBILITY.get(dept, _BASELINE_SUSCEPTIBILITY["default"])
        baseline = dept_scores.get(seniority, 0.40)

        # Risk narrative
        narrative = _RISK_NARRATIVES.get(dept, _RISK_NARRATIVES["default"])

        return SusceptibilityProfile(
            target_name=target.name,
            role=target.role,
            department=target.department,
            seniority_level=seniority,
            vector_rankings=vectors,
            recommended_pretexts=pretexts,
            optimal_timing=timing,
            personalization_opportunities=personalization,
            baseline_susceptibility=baseline,
            risk_narrative=narrative,
        )

    def _build_pretexts(
        self, target: TargetProfile, org: OrgProfile
    ) -> List[str]:
        """
        Build a prioritized list of pretext scenarios for this target,
        injecting organization context where available.
        """
        generic_pretexts = target.role_based_lures[:]

        # Inject executive names into pretexts for Finance/Executive
        if target.department in ("Finance", "Executive") and org.executive_names:
            ceo = next(
                (e for e in org.executive_names if "CEO" in e.get("title", "")),
                org.executive_names[0],
            )
            cfo = next(
                (e for e in org.executive_names if "CFO" in e.get("title", "")),
                None,
            )
            if cfo:
                generic_pretexts.insert(
                    0,
                    f"Urgent: {cfo['name']} requesting immediate wire transfer approval",
                )
            generic_pretexts.insert(
                0,
                f"Message from {ceo['name']}'s office — confidential document",
            )

        # Add tech-stack based pretexts for IT
        if target.department == "IT" and org.tech_stack_hints:
            tech = org.tech_stack_hints[0]
            generic_pretexts.insert(
                0, f"Critical security alert: {tech} — immediate credential rotation required"
            )

        return generic_pretexts[:5]  # Return top 5

    def get_highest_risk_vector(self, profile: SusceptibilityProfile) -> str:
        """Return the attack vector with the highest success probability."""
        return max(profile.vector_rankings, key=lambda k: profile.vector_rankings[k])

    def summarize_profiles(
        self, profiles: List[SusceptibilityProfile]
    ) -> Dict[str, float]:
        """
        Return average susceptibility score by department.

        Useful for campaign targeting prioritization.
        """
        dept_totals: Dict[str, List[float]] = {}
        for p in profiles:
            dept_totals.setdefault(p.department, []).append(p.baseline_susceptibility)

        return {
            dept: sum(scores) / len(scores)
            for dept, scores in dept_totals.items()
        }
