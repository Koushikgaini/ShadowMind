"""
OSINT Collector — Authorized Public Information Gathering
==========================================================

IMPORTANT DESIGN NOTES:
  - USE_MOCK_DATA defaults to True. In this mode, all data returned is
    clearly synthetic and represents a fictional company "AcmeCorp".
  - When USE_MOCK_DATA is False, only genuinely public, non-intrusive
    sources are queried. No ToS violations, no credential scraping,
    no private data access.
  - This module is used for security awareness simulation only.
    All profiling is done after obtaining a valid AuthorizationToken.

FOR AUTHORIZED SECURITY TESTING ONLY.
"""

from __future__ import annotations

import logging
import random
from dataclasses import dataclass, field
from typing import Dict, List, Optional

logger = logging.getLogger(__name__)

# ─────────────────────────────────────────────────────────
# Data Models
# ─────────────────────────────────────────────────────────

@dataclass
class OrgProfile:
    """Public profile of an organization for simulation context."""
    org_name: str
    domain: str
    industry_sector: str
    recent_news: List[str]           # Recent public news items (mock or real public)
    tech_stack_hints: List[str]      # Technologies visible from public sources
    executive_names: List[Dict]      # [{name, title}] from public sources
    department_structure: List[str]  # Known department names
    employee_count_range: str        # e.g. "500-1000"
    headquarters: str
    is_mock_data: bool = True        # Always flag when synthetic


@dataclass
class TargetProfile:
    """Profile of a simulated target based on their role and department."""
    name: str
    role: str
    department: str
    seniority_level: str             # "junior", "mid", "senior", "executive"
    likely_tools: List[str]          # Tools they likely use (inferred from role)
    role_based_lures: List[str]      # Attack scenarios most relevant to this role
    risk_factors: List[str]          # Why this role is at elevated risk
    org_name: str
    is_mock_data: bool = True


# ─────────────────────────────────────────────────────────
# Mock Data Banks
# ─────────────────────────────────────────────────────────

_MOCK_NEWS = [
    "AcmeCorp announces Q4 earnings beat, stock up 12%",
    "AcmeCorp acquires CloudSoft Solutions for $240M",
    "AcmeCorp CEO Sarah Chen named to Forbes 50 Over 50",
    "AcmeCorp launches new customer data platform initiative",
    "AcmeCorp partners with MegaCloud for enterprise migration",
    "AcmeCorp opens new regional HQ in Austin, TX",
    "AcmeCorp recognized as Top 100 Best Places to Work",
]

_MOCK_TECH_STACK: Dict[str, List[str]] = {
    "Finance": ["SAP ERP", "Oracle Financials", "Concur", "DocuSign", "Bloomberg Terminal"],
    "IT": ["Okta", "ServiceNow", "Jira", "GitHub Enterprise", "AWS", "Cisco Meraki"],
    "HR": ["Workday", "ADP", "Greenhouse", "Microsoft Teams", "SharePoint"],
    "Sales": ["Salesforce", "HubSpot", "ZoomInfo", "Gong", "DocuSign"],
    "Marketing": ["Marketo", "Google Analytics", "Hootsuite", "Figma", "Adobe CC"],
    "Legal": ["iManage", "DocuSign", "Westlaw", "NetSuite", "Zoom"],
    "Executive": ["Board portals", "Zoom", "Teams", "Slack", "Concur"],
    "default": ["Microsoft 365", "Slack", "Zoom", "Okta SSO", "Box"],
}

_MOCK_EXECUTIVES = [
    {"name": "Sarah Chen", "title": "Chief Executive Officer"},
    {"name": "Marcus Webb", "title": "Chief Financial Officer"},
    {"name": "Priya Nair", "title": "Chief Information Security Officer"},
    {"name": "David Thornton", "title": "Chief Technology Officer"},
    {"name": "Amanda Reyes", "title": "Chief Human Resources Officer"},
    {"name": "James Okoro", "title": "VP of Sales"},
    {"name": "Lisa Kaufmann", "title": "General Counsel"},
]

_ROLE_LURES: Dict[str, List[str]] = {
    "Finance": [
        "Invoice approval for urgent vendor payment",
        "Wire transfer confirmation — CEO request",
        "Expense report policy update",
        "Auditor requesting financial records",
        "New banking portal migration notice",
    ],
    "IT": [
        "Password reset portal migration",
        "MFA enrollment — mandatory by Friday",
        "Critical software update requiring admin credentials",
        "New vulnerability scanner deployment — credentials needed",
        "IT helpdesk: ticket requires your verification",
    ],
    "HR": [
        "Benefits enrollment closing — action required",
        "New employee handbook — digital signature needed",
        "Payroll system migration — update your details",
        "Employee survey — anonymous feedback requested",
        "Background check portal — verify your information",
    ],
    "Executive": [
        "Board portal access renewal",
        "Confidential acquisition document — review required",
        "Investor relations questionnaire",
        "Emergency board meeting — document attached",
        "Executive leadership survey — CEO requested response",
    ],
    "Sales": [
        "Hot lead alert — prospect requested demo link",
        "CRM migration — re-authenticate by EOD",
        "Commission payout confirmation needed",
        "New prospect contact — LinkedIn message forward",
        "Quarterly quota adjustment — review required",
    ],
    "Marketing": [
        "Social media account verification",
        "Analytics platform credential update",
        "Brand asset portal migration",
        "Agency contract — digital signature needed",
        "PR agency requesting campaign approval",
    ],
    "default": [
        "Company-wide password reset — IT Security",
        "New remote work policy — signature required",
        "Parking permit renewal — action required",
        "Benefits open enrollment closing",
        "Company survey — complete by Friday",
    ],
}

_RISK_FACTORS: Dict[str, List[str]] = {
    "Finance": [
        "High-value transaction access",
        "Frequent vendor communications",
        "Authority to approve payments",
        "Targeted by BEC (Business Email Compromise) campaigns",
    ],
    "IT": [
        "Privileged system access",
        "Accustomed to receiving credential requests",
        "Often approached by 'vendors' needing access",
        "Handles password resets for others",
    ],
    "HR": [
        "Access to sensitive employee PII",
        "Handles payroll and bank account changes",
        "Receives many external documents and links",
        "Trusted authority for policy updates",
    ],
    "Executive": [
        "High-value target for spear phishing",
        "Decisions carry large financial authority",
        "Identity is impersonated in BEC attacks",
        "Busy schedule may lead to rushed decisions",
    ],
    "Sales": [
        "Constantly communicating with external strangers",
        "Motivated to respond quickly to 'hot leads'",
        "May lower guard for new prospect contact",
    ],
    "default": [
        "General employee — baseline risk",
        "May not receive regular security awareness training",
    ],
}

_SENIORITY_LEVELS = {
    "analyst": "junior",
    "associate": "junior",
    "coordinator": "junior",
    "specialist": "mid",
    "manager": "senior",
    "director": "senior",
    "vp": "executive",
    "vice president": "executive",
    "cfo": "executive",
    "ceo": "executive",
    "ciso": "executive",
    "cto": "executive",
    "chief": "executive",
    "president": "executive",
    "executive": "executive",
    "senior": "senior",
    "lead": "senior",
    "head": "senior",
}


# ─────────────────────────────────────────────────────────
# OSINTCollector
# ─────────────────────────────────────────────────────────

class OSINTCollector:
    """
    Authorized public information gathering for security simulation.

    When USE_MOCK_DATA=True (the default), all returned data is synthetic
    and represents the fictional company "AcmeCorp". This mode is safe for
    demos, development, and testing.

    When USE_MOCK_DATA=False, only public, non-intrusive sources are used:
      - Public company LinkedIn pages (profile counts, department listings)
      - Public job postings (tech stack signals)
      - Press releases and news (public domain)
      - Public SEC filings for public companies
    No scraping of private data. No ToS violations. No authentication bypass.
    """

    USE_MOCK_DATA: bool = True

    def __init__(self, use_mock_data: bool = True) -> None:
        self.USE_MOCK_DATA = use_mock_data
        self.logger = logging.getLogger(self.__class__.__name__)

        if not use_mock_data:
            self.logger.warning(
                "OSINTCollector running in LIVE mode. "
                "Ensure you have a valid AuthorizationToken before profiling. "
                "Only public, non-intrusive data sources will be queried."
            )

    def collect_organization_profile(
        self, org_name: str, domain: str
    ) -> OrgProfile:
        """
        Collect (or synthesize) an organization profile.

        In mock mode: returns a realistic but clearly synthetic AcmeCorp profile.
        In live mode: queries public sources only.
        """
        if self.USE_MOCK_DATA:
            return self._mock_org_profile(org_name, domain)

        # Live mode — public sources only
        self.logger.info("Collecting public profile for %s (%s)", org_name, domain)
        return self._live_org_profile(org_name, domain)

    def collect_target_profile(
        self,
        name: str,
        role: str,
        department: str,
        org_name: str = "Unknown Org",
    ) -> TargetProfile:
        """
        Build a target profile for a given role/department combination.

        In mock mode: generates a plausible but synthetic profile.
        In live mode: uses publicly available role information only.
        """
        if self.USE_MOCK_DATA:
            return self._mock_target_profile(name, role, department, org_name)

        return self._live_target_profile(name, role, department, org_name)

    # ─────────────────────────────────────────────────────
    # Mock Data Generation
    # ─────────────────────────────────────────────────────

    def _mock_org_profile(self, org_name: str, domain: str) -> OrgProfile:
        """Generate a clearly synthetic organization profile."""
        self.logger.info(
            "[MOCK DATA] Generating synthetic org profile for %s", org_name
        )
        # Select a random subset of news to vary between calls
        news_sample = random.sample(_MOCK_NEWS, k=min(4, len(_MOCK_NEWS)))

        return OrgProfile(
            org_name=org_name,
            domain=domain,
            industry_sector="Technology / Professional Services",
            recent_news=news_sample,
            tech_stack_hints=[
                "Microsoft 365 (visible MX records)",
                "Okta SSO (login page fingerprint)",
                "AWS Cloud (job postings)",
                "Salesforce CRM (job postings)",
                "ServiceNow ITSM (job postings)",
            ],
            executive_names=_MOCK_EXECUTIVES,
            department_structure=[
                "Finance", "IT", "HR", "Sales", "Marketing",
                "Legal", "Operations", "Engineering", "Executive",
            ],
            employee_count_range="1000-5000",
            headquarters="San Francisco, CA (SYNTHETIC/MOCK)",
            is_mock_data=True,
        )

    def _mock_target_profile(
        self,
        name: str,
        role: str,
        department: str,
        org_name: str,
    ) -> TargetProfile:
        """Generate a clearly synthetic target profile."""
        self.logger.info(
            "[MOCK DATA] Generating synthetic target profile for %s (%s, %s)",
            name, role, department,
        )

        seniority = self._infer_seniority(role)
        dept_key = department if department in _ROLE_LURES else "default"
        tools = _MOCK_TECH_STACK.get(department, _MOCK_TECH_STACK["default"])
        lures = _ROLE_LURES.get(dept_key, _ROLE_LURES["default"])
        risks = _RISK_FACTORS.get(dept_key, _RISK_FACTORS["default"])

        return TargetProfile(
            name=name,
            role=role,
            department=department,
            seniority_level=seniority,
            likely_tools=tools,
            role_based_lures=lures,
            risk_factors=risks,
            org_name=org_name,
            is_mock_data=True,
        )

    # ─────────────────────────────────────────────────────
    # Live Mode (Minimal / Public Only)
    # ─────────────────────────────────────────────────────

    def _live_org_profile(self, org_name: str, domain: str) -> OrgProfile:
        """
        Collect public organization information.

        In a real implementation this would query:
        - Public LinkedIn company page (employee count, headquarters)
        - Google News RSS for the domain (recent public news)
        - Common job boards for tech stack signals
        - Public DNS and MX records for tech stack hints

        For this release, falls back to mock data with a warning.
        """
        self.logger.warning(
            "Live OSINT collection for %s — falling back to mock data in this version. "
            "Integrate your preferred public data sources here.",
            org_name,
        )
        profile = self._mock_org_profile(org_name, domain)
        return profile

    def _live_target_profile(
        self, name: str, role: str, department: str, org_name: str
    ) -> TargetProfile:
        """
        Build a target profile from public role/department data.
        Falls back to mock in this version.
        """
        self.logger.warning(
            "Live target profiling for %s — falling back to mock data in this version.",
            name,
        )
        return self._mock_target_profile(name, role, department, org_name)

    # ─────────────────────────────────────────────────────
    # Helpers
    # ─────────────────────────────────────────────────────

    @staticmethod
    def _infer_seniority(role: str) -> str:
        """Infer seniority level from job title string."""
        role_lower = role.lower()
        for keyword, level in _SENIORITY_LEVELS.items():
            if keyword in role_lower:
                return level
        return "mid"
