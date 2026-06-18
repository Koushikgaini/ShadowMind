"""
Campaign Manager — Orchestrates simulation campaigns end-to-end.

FOR AUTHORIZED SECURITY TESTING ONLY.
"""

from __future__ import annotations

import enum
import logging
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Dict, List, Optional

from ..authorization.auth_framework import AuthorizationFramework, AuthorizationToken
from ..profiling.osint_collector import TargetProfile
from ..generation.campaign_generator import CampaignGenerator, EmailCampaignContent, VishingScript
from .response_tracker import ResponseTracker, ResponseEvent, CampaignResponseSummary

logger = logging.getLogger(__name__)


class CampaignStatus(str, enum.Enum):
    DRAFT = "draft"
    AUTHORIZED = "authorized"
    RUNNING = "running"
    COMPLETED = "completed"
    ABORTED = "aborted"


@dataclass
class Campaign:
    id: str
    auth_token: AuthorizationToken
    name: str
    campaign_type: str
    targets: List[Dict]
    content: Optional[Dict] = None
    status: CampaignStatus = CampaignStatus.DRAFT
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    completed_at: Optional[datetime] = None
    results: Optional[CampaignResponseSummary] = None

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "name": self.name,
            "campaign_type": self.campaign_type,
            "status": self.status.value,
            "target_count": len(self.targets),
            "created_at": self.created_at.isoformat(),
            "completed_at": self.completed_at.isoformat() if self.completed_at else None,
            "auth_token_id": self.auth_token.token_id,
            "organization": self.auth_token.organization_name,
        }


class CampaignManager:
    """
    Orchestrates the full lifecycle of a social engineering simulation campaign.

    Every operation validates the authorization token before proceeding.
    """

    def __init__(self) -> None:
        self.logger = logging.getLogger(self.__class__.__name__)
        self._auth = AuthorizationFramework()
        self._generator = CampaignGenerator()
        self._tracker = ResponseTracker()
        self._campaigns: Dict[str, Campaign] = {}

    def create_campaign(
        self,
        auth_token: AuthorizationToken,
        name: str,
        campaign_type: str,
        targets: List[Dict],
    ) -> Campaign:
        valid, reason = self._auth.validate_authorization(auth_token)
        if not valid:
            raise PermissionError(f"Authorization failed: {reason}")

        if campaign_type not in auth_token.campaign_types:
            raise PermissionError(
                f"Campaign type '{campaign_type}' not authorized. "
                f"Allowed: {auth_token.campaign_types}"
            )

        campaign = Campaign(
            id=str(uuid.uuid4()),
            auth_token=auth_token,
            name=name,
            campaign_type=campaign_type,
            targets=targets,
            status=CampaignStatus.AUTHORIZED,
        )
        self._campaigns[campaign.id] = campaign

        self._auth.generate_audit_log_entry(
            auth_token, f"campaign_created: {campaign.id} ({name})"
        )
        self.logger.info("Campaign %s created: %s (%s)", campaign.id, name, campaign_type)
        return campaign

    def run_simulated_campaign(self, campaign_id: str) -> CampaignResponseSummary:
        campaign = self._campaigns.get(campaign_id)
        if not campaign:
            raise ValueError(f"Campaign {campaign_id} not found.")

        valid, reason = self._auth.validate_authorization(campaign.auth_token)
        if not valid:
            raise PermissionError(f"Authorization no longer valid: {reason}")

        campaign.status = CampaignStatus.RUNNING
        self.logger.info("Running simulated campaign %s (%s)", campaign.id, campaign.name)

        events = self._tracker.generate_synthetic_responses(
            campaign_id=campaign.id,
            targets=campaign.targets,
        )

        summary = self._tracker.get_campaign_summary(campaign.id)
        campaign.results = summary
        campaign.status = CampaignStatus.COMPLETED
        campaign.completed_at = datetime.now(timezone.utc)

        self._auth.generate_audit_log_entry(
            campaign.auth_token,
            f"campaign_completed: {campaign.id} — {summary.total_targets} targets, "
            f"{summary.clicked} clicked, {summary.reported} reported"
        )
        return summary

    def get_campaign(self, campaign_id: str) -> Optional[Campaign]:
        return self._campaigns.get(campaign_id)

    def list_campaigns(self) -> List[Campaign]:
        return list(self._campaigns.values())

    def abort_campaign(self, campaign_id: str) -> None:
        campaign = self._campaigns.get(campaign_id)
        if campaign:
            campaign.status = CampaignStatus.ABORTED
            self._auth.generate_audit_log_entry(
                campaign.auth_token, f"campaign_aborted: {campaign_id}"
            )
