"""
Response Tracker — Simulated Behavioral Response Recording
==========================================================
Records and generates synthetic response events for campaign simulation.

In demo mode, generates statistically realistic response distributions:
  - 30% click the link
  - 15% submit credentials
  - 20% report to security (positive behavior!)
  - 35% ignore

FOR AUTHORIZED SECURITY TESTING ONLY.
"""

from __future__ import annotations

import logging
import random
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Dict, List, Optional

logger = logging.getLogger(__name__)


@dataclass
class ResponseEvent:
    """A single target's response to a simulated campaign."""
    event_id: str
    target_id: str
    target_name: str
    target_department: str
    campaign_id: str
    timestamp: datetime
    response_type: str       # "clicked", "submitted", "reported", "ignored"
    time_to_respond_seconds: int
    clicked_link: bool
    submitted_data: bool
    reported_to_security: bool
    details: Dict            # Additional context


@dataclass
class CampaignResponseSummary:
    """Aggregate response statistics for a campaign."""
    campaign_id: str
    total_targets: int
    clicked: int
    submitted: int
    reported: int
    ignored: int
    click_rate: float
    submission_rate: float
    report_rate: float
    ignore_rate: float
    avg_time_to_respond_seconds: float
    events: List[ResponseEvent]


# Response probability distributions by department
_DEPT_CLICK_RATES: Dict[str, float] = {
    "Finance": 0.38,
    "IT": 0.22,
    "HR": 0.33,
    "Executive": 0.25,
    "Sales": 0.42,
    "Marketing": 0.35,
    "Legal": 0.28,
    "Operations": 0.30,
    "Engineering": 0.18,
    "default": 0.30,
}

_DEPT_REPORT_RATES: Dict[str, float] = {
    "IT": 0.35,         # IT staff are most likely to report
    "Executive": 0.30,
    "Legal": 0.28,
    "Finance": 0.18,
    "HR": 0.20,
    "Sales": 0.15,
    "Engineering": 0.25,
    "default": 0.20,
}

# Time-to-respond distributions (seconds)
# Most responses come within first few hours of work day
_RESPONSE_TIME_BUCKETS = [
    (120, 900, 0.15),        # 2-15 min: impulsive responders
    (900, 3600, 0.30),       # 15 min - 1 hr: normal working check
    (3600, 14400, 0.30),     # 1-4 hrs: later in the day
    (14400, 28800, 0.15),    # 4-8 hrs: end of day
    (28800, 86400, 0.10),    # 8-24 hrs: next day checkers
]


class ResponseTracker:
    """
    Records and generates simulated response events.

    In demo mode, uses statistical distributions to generate synthetic
    but realistic response patterns. No real emails are sent.
    """

    def __init__(self) -> None:
        self.logger = logging.getLogger(self.__class__.__name__)
        self._events: Dict[str, List[ResponseEvent]] = {}  # campaign_id -> events

    def generate_synthetic_responses(
        self,
        campaign_id: str,
        targets: List[Dict],  # [{"id": ..., "name": ..., "department": ...}]
        base_timestamp: Optional[datetime] = None,
    ) -> List[ResponseEvent]:
        """
        Generate a realistic synthetic response distribution for a campaign.

        Each target gets one primary response (clicked/reported/ignored).
        Of those who clicked, a subset also submit data.

        Parameters
        ----------
        campaign_id     : Campaign being simulated
        targets         : List of target dicts with id, name, department
        base_timestamp  : When the campaign "launched" (defaults to now)

        Returns
        -------
        List[ResponseEvent] — one per target
        """
        base_ts = base_timestamp or datetime.now(timezone.utc)
        events: List[ResponseEvent] = []

        for target in targets:
            dept = target.get("department", "default")
            event = self._simulate_single_response(campaign_id, target, dept, base_ts)
            events.append(event)

        # Store events
        self._events[campaign_id] = events

        # Log summary
        clicked = sum(1 for e in events if e.clicked_link)
        reported = sum(1 for e in events if e.reported_to_security)
        submitted = sum(1 for e in events if e.submitted_data)
        total = len(events)

        self.logger.info(
            "Campaign %s simulation complete: %d targets | %d clicked (%.0f%%) | "
            "%d submitted (%.0f%%) | %d reported (%.0f%%)",
            campaign_id, total,
            clicked, 100 * clicked / max(total, 1),
            submitted, 100 * submitted / max(total, 1),
            reported, 100 * reported / max(total, 1),
        )

        return events

    def _simulate_single_response(
        self,
        campaign_id: str,
        target: Dict,
        department: str,
        base_ts: datetime,
    ) -> ResponseEvent:
        """Simulate one target's response using department-specific distributions."""
        # Determine click rate for this department
        click_rate = _DEPT_CLICK_RATES.get(department, _DEPT_CLICK_RATES["default"])
        report_rate = _DEPT_REPORT_RATES.get(department, _DEPT_REPORT_RATES["default"])

        # Determine outcome
        roll = random.random()
        if roll < click_rate:
            response_type = "clicked"
            clicked = True
            reported = False
            # Of those who click, ~50% also submit data
            submitted = random.random() < 0.50
        elif roll < click_rate + report_rate:
            response_type = "reported"
            clicked = False
            reported = True
            submitted = False
        else:
            response_type = "ignored"
            clicked = False
            reported = False
            submitted = False

        # Generate response time
        time_secs = self._sample_response_time()
        response_ts = base_ts + timedelta(seconds=time_secs)

        return ResponseEvent(
            event_id=str(uuid.uuid4()),
            target_id=target.get("id", str(uuid.uuid4())),
            target_name=target.get("name", "Unknown"),
            target_department=department,
            campaign_id=campaign_id,
            timestamp=response_ts,
            response_type=response_type,
            time_to_respond_seconds=time_secs,
            clicked_link=clicked,
            submitted_data=submitted,
            reported_to_security=reported,
            details={
                "simulation": True,
                "department": department,
                "outcome_roll": round(roll, 4),
            },
        )

    @staticmethod
    def _sample_response_time() -> int:
        """Sample a response time from the realistic distribution."""
        roll = random.random()
        cumulative = 0.0
        for min_s, max_s, prob in _RESPONSE_TIME_BUCKETS:
            cumulative += prob
            if roll <= cumulative:
                return random.randint(min_s, max_s)
        return random.randint(28800, 86400)

    def get_campaign_summary(self, campaign_id: str) -> CampaignResponseSummary:
        """Compute aggregate statistics from recorded events."""
        events = self._events.get(campaign_id, [])
        total = len(events)

        if total == 0:
            return CampaignResponseSummary(
                campaign_id=campaign_id,
                total_targets=0,
                clicked=0, submitted=0, reported=0, ignored=0,
                click_rate=0.0, submission_rate=0.0,
                report_rate=0.0, ignore_rate=0.0,
                avg_time_to_respond_seconds=0.0,
                events=[],
            )

        clicked = sum(1 for e in events if e.clicked_link)
        submitted = sum(1 for e in events if e.submitted_data)
        reported = sum(1 for e in events if e.reported_to_security)
        ignored = total - clicked - reported

        avg_time = sum(e.time_to_respond_seconds for e in events) / total

        return CampaignResponseSummary(
            campaign_id=campaign_id,
            total_targets=total,
            clicked=clicked,
            submitted=submitted,
            reported=reported,
            ignored=max(0, ignored),
            click_rate=clicked / total,
            submission_rate=submitted / total,
            report_rate=reported / total,
            ignore_rate=max(0, ignored) / total,
            avg_time_to_respond_seconds=avg_time,
            events=events,
        )

    def get_events_for_campaign(self, campaign_id: str) -> List[ResponseEvent]:
        """Return all recorded events for a campaign."""
        return self._events.get(campaign_id, [])

    def record_real_response(self, event: ResponseEvent) -> None:
        """
        Record a response event (for non-demo use when real tracking is deployed).
        In production, this would write to a database.
        """
        self._events.setdefault(event.campaign_id, []).append(event)
        self.logger.info(
            "Response recorded: target=%s campaign=%s type=%s",
            event.target_name, event.campaign_id, event.response_type,
        )
