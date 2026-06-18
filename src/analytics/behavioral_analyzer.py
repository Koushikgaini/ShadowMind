"""
Behavioral Analyzer — Campaign response pattern analysis.

FOR AUTHORIZED SECURITY TESTING ONLY.
"""

from __future__ import annotations

import logging
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Dict, List

from ..simulation.response_tracker import ResponseEvent, CampaignResponseSummary

logger = logging.getLogger(__name__)


@dataclass
class DepartmentBreakdown:
    department: str
    total: int
    clicked: int
    submitted: int
    reported: int
    ignored: int
    click_rate: float
    report_rate: float
    submission_rate: float


@dataclass
class TimeAnalysis:
    avg_time_to_click_seconds: float
    avg_time_to_report_seconds: float
    fastest_click_seconds: int
    slowest_click_seconds: int
    peak_response_hour: int


@dataclass
class BehavioralReport:
    campaign_id: str
    summary_stats: Dict[str, float]
    department_breakdown: List[DepartmentBreakdown]
    vector_effectiveness: Dict[str, float]
    time_analysis: TimeAnalysis
    top_risk_indicators: List[str]
    positive_behaviors: List[str]

    def to_dict(self) -> dict:
        return {
            "campaign_id": self.campaign_id,
            "summary_stats": self.summary_stats,
            "department_breakdown": [
                {
                    "department": d.department,
                    "total": d.total,
                    "click_rate": round(d.click_rate, 3),
                    "report_rate": round(d.report_rate, 3),
                    "submission_rate": round(d.submission_rate, 3),
                }
                for d in self.department_breakdown
            ],
            "top_risk_indicators": self.top_risk_indicators,
            "positive_behaviors": self.positive_behaviors,
        }


class BehavioralAnalyzer:
    """Analyzes campaign response data for behavioral patterns."""

    def __init__(self) -> None:
        self.logger = logging.getLogger(self.__class__.__name__)

    def analyze_responses(
        self, summary: CampaignResponseSummary
    ) -> BehavioralReport:
        events = summary.events
        if not events:
            return self._empty_report(summary.campaign_id)

        dept_breakdown = self._department_analysis(events)
        time_analysis = self._time_analysis(events)
        risk_indicators = self._identify_risks(summary, dept_breakdown)
        positive = self._identify_positives(summary, dept_breakdown)

        return BehavioralReport(
            campaign_id=summary.campaign_id,
            summary_stats={
                "total_targets": summary.total_targets,
                "overall_click_rate": round(summary.click_rate, 3),
                "overall_submission_rate": round(summary.submission_rate, 3),
                "overall_report_rate": round(summary.report_rate, 3),
                "overall_ignore_rate": round(summary.ignore_rate, 3),
                "resilience_score": round(self._resilience_score(summary), 1),
            },
            department_breakdown=dept_breakdown,
            vector_effectiveness={"email": summary.click_rate},
            time_analysis=time_analysis,
            top_risk_indicators=risk_indicators,
            positive_behaviors=positive,
        )

    def _department_analysis(self, events: List[ResponseEvent]) -> List[DepartmentBreakdown]:
        dept_events: Dict[str, List[ResponseEvent]] = defaultdict(list)
        for e in events:
            dept_events[e.target_department].append(e)

        breakdowns = []
        for dept, evts in sorted(dept_events.items()):
            total = len(evts)
            clicked = sum(1 for e in evts if e.clicked_link)
            submitted = sum(1 for e in evts if e.submitted_data)
            reported = sum(1 for e in evts if e.reported_to_security)
            ignored = total - clicked - reported

            breakdowns.append(DepartmentBreakdown(
                department=dept,
                total=total,
                clicked=clicked,
                submitted=submitted,
                reported=reported,
                ignored=max(0, ignored),
                click_rate=clicked / max(total, 1),
                report_rate=reported / max(total, 1),
                submission_rate=submitted / max(total, 1),
            ))
        return breakdowns

    def _time_analysis(self, events: List[ResponseEvent]) -> TimeAnalysis:
        click_times = [e.time_to_respond_seconds for e in events if e.clicked_link]
        report_times = [e.time_to_respond_seconds for e in events if e.reported_to_security]

        avg_click = sum(click_times) / max(len(click_times), 1)
        avg_report = sum(report_times) / max(len(report_times), 1)
        fastest = min(click_times) if click_times else 0
        slowest = max(click_times) if click_times else 0

        hour_counts: Dict[int, int] = defaultdict(int)
        for e in events:
            if e.clicked_link:
                hour_counts[e.timestamp.hour] += 1
        peak_hour = max(hour_counts, key=hour_counts.get) if hour_counts else 10

        return TimeAnalysis(
            avg_time_to_click_seconds=round(avg_click),
            avg_time_to_report_seconds=round(avg_report),
            fastest_click_seconds=fastest,
            slowest_click_seconds=slowest,
            peak_response_hour=peak_hour,
        )

    def _resilience_score(self, summary: CampaignResponseSummary) -> float:
        score = 100.0
        score -= summary.click_rate * 40
        score -= summary.submission_rate * 30
        score += summary.report_rate * 20
        return max(0.0, min(100.0, score))

    def _identify_risks(
        self,
        summary: CampaignResponseSummary,
        dept_breakdown: List[DepartmentBreakdown],
    ) -> List[str]:
        risks = []
        if summary.click_rate > 0.30:
            risks.append(f"High overall click rate ({summary.click_rate:.0%}) — above industry average of 30%")
        if summary.submission_rate > 0.15:
            risks.append(f"Credential submission rate ({summary.submission_rate:.0%}) indicates weak post-click awareness")
        if summary.report_rate < 0.15:
            risks.append(f"Low security reporting rate ({summary.report_rate:.0%}) — employees not flagging suspicious emails")

        for dept in dept_breakdown:
            if dept.click_rate > 0.40:
                risks.append(f"{dept.department} department has elevated click rate ({dept.click_rate:.0%})")
            if dept.submitted > 0 and dept.report_rate == 0:
                risks.append(f"{dept.department}: credentials submitted but zero security reports")

        return risks[:5]

    def _identify_positives(
        self,
        summary: CampaignResponseSummary,
        dept_breakdown: List[DepartmentBreakdown],
    ) -> List[str]:
        positives = []
        if summary.report_rate > 0.25:
            positives.append(f"Strong security reporting culture ({summary.report_rate:.0%} report rate)")
        if summary.ignore_rate > 0.40:
            positives.append(f"Many employees correctly ignored the phishing attempt ({summary.ignore_rate:.0%})")

        for dept in dept_breakdown:
            if dept.report_rate > 0.30:
                positives.append(f"{dept.department} shows strong reporting behavior ({dept.report_rate:.0%})")
            if dept.click_rate < 0.15:
                positives.append(f"{dept.department} demonstrated high resilience ({dept.click_rate:.0%} click rate)")

        return positives[:5]

    def _empty_report(self, campaign_id: str) -> BehavioralReport:
        return BehavioralReport(
            campaign_id=campaign_id,
            summary_stats={"total_targets": 0, "overall_click_rate": 0},
            department_breakdown=[],
            vector_effectiveness={},
            time_analysis=TimeAnalysis(0, 0, 0, 0, 10),
            top_risk_indicators=["No data available"],
            positive_behaviors=[],
        )
