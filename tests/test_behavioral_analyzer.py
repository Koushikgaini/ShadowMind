"""Tests for the ShadowMind Behavioral Analyzer."""

import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from src.simulation.response_tracker import ResponseTracker, CampaignResponseSummary
from src.analytics.behavioral_analyzer import BehavioralAnalyzer


def _make_summary(n_targets: int = 20) -> CampaignResponseSummary:
    tracker = ResponseTracker()
    targets = [
        {"id": f"t-{i}", "name": f"User-{i}", "department": dept}
        for i, dept in enumerate(
            ["Finance"] * 5 + ["IT"] * 5 + ["HR"] * 5 + ["Sales"] * 5
        )
    ]
    tracker.generate_synthetic_responses("test-campaign", targets[:n_targets])
    return tracker.get_campaign_summary("test-campaign")


def test_analyze_returns_report():
    summary = _make_summary()
    analyzer = BehavioralAnalyzer()
    report = analyzer.analyze_responses(summary)
    assert report.campaign_id == "test-campaign"
    assert "total_targets" in report.summary_stats
    assert report.summary_stats["total_targets"] == 20


def test_department_breakdown():
    summary = _make_summary()
    analyzer = BehavioralAnalyzer()
    report = analyzer.analyze_responses(summary)
    depts = {d.department for d in report.department_breakdown}
    assert "Finance" in depts
    assert "IT" in depts


def test_rates_are_valid():
    summary = _make_summary()
    analyzer = BehavioralAnalyzer()
    report = analyzer.analyze_responses(summary)
    assert 0 <= report.summary_stats["overall_click_rate"] <= 1
    assert 0 <= report.summary_stats["overall_report_rate"] <= 1
    assert 0 <= report.summary_stats["overall_submission_rate"] <= 1


def test_resilience_score_in_range():
    summary = _make_summary()
    analyzer = BehavioralAnalyzer()
    report = analyzer.analyze_responses(summary)
    score = report.summary_stats.get("resilience_score", 0)
    assert 0 <= score <= 100


def test_empty_campaign():
    from src.simulation.response_tracker import CampaignResponseSummary
    empty = CampaignResponseSummary(
        campaign_id="empty", total_targets=0,
        clicked=0, submitted=0, reported=0, ignored=0,
        click_rate=0, submission_rate=0, report_rate=0, ignore_rate=0,
        avg_time_to_respond_seconds=0, events=[],
    )
    analyzer = BehavioralAnalyzer()
    report = analyzer.analyze_responses(empty)
    assert report.summary_stats["total_targets"] == 0


def test_risk_indicators_populated():
    summary = _make_summary(20)
    analyzer = BehavioralAnalyzer()
    report = analyzer.analyze_responses(summary)
    assert isinstance(report.top_risk_indicators, list)
    assert isinstance(report.positive_behaviors, list)


def test_time_analysis():
    summary = _make_summary()
    analyzer = BehavioralAnalyzer()
    report = analyzer.analyze_responses(summary)
    assert report.time_analysis.avg_time_to_click_seconds >= 0
    assert 0 <= report.time_analysis.peak_response_hour <= 23
