"""
Risk Scorer — Human Risk Score computation with industry benchmarks.

FOR AUTHORIZED SECURITY TESTING ONLY.
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional

from .behavioral_analyzer import BehavioralReport

logger = logging.getLogger(__name__)

_BENCHMARKS_PATH = Path(__file__).parent.parent.parent / "data" / "industry_benchmarks.json"


@dataclass
class HumanRiskScore:
    overall_score: float
    risk_level: str
    department_scores: Dict[str, float]
    benchmark_comparison: Dict[str, str]
    trend: str
    recommendations: List[str]

    def to_dict(self) -> dict:
        return {
            "overall_score": round(self.overall_score, 1),
            "risk_level": self.risk_level,
            "department_scores": {k: round(v, 1) for k, v in self.department_scores.items()},
            "benchmark_comparison": self.benchmark_comparison,
            "trend": self.trend,
            "recommendations": self.recommendations,
        }


class RiskScorer:
    """Computes a Human Risk Score from behavioral analysis results."""

    WEIGHTS = {
        "click_rate": 0.35,
        "submission_rate": 0.40,
        "report_rate": -0.15,
        "ignore_rate": -0.10,
    }

    THRESHOLDS = {"low": 25, "medium": 50, "high": 70, "critical": 85}

    def __init__(self) -> None:
        self.logger = logging.getLogger(self.__class__.__name__)
        self._benchmarks = self._load_benchmarks()

    def calculate_human_risk_score(
        self,
        behavioral_report: BehavioralReport,
        industry: str = "technology",
    ) -> HumanRiskScore:
        stats = behavioral_report.summary_stats
        raw = (
            stats.get("overall_click_rate", 0) * self.WEIGHTS["click_rate"]
            + stats.get("overall_submission_rate", 0) * self.WEIGHTS["submission_rate"]
            + stats.get("overall_report_rate", 0) * self.WEIGHTS["report_rate"]
            + stats.get("overall_ignore_rate", 0) * self.WEIGHTS["ignore_rate"]
        )
        score = max(0, min(100, raw * 100))

        dept_scores = {}
        for dept in behavioral_report.department_breakdown:
            ds = (
                dept.click_rate * self.WEIGHTS["click_rate"]
                + dept.submission_rate * self.WEIGHTS["submission_rate"]
                + dept.report_rate * self.WEIGHTS["report_rate"]
            )
            dept_scores[dept.department] = max(0, min(100, ds * 100))

        benchmark = self._compare_to_benchmarks(stats, industry)
        risk_level = self._classify(score)
        recommendations = self._generate_recommendations(
            behavioral_report, score, dept_scores
        )

        return HumanRiskScore(
            overall_score=score,
            risk_level=risk_level,
            department_scores=dept_scores,
            benchmark_comparison=benchmark,
            trend="baseline",
            recommendations=recommendations,
        )

    def _classify(self, score: float) -> str:
        if score >= self.THRESHOLDS["critical"]:
            return "CRITICAL"
        if score >= self.THRESHOLDS["high"]:
            return "HIGH"
        if score >= self.THRESHOLDS["medium"]:
            return "MEDIUM"
        return "LOW"

    def _compare_to_benchmarks(
        self, stats: Dict[str, float], industry: str
    ) -> Dict[str, str]:
        bench = self._benchmarks.get(industry, self._benchmarks.get("technology", {}))
        if not bench:
            return {"note": "No benchmark data available for this industry"}

        comparison = {}
        click = stats.get("overall_click_rate", 0)
        bench_click = bench.get("avg_click_rate", 0.25)
        if click > bench_click * 1.2:
            comparison["click_rate"] = f"Above industry average ({bench_click:.0%})"
        elif click < bench_click * 0.8:
            comparison["click_rate"] = f"Below industry average ({bench_click:.0%}) — good"
        else:
            comparison["click_rate"] = f"Near industry average ({bench_click:.0%})"

        report = stats.get("overall_report_rate", 0)
        bench_report = bench.get("avg_report_rate", 0.20)
        if report > bench_report:
            comparison["report_rate"] = f"Above industry average ({bench_report:.0%}) — strong"
        else:
            comparison["report_rate"] = f"Below industry average ({bench_report:.0%})"

        return comparison

    def _generate_recommendations(
        self,
        report: BehavioralReport,
        score: float,
        dept_scores: Dict[str, float],
    ) -> List[str]:
        recs = []
        stats = report.summary_stats

        if stats.get("overall_click_rate", 0) > 0.25:
            recs.append(
                "Implement mandatory phishing awareness training for all staff, "
                "with quarterly refresher modules."
            )
        if stats.get("overall_submission_rate", 0) > 0.10:
            recs.append(
                "Deploy credential-entry warnings: prompt users with a security "
                "interstitial before any login page outside the corporate SSO."
            )
        if stats.get("overall_report_rate", 0) < 0.20:
            recs.append(
                "Launch a 'Report Phish' button campaign — make reporting easy "
                "and publicly recognize employees who report."
            )

        high_risk_depts = [d for d, s in dept_scores.items() if s > self.THRESHOLDS["high"]]
        if high_risk_depts:
            recs.append(
                f"Priority training needed for: {', '.join(high_risk_depts)}. "
                "These departments exceeded the high-risk threshold."
            )

        if not recs:
            recs.append(
                "Organization shows strong security awareness. Continue regular "
                "simulation exercises to maintain vigilance."
            )

        return recs[:5]

    def _load_benchmarks(self) -> Dict:
        if _BENCHMARKS_PATH.exists():
            try:
                with open(_BENCHMARKS_PATH, "r", encoding="utf-8") as fh:
                    return json.load(fh)
            except Exception as exc:
                self.logger.warning("Could not load benchmarks: %s", exc)
        return {
            "technology": {"avg_click_rate": 0.22, "avg_report_rate": 0.25},
            "financial_services": {"avg_click_rate": 0.18, "avg_report_rate": 0.28},
            "healthcare": {"avg_click_rate": 0.28, "avg_report_rate": 0.15},
        }
