"""
Risk Report Generator — Executive and technical HTML reports via Jinja2.

FOR AUTHORIZED SECURITY TESTING ONLY.
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from jinja2 import Environment, FileSystemLoader

from ..analytics.behavioral_analyzer import BehavioralReport
from ..analytics.risk_scorer import HumanRiskScore

logger = logging.getLogger(__name__)

_TEMPLATES_DIR = Path(__file__).parent / "templates"


class RiskReportGenerator:
    """Generates executive and technical HTML reports."""

    def __init__(self) -> None:
        self.logger = logging.getLogger(self.__class__.__name__)
        self._env = Environment(
            loader=FileSystemLoader(str(_TEMPLATES_DIR)),
            autoescape=True,
        )

    def generate_executive_report(
        self,
        risk_score: HumanRiskScore,
        behavioral_report: BehavioralReport,
        org_name: str,
    ) -> str:
        template = self._env.get_template("executive_report.html")
        return template.render(
            org_name=org_name,
            risk_score=risk_score,
            report=behavioral_report,
            generated_at=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        )

    def generate_technical_report(
        self,
        risk_score: HumanRiskScore,
        behavioral_report: BehavioralReport,
        org_name: str,
    ) -> str:
        template = self._env.get_template("technical_report.html")
        return template.render(
            org_name=org_name,
            risk_score=risk_score,
            report=behavioral_report,
            generated_at=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        )

    def save_report(self, html: str, output_path: str) -> None:
        path = Path(output_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(html, encoding="utf-8")
        self.logger.info("Report saved to %s", output_path)
