#!/usr/bin/env python3
"""
CLI for generating ShadowMind reports from saved campaign data.

Usage:
  python generate_report.py --campaign-id <id> --format both --output ./reports/

FOR AUTHORIZED SECURITY TESTING ONLY.
"""

import argparse
import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from rich.console import Console

console = Console()


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate ShadowMind risk reports.")
    parser.add_argument("--campaign-id", help="Campaign ID (omit to run a fresh demo)")
    parser.add_argument("--format", choices=["executive", "technical", "both"], default="both")
    parser.add_argument("--output", default="./reports/", help="Output directory")
    parser.add_argument("--org", default="AcmeCorp", help="Organization name for the report")
    args = parser.parse_args()

    output_dir = Path(args.output)
    output_dir.mkdir(parents=True, exist_ok=True)

    from src.authorization.auth_framework import AuthorizationFramework
    from src.simulation.campaign_manager import CampaignManager
    from src.simulation.response_tracker import ResponseTracker
    from src.analytics.behavioral_analyzer import BehavioralAnalyzer
    from src.analytics.risk_scorer import RiskScorer
    from src.reporting.risk_report import RiskReportGenerator

    console.print("[bold yellow]ShadowMind Report Generator[/]")

    af = AuthorizationFramework()
    manager = CampaignManager()
    analyzer = BehavioralAnalyzer()
    scorer = RiskScorer()
    reporter = RiskReportGenerator()

    console.print("Running demo simulation for report generation...")
    token = af.create_authorization(
        org_name=args.org, officer="Report Generator", email="reports@acmecorp.com",
        scope="Report Generation", targets=["acmecorp.com"],
        start=datetime.now(timezone.utc), end=datetime.now(timezone.utc) + timedelta(days=1),
        types=["email"], disclosure_days=14,
    )

    targets = []
    for dept in ["Finance", "IT", "HR", "Sales", "Engineering"]:
        for j in range(5):
            targets.append({"id": f"rpt-{dept}-{j}", "name": f"{dept}-{j+1}", "department": dept})

    campaign = manager.create_campaign(token, f"{args.org} Report Campaign", "email", targets)
    summary = manager.run_simulated_campaign(campaign.id)
    behavioral = analyzer.analyze_responses(summary)
    risk = scorer.calculate_human_risk_score(behavioral)

    if args.format in ("executive", "both"):
        html = reporter.generate_executive_report(risk, behavioral, args.org)
        path = output_dir / "executive_report.html"
        reporter.save_report(html, str(path))
        console.print(f"  Executive report: [cyan]{path}[/]")

    if args.format in ("technical", "both"):
        html = reporter.generate_technical_report(risk, behavioral, args.org)
        path = output_dir / "technical_report.html"
        reporter.save_report(html, str(path))
        console.print(f"  Technical report: [cyan]{path}[/]")

    console.print("[bold green]Reports generated successfully.[/]")


if __name__ == "__main__":
    main()
