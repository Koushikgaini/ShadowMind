#!/usr/bin/env python3
"""
ShadowMind Full End-to-End Demo
================================
Creates authorization, generates profiles, runs email + vishing campaigns,
simulates responses, and generates both report types.

All data is synthetic — no real emails sent, no real people targeted.

FOR AUTHORIZED SECURITY TESTING ONLY.
"""

import logging
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.progress import track

console = Console()

def main() -> None:
    logging.basicConfig(level=logging.WARNING)
    output_dir = Path("demo_output")
    output_dir.mkdir(exist_ok=True)

    console.print(Panel(
        "[bold yellow]ShadowMind — Full Demo[/]\n"
        "[dim]AI-Powered Social Engineering Simulation Platform[/]\n\n"
        "[bold red]FOR AUTHORIZED SECURITY TESTING ONLY[/]",
        border_style="yellow",
    ))

    # Step 1: Authorization
    console.print("\n[bold green]Step 1:[/] Creating authorization token...")
    from src.authorization.auth_framework import AuthorizationFramework
    af = AuthorizationFramework()
    token = af.create_authorization(
        org_name="AcmeCorp",
        officer="Priya Nair",
        email="pnair@acmecorp.com",
        scope="Q2 2026 Security Awareness — Full Simulation Demo",
        targets=["acmecorp.com", "Finance", "IT", "HR", "Sales", "Engineering", "Marketing", "Legal", "Operations"],
        start=datetime.now(timezone.utc),
        end=datetime.now(timezone.utc) + timedelta(days=90),
        types=["email", "vishing"],
        disclosure_days=14,
    )
    valid, reason = af.validate_authorization(token)
    console.print(f"  Token ID: [cyan]{token.token_id[:12]}...[/]")
    console.print(f"  Valid: [green]{valid}[/] — {reason}")
    af.save_authorization(token, str(output_dir / "auth_token.json"))

    # Step 2: OSINT Collection
    console.print("\n[bold green]Step 2:[/] Collecting organization intelligence (MOCK DATA)...")
    from src.profiling.osint_collector import OSINTCollector
    oc = OSINTCollector(use_mock_data=True)
    org = oc.collect_organization_profile("AcmeCorp", "acmecorp.com")
    console.print(f"  Organization: [cyan]{org.org_name}[/] ({org.industry_sector})")
    console.print(f"  Departments: {', '.join(org.department_structure)}")
    console.print(f"  Employees: {org.employee_count_range}")

    roles_depts = [
        ("CFO", "Finance"), ("IT Admin", "IT"), ("HR Manager", "HR"),
        ("Sales Director", "Sales"), ("Senior Engineer", "Engineering"),
        ("Marketing Coordinator", "Marketing"), ("Legal Counsel", "Legal"),
        ("Operations Manager", "Operations"),
    ]

    target_profiles = []
    for role, dept in roles_depts:
        tp = oc.collect_target_profile(f"Demo {dept} Employee", role, dept, "AcmeCorp")
        target_profiles.append(tp)

    console.print(f"  Target profiles created: [cyan]{len(target_profiles)}[/]")

    # Step 3: Susceptibility Profiling
    console.print("\n[bold green]Step 3:[/] Building susceptibility profiles...")
    from src.profiling.target_profiler import TargetProfiler
    profiler = TargetProfiler()
    susc_profiles = profiler.build_susceptibility_profiles(org, target_profiles)

    table = Table(title="Susceptibility Assessment")
    table.add_column("Name", style="cyan")
    table.add_column("Role")
    table.add_column("Department")
    table.add_column("Baseline", justify="right")
    table.add_column("Top Vector")
    for sp in susc_profiles:
        top_vec = max(sp.vector_rankings, key=sp.vector_rankings.get)
        table.add_row(
            sp.target_name, sp.role, sp.department,
            f"{sp.baseline_susceptibility:.0%}", top_vec,
        )
    console.print(table)

    # Step 4: Generate Campaign Content
    console.print("\n[bold green]Step 4:[/] Generating email campaign content...")
    from src.generation.campaign_generator import CampaignGenerator
    cg = CampaignGenerator()

    for tp in target_profiles[:3]:
        email = cg.generate_email_campaign(tp, "credential_harvesting", "urgency", "high")
        console.print(f"  [{tp.department}] Subject: [yellow]{email.subject_line}[/]")
        console.print(f"           From: {email.from_email}")

    console.print("\n  Generating vishing script...")
    vishing = cg.generate_vishing_script(
        "it_helpdesk", "CFO", "Obtain MFA code",
        {"org_name": "AcmeCorp", "ceo_name": "Sarah Chen", "tool_1": "Okta SSO"},
    )
    console.print(f"  Scenario: [yellow]{vishing.scenario_name}[/]")
    console.print(f"  Red flags: {len(vishing.red_flags_to_watch_for)}")

    # Step 5: Run Simulated Campaign
    console.print("\n[bold green]Step 5:[/] Running simulated campaign (40 targets)...")
    from src.simulation.campaign_manager import CampaignManager

    manager = CampaignManager()
    targets = []
    for i, (role, dept) in enumerate(roles_depts):
        for j in range(5):
            targets.append({
                "id": f"demo-{i}-{j}",
                "name": f"{dept}-Employee-{j+1}",
                "department": dept,
                "role": role,
            })

    campaign = manager.create_campaign(
        auth_token=token,
        name="AcmeCorp Q2 Demo Campaign",
        campaign_type="email",
        targets=targets,
    )
    summary = manager.run_simulated_campaign(campaign.id)

    table = Table(title="Campaign Results")
    table.add_column("Metric", style="bold")
    table.add_column("Value", justify="right")
    table.add_row("Total targets", str(summary.total_targets))
    table.add_row("Clicked", f"[red]{summary.clicked}[/] ({summary.click_rate:.0%})")
    table.add_row("Submitted credentials", f"[red]{summary.submitted}[/] ({summary.submission_rate:.0%})")
    table.add_row("Reported to security", f"[green]{summary.reported}[/] ({summary.report_rate:.0%})")
    table.add_row("Ignored", f"{summary.ignored} ({summary.ignore_rate:.0%})")
    console.print(table)

    # Step 6: Behavioral Analysis
    console.print("\n[bold green]Step 6:[/] Analyzing behavioral patterns...")
    from src.analytics.behavioral_analyzer import BehavioralAnalyzer
    analyzer = BehavioralAnalyzer()
    behavioral = analyzer.analyze_responses(summary)

    for risk in behavioral.top_risk_indicators:
        console.print(f"  [red]RISK:[/] {risk}")
    for pos in behavioral.positive_behaviors:
        console.print(f"  [green]POSITIVE:[/] {pos}")

    # Step 7: Risk Scoring
    console.print("\n[bold green]Step 7:[/] Computing Human Risk Score...")
    from src.analytics.risk_scorer import RiskScorer
    scorer = RiskScorer()
    risk = scorer.calculate_human_risk_score(behavioral, "technology")

    color = {"LOW": "green", "MEDIUM": "yellow", "HIGH": "red", "CRITICAL": "bold red"}.get(risk.risk_level, "white")
    console.print(Panel(
        f"[bold]Overall Human Risk Score: [{color}]{risk.overall_score:.1f}/100[/][/]\n"
        f"Risk Level: [{color}]{risk.risk_level}[/]",
        title="Risk Assessment",
        border_style=color.replace("bold ", ""),
    ))

    dept_table = Table(title="Department Risk Scores")
    dept_table.add_column("Department")
    dept_table.add_column("Score", justify="right")
    for dept, score in sorted(risk.department_scores.items(), key=lambda x: -x[1]):
        c = "red" if score > 70 else "yellow" if score > 50 else "green"
        dept_table.add_row(dept, f"[{c}]{score:.1f}[/]")
    console.print(dept_table)

    # Step 8: Generate Reports
    console.print("\n[bold green]Step 8:[/] Generating reports...")
    from src.reporting.risk_report import RiskReportGenerator
    reporter = RiskReportGenerator()

    exec_html = reporter.generate_executive_report(risk, behavioral, "AcmeCorp")
    reporter.save_report(exec_html, str(output_dir / "executive_report.html"))
    console.print(f"  Executive report: [cyan]{output_dir / 'executive_report.html'}[/]")

    tech_html = reporter.generate_technical_report(risk, behavioral, "AcmeCorp")
    reporter.save_report(tech_html, str(output_dir / "technical_report.html"))
    console.print(f"  Technical report: [cyan]{output_dir / 'technical_report.html'}[/]")

    # Summary
    console.print(Panel(
        "[bold green]Demo Complete![/]\n\n"
        f"Authorization token: {output_dir / 'auth_token.json'}\n"
        f"Executive report:    {output_dir / 'executive_report.html'}\n"
        f"Technical report:    {output_dir / 'technical_report.html'}\n\n"
        "[dim]Open the HTML reports in a browser to view full results.[/]",
        title="ShadowMind Demo Output",
        border_style="green",
    ))


if __name__ == "__main__":
    main()
