"""
ShadowMind Dashboard — Flask web interface.

FOR AUTHORIZED SECURITY TESTING ONLY.
"""

from __future__ import annotations

import json
import logging
import sys
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

from flask import Flask, jsonify, render_template, request

sys.path.insert(0, str(Path(__file__).parent.parent))

from src.authorization.auth_framework import AuthorizationFramework, AuthorizationToken
from src.profiling.osint_collector import OSINTCollector
from src.profiling.target_profiler import TargetProfiler
from src.generation.campaign_generator import CampaignGenerator
from src.simulation.campaign_manager import CampaignManager, Campaign
from src.simulation.response_tracker import ResponseTracker
from src.analytics.behavioral_analyzer import BehavioralAnalyzer
from src.analytics.risk_scorer import RiskScorer
from src.reporting.risk_report import RiskReportGenerator

app = Flask(__name__)
logger = logging.getLogger(__name__)

auth_framework = AuthorizationFramework()
osint = OSINTCollector()
profiler = TargetProfiler()
generator = CampaignGenerator()
manager = CampaignManager()
tracker = ResponseTracker()
analyzer = BehavioralAnalyzer()
scorer = RiskScorer()
reporter = RiskReportGenerator()

_tokens: dict = {}
_demo_results: dict = {}


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/authorization/create", methods=["POST"])
def create_authorization():
    data = request.get_json(force=True)
    try:
        token = auth_framework.create_authorization(
            org_name=data.get("org_name", "AcmeCorp"),
            officer=data.get("officer", "Security Officer"),
            email=data.get("email", "security@acmecorp.com"),
            scope=data.get("scope", "Security Awareness Test"),
            targets=data.get("targets", ["acmecorp.com"]),
            start=datetime.now(timezone.utc),
            end=datetime.now(timezone.utc) + timedelta(days=30),
            types=data.get("types", ["email", "vishing"]),
            disclosure_days=int(data.get("disclosure_days", 14)),
        )
        _tokens[token.token_id] = token
        return jsonify({"status": "ok", "token_id": token.token_id, "token": token.to_dict()})
    except (ValueError, PermissionError) as exc:
        return jsonify({"status": "error", "message": str(exc)}), 400


@app.route("/api/campaign/create", methods=["POST"])
def create_campaign():
    data = request.get_json(force=True)
    token_id = data.get("token_id")
    token = _tokens.get(token_id)
    if not token:
        return jsonify({"status": "error", "message": "Invalid token_id"}), 400

    org = osint.collect_organization_profile(
        token.organization_name, f"{token.organization_name.lower()}.com"
    )
    roles = data.get("roles", ["CFO", "IT Admin", "HR Manager", "Sales Rep", "Engineer"])
    departments = data.get("departments", ["Finance", "IT", "HR", "Sales", "Engineering"])

    targets = []
    for i, (role, dept) in enumerate(zip(roles, departments)):
        for j in range(data.get("targets_per_role", 4)):
            name = f"Employee-{dept}-{j+1}"
            targets.append({"id": f"t-{i}-{j}", "name": name, "department": dept, "role": role})

    try:
        campaign = manager.create_campaign(
            auth_token=token,
            name=data.get("name", "Security Awareness Campaign"),
            campaign_type=data.get("type", "email"),
            targets=targets,
        )
        return jsonify({"status": "ok", "campaign_id": campaign.id, "target_count": len(targets)})
    except PermissionError as exc:
        return jsonify({"status": "error", "message": str(exc)}), 403


@app.route("/api/campaign/<campaign_id>/run-demo")
def run_demo_campaign(campaign_id: str):
    try:
        summary = manager.run_simulated_campaign(campaign_id)
        behavioral = analyzer.analyze_responses(summary)
        risk = scorer.calculate_human_risk_score(behavioral)
        _demo_results[campaign_id] = {
            "summary": summary, "behavioral": behavioral, "risk": risk
        }
        return jsonify({
            "status": "ok",
            "total_targets": summary.total_targets,
            "clicked": summary.clicked,
            "submitted": summary.submitted,
            "reported": summary.reported,
            "ignored": summary.ignored,
            "click_rate": round(summary.click_rate, 3),
            "report_rate": round(summary.report_rate, 3),
            "risk_score": round(risk.overall_score, 1),
            "risk_level": risk.risk_level,
            "recommendations": risk.recommendations,
            "department_scores": {k: round(v, 1) for k, v in risk.department_scores.items()},
            "top_risks": behavioral.top_risk_indicators,
            "positive_behaviors": behavioral.positive_behaviors,
        })
    except (ValueError, PermissionError) as exc:
        return jsonify({"status": "error", "message": str(exc)}), 400


@app.route("/api/campaign/<campaign_id>/results")
def campaign_results(campaign_id: str):
    results = _demo_results.get(campaign_id)
    if not results:
        return jsonify({"status": "error", "message": "No results — run the demo first"}), 404
    risk = results["risk"]
    behavioral = results["behavioral"]
    return jsonify({
        "status": "ok",
        "risk": risk.to_dict(),
        "behavioral": behavioral.to_dict(),
    })


@app.route("/api/report/<campaign_id>/executive")
def executive_report(campaign_id: str):
    results = _demo_results.get(campaign_id)
    if not results:
        return jsonify({"status": "error", "message": "Run the demo first"}), 404
    campaign = manager.get_campaign(campaign_id)
    org_name = campaign.auth_token.organization_name if campaign else "Organization"
    html = reporter.generate_executive_report(results["risk"], results["behavioral"], org_name)
    return html, 200, {"Content-Type": "text/html"}


@app.route("/api/demo")
def full_demo():
    token = auth_framework.create_authorization(
        org_name="AcmeCorp",
        officer="Priya Nair",
        email="pnair@acmecorp.com",
        scope="Q2 2026 Security Awareness — Full Demo",
        targets=["acmecorp.com"],
        start=datetime.now(timezone.utc),
        end=datetime.now(timezone.utc) + timedelta(days=30),
        types=["email", "vishing"],
        disclosure_days=14,
    )
    _tokens[token.token_id] = token

    roles = ["CFO", "IT Admin", "HR Manager", "Sales Rep", "Engineer",
             "Marketing Coordinator", "Legal Counsel", "Operations Manager"]
    departments = ["Finance", "IT", "HR", "Sales", "Engineering",
                   "Marketing", "Legal", "Operations"]

    targets = []
    for i, (role, dept) in enumerate(zip(roles, departments)):
        for j in range(5):
            targets.append({"id": f"demo-{i}-{j}", "name": f"{dept}-Employee-{j+1}", "department": dept, "role": role})

    campaign = manager.create_campaign(
        auth_token=token, name="AcmeCorp Full Demo", campaign_type="email", targets=targets,
    )
    summary = manager.run_simulated_campaign(campaign.id)
    behavioral = analyzer.analyze_responses(summary)
    risk = scorer.calculate_human_risk_score(behavioral)
    _demo_results[campaign.id] = {"summary": summary, "behavioral": behavioral, "risk": risk}

    return jsonify({
        "status": "ok",
        "campaign_id": campaign.id,
        "token_id": token.token_id,
        "total_targets": summary.total_targets,
        "clicked": summary.clicked,
        "submitted": summary.submitted,
        "reported": summary.reported,
        "ignored": summary.ignored,
        "click_rate": round(summary.click_rate, 3),
        "report_rate": round(summary.report_rate, 3),
        "risk_score": round(risk.overall_score, 1),
        "risk_level": risk.risk_level,
        "recommendations": risk.recommendations,
        "department_scores": {k: round(v, 1) for k, v in risk.department_scores.items()},
    })


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(name)s: %(message)s")
    print("\n  ShadowMind Dashboard")
    print("  http://localhost:5002")
    print("  FOR AUTHORIZED SECURITY TESTING ONLY\n")
    app.run(host="0.0.0.0", port=5002, debug=False)
