#!/usr/bin/env python3
"""
CLI for creating a ShadowMind campaign.

Usage:
  python create_campaign.py --org "AcmeCorp" --officer "John Smith" \
    --email "jsmith@acmecorp.com" --scope "Q1 Security Awareness" \
    --types email vishing

FOR AUTHORIZED SECURITY TESTING ONLY.
"""

import argparse
import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from src.authorization.auth_framework import AuthorizationFramework


def main() -> None:
    parser = argparse.ArgumentParser(description="Create a ShadowMind authorization token and campaign.")
    parser.add_argument("--org", required=True, help="Organization name")
    parser.add_argument("--officer", required=True, help="Authorizing officer name")
    parser.add_argument("--email", required=True, help="Officer email address")
    parser.add_argument("--scope", required=True, help="Scope description")
    parser.add_argument("--targets", nargs="+", default=["acmecorp.com"], help="Authorized target domains/departments")
    parser.add_argument("--types", nargs="+", default=["email"], choices=["email", "vishing", "sms"], help="Campaign types")
    parser.add_argument("--days", type=int, default=30, help="Campaign duration in days")
    parser.add_argument("--disclosure-days", type=int, default=14, help="Disclosure commitment days")
    parser.add_argument("--output", default="./auth_token.json", help="Output path for token file")
    args = parser.parse_args()

    af = AuthorizationFramework()
    token = af.create_authorization(
        org_name=args.org,
        officer=args.officer,
        email=args.email,
        scope=args.scope,
        targets=args.targets,
        start=datetime.now(timezone.utc),
        end=datetime.now(timezone.utc) + timedelta(days=args.days),
        types=args.types,
        disclosure_days=args.disclosure_days,
    )

    valid, reason = af.validate_authorization(token)
    af.save_authorization(token, args.output)

    print(f"Authorization token created successfully.")
    print(f"  Token ID:     {token.token_id}")
    print(f"  Organization: {token.organization_name}")
    print(f"  Officer:      {token.authorizing_officer}")
    print(f"  Valid:        {valid} — {reason}")
    print(f"  Expires:      {token.end_date.isoformat()}")
    print(f"  Saved to:     {args.output}")


if __name__ == "__main__":
    main()
