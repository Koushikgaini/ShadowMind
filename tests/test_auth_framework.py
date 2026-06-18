"""Tests for the ShadowMind Authorization Framework."""

import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

import pytest
from src.authorization.auth_framework import AuthorizationFramework, AuthorizationToken


@pytest.fixture
def af():
    return AuthorizationFramework()


@pytest.fixture
def valid_token(af):
    return af.create_authorization(
        org_name="TestCorp",
        officer="Jane Smith",
        email="jsmith@testcorp.com",
        scope="Unit Test Scope",
        targets=["testcorp.com", "Finance"],
        start=datetime.now(timezone.utc) - timedelta(hours=1),
        end=datetime.now(timezone.utc) + timedelta(days=30),
        types=["email", "vishing"],
        disclosure_days=14,
    )


def test_valid_token_passes(af, valid_token):
    is_valid, reason = af.validate_authorization(valid_token)
    assert is_valid is True
    assert "valid" in reason.lower()


def test_expired_token_fails(af):
    token = af.create_authorization(
        org_name="TestCorp", officer="Jane Smith", email="j@t.com",
        scope="Expired", targets=["t.com"],
        start=datetime.now(timezone.utc) - timedelta(days=60),
        end=datetime.now(timezone.utc) - timedelta(days=1),
        types=["email"], disclosure_days=7,
    )
    is_valid, reason = af.validate_authorization(token)
    assert is_valid is False
    assert "expired" in reason.lower()


def test_future_token_fails(af):
    token = af.create_authorization(
        org_name="TestCorp", officer="Jane Smith", email="j@t.com",
        scope="Future", targets=["t.com"],
        start=datetime.now(timezone.utc) + timedelta(days=30),
        end=datetime.now(timezone.utc) + timedelta(days=60),
        types=["email"], disclosure_days=7,
    )
    is_valid, reason = af.validate_authorization(token)
    assert is_valid is False
    assert "not yet active" in reason.lower()


def test_prohibited_type_blocked(af):
    with pytest.raises(ValueError, match="prohibited"):
        af.create_authorization(
            org_name="TestCorp", officer="Jane Smith", email="j@t.com",
            scope="Bad", targets=["t.com"],
            start=datetime.now(timezone.utc),
            end=datetime.now(timezone.utc) + timedelta(days=30),
            types=["email", "health_emergency"],
            disclosure_days=7,
        )


def test_family_crisis_blocked(af):
    with pytest.raises(ValueError, match="prohibited"):
        af.create_authorization(
            org_name="TestCorp", officer="Jane Smith", email="j@t.com",
            scope="Bad", targets=["t.com"],
            start=datetime.now(timezone.utc),
            end=datetime.now(timezone.utc) + timedelta(days=30),
            types=["family_crisis"],
            disclosure_days=7,
        )


def test_excessive_disclosure_days_rejected(af):
    with pytest.raises(ValueError, match="disclosure"):
        af.create_authorization(
            org_name="TestCorp", officer="Jane Smith", email="j@t.com",
            scope="Bad", targets=["t.com"],
            start=datetime.now(timezone.utc),
            end=datetime.now(timezone.utc) + timedelta(days=30),
            types=["email"],
            disclosure_days=60,
        )


def test_target_in_scope_email(af, valid_token):
    assert af.check_target_in_scope(valid_token, "user@testcorp.com") is True


def test_target_in_scope_department(af, valid_token):
    assert af.check_target_in_scope(valid_token, "Finance") is True


def test_target_out_of_scope(af, valid_token):
    assert af.check_target_in_scope(valid_token, "user@othercorp.com") is False


def test_tampered_token_fails(af, valid_token):
    valid_token.organization_name = "TamperedCorp"
    is_valid, reason = af.validate_authorization(valid_token)
    assert is_valid is False
    assert "signature" in reason.lower() or "tamper" in reason.lower()


def test_save_and_load(af, valid_token, tmp_path):
    path = str(tmp_path / "token.json")
    af.save_authorization(valid_token, path)
    loaded = af.load_authorization(path)
    assert loaded.token_id == valid_token.token_id
    assert loaded.organization_name == valid_token.organization_name

    is_valid, _ = af.validate_authorization(loaded)
    assert is_valid is True


def test_audit_log_entry(af, valid_token):
    entry = af.generate_audit_log_entry(valid_token, "test_action")
    assert "SHADOWMIND_AUDIT" in entry
    assert valid_token.token_id in entry
    assert "test_action" in entry
