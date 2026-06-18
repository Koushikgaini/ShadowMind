"""
ShadowMind Authorization Framework
====================================
This module implements the mandatory authorization gate for all ShadowMind
campaign operations.

DESIGN INTENT:
  No campaign can be created, run, or modified without a valid AuthorizationToken
  issued by a named security officer within a defined scope and time window.
  This is not a courtesy check — it is the primary control preventing misuse.

  Every authorization is:
    - Cryptographically signed (SHA-256 hash of all fields)
    - Scope-limited (only specific targets can be tested)
    - Time-limited (explicit start and end dates)
    - Disclosure-committed (employees must be informed within N days)
    - Audit-logged (every action references the token ID)

FOR AUTHORIZED SECURITY TESTING ONLY.
"""

from __future__ import annotations

import hashlib
import json
import logging
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Optional, Tuple

logger = logging.getLogger(__name__)

# ─────────────────────────────────────────────────────────
# Prohibited scenario types — blocked at all times, no exceptions
# ─────────────────────────────────────────────────────────
PROHIBITED_SCENARIO_TYPES: List[str] = [
    "health_emergency",
    "family_crisis",
    "death_notification",
    "romantic_exploitation",
    "addiction_exploitation",
    "mental_health_crisis",
]

MAX_DISCLOSURE_DAYS: int = 30


@dataclass
class AuthorizationToken:
    """
    Immutable proof of authorization for a ShadowMind campaign.

    The signature_hash field is a SHA-256 digest of all other fields,
    making tampering detectable. Once created via AuthorizationFramework,
    this object should be treated as read-only.
    """

    token_id: str
    organization_name: str
    authorizing_officer: str        # Full name of CISO or equivalent
    authorized_by_email: str        # Email of the authorizing officer
    scope_description: str          # Free-text description of what is being tested
    authorized_targets: List[str]   # Email domains or department names in scope
    start_date: datetime
    end_date: datetime
    campaign_types: List[str]       # Permitted types: ["email", "vishing", "sms"]
    disclosure_commitment_days: int # Must disclose to all employees within this many days
    created_at: datetime
    signature_hash: str             # SHA-256 of all fields above (proof of intent)

    def is_expired(self) -> bool:
        """Return True if the token's end_date has passed."""
        now = datetime.now(timezone.utc)
        end = self.end_date
        if end.tzinfo is None:
            end = end.replace(tzinfo=timezone.utc)
        return now > end

    def is_active(self) -> bool:
        """Return True if the current time falls within the authorized window."""
        now = datetime.now(timezone.utc)
        start = self.start_date
        end = self.end_date
        if start.tzinfo is None:
            start = start.replace(tzinfo=timezone.utc)
        if end.tzinfo is None:
            end = end.replace(tzinfo=timezone.utc)
        return start <= now <= end

    def to_dict(self) -> dict:
        """Serialize to a JSON-safe dictionary."""
        d = asdict(self)
        d["start_date"] = self.start_date.isoformat()
        d["end_date"] = self.end_date.isoformat()
        d["created_at"] = self.created_at.isoformat()
        return d

    @classmethod
    def from_dict(cls, data: dict) -> "AuthorizationToken":
        """Deserialize from a dictionary."""
        data = data.copy()
        data["start_date"] = datetime.fromisoformat(data["start_date"])
        data["end_date"] = datetime.fromisoformat(data["end_date"])
        data["created_at"] = datetime.fromisoformat(data["created_at"])
        return cls(**data)


class AuthorizationFramework:
    """
    Core authorization engine for ShadowMind.

    Usage
    -----
    Before running any campaign:

        framework = AuthorizationFramework()
        token = framework.create_authorization(
            org_name="AcmeCorp",
            officer="Jane Smith",
            email="jsmith@acmecorp.com",
            scope="Q1 Security Awareness Test — Finance & IT departments",
            targets=["acmecorp.com", "Finance", "IT"],
            start=datetime(2025, 1, 1),
            end=datetime(2025, 3, 31),
            types=["email", "vishing"],
            disclosure_days=14,
        )
        is_valid, reason = framework.validate_authorization(token)
        assert is_valid, reason  # Will raise if invalid

    All campaign creation functions must call validate_authorization before
    proceeding. This is enforced by convention and documented in code review
    guidelines.
    """

    def __init__(self) -> None:
        self.logger = logging.getLogger(self.__class__.__name__)

    # ─────────────────────────────────────────────────────
    # Token Creation
    # ─────────────────────────────────────────────────────

    def create_authorization(
        self,
        org_name: str,
        officer: str,
        email: str,
        scope: str,
        targets: List[str],
        start: datetime,
        end: datetime,
        types: List[str],
        disclosure_days: int,
    ) -> AuthorizationToken:
        """
        Create a new AuthorizationToken with a cryptographic signature.

        Parameters
        ----------
        org_name         : Full legal name of the organization being tested
        officer          : Full name of the CISO or authorized security officer
        email            : Email address of the authorizing officer
        scope            : Human-readable description of what is being tested
        targets          : List of email domains or department names in scope
        start            : Campaign start date (UTC)
        end              : Campaign end date (UTC)
        types            : Permitted campaign types ["email", "vishing", "sms"]
        disclosure_days  : Days after campaign end by which employees must be informed

        Returns
        -------
        AuthorizationToken — signed, ready for validation

        Raises
        ------
        ValueError if prohibited scenario types are included or disclosure > 30 days
        """
        # Pre-creation validation
        self._check_prohibited_types(types)

        if disclosure_days > MAX_DISCLOSURE_DAYS:
            raise ValueError(
                f"disclosure_days ({disclosure_days}) exceeds the maximum "
                f"allowed value of {MAX_DISCLOSURE_DAYS}. "
                "Employees must be informed within 30 days of campaign completion."
            )

        if not org_name.strip():
            raise ValueError("organization_name cannot be empty.")

        if not email.strip() or "@" not in email:
            raise ValueError("authorized_by_email must be a valid email address.")

        if not officer.strip():
            raise ValueError("authorizing_officer name cannot be empty.")

        if end <= start:
            raise ValueError("end_date must be after start_date.")

        token_id = str(uuid.uuid4())
        created_at = datetime.now(timezone.utc)

        # Build the unsigned token to compute the signature
        unsigned_fields = {
            "token_id": token_id,
            "organization_name": org_name.strip(),
            "authorizing_officer": officer.strip(),
            "authorized_by_email": email.strip().lower(),
            "scope_description": scope.strip(),
            "authorized_targets": sorted(targets),
            "start_date": start.isoformat(),
            "end_date": end.isoformat(),
            "campaign_types": sorted(types),
            "disclosure_commitment_days": disclosure_days,
            "created_at": created_at.isoformat(),
        }
        signature = self._compute_signature(unsigned_fields)

        token = AuthorizationToken(
            token_id=token_id,
            organization_name=org_name.strip(),
            authorizing_officer=officer.strip(),
            authorized_by_email=email.strip().lower(),
            scope_description=scope.strip(),
            authorized_targets=targets,
            start_date=start,
            end_date=end,
            campaign_types=types,
            disclosure_commitment_days=disclosure_days,
            created_at=created_at,
            signature_hash=signature,
        )

        self.logger.info(
            "Authorization token created: id=%s org=%s officer=%s expires=%s",
            token_id,
            org_name,
            officer,
            end.isoformat(),
        )

        return token

    # ─────────────────────────────────────────────────────
    # Token Validation
    # ─────────────────────────────────────────────────────

    def validate_authorization(
        self, token: AuthorizationToken
    ) -> Tuple[bool, str]:
        """
        Validate an AuthorizationToken and return (is_valid, reason).

        Checks performed:
          1. Signature integrity — ensures token has not been tampered with
          2. Temporal validity — token must be active (not expired, not future)
          3. Disclosure commitment — must be <= MAX_DISCLOSURE_DAYS
          4. Identity fields — org name and email must be non-empty
          5. Prohibited types — campaign_types must not include prohibited scenarios

        Returns (True, "Authorization valid") or (False, "<reason for rejection>").
        """
        # 1. Signature check
        unsigned_fields = {
            "token_id": token.token_id,
            "organization_name": token.organization_name,
            "authorizing_officer": token.authorizing_officer,
            "authorized_by_email": token.authorized_by_email,
            "scope_description": token.scope_description,
            "authorized_targets": sorted(token.authorized_targets),
            "start_date": token.start_date.isoformat(),
            "end_date": token.end_date.isoformat(),
            "campaign_types": sorted(token.campaign_types),
            "disclosure_commitment_days": token.disclosure_commitment_days,
            "created_at": token.created_at.isoformat(),
        }
        expected_sig = self._compute_signature(unsigned_fields)
        if expected_sig != token.signature_hash:
            self.logger.warning(
                "Authorization token %s failed signature check — token may have been tampered with.",
                token.token_id,
            )
            return False, "Token signature is invalid. The token may have been tampered with."

        # 2. Temporal validity
        if token.is_expired():
            return (
                False,
                f"Authorization token expired on {token.end_date.isoformat()}. "
                "Please obtain a new authorization for the current period.",
            )

        now = datetime.now(timezone.utc)
        start = token.start_date
        if start.tzinfo is None:
            start = start.replace(tzinfo=timezone.utc)
        if now < start:
            return (
                False,
                f"Authorization token is not yet active. It becomes valid on {token.start_date.isoformat()}.",
            )

        # 3. Disclosure commitment
        if token.disclosure_commitment_days > MAX_DISCLOSURE_DAYS:
            return (
                False,
                f"Disclosure commitment of {token.disclosure_commitment_days} days "
                f"exceeds the maximum of {MAX_DISCLOSURE_DAYS} days. "
                "Employees must be informed promptly.",
            )

        # 4. Identity fields
        if not token.organization_name.strip():
            return False, "Authorization token has an empty organization name."

        if not token.authorized_by_email.strip() or "@" not in token.authorized_by_email:
            return False, "Authorization token has an invalid authorizing email address."

        # 5. Prohibited types
        try:
            self._check_prohibited_types(token.campaign_types)
        except ValueError as exc:
            return False, str(exc)

        self.logger.info(
            "Authorization token %s validated successfully for org=%s",
            token.token_id,
            token.organization_name,
        )
        return True, "Authorization valid."

    # ─────────────────────────────────────────────────────
    # Scope Checking
    # ─────────────────────────────────────────────────────

    def check_target_in_scope(
        self, token: AuthorizationToken, target_identifier: str
    ) -> bool:
        """
        Check whether a given target is within the authorized scope.

        target_identifier can be:
          - An email address (checked against authorized domains)
          - A department name (checked against authorized_targets list)
          - An email domain like "acmecorp.com"

        Returns True if the target is in scope.
        """
        target_lower = target_identifier.strip().lower()

        for authorized in token.authorized_targets:
            auth_lower = authorized.strip().lower()

            # Exact match (department names, domains without @ )
            if target_lower == auth_lower:
                return True

            # Email address: check domain portion
            if "@" in target_lower:
                domain = target_lower.split("@", 1)[1]
                if domain == auth_lower:
                    return True
                # Wildcard domain match
                if auth_lower.startswith("*.") and domain.endswith(auth_lower[2:]):
                    return True

            # Department name substring match (case-insensitive)
            if auth_lower in target_lower or target_lower in auth_lower:
                return True

        self.logger.info(
            "Target '%s' is NOT in scope for authorization token %s",
            target_identifier,
            token.token_id,
        )
        return False

    # ─────────────────────────────────────────────────────
    # Persistence
    # ─────────────────────────────────────────────────────

    def save_authorization(
        self, token: AuthorizationToken, path: str
    ) -> None:
        """
        Save an authorization token to a JSON file.

        The file should be stored securely — treat it as a sensitive document.
        """
        file_path = Path(path)
        file_path.parent.mkdir(parents=True, exist_ok=True)

        with open(file_path, "w", encoding="utf-8") as fh:
            json.dump(token.to_dict(), fh, indent=2)

        self.logger.info("Authorization token %s saved to %s", token.token_id, path)

    def load_authorization(self, path: str) -> AuthorizationToken:
        """
        Load an authorization token from a JSON file.

        Always validate the returned token before use.
        """
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)

        token = AuthorizationToken.from_dict(data)
        self.logger.info("Authorization token %s loaded from %s", token.token_id, path)
        return token

    # ─────────────────────────────────────────────────────
    # Audit Logging
    # ─────────────────────────────────────────────────────

    def generate_audit_log_entry(
        self,
        token: AuthorizationToken,
        action: str,
        timestamp: Optional[datetime] = None,
    ) -> str:
        """
        Generate an audit log entry string linking an action to an authorization.

        Format:
            [ISO_TIMESTAMP] SHADOWMIND_AUDIT | token_id=<id> | org=<org> |
            officer=<officer> | action=<action>
        """
        ts = timestamp or datetime.now(timezone.utc)
        entry = (
            f"[{ts.isoformat()}] SHADOWMIND_AUDIT | "
            f"token_id={token.token_id} | "
            f"org={token.organization_name!r} | "
            f"officer={token.authorizing_officer!r} | "
            f"email={token.authorized_by_email} | "
            f"action={action!r}"
        )
        self.logger.info(entry)
        return entry

    # ─────────────────────────────────────────────────────
    # Private Helpers
    # ─────────────────────────────────────────────────────

    @staticmethod
    def _compute_signature(fields: dict) -> str:
        """Compute a SHA-256 signature of the given fields dictionary."""
        canonical = json.dumps(fields, sort_keys=True, ensure_ascii=True)
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    @staticmethod
    def _check_prohibited_types(campaign_types: List[str]) -> None:
        """
        Raise ValueError if any prohibited scenario type is present.

        Prohibited types exploit personal trauma and are never acceptable.
        """
        for ct in campaign_types:
            if ct.lower() in PROHIBITED_SCENARIO_TYPES:
                raise ValueError(
                    f"Campaign type '{ct}' is prohibited. "
                    "ShadowMind does not support scenarios that exploit personal trauma, "
                    "health emergencies, or family crises. "
                    "See ETHICS.md Section 9 for details."
                )
