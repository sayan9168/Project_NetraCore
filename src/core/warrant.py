"""
Zero-Trust Warrant Enforcement v2 (Advanced).
Validates legal authority beyond mere presence:
  1. Expiry       — warrant must not be expired (with configurable clock-skew tolerance)
  2. Scope        — target_type must be inside the warrant's granted scope
  3. Issuer Trust — optional allowlist of trusted issuing authorities (env-configured)
"""
import logging
import os
from datetime import datetime, timezone

from src.core.models import LegalAuthority

logger = logging.getLogger("netra.warrant")


class WarrantInvalid(Exception):
    """Raised when a warrant fails zero-trust validation."""

    def __init__(self, reason: str, code: str):
        self.reason = reason
        self.code = code
        super().__init__(f"{code}: {reason}")


class WarrantValidator:
    """Advanced warrant validation engine."""

    def __init__(self):
        issuers = os.getenv("NETRA_TRUSTED_ISSUERS", "")
        self.trusted_issuers = {i.strip() for i in issuers.split(",") if i.strip()}
        # Small tolerance so legitimately-issued warrants survive clock drift
        self.clock_skew_seconds = int(os.getenv("NETRA_WARRANT_SKEW_SECONDS", "60"))
        logger.info(
            "WarrantValidator ready | trusted_issuers=%s | skew=%ss",
            sorted(self.trusted_issuers) or "ANY",
            self.clock_skew_seconds,
        )

    def validate(self, authority: LegalAuthority, target_type: str) -> None:
        """Raises WarrantInvalid if the warrant fails any zero-trust check."""
        self._check_expiry(authority)
        self._check_scope(authority, target_type)
        self._check_issuer(authority)

    # ── 1. Expiry ───────────────────────────────────────────────────────────
    def _check_expiry(self, authority: LegalAuthority) -> None:
        expires = authority.expires_at
        if expires.tzinfo is None:
            expires = expires.replace(tzinfo=timezone.utc)
        now = datetime.now(timezone.utc)
        if expires.timestamp() + self.clock_skew_seconds < now.timestamp():
            raise WarrantInvalid(
                f"Warrant {authority.warrant_id} expired at {expires.isoformat()}",
                "WARRANT_EXPIRED",
            )

    # ── 2. Scope ────────────────────────────────────────────────────────────
    def _check_scope(self, authority: LegalAuthority, target_type: str) -> None:
        scope = authority.scope or {}

        # Explicit full access (the sample payload style)
        if scope.get("full_access") is True:
            return

        # Whitelist style: {"allowed_targets": ["android", "cloud", ...]}
        allowed = scope.get("allowed_targets") or scope.get("target_types") or []
        if isinstance(allowed, list):
            if not allowed:
                raise WarrantInvalid(
                    "Warrant scope grants no targets (empty allowlist)", "SCOPE_EMPTY"
                )
            if target_type not in allowed:
                raise WarrantInvalid(
                    f"target '{target_type}' outside warrant scope {allowed}",
                    "SCOPE_VIOLATION",
                )
            return

        raise WarrantInvalid(
            "Warrant scope is malformed — expected 'full_access' or 'allowed_targets'",
            "SCOPE_MALFORMED",
        )

    # ── 3. Issuer Trust ─────────────────────────────────────────────────────
    def _check_issuer(self, authority: LegalAuthority) -> None:
        if not self.trusted_issuers:
            return  # Allowlist disabled — backwards compatible
        if authority.issued_by not in self.trusted_issuers:
            raise WarrantInvalid(
                f"Issuer '{authority.issued_by}' is not in the trusted registry",
                "ISSUER_UNTRUSTED",
            )
