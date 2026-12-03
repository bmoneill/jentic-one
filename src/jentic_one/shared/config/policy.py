"""Policy decision point configuration: where decisions are made and how they are trusted."""

from __future__ import annotations

import re
from typing import Literal

from pydantic import BaseModel, Field, SecretStr, field_validator

from jentic_one.shared.config.auth import SigningKeyConfig

_KEY_ID_RE = re.compile(r"^[a-zA-Z0-9_-]+$")

#: The issuer and audience a decision carries unless configured otherwise. The
#: PDP stamps them, the broker pins them.
_DEFAULT_DECISION_ISSUER = "jentic-one:policy"
_DEFAULT_DECISION_AUDIENCE = "jentic-one:broker"


class DecisionVerificationKeyConfig(BaseModel):
    """A public key the broker pins to verify the policy decision point's decisions."""

    kid: str = Field(
        description="Key id the decision's ``kid`` header must name (``[a-zA-Z0-9_-]+``).",
    )
    spki_pem: str = Field(
        description="PEM-encoded EC P-256 public key (SubjectPublicKeyInfo).",
    )

    @field_validator("kid")
    @classmethod
    def _validate_kid(cls, v: str) -> str:
        if not _KEY_ID_RE.match(v):
            raise ValueError("kid must match [a-zA-Z0-9_-]+")
        return v


class PolicyConfig(BaseModel):
    """Policy decisions: in the broker's process, or a separate ``policy`` service.

    Credential delivery never releases a credential without a signed decision
    from the policy decision point (PDP). ``in_process`` (the default) makes the
    decision inside the broker with a key that exists only in that process, so
    nothing here needs setting. ``remote`` asks a ``policy`` service (a process
    run with ``apps: [policy]``) over its internal API, so the broker needs no
    access to the policy data and the policy service has none to credential
    material.
    """

    mode: Literal["in_process", "remote"] = Field(
        default="in_process",
        description=(
            "Where the broker's policy decisions are made. ``in_process`` runs the "
            "policy decision point inside the broker, signing with a key generated "
            "at boot. ``remote`` asks the ``policy`` service at ``url``; a decision "
            "that cannot be obtained refuses the call (503 ``policy_unavailable``) "
            "and nothing is sent upstream."
        ),
    )
    url: str = Field(
        default="",
        description=(
            "Base URL of the ``policy`` service's internal API (broker side, "
            "``mode: remote``), e.g. ``http://policy:8080``."
        ),
    )
    internal_token: SecretStr | None = Field(
        default=None,
        description=(
            "Shared bearer token the broker presents to the ``policy`` service's "
            "internal API, and the service requires. Required by the ``policy`` "
            "surface and by a broker in ``remote`` mode."
        ),
    )
    timeout_s: float = Field(
        default=2.0,
        gt=0,
        description=(
            "Overall time (seconds) the broker waits for one decision from the "
            "``policy`` service, bounded further by the request's own deadline."
        ),
    )
    issuer: str = Field(
        default=_DEFAULT_DECISION_ISSUER,
        description="``iss`` the policy service stamps on decisions and the broker pins.",
    )
    audience: str = Field(
        default=_DEFAULT_DECISION_AUDIENCE,
        description="``aud`` the policy service stamps on decisions and the broker pins.",
    )
    decision_signing: list[SigningKeyConfig] = Field(
        default_factory=list,
        description=(
            "ES256 keys the ``policy`` service signs decisions with. The first "
            "entry signs; a broker in the same process or config also pins every "
            "entry's public half, so append the next key and later move it first "
            "to rotate. Required by the ``policy`` surface."
        ),
    )
    decision_verification: list[DecisionVerificationKeyConfig] = Field(
        default_factory=list,
        description=(
            "Public keys a broker pins to verify decisions, for a broker that must "
            "not hold the private signing keys. Keys are never fetched at runtime."
        ),
    )
