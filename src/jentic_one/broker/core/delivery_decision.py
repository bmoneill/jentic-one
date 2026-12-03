"""Signed delivery decisions: what the PDP issues and the CDP checks.

A decision is a compact JWS (RFC 7515, ES256) the policy decision point signs
when it releases one credential for one call. Credential delivery verifies it
before it reads any credential material and delivers exactly the credential
it names, so delivery acts on the PDP's signed word rather than on whatever
its caller passed in.

The profile (``typ: jentic-decision+jwt``, version 1)::

    header  {"alg": "ES256", "kid": <key id>, "typ": "jentic-decision+jwt"}
    claims  {"iss", "aud", "iat", "exp", "jti",
             "cnf":  {"nh": <b64url sha256 of the per-request nonce>},
             "sub":  <agent id>,
             "api":  {"vendor", "name", "version"},
             "cred": {"id": <credential id>},
             "use":  <use key> | null,
             "ath":  <sha256 hex of the agent token presented> | null,
             "req":  {"m": <method>, "u": <upstream URL>, "b": <sha256 hex of body>} | null,
             "trace": <trace id> | null}

Verification fails closed on any miss: algorithm allow-list (the header never
picks it), pinned ``kid``, ``typ``, ``iss`` / ``aud``, ``exp`` / ``iat`` within
a 2 s leeway, the ``cnf`` nonce hash this delivery minted for this call (so a
decision is useless to any other call or process), a ``jti`` not seen before,
the expected agent, API, credential, use key, agent token and request, and no
claim outside the profile, at either level.

``cnf.nh`` binds a decision to its call until each request carries an
ephemeral key of its own, when it becomes ``cnf.jkt``. ``ath`` binds it to the
agent token the broker received (null for a queued job, which has none to
present) and ``req`` to the request the broker is about to send: method,
upstream URL as the broker checked it for egress (before the credential's
own server variables are applied, which the credential, not the caller,
supplies) and the body. ``exp`` is capped by the request's pre-dispatch
deadline. The operator-facing summary is "Policy decisions and credential delivery" in
``docs/security/README.md``.
"""

from __future__ import annotations

import base64
import hashlib
import secrets
import time
import uuid
from collections import OrderedDict
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

import jwt

from jentic_one.shared.config import PolicyConfig
from jentic_one.shared.crypto.signing import (
    ES256PrivateKey,
    ES256PublicKey,
    generate_es256_private_key,
    load_es256_private_key,
    load_es256_public_key,
)
from jentic_one.shared.schemas import APIReference

DECISION_TYP = "jentic-decision+jwt"
DECISION_ALG = "ES256"
DECISION_TTL_SECONDS = 30
DECISION_LEEWAY_SECONDS = 2
IN_PROCESS_ISSUER = "jentic-one:policy:in-process"
BROKER_AUDIENCE = "jentic-one:broker"

_CLAIMS = frozenset(
    {"iss", "aud", "iat", "exp", "jti", "cnf", "sub", "api", "cred", "use", "ath", "req", "trace"}
)
_NESTED_CLAIMS: Mapping[str, frozenset[str]] = {
    "cnf": frozenset({"nh"}),
    "api": frozenset({"vendor", "name", "version"}),
    "cred": frozenset({"id"}),
}
_REQ_CLAIMS = frozenset({"m", "u", "b"})
# Bounds the replay record; a decision outlives it only if more than this many
# were verified inside one decision lifetime by one verifier.
_REPLAY_CAPACITY = 4096


class DecisionRejectedError(Exception):
    """A delivery decision failed verification; ``reason`` says which check."""

    def __init__(self, reason: str) -> None:
        super().__init__(f"delivery decision rejected: {reason}")
        self.reason = reason


def new_request_nonce() -> bytes:
    """A secret minted by delivery for one call; only its hash leaves delivery."""
    return secrets.token_bytes(32)


def nonce_binding(nonce: bytes) -> str:
    """The ``cnf.nh`` value binding a decision to *nonce*."""
    return base64.urlsafe_b64encode(hashlib.sha256(nonce).digest()).rstrip(b"=").decode()


@dataclass(frozen=True, slots=True)
class RequestDigest:
    """The request a decision is bound to: what the broker is about to send.

    ``body_sha256`` is the hex digest of the body bytes (of the empty string
    when there is none), so a decision for one body is useless for another.
    """

    method: str
    url: str
    body_sha256: str

    @classmethod
    def of(cls, *, method: str, url: str, body: bytes | None) -> RequestDigest:
        return cls(
            method=method.upper(),
            url=url,
            body_sha256=hashlib.sha256(body or b"").hexdigest(),
        )

    def claim(self) -> dict[str, str]:
        return {"m": self.method, "u": self.url, "b": self.body_sha256}


@dataclass(frozen=True, slots=True)
class DecisionClaims:
    """The verified content of a decision delivery acts on."""

    jti: str
    agent_id: str
    credential_id: str
    api: APIReference
    use_key: str | None
    trace_id: str | None
    expires_at: int


class DecisionSigner:
    """Signs delivery decisions with one ES256 key (held by the PDP)."""

    def __init__(
        self,
        private_key: ES256PrivateKey,
        *,
        kid: str,
        issuer: str,
        audience: str = BROKER_AUDIENCE,
        ttl_seconds: int = DECISION_TTL_SECONDS,
    ) -> None:
        self._key = private_key
        self._kid = kid
        self._issuer = issuer
        self._audience = audience
        self._ttl = ttl_seconds

    def sign(
        self,
        *,
        binding: str,
        agent_id: str,
        api: APIReference,
        credential_id: str,
        use_key: str | None,
        trace_id: str | None,
        agent_token_sha256: str | None = None,
        request: RequestDigest | None = None,
        ttl_seconds: int | None = None,
    ) -> tuple[str, str]:
        """Sign a decision releasing *credential_id*; returns ``(token, jti)``.

        The decision lives ``ttl_seconds`` (at most the signer's own lifetime,
        at least one second), so a caller with less budget left than a full
        lifetime gets a decision that does not outlive it.
        """
        now = int(time.time())
        ttl = self._ttl if ttl_seconds is None else max(1, min(self._ttl, ttl_seconds))
        jti = uuid.uuid4().hex
        claims: dict[str, Any] = {
            "iss": self._issuer,
            "aud": self._audience,
            "iat": now,
            "exp": now + ttl,
            "jti": jti,
            "cnf": {"nh": binding},
            "sub": agent_id,
            "api": {"vendor": api.vendor, "name": api.name, "version": api.version},
            "cred": {"id": credential_id},
            "use": use_key,
            "ath": agent_token_sha256,
            "req": None if request is None else request.claim(),
            "trace": trace_id,
        }
        token = jwt.encode(
            claims,
            self._key,
            algorithm=DECISION_ALG,
            headers={"kid": self._kid, "typ": DECISION_TYP},
        )
        return token, jti


class DecisionVerifier:
    """Verifies delivery decisions against pinned keys (held by delivery).

    Keeps the ``jti`` of every decision it accepted until that decision
    expires, so each is honoured once. The record is per verifier: with the
    ``cnf`` binding a decision is good only for the call that minted its
    nonce, so no shared replay state is needed.
    """

    def __init__(
        self,
        keys: Mapping[str, ES256PublicKey],
        *,
        issuer: str,
        audience: str = BROKER_AUDIENCE,
        leeway_seconds: int = DECISION_LEEWAY_SECONDS,
    ) -> None:
        if not keys:
            raise ValueError("a decision verifier needs at least one pinned key")
        self._keys = dict(keys)
        self._issuer = issuer
        self._audience = audience
        self._leeway = leeway_seconds
        self._seen: OrderedDict[str, int] = OrderedDict()

    def verify(
        self,
        token: str,
        *,
        binding: str,
        agent_id: str,
        api: APIReference,
        credential_id: str,
        use_key: str | None,
        agent_token_sha256: str | None = None,
        request: RequestDigest | None = None,
    ) -> DecisionClaims:
        """Verify *token* for this call, or raise :class:`DecisionRejectedError`."""
        try:
            header = jwt.get_unverified_header(token)
        except jwt.PyJWTError:
            raise DecisionRejectedError("malformed") from None
        if header.get("alg") != DECISION_ALG:
            raise DecisionRejectedError("algorithm")
        if header.get("typ") != DECISION_TYP:
            raise DecisionRejectedError("typ")
        key = self._keys.get(str(header.get("kid")))
        if key is None:
            raise DecisionRejectedError("kid")
        try:
            claims: dict[str, Any] = jwt.decode(
                token,
                key,
                algorithms=[DECISION_ALG],
                audience=self._audience,
                issuer=self._issuer,
                leeway=self._leeway,
                options={"require": ["iss", "aud", "iat", "exp", "jti"]},
            )
        except jwt.ExpiredSignatureError:
            raise DecisionRejectedError("expired") from None
        except jwt.ImmatureSignatureError:
            raise DecisionRejectedError("issued_in_future") from None
        except jwt.InvalidAudienceError:
            raise DecisionRejectedError("audience") from None
        except jwt.InvalidIssuerError:
            raise DecisionRejectedError("issuer") from None
        except jwt.InvalidSignatureError:
            raise DecisionRejectedError("signature") from None
        except jwt.PyJWTError:
            raise DecisionRejectedError("invalid") from None

        now = int(time.time())
        if not isinstance(claims["iat"], int) or claims["iat"] > now + self._leeway:
            raise DecisionRejectedError("issued_in_future")
        if set(claims) - _CLAIMS:
            raise DecisionRejectedError("unknown_claim")
        for name, allowed in _NESTED_CLAIMS.items():
            value = claims.get(name)
            if not isinstance(value, dict) or set(value) != allowed:
                raise DecisionRejectedError(f"claim:{name}")
        if claims["cnf"]["nh"] != binding:
            raise DecisionRejectedError("binding")
        if claims.get("sub") != agent_id:
            raise DecisionRejectedError("subject")
        if claims["api"] != {"vendor": api.vendor, "name": api.name, "version": api.version}:
            raise DecisionRejectedError("api")
        if claims["cred"]["id"] != credential_id:
            raise DecisionRejectedError("credential")
        if claims.get("use") != use_key:
            raise DecisionRejectedError("use_key")
        if claims.get("ath") != agent_token_sha256:
            raise DecisionRejectedError("agent_token")
        bound = claims.get("req")
        if request is None:
            if bound is not None:
                raise DecisionRejectedError("request")
        else:
            if not isinstance(bound, dict) or set(bound) != _REQ_CLAIMS:
                raise DecisionRejectedError("claim:req")
            if bound != request.claim():
                raise DecisionRejectedError("request")
        trace = claims.get("trace")
        if trace is not None and not isinstance(trace, str):
            raise DecisionRejectedError("claim:trace")

        jti = claims["jti"]
        if not isinstance(jti, str):
            raise DecisionRejectedError("claim:jti")
        self._forget_expired(now)
        if jti in self._seen:
            raise DecisionRejectedError("replayed")
        self._seen[jti] = int(claims["exp"]) + self._leeway
        while len(self._seen) > _REPLAY_CAPACITY:
            self._seen.popitem(last=False)

        return DecisionClaims(
            jti=jti,
            agent_id=agent_id,
            credential_id=credential_id,
            api=api,
            use_key=use_key,
            trace_id=trace,
            expires_at=int(claims["exp"]),
        )

    def _forget_expired(self, now: int) -> None:
        for jti, until in list(self._seen.items()):
            if until < now:
                del self._seen[jti]


def in_process_decision_keys() -> tuple[DecisionSigner, DecisionVerifier]:
    """A signer and a verifier sharing a key that never leaves this process.

    For the in-process PDP: the key is generated per pair and dropped with it,
    so there is nothing to configure, rotate or leak.
    """
    private_key = generate_es256_private_key()
    kid = f"in-process-{uuid.uuid4().hex[:12]}"
    signer = DecisionSigner(private_key, kid=kid, issuer=IN_PROCESS_ISSUER)
    verifier = DecisionVerifier({kid: private_key.public_key()}, issuer=IN_PROCESS_ISSUER)
    return signer, verifier


def configured_decision_signer(policy: PolicyConfig) -> DecisionSigner:
    """The signer for the ``policy`` service: its first ``decision_signing`` key signs."""
    if not policy.decision_signing:
        raise ValueError("policy.decision_signing needs at least one key to sign decisions")
    active = policy.decision_signing[0]
    return DecisionSigner(
        load_es256_private_key(active),
        kid=active.kid,
        issuer=policy.issuer,
        audience=policy.audience,
    )


def configured_decision_verifier(policy: PolicyConfig) -> DecisionVerifier:
    """A verifier pinning the configured decision keys, and nothing fetched at runtime.

    Pins the public half of every ``decision_signing`` key (present when the
    broker shares the policy service's config) and every ``decision_verification``
    key, under the configured issuer and audience.
    """
    keys: dict[str, ES256PublicKey] = {
        key.kid: load_es256_private_key(key).public_key() for key in policy.decision_signing
    }
    for pinned in policy.decision_verification:
        keys[pinned.kid] = load_es256_public_key(pinned.spki_pem, kid=pinned.kid)
    return DecisionVerifier(keys, issuer=policy.issuer, audience=policy.audience)
