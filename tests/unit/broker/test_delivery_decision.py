"""The CDP's check of a signed delivery decision fails closed on every miss."""

from __future__ import annotations

import time
from typing import Any

import jwt
import pytest

from jentic_one.broker.core.delivery_decision import (
    BROKER_AUDIENCE,
    DECISION_TYP,
    IN_PROCESS_ISSUER,
    DecisionRejectedError,
    DecisionSigner,
    DecisionVerifier,
    in_process_decision_keys,
    new_request_nonce,
    nonce_binding,
)
from jentic_one.shared.crypto.signing import ES256PrivateKey, generate_es256_private_key
from jentic_one.shared.schemas import APIReference

_API = APIReference(vendor="stripe", name="payments", version="v1")
_BINDING = nonce_binding(b"n" * 32)
_EXPECT: dict[str, Any] = {
    "binding": _BINDING,
    "agent_id": "agent_42",
    "api": _API,
    "credential_id": "cred_abc",
    "use_key": None,
}


_KID = "kid_1"


def _pair() -> tuple[ES256PrivateKey, DecisionSigner, DecisionVerifier]:
    key = generate_es256_private_key()
    signer = DecisionSigner(key, kid=_KID, issuer=IN_PROCESS_ISSUER)
    verifier = DecisionVerifier({_KID: key.public_key()}, issuer=IN_PROCESS_ISSUER)
    return key, signer, verifier


def _signed(signer: DecisionSigner, **overrides: Any) -> str:
    fields: dict[str, Any] = {**_EXPECT, "trace_id": "trace_1", **overrides}
    token, _ = signer.sign(**fields)
    return token


def _claims(signer: DecisionSigner) -> dict[str, Any]:
    """A valid decision's claims, to re-sign with one thing changed."""
    claims: dict[str, Any] = jwt.decode(
        _signed(signer), options={"verify_signature": False}, algorithms=["ES256"]
    )
    return claims


def _resign(
    key: ES256PrivateKey, claims: dict[str, Any], *, headers: dict[str, Any] | None = None
) -> str:
    header = {"kid": _KID, "typ": DECISION_TYP, **(headers or {})}
    return jwt.encode(claims, key, algorithm="ES256", headers=header)


def _rejected(verifier: DecisionVerifier, token: str, **expect: Any) -> str:
    with pytest.raises(DecisionRejectedError) as rejected:
        verifier.verify(token, **{**_EXPECT, **expect})
    return rejected.value.reason


def test_a_valid_decision_verifies_once() -> None:
    signer, verifier = in_process_decision_keys()
    token = _signed(signer)

    claims = verifier.verify(token, **_EXPECT)

    assert claims.credential_id == "cred_abc"
    assert claims.trace_id == "trace_1"
    assert _rejected(verifier, token) == "replayed"


def test_each_nonce_has_its_own_binding() -> None:
    assert nonce_binding(new_request_nonce()) != nonce_binding(new_request_nonce())


@pytest.mark.parametrize(
    ("expect", "reason"),
    [
        ({"binding": nonce_binding(b"x" * 32)}, "binding"),
        ({"agent_id": "agent_other"}, "subject"),
        ({"api": APIReference(vendor="stripe", name="payments", version="v2")}, "api"),
        ({"credential_id": "cred_other"}, "credential"),
        ({"use_key": "job_1"}, "use_key"),
    ],
)
def test_a_decision_for_another_call_is_rejected(expect: dict[str, Any], reason: str) -> None:
    signer, verifier = in_process_decision_keys()
    assert _rejected(verifier, _signed(signer), **expect) == reason


def test_a_forged_signature_is_rejected() -> None:
    _, _, verifier = _pair()
    forger = DecisionSigner(generate_es256_private_key(), kid=_KID, issuer=IN_PROCESS_ISSUER)
    assert _rejected(verifier, _signed(forger)) == "signature"


def test_an_unknown_key_id_is_rejected() -> None:
    _, verifier = in_process_decision_keys()
    stranger, _ = in_process_decision_keys()
    assert _rejected(verifier, _signed(stranger)) == "kid"


def test_another_audience_is_rejected() -> None:
    key, _, verifier = _pair()
    other = DecisionSigner(key, kid=_KID, issuer=IN_PROCESS_ISSUER, audience="jentic-one:other")
    assert _rejected(verifier, _signed(other)) == "audience"


def test_another_issuer_is_rejected() -> None:
    key, _, verifier = _pair()
    other = DecisionSigner(key, kid=_KID, issuer="jentic-one:policy:elsewhere")
    assert _rejected(verifier, _signed(other)) == "issuer"


def test_an_expired_decision_is_rejected() -> None:
    key, signer, verifier = _pair()
    claims = _claims(signer)
    claims["iat"] = int(time.time()) - 60
    claims["exp"] = int(time.time()) - 30
    assert _rejected(verifier, _resign(key, claims)) == "expired"


def test_a_decision_from_the_future_is_rejected() -> None:
    key, signer, verifier = _pair()
    claims = _claims(signer)
    claims["iat"] = int(time.time()) + 60
    claims["exp"] = int(time.time()) + 90
    assert _rejected(verifier, _resign(key, claims)) == "issued_in_future"


@pytest.mark.parametrize(
    ("change", "reason"),
    [
        pytest.param({"extra": "claim"}, "unknown_claim", id="top-level"),
        pytest.param({"cred": {"id": "cred_abc", "type": "x"}}, "claim:cred", id="cred"),
        pytest.param({"cnf": {"nh": _BINDING, "jkt": "x"}}, "claim:cnf", id="cnf"),
        pytest.param({"api": "stripe"}, "claim:api", id="api-not-object"),
    ],
)
def test_claims_outside_the_profile_are_rejected(change: dict[str, Any], reason: str) -> None:
    key, signer, verifier = _pair()
    claims = {**_claims(signer), **change}
    assert _rejected(verifier, _resign(key, claims)) == reason


def test_the_header_cannot_pick_the_algorithm() -> None:
    _, signer, verifier = _pair()
    claims = _claims(signer)
    unsigned = jwt.encode(claims, "", algorithm="none", headers={"kid": _KID, "typ": DECISION_TYP})
    hmac = jwt.encode(
        claims,
        "k" * 32,
        algorithm="HS256",
        headers={"kid": _KID, "typ": DECISION_TYP},
    )
    assert _rejected(verifier, unsigned) == "algorithm"
    assert _rejected(verifier, hmac) == "algorithm"


def test_another_token_type_is_rejected() -> None:
    key, signer, verifier = _pair()
    token = _resign(key, _claims(signer), headers={"typ": "JWT"})
    assert _rejected(verifier, token) == "typ"


def test_garbage_is_rejected() -> None:
    _, verifier = in_process_decision_keys()
    assert _rejected(verifier, "not-a-jws") == "malformed"


def test_a_verifier_needs_a_key() -> None:
    with pytest.raises(ValueError, match="pinned key"):
        DecisionVerifier({}, issuer=IN_PROCESS_ISSUER, audience=BROKER_AUDIENCE)
