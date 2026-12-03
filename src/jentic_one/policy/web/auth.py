"""Authentication for the ``policy`` service's internal API: one shared bearer token.

Only the broker calls this service, from inside the deployment's network. The
token is the deployment's second factor beside that boundary (the Helm chart's
NetworkPolicy, the compose network): a caller that reaches the listener but does
not hold it learns nothing and decides nothing. A client certificate pinned at
the listener is deployment config on top of this, not a replacement.
"""

from __future__ import annotations

import hmac

from fastapi import Request
from jentic.problem_details import Unauthorized
from pydantic import SecretStr

_BEARER = "bearer "


async def require_internal_token(request: Request) -> None:
    """Refuse any request that does not carry the configured internal token."""
    configured: SecretStr | None = getattr(request.app.state, "policy_internal_token", None)
    header = request.headers.get("authorization", "")
    presented = header[len(_BEARER) :].strip() if header.lower().startswith(_BEARER) else ""
    # Compared in constant time, and refused whenever nothing is configured.
    if (
        configured is None
        or not configured.get_secret_value()
        or not hmac.compare_digest(presented.encode(), configured.get_secret_value().encode())
    ):
        raise Unauthorized(
            detail="A valid internal token is required",
            instance=request.url.path,
            type="internal_token_required",
        )
