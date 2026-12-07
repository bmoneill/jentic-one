"""Shared fixtures for broker unit tests."""

from __future__ import annotations

from collections.abc import Iterator
from unittest.mock import AsyncMock, patch

import pytest


@pytest.fixture()
def load_material_spy() -> Iterator[AsyncMock]:
    """Stand in for ``CredentialRepository.load_material`` in resolver unit tests.

    Resolver unit tests patch ``list_by_vendor`` to return ``MagicMock``
    credentials whose material attributes are pre-set, so the material load is
    a no-op here; the spy lets tests assert which credentials it was asked for.
    The real query is covered by the broker integration tests.
    """
    with patch(
        "jentic_one.broker.services.credentials.resolver.CredentialRepository.load_material",
        new_callable=AsyncMock,
    ) as spy:
        yield spy


@pytest.fixture(autouse=True)
def decision_issued_audit() -> Iterator[AsyncMock]:
    """Stand in for the PDP's ``policy.decision_issued`` audit write.

    Unit tests build a ``Context`` without an events table, the same reason
    they patch ``emit_credential_access``. The write itself, and its join to
    ``credential.accessed``, is covered by the broker integration tests.
    """
    with patch(
        "jentic_one.broker.services.policy.pdp.emit_decision_issued",
        new_callable=AsyncMock,
        return_value="evt_decision",
    ) as spy:
        yield spy


@pytest.fixture(autouse=True)
def delivery_binding_check() -> Iterator[AsyncMock]:
    """Stand in for the PDP's re-derivation of the agent's bindings at delivery.

    Unit tests drive delivery with a mock ``Context`` and a selected
    credential, so the derivation (admin and control queries) has nothing to
    read. The check itself is pinned in ``test_policy_decision_point.py`` with a
    fake deriver and against real databases by the broker integration tests.
    """
    with patch(
        "jentic_one.broker.services.policy.pdp.InProcessPdp._check_binding",
        new_callable=AsyncMock,
        return_value=None,
    ) as spy:
        yield spy
