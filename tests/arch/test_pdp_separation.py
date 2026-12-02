"""The policy decision point never reaches credential material.

The PDP (``broker/services/policy/``: selection, authorization, use spend)
decides which credential a call may use; credential delivery
(``broker/services/credentials/``: load, refresh, decrypt, inject) acts on that
decision, and decides nothing. Keeping the PDP's code away from the delivery
code is what lets a later phase run it as a separate service holding no
credential keys: a compromised PDP must not be able to read a secret.
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

from .conftest import SRC_ROOT

pytestmark = pytest.mark.arch

CREDENTIALS_DIR = SRC_ROOT / "broker" / "services" / "credentials"
POLICY_DIR = SRC_ROOT / "broker" / "services" / "policy"
AUTHORIZER = SRC_ROOT / "broker" / "services" / "policy" / "authorization.py"

# Modules whose only purpose is turning a selected credential into material.
_DELIVERY_MODULES = frozenset(
    {
        "jentic_one.broker.core.injection",
        "jentic_one.broker.services.credentials.refresh",
        "jentic_one.shared.crypto",
    }
)
# Names that carry or read credential material wherever they are imported from.
_MATERIAL_NAMES = frozenset({"ResolvedCredential", "load_material", "inject_auth"})
# Calls that would deliver from inside the PDP.
# What only the policy decision point may use: delivery never derives grants,
# evaluates rules or spends a use.
_POLICY_MODULES = frozenset(
    {
        "jentic_one.broker.repos.credential_binding_resolver",
        "jentic_one.broker.repos.caching_credential_deriver",
        "jentic_one.broker.repos.agent_rule_evaluator",
        "jentic_one.broker.repos.binding_use_repo",
        "jentic_one.shared.auth.grant_policy",
        "jentic_one.broker.services.policy.authorization",
        "jentic_one.broker.services.policy.binding_use",
    }
)
_DELIVERY_CALLS = frozenset({"inject", "load", "load_material", "resolve", "decrypt"})


def _violations(path: Path, *, forbid_orchestrator: bool) -> list[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    found: list[str] = []
    forbidden = set(_DELIVERY_MODULES)
    if forbid_orchestrator:
        forbidden |= {
            "jentic_one.broker.services.credentials.orchestrator",
            "jentic_one.broker.services.credentials.resolver",
        }
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if any(alias.name == m or alias.name.startswith(m + ".") for m in forbidden):
                    found.append(f"{path}:{node.lineno} imports {alias.name}")
        elif isinstance(node, ast.ImportFrom):
            module = node.module or ""
            if any(module == m or module.startswith(m + ".") for m in forbidden):
                found.append(f"{path}:{node.lineno} imports from {module}")
            for alias in node.names:
                if alias.name in _MATERIAL_NAMES:
                    found.append(f"{path}:{node.lineno} imports {alias.name} from {module}")
        elif (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr in _DELIVERY_CALLS
        ):
            found.append(f"{path}:{node.lineno} calls .{node.func.attr}()")
    return found


def test_the_policy_package_reaches_no_credential_material() -> None:
    files = sorted(POLICY_DIR.rglob("*.py"))
    assert files, f"{POLICY_DIR} is missing"
    violations = [v for f in files for v in _violations(f, forbid_orchestrator=True)]
    assert not violations, "broker/services/policy must not load credential material:\n" + (
        "\n".join(violations)
    )


def test_the_execution_authorizer_selects_but_never_delivers() -> None:
    # The authorizer may select (metadata only, through CredentialService.select)
    # but must never load, decrypt or inject.
    violations = _violations(AUTHORIZER, forbid_orchestrator=False)
    assert not violations, "execution/authorization.py must not deliver credentials:\n" + (
        "\n".join(violations)
    )


def test_credential_delivery_makes_no_policy_decision() -> None:
    files = sorted(CREDENTIALS_DIR.rglob("*.py"))
    assert files, f"{CREDENTIALS_DIR} is missing"
    found: list[str] = []
    for path in files:
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                modules = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom):
                modules = [node.module or ""]
            else:
                continue
            found.extend(
                f"{path}:{node.lineno} imports {m}"
                for m in modules
                if any(m == p or m.startswith(p + ".") for p in _POLICY_MODULES)
            )
    assert not found, "broker/services/credentials must not decide policy:\n" + "\n".join(found)
