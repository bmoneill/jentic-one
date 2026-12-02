"""The policy decision point never reaches credential material.

The PDP (``broker/services/policy/`` and the execution authorizer) decides
which credential a call may use; credential delivery (load, refresh, decrypt,
inject) acts on that decision. Keeping the PDP's code away from the delivery
code is what lets a later phase run it as a separate service holding no
credential keys: a compromised PDP must not be able to read a secret.
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

from .conftest import SRC_ROOT

pytestmark = pytest.mark.arch

POLICY_DIR = SRC_ROOT / "broker" / "services" / "policy"
AUTHORIZER = SRC_ROOT / "broker" / "services" / "execution" / "authorization.py"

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
