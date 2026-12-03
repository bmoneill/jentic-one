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
REPOS_DIR = SRC_ROOT / "broker" / "repos"
# The policy side's data access: grants, bindings and rules. They stay in the
# repos layer (the only place broker code may touch the DB) but, like the
# policy package, must never reach credential material.
POLICY_REPOS = (
    "credential_binding_resolver.py",
    "caching_credential_deriver.py",
    "agent_rule_evaluator.py",
    "binding_use_repo.py",
)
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


def test_the_policy_repositories_reach_no_credential_material() -> None:
    violations = [
        v for name in POLICY_REPOS for v in _violations(REPOS_DIR / name, forbid_orchestrator=True)
    ]
    assert not violations, "policy-side repos must not load credential material:\n" + (
        "\n".join(violations)
    )


# What a route may take from the policy package: the PDP protocol and the data
# it exchanges, plus hold filing (it needs the review link the route builds, so
# it joins the protocol when the PDP can run elsewhere). Never the selection,
# binding derivation, rule evaluation or use-spend code behind them.
_ROUTER_POLICY_ALLOWED: dict[str, frozenset[str] | None] = {
    "jentic_one.broker.services.policy.pdp": None,
    "jentic_one.broker.services.policy.handle": None,
    "jentic_one.broker.services.policy.holds": None,
    "jentic_one.broker.services.policy.authorization": frozenset({"ExecutionAuthorization"}),
}


def test_routes_reach_policy_only_through_the_decision_point() -> None:
    found: list[str] = []
    for path in sorted((SRC_ROOT / "broker" / "web" / "routers").rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if not isinstance(node, ast.ImportFrom) or not node.module:
                continue
            if not node.module.startswith("jentic_one.broker.services.policy"):
                continue
            if node.module == "jentic_one.broker.services.policy":
                found.append(f"{path}:{node.lineno} imports from the package root")
                continue
            if node.module not in _ROUTER_POLICY_ALLOWED:
                found.append(f"{path}:{node.lineno} imports {node.module}")
                continue
            names = _ROUTER_POLICY_ALLOWED[node.module]
            if names is not None:
                found.extend(
                    f"{path}:{node.lineno} imports {a.name} from {node.module}"
                    for a in node.names
                    if a.name not in names
                )
    assert not found, "routes must ask the PolicyDecisionPoint, not policy internals:\n" + (
        "\n".join(found)
    )
