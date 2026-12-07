"""Render-only assertions for the split policy deployment (``global.policy.enabled``).

No cluster needed: these shell out to ``helm template`` and skip cleanly when
helm is absent. What they pin is the security shape of the split, not YAML
trivia: which pod holds which key, which database role each connects as, who
may reach the policy service, and that the grants a split needs are the same
ones the local setup and the tests use.
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest
import yaml

pytestmark = pytest.mark.smoke

CHART_DIR = Path(__file__).resolve().parents[2] / "deploy" / "helm" / "jentic-one"
REPO_ROOT = CHART_DIR.parents[2]

_SPLIT = (
    "--set",
    "global.policy.enabled=true",
    "--set",
    "global.policy.existingSecret=policy-keys",
    "--set",
    "broker.enabled=true",
)
_GENERATED = (
    "--set",
    "global.appSecrets.generate=true",
    "--set",
    "global.postgresql.enabled=true",
    "--set",
    "postgresql.enabled=true",
    "--set",
    "postgresql.auth.password=pg-superuser",  # pragma: allowlist secret
)


def _render(*args: str) -> list[dict[str, Any]]:
    if shutil.which("helm") is None:
        pytest.skip("helm not installed")
    result = subprocess.run(
        ["helm", "template", "jentic", str(CHART_DIR), *args],
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert result.returncode == 0, result.stderr
    return [doc for doc in yaml.safe_load_all(result.stdout) if doc]


def _deployment(docs: list[dict[str, Any]], name: str) -> dict[str, Any]:
    (found,) = (
        d
        for d in docs
        if d["kind"] == "Deployment" and d["metadata"]["labels"]["app.kubernetes.io/name"] == name
    )
    return found


def _env(deployment: dict[str, Any]) -> dict[str, dict[str, Any]]:
    container = deployment["spec"]["template"]["spec"]["containers"][0]
    return {e["name"]: e for e in container.get("env") or []}


def _secret_key(entry: dict[str, Any]) -> tuple[str, str]:
    ref = entry["valueFrom"]["secretKeyRef"]
    return ref["name"], ref["key"]


def test_off_by_default_nothing_changes() -> None:
    docs = _render("--set", "broker.enabled=true")

    assert not [
        d
        for d in docs
        if d["metadata"].get("labels", {}).get("app.kubernetes.io/name") in ("policy",)
    ]
    env = _env(_deployment(docs, "broker"))
    assert not [name for name in env if name.startswith("JENTIC__POLICY__")]
    assert env["JENTIC__DATABASES__ADMIN__USER"]["value"] == "admin_user"


def test_the_broker_goes_remote_and_pins_only_the_public_key() -> None:
    env = _env(_deployment(_render(*_SPLIT), "broker"))

    assert env["JENTIC__POLICY__MODE"]["value"] == "remote"
    assert env["JENTIC__POLICY__URL"]["value"] == "http://jentic-policy:8000"
    assert _secret_key(env["JENTIC__POLICY__INTERNAL_TOKEN"]) == ("policy-keys", "internal-token")
    assert _secret_key(env["JENTIC__POLICY__DECISION_VERIFICATION__0__SPKI_PEM"]) == (
        "policy-keys",
        "decision-verification-key.pem",
    )
    assert env["JENTIC__POLICY__DECISION_VERIFICATION__0__KID"]["value"] == "decision-1"
    # The broker never holds the private half.
    assert not [name for name in env if "DECISION_SIGNING" in name]


def test_the_policy_service_holds_the_private_key_and_no_credential_material() -> None:
    docs = _render(*_SPLIT, *_GENERATED)
    policy = _deployment(docs, "policy")
    env = _env(policy)
    spec = policy["spec"]["template"]["spec"]

    assert _secret_key(env["JENTIC__POLICY__DECISION_SIGNING__0__PRIVATE_KEY_PEM"]) == (
        "policy-keys",
        "decision-signing-key.pem",
    )
    assert not [name for name in env if "DECISION_VERIFICATION" in name]
    # No encryption keyset, no config file, and none of the admin secrets.
    assert "JENTIC_CONFIG_FILE" not in env
    assert not [v for v in spec.get("volumes") or [] if v["name"] == "jentic-app-secrets"]
    refs = {_secret_key(e)[1] for e in env.values() if "valueFrom" in e}
    assert refs == {
        "internal-token",
        "decision-signing-key.pem",
        "db-password-policy",
    }
    container = spec["containers"][0]
    assert container["readinessProbe"]["httpGet"]["path"] == "/ready"


def test_each_process_connects_as_its_own_database_role() -> None:
    docs = _render(*_SPLIT, *_GENERATED)

    for name, role in (("broker", "broker_user"), ("policy", "policy_user")):
        env = _env(_deployment(docs, name))
        for surface in ("ADMIN", "CONTROL", "REGISTRY"):
            assert env[f"JENTIC__DATABASES__{surface}__USER"]["value"] == role
            assert _secret_key(env[f"JENTIC__DATABASES__{surface}__PASSWORD"])[1] == (
                f"db-password-{name}"
            )
    # The app keeps its per-surface roles.
    app_env = _env(_deployment(docs, "app"))
    assert app_env["JENTIC__DATABASES__ADMIN__USER"]["value"] == "admin_user"


def test_the_bundled_database_creates_both_roles_and_grants_them_after_migrating() -> None:
    docs = _render(*_SPLIT, *_GENERATED)

    secret = next(
        d for d in docs if d["kind"] == "Secret" and d["metadata"]["name"].endswith("-app-secrets")
    )
    assert {"db-password-broker", "db-password-policy"} <= set(secret["data"])

    statefulset = next(d for d in docs if d["kind"] == "StatefulSet")
    pg_env = {e["name"] for e in statefulset["spec"]["template"]["spec"]["containers"][0]["env"]}
    assert {"PGINIT_PASSWORD_BROKER", "PGINIT_PASSWORD_POLICY"} <= pg_env

    init = next(d for d in docs if d["metadata"]["name"] == "jentic-pg-init")
    script = init["data"]["init-schemas.sh"]
    assert "role='broker_user'" in script
    assert "role='policy_user'" in script

    job = next(
        d for d in docs if d["kind"] == "Job" and d["metadata"]["name"] == "jentic-surface-grants"
    )
    hooks = job["metadata"]["annotations"]
    assert hooks["helm.sh/hook"] == "post-install,post-upgrade"
    migrate = next(
        d for d in docs if d["kind"] == "Job" and d["metadata"]["name"] == "jentic-migrate"
    )
    assert int(hooks["helm.sh/hook-weight"]) > int(
        migrate["metadata"]["annotations"]["helm.sh/hook-weight"]
    )


def test_the_chart_ships_the_same_grants_as_the_local_setup() -> None:
    docs = _render(*_SPLIT, *_GENERATED)
    shipped = next(
        d
        for d in docs
        if d["kind"] == "ConfigMap" and d["metadata"]["name"] == "jentic-surface-grants"
    )["data"]["surface-grants.sql"]

    assert shipped == (REPO_ROOT / "docker" / "local-setup" / "surface-grants.sql").read_text()


def test_no_grants_job_without_the_bundled_database_or_the_split() -> None:
    assert not [d for d in _render(*_SPLIT) if d["metadata"]["name"] == "jentic-surface-grants"]
    assert not [
        d
        for d in _render("--set", "broker.enabled=true", *_GENERATED)
        if d["metadata"]["name"] == "jentic-surface-grants"
    ]


def test_only_the_broker_may_reach_the_policy_service() -> None:
    docs = _render(
        *_SPLIT,
        "--set",
        "networkPolicy.enabled=true",
        "--set",
        "networkPolicy.restrictEgress=true",
        "--set",
        "networkPolicy.allowFromNamespaces={ingress-nginx}",
    )
    spec = next(
        d for d in docs if d["kind"] == "NetworkPolicy" and d["metadata"]["name"] == "jentic-policy"
    )["spec"]

    (rule,) = spec["ingress"]
    (source,) = rule["from"]
    assert source == {
        "podSelector": {
            "matchLabels": {
                "app.kubernetes.io/name": "broker",
                "app.kubernetes.io/instance": "jentic",
            }
        }
    }
    # DNS and the database; no other pod of the release.
    destinations = [t for e in spec["egress"] for t in e["to"]]
    assert {"podSelector": {"matchLabels": {"app.kubernetes.io/instance": "jentic"}}} not in (
        destinations
    )
    assert any(
        d.get("podSelector", {}).get("matchLabels", {}).get("app.kubernetes.io/name")
        == "postgresql"
        for d in destinations
    )


def test_the_secret_is_required_at_install_but_not_for_an_offline_render() -> None:
    docs = _render("--set", "global.policy.enabled=true", "--set", "broker.enabled=true")

    env = _env(_deployment(docs, "broker"))
    assert env["JENTIC__POLICY__INTERNAL_TOKEN"]["valueFrom"]["secretKeyRef"]["name"] == (
        "REQUIRED-AT-INSTALL"
    )
