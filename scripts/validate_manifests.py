"""Offline Helm/Kustomize validation, including opt-in paths. Never applies or talks to a cluster."""

from __future__ import annotations

import base64
import os
import secrets
import subprocess
from pathlib import Path

import jsonschema
import kubernetes_validate
import yaml

ROOT = Path(__file__).resolve().parents[1]
CHART = ROOT / "deploy/helm/kubeshield"
BASE = ROOT / "deploy/kustomize/base/platform.yaml"


def render(extra: dict, *, rejected: bool = False) -> str:
    cmd = ["helm", "template", "kubeshield", str(CHART), "--include-crds", "-f", "-"]
    res = subprocess.run(
        cmd,
        input=yaml.safe_dump(extra),
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=40,
    )
    if rejected:
        if res.returncode == 0:
            raise AssertionError("Unsafe settings were accepted")
        return ""
    if res.returncode:
        # Never echo a template's secret values or Helm's rendered output.
        raise RuntimeError("Helm rendering failed; inspect the chart with non-sensitive inputs")
    return res.stdout


def objects(raw: str) -> list[dict]:
    return [item for item in yaml.safe_load_all(raw) if item]


def check(name: str, raw: str) -> list[dict]:
    docs = objects(raw)
    ids = set()
    schemas = {
        r["spec"]["names"]["kind"]: r["spec"]["versions"][0]["schema"]["openAPIV3Schema"]
        for r in docs
        if r["kind"] == "CustomResourceDefinition"
    }
    for r in docs:
        k = r["kind"]
        key = (r["apiVersion"], k, r["metadata"].get("namespace"), r["metadata"]["name"])
        assert key not in ids, key
        ids.add(key)
        if r["apiVersion"] == "kubeshield.ai/v1":
            jsonschema.Draft4Validator(schemas[k]).validate(r)
        else:
            kubernetes_validate.validate(r, desired_version="1.33.0", strict=True)
        if k in ("Deployment", "DaemonSet", "StatefulSet", "Job"):
            template = r["spec"]["template"]["spec"]
            assert (
                template["securityContext"]["runAsNonRoot"]
                and template["securityContext"]["runAsUser"] > 0
            ), key
            for c in template["containers"]:
                assert c["securityContext"]["readOnlyRootFilesystem"], key
                assert c["resources"]["limits"].keys() >= {"cpu", "memory"}, key
                assert "ALL" in c["securityContext"]["capabilities"]["drop"], key
        if k == "ConfigMap" and r["metadata"]["name"] == "kubeshield-config":
            assert all(isinstance(v, str) for v in r["data"].values())
    print(f"{name}: {len(ids)} objects checked")
    return docs


def check_compose_mounts() -> None:
    # Compose accepts an unquoted comma-separated flow list as several paths.
    # The daemon then rejects noexec, mode=1777, etc. as relative mount points.
    config = yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
    expected = ["/tmp:rw,noexec,nosuid,size=128m,mode=1777"]
    if config["x-runtime"].get("tmpfs") != expected:
        raise ValueError("Quote the entire /tmp mount including all options as one YAML string")
    for name, service in config["services"].items():
        if service.get("read_only") and service.get("tmpfs") != expected:
            raise ValueError(f"Expected one hardened /tmp mount for {name}")


def main() -> None:
    os.chdir(ROOT)
    check_compose_mounts()
    subprocess.run(["helm", "lint", "--strict", str(CHART)], check=True, timeout=45)
    files = CHART / "files"
    assert (files / "10-runtime.sh").read_bytes() == (
        ROOT / "deploy/database/10-runtime.sh"
    ).read_bytes()
    assert {p.name: p.read_bytes() for p in (files / "rules").glob("*.yaml")} == {
        p.name: p.read_bytes() for p in (ROOT / "rules").glob("*.yaml")
    }
    default = render({})
    assert objects(default) == objects(BASE.read_text()), "stale Kustomize base: make render"
    docs = check("base", default)
    assert not any(r["kind"] in ("Secret", "ValidatingWebhookConfiguration") for r in docs)
    assert len([r for r in docs if r["kind"] == "CustomResourceDefinition"]) == 3
    assert not any(r["kind"] == "Role" and r["metadata"]["name"] == "kubeshield-enforce" for r in docs)
    for overlay in ["dev", "staging", "prod"]:
        output = subprocess.check_output(
            ["kubectl", "kustomize", str(ROOT / "deploy/kustomize/overlays" / overlay)],
            text=True,
            timeout=30,
        )
        side = check(overlay, output)
        conf = next(
            r["data"]
            for r in side
            if r["kind"] == "ConfigMap" and r["metadata"]["name"] == "kubeshield-config"
        )
        assert conf["KS_ENFORCE"] == "false"
        assert conf["KS_ALLOW_FIXTURES"] == ("true" if overlay == "dev" else "false")
    kind = check(
        "isolated-test",
        render(
            {
                "agent": {"enabled": False},
                "createNamespace": False,
                "storage": {"kafka": {"enabled": False}},
                "detection": {"hpa": False, "replicas": 1, "fixtures": True},
                "pullPolicy": "Never",
            }
        ),
    )
    assert not any(
        r["kind"] == "DaemonSet" or r["metadata"]["name"].endswith("-ebpf-agent") for r in kind
    )
    check("simulator", (ROOT / "attack-simulator/k8s-manifest.yaml").read_text())
    # Values used for schema validation only, not valid TLS trust or a deployment recipe.
    locked = {
        "response": {
            "enforce": True,
            "namespaces": ["workload-test"],
            "allowNodeCordon": True,
            "allowImageBlock": True,
            "webhookSecret": "test-webhook",
            "admission": True,
            "maxTier": 4,
            "caBundle": base64.b64encode(b"schema-only").decode(),
            "captureLogs": True,
            "credentialsSecret": "evidence-test",
        },
        "network": {"responseDestinations": ["192.0.2.55/32"]},
        "jwt": {"publicKeyConfigMap": "test-issuer", "issuer": "https://example.invalid"},
        "storage": {"className": "sample"},
        "detection": {"modelClaim": "test-volume", "enableModels": True},
        "agent": {"seccompLocalhost": "profiles/agent.json"},
        "otlpEndpoint": "https://example.invalid:4318",
        "secrets": {
            "createDataSecrets": True,
            **{s: secrets.token_hex(32) for s in ["ownerPassword", "redisPassword", "dbPassword"]},
        },
    }
    optional = check("optional-schema-only", render(locked))
    assert len([x for x in optional if x["kind"] == "Secret"]) == 3
    for invalid in [
        {"response": {"enforce": True}},
        {"response": {"enforce": True, "namespaces": ["kube-system"], "maxTier": 2}},
        {
            "response": {"enforce": True, "namespaces": ["workload-test"]},
            "detection": {"fixtures": True},
        },
        {"response": {"admission": True}},
        {"network": {"apiCIDRs": []}},
        {"network": {"apiCIDRs": ["0.0.0.0/0"]}},
        {"detection": {"enableModels": True}},
        {"secrets": {"createDataSecrets": True}},
        {"agent": {"uid": 0}},
    ]:
        render(invalid, rejected=True)
    print("9 unsafe Helm configurations rejected; no apply performed")


if __name__ == "__main__":
    main()
