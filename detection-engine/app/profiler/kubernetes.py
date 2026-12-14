"""Project SQL-authoritative, immutable revision identities into namespaced CRs."""

from __future__ import annotations

import json

from kubernetes.client import CustomObjectsApi
from kubernetes.client.exceptions import ApiException

from .profile_builder import public


def crd(profile: dict, namespace: str) -> dict:
    item = public(profile)
    return {
        "apiVersion": "kubeshield.ai/v1",
        "kind": "ApplicationProfile",
        "metadata": {
            "name": item["name"],
            "namespace": namespace,
            "labels": {"app.kubernetes.io/managed-by": "kubeshield"},
        },
        "spec": {
            "workloadName": item["workload_name"],
            "namespace": item["namespace"],
            "container": item["container"],
            "revision": item["revision"],
            "version": item["version"],
            "profile": item["profile_data"],
        },
    }


def publish(client: CustomObjectsApi, profile: dict, namespace: str) -> None:
    body = crd(profile, namespace)
    name = profile["name"]
    if len(json.dumps(body, ensure_ascii=False).encode()) > 800_000:
        raise ValueError("oversize ApplicationProfile")
    args = ("kubeshield.ai", "v1", namespace, "applicationprofiles")
    try:
        current = client.get_namespaced_custom_object(*args, name, _request_timeout=4)
    except ApiException as e:
        if e.status != 404:
            raise
        client.create_namespaced_custom_object(*args, body, _request_timeout=4)
        return
    if current["metadata"].get("labels", {}).get("app.kubernetes.io/managed-by") != "kubeshield":
        raise ValueError("CR ownership conflict")
    body["metadata"]["resourceVersion"] = current["metadata"]["resourceVersion"]
    client.replace_namespaced_custom_object(*args, name, body, _request_timeout=4)
