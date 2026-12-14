from __future__ import annotations

from typing import Any, Callable

from kubernetes import client
from kubernetes.client.exceptions import ApiException

from kscore.settings import PROTECTED, Settings

MANAGED = "kubeshield.ai/managed"
ISOLATE = "kubeshield.ai/isolation"
TIMEOUT = (2, 5)


class Cluster:
    def __init__(self) -> None:
        self.core = client.CoreV1Api()
        self.apps = client.AppsV1Api()
        self.net = client.NetworkingV1Api()
        self.custom = client.CustomObjectsApi()


def checked(item: Any) -> list[dict]:
    return [
        {"op": "test", "path": "/metadata/uid", "value": item.metadata.uid},
        {"op": "test", "path": "/metadata/resourceVersion", "value": item.metadata.resource_version},
    ]


def owner(item: Any, kind: str) -> Any:
    for ref in item.metadata.owner_references or []:
        if ref.controller and ref.kind == kind:
            return ref
    raise ValueError("unsupported workload controller")


class Target:
    """Resolve every mutation from the current cluster, not an event-supplied owner."""

    def __init__(
        self, api: Cluster, cfg: Settings, t: dict, checkpoint: Callable[[dict], None] | None = None
    ) -> None:
        self.api = api
        self.checkpoint = checkpoint or (lambda _: None)
        self.t = t
        p = t["pod_info"]
        ns = self.ns = p["namespace"]
        self.name = p["pod"]
        if ns not in cfg.allow_ns or ns in PROTECTED | {cfg.namespace}:
            raise ValueError("namespace excluded")
        pod = self.pod = api.core.read_namespaced_pod(self.name, ns, _request_timeout=TIMEOUT)
        if (
            pod.metadata.uid != p["pod_uid"]
            or pod.spec.node_name != p["node"]
            or (pod.metadata.labels or {}).get(MANAGED) != "true"
            or pod.spec.host_network
            or pod.spec.host_pid
            or pod.spec.host_ipc
            or pod.metadata.deletion_timestamp
        ):
            raise ValueError("pod identity or opt-in mismatch")
        if pod.spec.priority_class_name in ("system-node-critical", "system-cluster-critical"):
            raise ValueError("critical workload")
        container = next((c for c in pod.spec.containers if c.name == p["container"]), None)
        live = next((c for c in pod.status.container_statuses or [] if c.name == p["container"]), None)
        if (
            not container
            or not live
            or (live.container_id or "").split("://")[-1] != p["container_id"]
            or p["image"] not in (container.image, live.image)
        ):
            raise ValueError("container identity mismatch")
        self.image = container.image
        self.node = pod.spec.node_name
        self.uid = pod.metadata.uid

    def deployment(self) -> Any:
        ref = owner(self.pod, "ReplicaSet")
        rs = self.api.apps.read_namespaced_replica_set(ref.name, self.ns, _request_timeout=TIMEOUT)
        if rs.metadata.uid != ref.uid:
            raise ValueError("replica owner changed")
        ref = owner(rs, "Deployment")
        d = self.api.apps.read_namespaced_deployment(ref.name, self.ns, _request_timeout=TIMEOUT)
        if d.metadata.uid != ref.uid or (d.metadata.labels or {}).get(MANAGED) != "true":
            raise ValueError("deployment not enrolled")
        # Do not modify a newer rollout based on telemetry from its predecessor.
        if d.metadata.name != self.t["pod_info"]["workload"] or not any(
            c.name == self.t["pod_info"]["container"] and c.image == self.image
            for c in d.spec.template.spec.containers
        ):
            raise ValueError("deployment revision changed")
        return d

    def isolate(self, deny: bool, info: dict) -> None:
        name = "ks-" + self.uid
        selector = {"matchLabels": {ISOLATE: self.uid}}
        spec = {
            "podSelector": selector,
            "policyTypes": ["Ingress", "Egress"] if deny else ["Egress"],
            "egress": []
            if deny
            else [
                {
                    "to": [
                        {
                            "namespaceSelector": {
                                "matchLabels": {"kubernetes.io/metadata.name": "kube-system"}
                            },
                            "podSelector": {"matchLabels": {"k8s-app": "kube-dns"}},
                        }
                    ],
                    "ports": [{"port": 53, "protocol": p} for p in ("UDP", "TCP")],
                }
            ],
        }
        obj = {
            "apiVersion": "networking.k8s.io/v1",
            "kind": "NetworkPolicy",
            "metadata": {
                "name": name,
                "namespace": self.ns,
                "labels": {MANAGED: "true"},
                "ownerReferences": [
                    {"apiVersion": "v1", "kind": "Pod", "name": self.name, "uid": self.uid}
                ],
            },
            "spec": spec,
        }
        info.update(policy=name, previous_isolation=self.pod.metadata.labels.get(ISOLATE))
        self.checkpoint(info)
        try:
            self.api.net.create_namespaced_network_policy(self.ns, obj, _request_timeout=TIMEOUT)
        except ApiException as exc:
            if exc.status != 409:
                raise
            existing = self.api.net.read_namespaced_network_policy(
                name, self.ns, _request_timeout=TIMEOUT
            )
            if not any(ref.uid == self.uid for ref in existing.metadata.owner_references or []):
                raise ValueError("foreign policy") from exc
            if not deny and "Ingress" in existing.spec.policy_types:
                raise ValueError("cannot relax isolation automatically") from exc
            obj["metadata"]["resourceVersion"] = existing.metadata.resource_version
            self.api.net.replace_namespaced_network_policy(name, self.ns, obj, _request_timeout=TIMEOUT)
        annotations = dict(self.pod.metadata.annotations or {})
        annotations["kubeshield.ai/threat"] = self.t["id"]
        patch = checked(self.pod) + [
            {"op": "add", "path": "/metadata/labels/kubeshield.ai~1isolation", "value": self.uid},
            {"op": "add", "path": "/metadata/annotations", "value": annotations},
        ]
        self.api.core.patch_namespaced_pod(
            self.name,
            self.ns,
            patch,
            _content_type="application/json-patch+json",
            _request_timeout=TIMEOUT,
        )
        info["pod_annotated"] = True
        self.checkpoint(info)
