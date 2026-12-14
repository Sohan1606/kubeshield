from .target import MANAGED, TIMEOUT, Target, checked


def quarantine(target: Target, info: dict) -> None:
    d = target.deployment()
    node = target.api.core.read_node(target.node, _request_timeout=TIMEOUT)
    labels = node.metadata.labels or {}
    if labels.get(MANAGED) != "true" or any(
        k in labels for k in ("node-role.kubernetes.io/control-plane", "node-role.kubernetes.io/master")
    ):
        raise ValueError("worker not enrolled")
    info.update(
        node=target.node,
        previous_unschedulable=bool(node.spec.unschedulable),
        replicas=d.spec.replicas,
        deployment=d.metadata.name,
    )
    target.isolate(True, info)
    if not node.spec.unschedulable:
        target.api.core.patch_node(
            target.node,
            checked(node) + [{"op": "add", "path": "/spec/unschedulable", "value": True}],
            _content_type="application/json-patch+json",
            _request_timeout=TIMEOUT,
        )
        info["cordoned"] = True
        target.checkpoint(info)
    target.api.apps.patch_namespaced_deployment(
        d.metadata.name,
        target.ns,
        checked(d) + [{"op": "add", "path": "/spec/replicas", "value": 0}],
        _content_type="application/json-patch+json",
        _request_timeout=TIMEOUT,
    )
    info["scaled_to_zero"] = True
