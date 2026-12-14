from typing import Any

from kubernetes import client

from .target import TIMEOUT, Target


def terminate(target: Target, store: Any, info: dict) -> None:
    # The block must commit before the scheduler can create a replacement.
    store.block_image(target.image, target.t["id"])
    info["blocked_image"] = target.image
    target.checkpoint(info)
    opts = client.V1DeleteOptions(
        grace_period_seconds=0,
        preconditions=client.V1Preconditions(
            uid=target.uid, resource_version=target.pod.metadata.resource_version
        ),
    )
    target.api.core.delete_namespaced_pod(target.name, target.ns, body=opts, _request_timeout=TIMEOUT)
    info["deletion_requested"] = True
