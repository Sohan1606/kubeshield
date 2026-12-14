"""Lease ownership for scheduling. DB row claims still guard individual jobs."""

import socket
from datetime import datetime, timedelta, timezone
from uuid import uuid4

from kubernetes import client
from kubernetes.client.exceptions import ApiException


class Lease:
    def __init__(self, namespace: str) -> None:
        self.ns = namespace
        self.name = "kubeshield-response"
        self.owner = socket.gethostname() + "-" + str(uuid4())
        self.api = client.CoordinationV1Api()

    def renew(self) -> bool:
        now = datetime.now(timezone.utc)
        try:
            try:
                lease = self.api.read_namespaced_lease(self.name, self.ns, _request_timeout=4)
            except ApiException as exc:
                if exc.status != 404:
                    raise
                lease = client.V1Lease(
                    metadata=client.V1ObjectMeta(name=self.name),
                    spec=client.V1LeaseSpec(
                        holder_identity=self.owner, renew_time=now, lease_duration_seconds=45
                    ),
                )
                self.api.create_namespaced_lease(self.ns, lease, _request_timeout=4)
                return True
            s = lease.spec
            if (
                s.holder_identity != self.owner
                and s.renew_time
                and s.renew_time + timedelta(seconds=s.lease_duration_seconds or 45) > now
            ):
                return False
            s.holder_identity = self.owner
            s.renew_time = now
            s.lease_duration_seconds = 45
            self.api.replace_namespaced_lease(self.name, self.ns, lease, _request_timeout=4)
            return True
        except ApiException as e:
            if e.status == 409:
                return False
            raise
