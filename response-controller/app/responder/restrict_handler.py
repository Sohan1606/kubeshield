from .target import TIMEOUT, Target, checked


def restrict(target: Target, info: dict) -> None:
    d = target.deployment()
    # A running pod's securityContext is immutable. Tighten the owning template
    # for the next rollout. Never overwrite a custom Localhost profile.
    template = d.spec.template.spec
    sc = template.security_context
    profile = sc.seccomp_profile if sc else None
    if any(
        c.security_context
        and c.security_context.seccomp_profile
        and c.security_context.seccomp_profile.type == "Unconfined"
        for c in template.containers
    ):
        raise ValueError("container-level exception requires review")
    info.update(deployment=d.metadata.name, previous_seccomp=profile.type if profile else None)
    target.isolate(False, info)
    if profile and profile.type in ("RuntimeDefault", "Localhost"):
        info["seccomp"] = "already configured"
        return
    path = "/spec/template/spec/securityContext"
    value = {"type": "RuntimeDefault"}
    patch = checked(d) + [
        {
            "op": "add",
            "path": path + "/seccompProfile" if sc else path,
            "value": value if sc else {"seccompProfile": value},
        }
    ]
    target.api.apps.patch_namespaced_deployment(
        d.metadata.name,
        target.ns,
        patch,
        _content_type="application/json-patch+json",
        _request_timeout=TIMEOUT,
    )
    info["seccomp"] = "rollout requested"
