from __future__ import annotations

import json
from collections import Counter
from pathlib import Path

DATA = json.loads(Path(__file__).with_name("matrix_data.json").read_text())
TECHNIQUES = {t["technique"]: t for t in DATA["techniques"]}
CHAIN = {
    "Initial Access": "Delivery",
    "Execution": "Exploitation",
    "Persistence": "Installation",
    "Privilege Escalation": "Exploitation",
    "Defense Evasion": "Installation",
    "Credential Access": "Actions on objectives",
    "Discovery": "Reconnaissance",
    "Lateral Movement": "Exploitation",
    "Collection": "Actions on objectives",
    "Command and Control": "Command and control",
    "Impact": "Actions on objectives",
    "Exfiltration": "Actions on objectives",
}
HINTS = {
    "T1059.004": "Review the parent process, use a shell-free runtime image and restrict interactive access.",
    "T1059": "Compare this process lineage with the signed deployment and its approved entrypoint.",
    "T1611": "Check mount and namespace privileges. Remove host paths and use RuntimeDefault seccomp.",
    "T1609": "Review audit logs and restrict pods/exec and pods/attach to approved roles.",
    "T1552.001": "Inspect access policy and rotate exposed credentials if a read is confirmed.",
    "T1496": "Compare usage with resource limits and restrict external connections to approved destinations.",
    "T1046": "Inspect the peer map and enforce least-privilege network policies.",
    "T1078": "Validate this identity with the issuer and review the authorization decision.",
    "T1105": "Verify provenance of the executable and use immutable, signed images.",
    "T1021": "Review cross-namespace connectivity and restrict administration endpoints.",
    "T1055.008": "Check debugging authorization and drop unnecessary tracing capabilities.",
    "T1548.001": "Enforce no privilege escalation and review capability grants.",
    "T1071.004": "Review resolver logs and allow only designated DNS endpoints.",
    "T1041": "Verify outbound flow records before assuming any content was transferred.",
    "T1005": "Limit file access by workload identity; keep sensitive mounts read-only.",
}


def enrich(result: dict) -> dict:
    t = TECHNIQUES[result["technique"]]
    tactic = t["tactics"][0]
    return dict(
        **result,
        attack_name=t["name"],
        tactic=tactic,
        phase=CHAIN[tactic],
        mitigations=t["mitigations"],
        recommendation=HINTS.get(
            t["technique"], "Review affected workload privileges and the ATT&CK mitigation list."
        ),
        attack_url="https://attack.mitre.org/techniques/" + t["technique"].replace(".", "/") + "/",
    )


def coverage(
    enabled: set[str], counts: Counter, profile_enabled: bool = True, deep: bool = False
) -> dict:
    behavioral = {"T1059", "T1496", "T1046", "T1005", "T1071.004"} if profile_enabled else set()
    if deep:
        behavioral.add("T1021")
    techniques = [
        {**t, "covered": k in enabled | behavioral, "count": counts[k]} for k, t in TECHNIQUES.items()
    ]
    return {
        "version": DATA["version"],
        "tactics": DATA["tactics"],
        "techniques": techniques,
        "covered": sum(t["covered"] for t in techniques),
        "total": len(techniques),
    }
