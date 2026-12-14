"""Offline, deterministic filter of a previously reviewed MITRE STIX bundle."""

import argparse
import hashlib
import json
from collections import defaultdict
from pathlib import Path

EXTRA = {"T1041", "T1071.004", "T1059.004", "T1105", "T1548.001", "T1055.008", "T1021", "T1005"}
ORDER = [
    "Initial Access",
    "Execution",
    "Persistence",
    "Privilege Escalation",
    "Defense Evasion",
    "Credential Access",
    "Discovery",
    "Lateral Movement",
    "Collection",
    "Command and Control",
    "Exfiltration",
    "Impact",
]


def build(source: Path) -> dict:
    raw = source.read_bytes()
    items = {
        i["id"]: i
        for i in json.loads(raw)["objects"]
        if not i.get("revoked") and not i.get("x_mitre_deprecated")
    }
    relations = defaultdict(list)
    rows = []
    for o in items.values():
        if o.get("relationship_type") == "mitigates" and o["source_ref"] in items:
            m = items[o["source_ref"]]
            relations[o["target_ref"]].append(
                {"id": m["external_references"][0]["external_id"], "name": m["name"]}
            )
    for o in items.values():
        if o["type"] != "attack-pattern":
            continue
        code = o["external_references"][0]["external_id"]
        native = "Containers" in o.get("x_mitre_platforms", [])
        if not native and code not in EXTRA:
            continue
        original = [k["phase_name"] for k in o["kill_chain_phases"]]
        labels = {
            (
                "Defense Evasion"
                if s in ("stealth", "defense-impairment")
                else s.replace("-", " ").title().replace(" And ", " and ")
            )
            for s in original
        }
        rows.append(
            {
                "technique": code,
                "name": o["name"],
                "native": native,
                "tactics": [t for t in ORDER if t in labels],
                "phases": original,
                "mitigations": sorted(relations[o["id"]], key=lambda m: m["id"]),
            }
        )
    return {
        "version": next(
            x["x_mitre_version"] for x in items.values() if x["type"] == "x-mitre-collection"
        ),
        "sha256": hashlib.sha256(raw).hexdigest(),
        "tactics": ORDER,
        "techniques": sorted(rows, key=lambda x: x["technique"]),
    }


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("stix", type=Path)
    a = p.parse_args()
    Path("detection-engine/app/mitre/matrix_data.json").write_text(
        json.dumps(build(a.stix), ensure_ascii=False, indent=2) + "\n"
    )
