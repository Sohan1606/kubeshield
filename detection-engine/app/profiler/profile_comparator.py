from .profile_builder import DIMENSIONS, RESOURCES


def compare(a: dict, b: dict) -> dict:
    """Set deltas plus total-variation distance on normalized call frequencies."""
    change = {}
    for d in DIMENSIONS:
        before, after = set(a[d]), set(b[d])
        change[d] = {"added": sorted(after - before)[:64], "removed": sorted(before - after)[:64]}
    change["syscall_distance"] = round(
        0.5
        * sum(
            abs(
                a["syscalls"].get(k, 0) / max(a["samples"], 1)
                - b["syscalls"].get(k, 0) / max(b["samples"], 1)
            )
            for k in a["syscalls"].keys() | b["syscalls"].keys()
        ),
        4,
    )
    change["resources"] = {
        k: round(b["resources"][k]["mean"] - a["resources"][k]["mean"], 3)
        for k in RESOURCES
        if k in a["resources"] and k in b["resources"]
    }
    return change


def drift(profile: dict, previous: dict | None = None) -> None:
    d = profile["profile_data"]
    d["drift"] = compare(d["baseline"], d["current"])
    if previous:
        d["revision_drift"] = compare(previous["profile_data"]["baseline"], d["baseline"])
