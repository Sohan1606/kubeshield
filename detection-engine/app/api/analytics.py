from __future__ import annotations

import csv
import io
import statistics
from collections import Counter, defaultdict
from datetime import datetime, timezone

from reportlab.lib.colors import HexColor
from reportlab.lib.pagesizes import A4
from reportlab.pdfgen import canvas

LEVELS = ("Critical", "High", "Medium", "Low")


def level(s: float) -> str:
    return LEVELS[0 if s >= 9 else 1 if s >= 6 else 2 if s >= 3 else 3]


def average(values: list[float]) -> float | None:
    return round(statistics.mean(values), 3) if values else None


def analyze(snapshot: dict, hours: int, now: float) -> dict:
    rows = snapshot["threats"]
    pods = snapshot["pods"]
    active = [r for r in rows if r["status"] in ("open", "escalated")]
    counts = Counter(level(t["severity"]) for t in active)
    impacted = defaultdict(float)
    nodes: dict[str, dict] = {}
    for p in pods:
        node = nodes.setdefault(p["node"], {"node": p["node"], "pods": 0, "alerts": 0, "max": 0})
        node["pods"] += 1
    for t in active:
        pod = t["pod_uid"]
        impacted[pod] = max(impacted[pod], t["severity"])
        node = nodes.setdefault(t["node"], {"node": t["node"], "pods": 0, "alerts": 0, "max": 0})
        node["alerts"] += 1
        node["max"] = max(node["max"], t["severity"])
    n = max(1, len(pods))
    penalty = sum(impacted[p["pod_uid"]] ** 1.3 for p in pods if p["pod_uid"] in impacted)
    health = max(0, round(100 - 5 * penalty / n)) if pods else None
    posture = Counter(
        "critical"
        if impacted[p["pod_uid"]] >= 9
        else "at_risk"
        if impacted[p["pod_uid"]] > 0
        else "clear"
        for p in pods
    )
    bins = 24 if hours <= 24 else (28 if hours <= 168 else 30)
    span = hours * 3600
    start = now - span
    trend = [
        {"time": start + i * span / bins, "total": 0, **dict.fromkeys(LEVELS, 0)} for i in range(bins)
    ]
    for t in rows:
        row = trend[min(bins - 1, max(0, int((t["timestamp"] - start) / span * bins)))]
        row["total"] += 1
        row[level(t["severity"])] += 1
    times = [max(0, t["detected_at"] - t["timestamp"]) for t in rows]
    responses = [
        max(0, t["responded_at"] - t["detected_at"])
        for t in rows
        if t["responded_at"] is not None
        and t["response_status"] in ("requested", "notified", "logged", "simulated")
    ]
    reviewed = sum(
        t["status"] in ("acknowledged", "false_positive", "escalated", "whitelisted") for t in rows
    )
    return {
        "time": now,
        "hours": hours,
        "health": health,
        "pods": len(pods),
        "nodes": sorted(nodes.values(), key=lambda v: v["node"]),
        "severity": {k: counts[k] for k in LEVELS},
        "posture": {k: posture[k] for k in ("critical", "at_risk", "clear")},
        "active": len(active),
        "total": len(rows),
        "trend": trend,
        "namespaces": Counter(t["namespace"] for t in rows).most_common(8),
        "workloads": Counter(t["namespace"] + "/" + t["workload"] for t in rows).most_common(8),
        "available_namespaces": snapshot["namespaces"],
        "mttd": average(times),
        "mttr": average(responses),
        "false_positive_rate": round(
            100 * sum(t["status"] == "false_positive" for t in rows) / reviewed, 1
        )
        if reviewed
        else None,
        "reviewed": reviewed,
        "partial": snapshot["partial"],
        "response_count": len(responses),
    }


def utc(t: float) -> str:
    return datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%d %H:%M:%S") + " UTC"


def safe_cell(x: object) -> str:
    s = str(x)
    return (
        "'" + s
        if s.lstrip().startswith(("=", "+", "-", "@")) or s.startswith(("\t", "\n", "\r"))
        else s
    )


def csv_report(rows: list[dict]) -> bytes:
    out = io.StringIO(newline="")
    keys = [
        "id",
        "timestamp",
        "title",
        "namespace",
        "pod",
        "workload",
        "severity",
        "technique",
        "status",
        "response_action",
        "response_status",
        "source",
    ]
    w = csv.writer(out)
    w.writerow(keys)
    for row in rows:
        w.writerow([safe_cell(row[k] if k != "timestamp" else utc(row[k])) for k in keys])
    return out.getvalue().encode("utf-8-sig")


def pdf_report(data: dict, rows: list[dict], demo: bool) -> bytes:
    out = io.BytesIO()
    pdf = canvas.Canvas(out, pagesize=A4)
    pdf.setTitle("KubeShield AI | Runtime security report")

    def line(y: int, x: int, s: str, size: int = 9, color: str = "#26314B", bold: bool = False) -> None:
        pdf.setFillColor(HexColor(color))
        pdf.setFont("Helvetica-Bold" if bold else "Helvetica", size)
        pdf.drawString(x, y, s)

    def header(n: int) -> None:
        pdf.setFillColor(HexColor("#18243B"))
        pdf.rect(0, 760, 596, 84, fill=True, stroke=False)
        line(800, 36, "KubeShield AI     /     Runtime security", 17, "#FFFFFF", True)
        line(
            778,
            36,
            f"{utc(data['time'])}   -   Last {data['hours']} hours   -   "
            + ("TRAINING DATA" if demo else "INTERNAL"),
            10,
            "#CBD5EF",
        )
        line(
            26,
            36,
            f"Observed telemetry only. Not a compliance certification.     {'Truncated to reporting limit.' if data['partial'] else ''}",
        )
        line(26, 522, f"{n:03d}", 10)

    header(1)
    line(718, 36, "Security posture", 19, bold=True)
    for i, (k, v) in enumerate(
        (
            ("Health / 100", data["health"]),
            ("Detections", data["total"]),
            ("Active", data["active"]),
            ("Observed pods", data["pods"]),
        )
    ):
        x = 36 + i * 136
        line(686, x, k)
        line(657, x, str(v if v is not None else "-"), 23, "#534A9D", True)
    line(622, 36, "    /    ".join(f"{k}: {v}" for k, v in data["severity"].items()), 11, bold=True)
    line(
        599,
        36,
        f"MTTD (s): {data['mttd']}       MTTR (s): {data['mttr']}       False-positive rate (% reviewed): {data['false_positive_rate']}",
    )
    line(557, 36, "Detection register", 15, bold=True)
    n = 1
    y = 525
    for t in rows:
        if y < 76:
            pdf.showPage()
            n += 1
            header(n)
            y = 720
        line(y, 36, utc(t["timestamp"])[:16], 8)
        line(y, 128, f"{t['severity']:4.1f}", 9, "#AD435A", True)
        line(y, 165, t["title"][:47], 9, bold=True)
        line(y, 440, t["technique"])
        line(y, 498, t["status"][:13], 8)
        line(
            y - 13,
            128,
            f"{t['namespace']}/{t['pod']}"[:48]
            + "   |   "
            + t["response_action"]
            + " / "
            + t["response_status"],
            8,
            "#637293",
        )
        y -= 31
    pdf.save()
    return out.getvalue()
