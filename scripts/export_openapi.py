"""Export an offline OpenAPI contract without starting services or opening API docs in production."""

from __future__ import annotations

import json
from pathlib import Path

from app.main import create

from kscore.settings import Settings


def main() -> None:
    app = create(Settings(mode="demo", db_url="sqlite://"))
    try:
        doc = app.openapi()
    finally:
        app.state.store.close()
    doc["components"]["securitySchemes"] = {
        "Bearer": {
            "type": "http",
            "scheme": "bearer",
            "description": "Verified RS256 identity token or reviewed Kubernetes service account token",
        },
        "Session": {"type": "apiKey", "in": "cookie", "name": "__Host-ks"},
    }
    for path, ops in doc["paths"].items():
        for verb, op in ops.items():
            if not path.startswith("/api/v1/"):
                continue
            login = path.endswith("/session")
            if login and verb == "get":
                continue
            op["security"] = (
                [{"Bearer": []}] if login and verb == "post" else [{"Bearer": []}, {"Session": []}]
            )
            if verb not in ("post", "put", "delete"):
                continue
            items = op.setdefault("parameters", [])
            if not login:
                items.append(
                    {
                        "in": "header",
                        "name": "Idempotency-Key",
                        "required": True,
                        "schema": {"type": "string", "format": "uuid"},
                    }
                )
            for name, desc in [("X-KubeShield", "console"), ("Origin", "configured HTTPS origin")]:
                items.append(
                    {
                        "in": "header",
                        "name": name,
                        "description": "Required for browser cookie mutations and login: " + desc,
                        "required": login and verb == "post",
                        "schema": {"type": "string"},
                    }
                )
    dest = Path(__file__).resolve().parents[1] / "docs/openapi.json"
    dest.write_text(json.dumps(doc, indent=2, sort_keys=True, ensure_ascii=False) + "\n")
    print(f"Exported {len(doc['paths'])} HTTP paths")


if __name__ == "__main__":
    main()
