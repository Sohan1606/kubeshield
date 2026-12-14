#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
command -v protoc-gen-go >/dev/null && command -v protoc-gen-go-grpc >/dev/null || { echo 'Install the pinned protoc Go plugins from docs/CONTRIBUTING.md' >&2; exit 2; }
python -m grpc_tools.protoc -Iproto \
  --go_out=agent/pkg/wire --go_opt=paths=source_relative \
  --go-grpc_out=agent/pkg/wire --go-grpc_opt=paths=source_relative \
  --python_out=detection-engine/app/ingestion --grpc_python_out=detection-engine/app/ingestion \
  proto/telemetry.proto
python - <<'PY'
from pathlib import Path
p=Path('detection-engine/app/ingestion/telemetry_pb2_grpc.py')
text=p.read_text()
assert '\nimport telemetry_pb2 as ' in text
p.write_text(text.replace('\nimport telemetry_pb2 as ', '\nfrom . import telemetry_pb2 as '))
PY
