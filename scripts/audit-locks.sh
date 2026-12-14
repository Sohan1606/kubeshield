#!/usr/bin/env bash
# Every target has an independent interpreter. Never concatenate lock files:
# compatible transitive versions can differ (e.g. dateutil for boto3).
set -euo pipefail
cd "$(dirname "$0")/.."
for lock in detection-engine/requirements.lock response-controller/requirements.lock attack-simulator/requirements.lock requirements-dev.lock; do
  echo "Auditing $lock"
  pip-audit --disable-pip --require-hashes --progress-spinner off -r "$lock"
done
