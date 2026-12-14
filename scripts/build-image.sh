#!/usr/bin/env bash
# Build exactly one first-party image. This script does not log in or push.
set -euo pipefail
cd "$(dirname "$0")/.."
component=${1:?expected agent, engine, controller, dashboard, simulator or demo}
case "$component" in
  agent) file=agent/Dockerfile ;;
  engine) file=detection-engine/Dockerfile ;;
  controller) file=response-controller/Dockerfile ;;
  dashboard) file=dashboard/Dockerfile ;;
  simulator) file=attack-simulator/Dockerfile ;;
  demo) file=Dockerfile.demo ;;
  *) echo 'Unknown component' >&2; exit 2 ;;
esac
repo=${REGISTRY:-kubeshield}; tag=${TAG:-0.1.0}
[[ $repo =~ ^[a-z0-9][a-z0-9./:_-]*$ && $tag =~ ^[a-zA-Z0-9][a-zA-Z0-9._-]*$ ]] || exit 2
exec docker build --pull -f "$file" -t "${repo%/}/$component:$tag" .
