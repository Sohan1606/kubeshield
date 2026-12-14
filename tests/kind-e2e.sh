#!/usr/bin/env bash
# Uses a fresh, isolated Kind cluster and inert JSON events. No host sensor or
# enforcement; a separate supervised kernel qualification is still required.
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ ${KS_RUN_KIND:-} != yes ]]; then echo 'Requires opt-in KS_RUN_KIND=yes on a disposable workstation.' >&2; exit 2; fi
for tool in kind docker helm kubectl python; do command -v "$tool" >/dev/null; done
for image in engine controller dashboard simulator; do docker image inspect "kubeshield/$image:0.1.0" >/dev/null; done
umask 077
name="ks-test-$(date +%s)"; dir=$(mktemp -d); export KUBECONFIG="$dir/kubeconfig";ns=kubeshield-system
kind create cluster --name "$name" --kubeconfig "$KUBECONFIG" --wait 180s
[[ $(kubectl config current-context) == "kind-$name" ]] || exit 1
printf 'Only after review: kind delete cluster --name %s\nEphemeral kubeconfig directory: %s\n' "$name" "$dir"
for i in engine controller dashboard simulator; do kind load docker-image "kubeshield/$i:0.1.0" --name "$name"; done
kubectl create namespace "$ns"
python scripts/bootstrap.py kubernetes --fixtures | kubectl create -f -
helm install kubeshield deploy/helm/kubeshield -n "$ns" --set createNamespace=false --set registry=kubeshield --set pullPolicy=Never --set agent.enabled=false \
 --set storage.kafka.enabled=false --set detection.fixtures=true --set detection.hpa=false --set detection.replicas=1 \
 --set gateway.replicas=1 --set dashboard.replicas=1 --set response.enforce=false --wait --wait-for-jobs --timeout 12m
kubectl create -f attack-simulator/k8s-manifest.yaml
kubectl wait --for=condition=complete job/attack-simulator -n "$ns" --timeout=120s
kubectl port-forward -n "$ns" svc/api-gateway 18080:8080 --address 127.0.0.1 >"$dir/forward.log" 2>&1 &
forward=$!
trap 'kill "$forward" 2>/dev/null || true' EXIT
python - <<'PY'
import subprocess,time,urllib.request,json,urllib.error
identity=subprocess.check_output(['kubectl','-n','kubeshield-system','create','token','console-viewer','--audience=kubeshield','--duration=10m'],text=True).strip()
def read(path):
    req=urllib.request.Request('http://127.0.0.1:18080/api/v1/'+path,headers={'Authorization':'Bearer '+identity})
    with urllib.request.urlopen(req,timeout=4) as response:return json.load(response)
end=time.monotonic()+120
while time.monotonic()<end:
    try:
        items=read('threats?namespace=ks-fixtures&size=100')['items']
        if len(items)>=14 and all(t['response_status'] in ('simulated','cooldown') for t in items) and len(read('profiles?namespace=ks-fixtures'))>=14:
            print('Verified fixture alerts, profiles and dry-run outcomes:',len(items));break
    except urllib.error.URLError:pass
    time.sleep(2)
else:raise SystemExit('Fixture pipeline did not converge')
PY
