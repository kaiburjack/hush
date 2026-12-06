#!/usr/bin/env bash
# In-cluster round trip for the Helm chart: installs charts/hush into the
# current kube context, runs `helm test`, port-forwards the Service and runs
# the hush-cli checks of scripts/compose-smoke.sh against it
#   - a one-time text secret opens once and is gone afterwards,
#   - a file secret round-trips byte for byte,
# then uninstalls and deletes the namespace.
#
#   scripts/chart-smoke.sh VALUES_FILE [helm install args ...]
#   e.g. scripts/chart-smoke.sh charts/hush/ci/valkey-values.yaml \
#          --set image.repository=localhost/hush --set image.tag=ci
#
# Environment:
#   NAMESPACE   namespace to create and delete (default hush-smoke-<values name>)
#   PORT        local port for the port-forward (default 18080)
#   HUSH_CLI    use this hush-cli binary instead of building one
#   KEEP=1      leave the release installed (for debugging)
# helm is the version pinned in tools/go.mod (`go tool`); kubectl comes from
# PATH (the runner's in CI).
# Runs with macOS's bash 3.2 too. kind on a Podman machine VM does not track
# connections for kindnet's NetworkPolicy enforcement (replies are dropped),
# so add --set networkPolicy.enabled=false to the Valkey run there; CI runs it
# with the policies on.
set -euo pipefail

VALUES=${1:?usage: $0 VALUES_FILE [helm install args ...]}
shift
VALUES=$(cd "$(dirname "$VALUES")" && pwd)/$(basename "$VALUES")
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
helm() { go tool -modfile=tools/go.mod helm "$@"; }
name=$(basename "$VALUES" .yaml)
NAMESPACE=${NAMESPACE:-hush-smoke-${name%-values}}
PORT=${PORT:-18080}
RELEASE=hush
WORK=$(mktemp -d)
PF=""

cleanup() {
  rc=$?
  if [ -n "$PF" ]; then kill "$PF" 2>/dev/null || true; wait "$PF" 2>/dev/null || true; fi
  if [ "$rc" -ne 0 ]; then
    echo "::group::cluster state (failure)"
    kubectl --namespace "$NAMESPACE" get all,pvc,secret,networkpolicy -o wide || true
    kubectl --namespace "$NAMESPACE" describe pods || true
    kubectl --namespace "$NAMESPACE" logs --all-containers --prefix --tail=200 \
      --selector app.kubernetes.io/instance="$RELEASE" || true
    cat "$WORK/port-forward.log" 2>/dev/null || true
    echo "::endgroup::"
  fi
  if [ "${KEEP:-0}" != 1 ]; then
    helm uninstall "$RELEASE" --namespace "$NAMESPACE" --wait >/dev/null 2>&1 || true
    kubectl delete namespace "$NAMESPACE" --wait=false >/dev/null 2>&1 || true
  fi
  rm -rf "$WORK"
  exit "$rc"
}
trap cleanup EXIT

if [ -z "${HUSH_CLI:-}" ]; then
  HUSH_CLI="$WORK/hush-cli"
  CGO_ENABLED=0 go build -trimpath -o "$HUSH_CLI" ./cmd/hush-cli
fi

echo "--- install ($VALUES) into namespace $NAMESPACE"
kubectl create namespace "$NAMESPACE"
helm install "$RELEASE" "$ROOT/charts/hush" --namespace "$NAMESPACE" \
  --values "$VALUES" --wait --timeout 5m "$@"
kubectl --namespace "$NAMESPACE" get pods -o wide

echo "--- helm test"
helm test "$RELEASE" --namespace "$NAMESPACE" --logs --timeout 3m

echo "--- port-forward to localhost:$PORT"
kubectl --namespace "$NAMESPACE" port-forward "service/$RELEASE" "$PORT:80" \
  > "$WORK/port-forward.log" 2>&1 &
PF=$!
for _ in $(seq 1 30); do
  if [ "$(curl -fsS --max-time 2 "http://127.0.0.1:$PORT/healthz" 2>/dev/null)" = ok ]; then
    break
  fi
  kill -0 "$PF" 2>/dev/null || { echo "port-forward exited" >&2; exit 1; }
  sleep 1
done

HUSH_SMOKE_URL="http://127.0.0.1:$PORT" HUSH_CLI="$HUSH_CLI" "$ROOT/scripts/compose-smoke.sh"
echo "chart smoke test passed ($name)"
