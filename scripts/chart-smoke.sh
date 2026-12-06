#!/usr/bin/env bash
# In-cluster round trip for the Helm chart: installs charts/hush into a new
# namespace of a kind cluster, runs `helm test`, port-forwards the Service
# and runs the hush-cli checks of scripts/compose-smoke.sh against it
#   - a one-time text secret opens once and is gone afterwards,
#   - a file secret round-trips byte for byte,
# then uninstalls and deletes the namespace it created.
#
#   scripts/chart-smoke.sh [--kube-context NAME] VALUES_FILE [helm install args ...]
#   e.g. scripts/chart-smoke.sh charts/hush/ci/valkey-values.yaml \
#          --set image.repository=localhost/hush --set image.tag=ci
#
# Safety: it only runs against a kind cluster (the current context must be
# `kind-*`) unless a context is named explicitly with --kube-context or
# KUBE_CONTEXT; every kubectl and helm call is pinned to that context. It
# refuses a namespace that already exists, and its cleanup only removes what
# it created (the namespace, and the release in it).
#
# Environment:
#   KUBE_CONTEXT  kube context to use (same as --kube-context; any name)
#   NAMESPACE     namespace to create and delete (default
#                 hush-smoke-<directory>-<values name>, e.g. hush-smoke-ci-valkey)
#   PORT          local port for the port-forward (default: a free one)
#   HUSH_CLI      use this hush-cli binary instead of building one
#   KEEP=1        leave the namespace and release installed (for debugging)
#   NETPOL_CHECK  with bundled Valkey and networkPolicy.enabled: whether a pod
#                 without Hush's labels must fail to reach Valkey.
#                 auto (default): checked; if it gets through (the cluster
#                 may not enforce NetworkPolicies), a warning, not a failure.
#                 require: that fails (CI, where kindnet enforces them).
#                 off: not checked.
# helm is the version pinned in tools/go.mod (`go tool`); kubectl comes from
# PATH (the runner's in CI).
# Runs with macOS's bash 3.2 too. kind on a Podman machine VM does not track
# connections for kindnet's NetworkPolicy enforcement (replies are dropped),
# so add --set networkPolicy.enabled=false to the Valkey run there; CI runs it
# with the policies on, and NETPOL_CHECK=require.
#
# The NetworkPolicy check runs a pod with the helm test's image (the chart's
# pinned curl, or whatever test.image says; no image of its own) and labels
# that are not Hush's, and expects it to get no TCP connection to Valkey
# (a timeout after 4s, or a refusal).
set -euo pipefail

usage="usage: $0 [--kube-context NAME] VALUES_FILE [helm install args ...]"
CONTEXT=${KUBE_CONTEXT:-}
if [ "${1:-}" = --kube-context ]; then
  CONTEXT=${2:?$usage}
  shift 2
fi
VALUES=${1:?$usage}
shift
for a in "$@"; do
  case "$a" in
    --kube-context*|--kubeconfig*|--namespace*|-n)
      echo "$a: not as a helm argument (use --kube-context / KUBE_CONTEXT, KUBECONFIG, NAMESPACE)" >&2
      exit 2 ;;
  esac
done
VALUES=$(cd "$(dirname "$VALUES")" && pwd)/$(basename "$VALUES")
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"

# The context: named explicitly, or the current one if it is a kind cluster.
if [ -z "$CONTEXT" ]; then
  CONTEXT=$(kubectl config current-context 2>/dev/null) || CONTEXT=""
  case "$CONTEXT" in
    kind-?*) ;;
    *)
      echo "refusing to run: the current kube context ${CONTEXT:-(none)} is not a kind cluster (kind-*)." >&2
      echo "This script installs and deletes things; name a context explicitly with --kube-context or KUBE_CONTEXT to use another one." >&2
      exit 2 ;;
  esac
fi
kubectl config get-contexts "$CONTEXT" >/dev/null 2>&1 || {
  echo "kube context $CONTEXT does not exist" >&2
  exit 2
}
kubectl() { command kubectl --context "$CONTEXT" "$@"; }
helm() { go tool -modfile=tools/go.mod helm --kube-context "$CONTEXT" "$@"; }

# hush-smoke-<parent directory>-<file name without -values>, as a DNS label:
# charts/hush/ci/valkey-values.yaml -> hush-smoke-ci-valkey,
# charts/hush/tests/values/valkey.yaml -> hush-smoke-values-valkey.
name=$(basename "$VALUES" .yaml)
name=$(basename "$(dirname "$VALUES")")-${name%-values}
name=$(printf '%s' "$name" | tr '[:upper:]' '[:lower:]' | tr -c 'a-z0-9-' '-')
NAMESPACE=${NAMESPACE:-$(printf 'hush-smoke-%s' "$name" | cut -c1-63 | sed 's/-*$//')}
PORT=${PORT:-}
NETPOL_CHECK=${NETPOL_CHECK:-auto}
case "$NETPOL_CHECK" in
  auto|require|off) ;;
  *) echo "NETPOL_CHECK=$NETPOL_CHECK: use auto, require or off" >&2; exit 2 ;;
esac
RELEASE=hush
WORK=$(mktemp -d)
PF=""
CREATED_NS=""

cleanup() {
  rc=$?
  if [ -n "$PF" ]; then kill "$PF" 2>/dev/null || true; wait "$PF" 2>/dev/null || true; fi
  if [ "$rc" -ne 0 ] && [ -n "$CREATED_NS" ]; then
    echo "::group::cluster state (failure, exit $rc)"
    kubectl --namespace "$NAMESPACE" get all,pvc,secret,networkpolicy -o wide || true
    kubectl --namespace "$NAMESPACE" describe pods || true
    kubectl --namespace "$NAMESPACE" logs --all-containers --prefix --tail=200 \
      --selector app.kubernetes.io/instance="$RELEASE" || true
    cat "$WORK/port-forward.log" 2>/dev/null || true
    echo "::endgroup::"
  fi
  # Only what this run created: never a namespace (or a release in it) that
  # existed before.
  if [ -n "$CREATED_NS" ] && [ "${KEEP:-0}" != 1 ]; then
    helm uninstall "$RELEASE" --namespace "$NAMESPACE" --wait >/dev/null 2>&1 || true
    kubectl delete namespace "$NAMESPACE" --wait=false >/dev/null 2>&1 || true
  fi
  rm -rf "${WORK:?}"
  exit "$rc"
}
trap cleanup EXIT
# The EXIT trap then sees a non-zero status and prints the diagnostics.
trap 'exit 130' INT
trap 'exit 143' TERM

fail() { echo "FAIL: $*" >&2; exit 1; }

echo "--- kube context $CONTEXT, namespace $NAMESPACE"
if phase=$(kubectl get namespace "$NAMESPACE" -o 'jsonpath={.status.phase}' 2>/dev/null); then
  if [ "$phase" = Terminating ]; then
    fail "namespace $NAMESPACE is still terminating (from an earlier run?): wait until \`kubectl --context $CONTEXT get namespace $NAMESPACE\` finds nothing, or set NAMESPACE"
  fi
  fail "namespace $NAMESPACE already exists: this script only uses a namespace it creates (delete it, or set NAMESPACE)"
fi

if [ -n "$PORT" ]; then
  # Another server on this port would answer the checks below.
  if (exec 3<>"/dev/tcp/127.0.0.1/$PORT") 2>/dev/null; then
    fail "port $PORT on 127.0.0.1 is already in use (unset PORT to use a free one)"
  fi
fi

if [ -z "${HUSH_CLI:-}" ]; then
  HUSH_CLI="$WORK/hush-cli"
  CGO_ENABLED=0 go build -trimpath -o "$HUSH_CLI" ./cmd/hush-cli
fi

echo "--- install ($VALUES)"
# `create` fails if the namespace appeared meanwhile: then it is not ours.
kubectl create namespace "$NAMESPACE"
CREATED_NS=1
helm install "$RELEASE" "$ROOT/charts/hush" --namespace "$NAMESPACE" \
  --values "$VALUES" --wait --timeout 5m "$@"
kubectl --namespace "$NAMESPACE" get pods -o wide

echo "--- helm test"
helm test "$RELEASE" --namespace "$NAMESPACE" --logs --timeout 3m

# Without PORT kubectl picks a free local port and reports it.
kubectl --namespace "$NAMESPACE" port-forward --address 127.0.0.1 "service/$RELEASE" "${PORT}:80" \
  > "$WORK/port-forward.log" 2>&1 &
PF=$!
ready=""
for _ in $(seq 1 30); do
  # First: is this port-forward alive and listening? Only then can an answer
  # on the port come from it.
  kill -0 "$PF" 2>/dev/null || fail "port-forward exited: $(cat "$WORK/port-forward.log")"
  port=$(sed -nE 's/^Forwarding from 127\.0\.0\.1:([0-9]+) .*/\1/p' "$WORK/port-forward.log" | head -n 1)
  if [ -n "$port" ] &&
    [ "$(curl -fsS --max-time 2 "http://127.0.0.1:$port/healthz" 2>/dev/null)" = ok ]; then
    ready=1
    break
  fi
  sleep 1
done
[ -n "$ready" ] || fail "no healthy answer through the port-forward after 30s"
echo "--- port-forward on 127.0.0.1:$port"

HUSH_SMOKE_URL="http://127.0.0.1:$port" HUSH_CLI="$HUSH_CLI" "$ROOT/scripts/compose-smoke.sh"

# Negative check: Valkey's NetworkPolicy admits Hush's pods only, so a pod
# with other labels must get no TCP connection to it.
selector="app.kubernetes.io/instance=$RELEASE,app.kubernetes.io/component=valkey"
valkey_policy=$(kubectl --namespace "$NAMESPACE" get networkpolicy --selector "$selector" \
  -o 'jsonpath={.items[*].metadata.name}')
if [ "$NETPOL_CHECK" = off ]; then
  echo "--- NetworkPolicy check: off (NETPOL_CHECK=off)"
elif [ -z "$valkey_policy" ]; then
  echo "--- NetworkPolicy check: skipped (this install has no Valkey NetworkPolicy: needs valkey.enabled and networkPolicy.enabled)"
else
  echo "--- NetworkPolicy check: a pod without Hush's labels must not reach Valkey ($valkey_policy)"
  # The helm test's image and pull policy, as installed.
  hooks=$(helm get hooks "$RELEASE" --namespace "$NAMESPACE")
  probe_image=$(printf '%s\n' "$hooks" | sed -nE 's/^ *image: *"?([^" ]+)"?$/\1/p' | head -n 1)
  probe_pull=$(printf '%s\n' "$hooks" | sed -nE 's/^ *imagePullPolicy: *"?([A-Za-z]+)"?$/\1/p' | head -n 1)
  [ -n "$probe_image" ] || fail "no image in the helm test hook"
  valkey_svc=$(kubectl --namespace "$NAMESPACE" get service --selector "$selector" \
    -o 'jsonpath={range .items[?(@.spec.clusterIP!="None")]}{.metadata.name}{"\n"}{end}' | head -n 1)
  [ -n "$valkey_svc" ] || fail "no Valkey Service"
  # With Valkey ready, a refused connection can only be the policy.
  kubectl --namespace "$NAMESPACE" wait pod --selector "$selector" \
    --for=condition=Ready --timeout=60s >/dev/null || fail "Valkey is not ready"
  # time_connect stays 0 unless a TCP connection was established; curl's
  # exit code tells a timeout (28) or refusal (7) from a DNS failure (6).
  kubectl --namespace "$NAMESPACE" apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Pod
metadata:
  name: netpol-probe
  labels:
    app.kubernetes.io/name: hush-smoke-netpol-probe
spec:
  restartPolicy: Never
  automountServiceAccountToken: false
  enableServiceLinks: false
  securityContext:
    runAsNonRoot: true
    runAsUser: 100
    runAsGroup: 101
    seccompProfile:
      type: RuntimeDefault
  containers:
    - name: probe
      image: $probe_image
      imagePullPolicy: ${probe_pull:-IfNotPresent}
      env:
        - name: TARGET
          value: http://$valkey_svc:6379/
      command: [/bin/sh, -c]
      args:
        - |
          connect=\$(curl -sS -o /dev/null --connect-timeout 4 --max-time 8 -w '%{time_connect}' "\$TARGET" 2>/tmp/err)
          rc=\$?
          echo "rc=\$rc connect=\$connect \$(head -c 200 /tmp/err)"
      securityContext:
        runAsNonRoot: true
        allowPrivilegeEscalation: false
        readOnlyRootFilesystem: true
        capabilities:
          drop: [ALL]
      resources:
        limits:
          cpu: 100m
          memory: 32Mi
      volumeMounts:
        - name: tmp
          mountPath: /tmp
  volumes:
    - name: tmp
      emptyDir:
        sizeLimit: 1Mi
EOF
  if ! kubectl --namespace "$NAMESPACE" wait pod/netpol-probe \
    --for=jsonpath='{.status.phase}'=Succeeded --timeout=90s >/dev/null; then
    kubectl --namespace "$NAMESPACE" describe pod/netpol-probe || true
    fail "the NetworkPolicy probe pod did not complete"
  fi
  result=$(kubectl --namespace "$NAMESPACE" logs pod/netpol-probe)
  kubectl --namespace "$NAMESPACE" delete pod/netpol-probe --wait=false >/dev/null 2>&1 || true
  echo "probe: $result"
  rc=$(printf '%s\n' "$result" | sed -nE 's/^rc=([0-9]+) .*/\1/p')
  connect=$(printf '%s\n' "$result" | sed -nE 's/^rc=[0-9]+ connect=([0-9.,]*).*/\1/p')
  case "$rc:$connect" in
    :*) fail "unexpected probe output: $result" ;;
    6:*) fail "the probe could not resolve $valkey_svc (DNS), so it proves nothing" ;;
    28:0[.,]000000 | 7:0[.,]000000)
      echo "NetworkPolicy check: ok (no connection to Valkey, curl exit $rc)" ;;
    *:0[.,]000000 | *:) fail "the probe failed before connecting, for another reason (curl exit $rc)" ;;
    *)
      if [ "$NETPOL_CHECK" = require ]; then
        fail "a pod without Hush's labels reached Valkey: the NetworkPolicy is broken, or this cluster does not enforce NetworkPolicies (NETPOL_CHECK=require)"
      fi
      echo "::warning::NetworkPolicy check INCONCLUSIVE: a pod without Hush's labels reached Valkey. Either this cluster does not enforce NetworkPolicies (kind's kindnet does since kind v0.24, but not statefully on a Podman machine), or the policy is broken. Not failing: NETPOL_CHECK=auto (CI uses require)." ;;
  esac
fi

echo "chart smoke test passed ($name)"
