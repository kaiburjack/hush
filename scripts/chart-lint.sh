#!/usr/bin/env bash
# Lints and unit-tests the Helm chart without a cluster:
#
#   scripts/chart-lint.sh
#
# Every values variant (the defaults, charts/hush/ci/*-values.yaml and
# charts/hush/tests/values/*.yaml) is
#   - linted with `helm lint --strict`,
#   - rendered and validated with kubeconform -strict against the last three
#     Kubernetes minors (plus CRD schemas for ServiceMonitor and HTTPRoute),
#   - rendered and linted with kube-linter (.kube-linter.yaml);
# then helm-unittest runs charts/hush/tests/*_test.yaml and helm-docs must
# leave charts/hush/README.md unchanged (it is regenerated in place, so
# after a failure the file is up to date and only needs committing).
#
# The tools are the versions pinned in tools/go.mod (kube-linter:
# tools/kube-linter/go.mod), run with `go tool`. Environment:
#   KUBECONFORM_CACHE   directory to cache downloaded schemas in (optional)
# Runs with macOS's bash 3.2 too (empty arrays are expanded as ${a[@]+...}).
set -euo pipefail
shopt -s nullglob

cd "$(dirname "$0")/.."
CHART=charts/hush
tool() { go tool -modfile=tools/go.mod "$@"; }

# The last three Kubernetes minors. Their schemas are pinned by commit:
# Kubernetes (yannh/kubernetes-json-schema) and CRDs (datreeio/CRDs-catalog).
# A released version's schema never changes, so bump the refs (by hand, no
# Dependabot ecosystem covers them) when adding a new minor here.
KUBE_VERSIONS=(1.35.11 1.36.7 1.37.3)
K8S_SCHEMAS_REF=e62c03bd5a52fd34ff6ac28d083e2a300e0ae7c1
CRD_SCHEMAS_REF=b47880ea17febcd167ee477066b2dee882a5c37a
SCHEMA_K8S="https://raw.githubusercontent.com/yannh/kubernetes-json-schema/$K8S_SCHEMAS_REF/{{.NormalizedKubernetesVersion}}-standalone{{.StrictSuffix}}/{{.ResourceKind}}{{.KindSuffix}}.json"
SCHEMA_CRD="https://raw.githubusercontent.com/datreeio/CRDs-catalog/$CRD_SCHEMAS_REF/{{.Group}}/{{.ResourceKind}}_{{.ResourceAPIVersion}}.json"

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
cache=()
if [ -n "${KUBECONFORM_CACHE:-}" ]; then
  mkdir -p "$KUBECONFORM_CACHE"
  cache=(-cache "$KUBECONFORM_CACHE")
fi

for v in default "$CHART"/ci/*-values.yaml "$CHART"/tests/values/*.yaml; do
  args=()
  [ "$v" = default ] || args=(-f "$v")
  name=$(basename "$v" .yaml)
  echo "::group::$name: helm lint, kubeconform, kube-linter"
  tool helm lint --strict "$CHART" ${args[@]+"${args[@]}"}
  for k in "${KUBE_VERSIONS[@]}"; do
    tool helm template hush "$CHART" --namespace hush --kube-version "$k" ${args[@]+"${args[@]}"} > "$WORK/$name-$k.yaml"
    tool kubeconform -strict -summary -kubernetes-version "$k" ${cache[@]+"${cache[@]}"} \
      -schema-location "$SCHEMA_K8S" -schema-location "$SCHEMA_CRD" "$WORK/$name-$k.yaml"
  done
  go tool -modfile=tools/kube-linter/go.mod kube-linter lint --config .kube-linter.yaml "$WORK/$name-$k.yaml"
  echo "::endgroup::"
done

echo "::group::helm-unittest"
tool helm-unittest --strict "$CHART"
echo "::endgroup::"

echo "::group::helm-docs"
cp "$CHART/README.md" "$WORK/README.md.before"
tool helm-docs --chart-search-root "$CHART" --log-level warning
if ! diff -u "$WORK/README.md.before" "$CHART/README.md"; then
  echo "::error file=$CHART/README.md::stale: regenerate it with helm-docs (done now in this checkout) and commit it"
  exit 1
fi
echo "::endgroup::"
echo "chart lint passed"
