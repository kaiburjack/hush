{{/* Names and labels */}}
{{- define "hush.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "hush.fullname" -}}
{{- if .Values.fullnameOverride }}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- $name := default .Chart.Name .Values.nameOverride }}
{{- if contains $name .Release.Name }}
{{- .Release.Name | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" }}
{{- end }}
{{- end }}
{{- end }}

{{- define "hush.valkeyName" -}}
{{- printf "%s-valkey" (include "hush.fullname" . | trunc 56 | trimSuffix "-") }}
{{- end }}

{{- define "hush.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "hush.labels" -}}
helm.sh/chart: {{ include "hush.chart" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
{{ include "hush.stableLabels" . }}
{{- end }}

{{/*
Labels that do not change with the chart or app version, for pod templates:
a changed label in a pod template restarts the pods. The bundled Valkey gets
only these (its image is pinned separately); Hush's pods add
app.kubernetes.io/version, since a new appVersion changes their image anyway.
*/}}
{{- define "hush.stableLabels" -}}
app.kubernetes.io/name: {{ include "hush.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
app.kubernetes.io/part-of: hush
{{- end }}

{{/* Selector labels of the Hush pods */}}
{{- define "hush.selectorLabels" -}}
app.kubernetes.io/name: {{ include "hush.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/component: server
{{- end }}

{{/* Labels that tell the metrics Service apart (the ServiceMonitor's selector) */}}
{{- define "hush.metricsServiceLabels" -}}
app.kubernetes.io/name: {{ include "hush.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/component: metrics
{{- end }}

{{/* Selector labels of the bundled Valkey */}}
{{- define "hush.valkeySelectorLabels" -}}
app.kubernetes.io/name: {{ include "hush.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/component: valkey
{{- end }}

{{- define "hush.serviceAccountName" -}}
{{- if .Values.serviceAccount.create }}
{{- default (include "hush.fullname" .) .Values.serviceAccount.name }}
{{- else }}
{{- default "default" .Values.serviceAccount.name }}
{{- end }}
{{- end }}

{{/*
repository:tag[@digest]. The tag may carry the digest itself ("8.23.0@sha256:...",
the form Dependabot's docker ecosystem updates in values.yaml); a separate
`digest` (the Hush image only) is appended.
*/}}
{{- define "hush.imageRef" -}}
{{- $tag := toString (.image.tag | default .default) }}
{{- $ref := printf "%s:%s" .image.repository $tag }}
{{- if .image.digest }}
{{- if contains "@" $tag }}{{ fail (printf "%s: the tag %q already has a digest; unset the digest" .image.repository $tag) }}{{ end }}
{{- $ref = printf "%s@%s" $ref .image.digest }}
{{- end }}
{{- $ref }}
{{- end }}

{{/*
Memory quantity ("256Mi", "1G", "1048576", or a YAML number) to bytes.
*/}}
{{- define "hush.bytes" -}}
{{- if or (kindIs "float64" .) (kindIs "int" .) (kindIs "int64" .) }}
{{- int64 . }}
{{- else }}
{{- $q := toString . }}
{{- $units := dict "" 1 "Ki" 1024 "Mi" 1048576 "Gi" 1073741824 "Ti" 1099511627776 "k" 1000 "K" 1000 "M" 1000000 "G" 1000000000 "T" 1000000000000 }}
{{- $n := regexFind "^[0-9]+(\\.[0-9]+)?" $q }}
{{- $u := trimPrefix $n $q }}
{{- if or (not $n) (not (hasKey $units $u)) }}
{{- fail (printf "cannot parse the memory quantity %q (use e.g. 256Mi)" $q) }}
{{- end }}
{{- mulf (float64 $n) (get $units $u) | floor | int64 }}
{{- end }}
{{- end }}

{{/*
Go duration ("30s", "1m30s", "2m") to whole seconds; "" for anything else.
*/}}
{{- define "hush.seconds" -}}
{{- $d := toString . }}
{{- if regexMatch "^([0-9]+h)?([0-9]+m)?([0-9]+s)?$" $d }}
{{- $h := regexFind "[0-9]+h" $d | trimSuffix "h" | default "0" | int }}
{{- $m := regexFind "[0-9]+m" $d | trimSuffix "m" | default "0" | int }}
{{- $s := regexFind "[0-9]+s" $d | trimSuffix "s" | default "0" | int }}
{{- add (mul $h 3600) (mul $m 60) $s }}
{{- end }}
{{- end }}

{{/*
Credentials: name -> config path of its *_file key, and the path of the
plain value that must not appear in `config`.
*/}}
{{- define "hush.credentials" -}}
databasePassword: {file: [database, password_file], plain: [database, password]}
sentinelPassword: {file: [database, sentinel_password_file], plain: [database, sentinel_password]}
s3SecretKey: {file: [files, s3, secret_key_file], plain: [files, s3, secret_key]}
oidcClientSecret: {file: [auth, client_secret_file], plain: [auth, client_secret]}
sessionKey: {file: [auth, session_key_file], plain: [auth, session_key]}
smtpPassword: {file: [smtp, password_file], plain: [smtp, password]}
apiTokens: {file: [auth, api_tokens_file], plain: [auth, api_tokens]}
{{- end }}

{{/*
A path Hush writes to must be on a writable volume: below /data (the chart's
PVC or emptyDir, when the pod has one: `data`) or below an extraVolumeMounts
mountPath. The root filesystem is read-only, and anything else would not
survive the pod. The path must be absolute and clean (no `..`, `.`, `//` or
trailing `/`): `/data/../etc` only looks like it is below /data. The deepest
mount that contains the path decides, and it must not be read-only
(`readOnly: true`, or a secret, configMap, downwardAPI or projected volume,
which Kubernetes always mounts read-only).
*/}}
{{- define "hush.checkDataPath" -}}
{{- $p := toString .path }}
{{- if or (not (hasPrefix "/" $p)) (ne (clean $p) $p) (has ".." (splitList "/" $p)) }}
{{- fail (printf "%s (%s) must be an absolute, clean path (no \"..\", \".\", \"//\" or trailing \"/\")" .key $p) }}
{{- end }}
{{- $roVolumes := dict }}
{{- range (.root.Values.extraVolumes | default list) }}
{{- if or .secret .configMap .downwardAPI .projected (and .persistentVolumeClaim (eq (toString .persistentVolumeClaim.readOnly) "true")) }}
{{- $_ := set $roVolumes (toString .name) true }}
{{- end }}
{{- end }}
{{- $mounts := .root.Values.extraVolumeMounts | default list }}
{{- if .data }}{{ $mounts = prepend $mounts (dict "mountPath" "/data") }}{{ end }}
{{- $best := "" }}
{{- $bestRO := false }}
{{- range $mounts }}
{{- $m := clean (toString .mountPath) }}
{{- if and (ne $m "/") (ne $m ".") (hasPrefix (printf "%s/" $m) $p) (gt (len $m) (len $best)) }}
{{- $best = $m }}
{{- $bestRO = or (eq (toString .readOnly) "true") (hasKey $roVolumes (toString .name)) }}
{{- end }}
{{- end }}
{{- if and $best $bestRO }}
{{- fail (printf "%s (%s) is on the read-only mount %s: Hush writes there; mount a writable volume (no readOnly, not a secret/configMap/downwardAPI/projected volume)" .key $p $best) }}
{{- end }}
{{- if not $best }}
{{- if .data }}
{{- fail (printf "%s (%s) must be below /data (the chart's volume) or below an extraVolumeMounts mountPath" .key $p) }}
{{- else }}
{{- fail (printf "%s (%s) must be below an extraVolumeMounts mountPath (this configuration has no /data volume: Redis/Valkey and no disk file store)" .key $p) }}
{{- end }}
{{- end }}
{{- end }}

{{/* Whether a credential ({existingSecret, key, value}) is configured */}}
{{- define "hush.credentialSet" -}}
{{- if and . (or .existingSecret .value) }}true{{ end }}
{{- end }}

{{/* Directory the credentials are mounted in. Below /run/secrets/, Hush does
not warn about the group-readable mode that fsGroup gives Secret files. */}}
{{- define "hush.secretsDir" -}}/run/secrets/hush{{- end }}

{{/*
Storage mode: the effective database driver, file store driver ("" when
files are disabled), whether a /data volume is needed, and whether more than
one pod can run.
*/}}
{{- define "hush.mode" -}}
{{- $c := .Values.config | default dict }}
{{- $db := dig "database" "driver" "sqlite" $c }}
{{- if .Values.valkey.enabled }}{{ $db = "redis" }}{{ end }}
{{- $filesOn := true }}
{{- $files := get $c "files" | default dict }}
{{- if hasKey $files "enabled" }}{{ $filesOn = $files.enabled }}{{ end }}
{{- $fdrv := "" }}
{{- if $filesOn }}{{ $fdrv = $files.driver | default "disk" }}{{ end }}
{{- $multi := or (gt (int .Values.replicaCount) 1) .Values.autoscaling.enabled }}
database: {{ $db | quote }}
files: {{ $fdrv | quote }}
volume: {{ or (eq $db "sqlite") (eq $fdrv "disk") }}
multi: {{ $multi }}
{{- end }}

{{/*
config.metrics.addr as the chart sets it ("" without metrics). With metrics
on, Hush always gets a separate metrics listener (default ":9090"): on the
main port /metrics would be reachable through the Ingress/HTTPRoute, and
the NetworkPolicy's `ingressFrom` would block the scrapes.
*/}}
{{- define "hush.metricsAddr" -}}
{{- $m := dig "metrics" dict (.Values.config | default dict) }}
{{- if $m.enabled }}{{ $m.addr | default ":9090" }}{{ end }}
{{- end }}

{{/* Port of the metrics listener ("" without metrics) */}}
{{- define "hush.metricsPort" -}}
{{- regexFind "[0-9]+$" (include "hush.metricsAddr" .) }}
{{- end }}

{{/*
Startup probe failureThreshold: Hush retries the database and object store
for config.startup_timeout (default 60s, at most 10m) before it gives up;
the probe allows that plus 30s for the rest of the startup.
*/}}
{{- define "hush.startupFailureThreshold" -}}
{{- $t := dig "startup_timeout" "60s" (.Values.config | default dict) | toString }}
{{- $secs := include "hush.seconds" $t }}
{{- if not $secs }}
{{- fail (printf "config.startup_timeout %q: use a Go duration in h/m/s, e.g. 2m30s" $t) }}
{{- end }}
{{- $period := int (.Values.probes.startup.periodSeconds | default 10) }}
{{- div (add (int $secs) 30 (sub $period 1)) $period }}
{{- end }}

{{/*
hush.yaml: .Values.config plus the chart-managed keys. Every check that
refuses a configuration lives here, so any rendered manifest triggers it.
*/}}
{{- define "hush.config" -}}
{{- $c := deepCopy (.Values.config | default dict) }}
{{- $mode := include "hush.mode" . | fromYaml }}
{{- $creds := include "hush.credentials" . | fromYaml }}
{{- $dir := include "hush.secretsDir" . }}
{{- /* secrets never in the ConfigMap */}}
{{- range $name, $spec := $creds }}
  {{- $node := $c }}
  {{- range initial $spec.plain }}{{ $node = get $node . | default dict }}{{ end }}
  {{- if and (kindIs "map" $node) (get $node (last $spec.plain)) }}
    {{- fail (printf "config.%s is a secret: set secrets.%s (existingSecret or value) instead" (join "." $spec.plain) $name) }}
  {{- end }}
{{- end }}
{{- range $i, $w := ($c.webhooks | default list) }}
  {{- if $w.secret }}
    {{- fail (printf "config.webhooks[%d].secret is a secret: set secrets.webhooks.%s instead" $i ($w.name | default "<name>")) }}
  {{- end }}
{{- end }}
{{- if hasKey $c "addr" }}
  {{- fail "config.addr is set by the chart: use containerPort" }}
{{- end }}
{{- $_ := set $c "addr" (printf ":%d" (int .Values.containerPort)) }}
{{- /* storage */}}
{{- if not (kindIs "map" (get $c "database")) }}{{ $_ := set $c "database" dict }}{{ end }}
{{- if .Values.valkey.enabled }}
  {{- if or (and $c.database.driver (ne $c.database.driver "redis")) $c.database.url $c.database.username $c.database.password_file $c.database.sentinel_username $c.database.sentinel_password_file .Values.database.sentinelUsername (include "hush.credentialSet" .Values.secrets.sentinelPassword) }}
    {{- fail "valkey.enabled sets config.database (driver, url, username, password_file) and uses no Sentinel: remove them" }}
  {{- end }}
  {{- if include "hush.credentialSet" .Values.secrets.databasePassword }}
    {{- fail "valkey.enabled generates the database password: unset secrets.databasePassword (or use valkey.auth.existingSecret)" }}
  {{- end }}
  {{- $_ := set $c.database "driver" "redis" }}
  {{- $_ := set $c.database "url" (printf "redis://%s:6379/0" (include "hush.valkeyName" .)) }}
  {{- $_ := set $c.database "username" "hush" }}
  {{- $_ := set $c.database "password_file" (printf "%s/databasePassword" $dir) }}
  {{- if not $c.database.conn_max_idle_time }}{{ $_ := set $c.database "conn_max_idle_time" "4m" }}{{ end }}
  {{- $idle := include "hush.seconds" $c.database.conn_max_idle_time }}
  {{- if and $idle (ge (int $idle) (int .Values.valkey.timeout)) }}
    {{- fail (printf "config.database.conn_max_idle_time (%s) must be shorter than valkey.timeout (%vs): the client must drop idle connections first" $c.database.conn_max_idle_time .Values.valkey.timeout) }}
  {{- end }}
{{- else }}
  {{- /* passwords in the url would land in the ConfigMap */}}
  {{- $url := toString ($c.database.url | default "") }}
  {{- $sentinel := regexMatch "[?&]master_name=" $url }}
  {{- if regexMatch "^[A-Za-z][A-Za-z0-9+.-]*://[^/?#@:]*:[^/?#]+@" $url }}
    {{- if $sentinel }}
      {{- fail "config.database.url contains the Sentinel password (userinfo), which would land in the ConfigMap: remove it and set secrets.sentinelPassword (database.sentinel_password_file)" }}
    {{- end }}
    {{- fail "config.database.url contains a password, which would land in the ConfigMap: remove it from the URL and set secrets.databasePassword (database.password_file)" }}
  {{- end }}
  {{- if regexMatch "[?&]password=" $url }}
    {{- fail "config.database.url has a password= parameter, which would land in the ConfigMap: remove it and set secrets.databasePassword (database.password_file)" }}
  {{- end }}
  {{- if regexMatch "[?&][A-Za-z0-9_]+_password=" $url }}
    {{- fail "config.database.url has a *_password= parameter, which would land in the ConfigMap: use secrets.databasePassword or secrets.sentinelPassword" }}
  {{- end }}
  {{- /* Sentinel credentials */}}
  {{- with .Values.database.sentinelUsername }}
    {{- if $c.database.sentinel_username }}
      {{- fail "config.database.sentinel_username and database.sentinelUsername are both set: use one" }}
    {{- end }}
    {{- $_ := set $c.database "sentinel_username" . }}
  {{- end }}
  {{- if and (or $c.database.sentinel_username (include "hush.credentialSet" .Values.secrets.sentinelPassword) $c.database.sentinel_password_file) (not $sentinel) }}
    {{- fail "database.sentinelUsername and secrets.sentinelPassword need a Sentinel config.database.url (redis://sentinel-1:26379/0?master_name=...&addr=sentinel-2:26379)" }}
  {{- end }}
  {{- if eq $mode.database "sqlite" }}
    {{- if not $c.database.path }}{{ $_ := set $c.database "path" "/data/hush.db" }}{{ end }}
    {{- include "hush.checkDataPath" (dict "root" . "data" true "key" "config.database.path" "path" $c.database.path) }}
  {{- end }}
{{- end }}
{{- /* separate frontend (frontendUrl, cors.allowedOrigins) */}}
{{- with .Values.frontendUrl }}
  {{- if hasKey $c "frontend_url" }}
    {{- fail "config.frontend_url and frontendUrl are both set: use one" }}
  {{- end }}
  {{- $_ := set $c "frontend_url" . }}
{{- end }}
{{- with (.Values.cors | default dict).allowedOrigins }}
  {{- if not (kindIs "map" (get $c "http")) }}{{ $_ := set $c "http" dict }}{{ end }}
  {{- if not (kindIs "map" (get $c.http "cors")) }}{{ $_ := set $c.http "cors" dict }}{{ end }}
  {{- if $c.http.cors.allowed_origins }}
    {{- fail "config.http.cors.allowed_origins and cors.allowedOrigins are both set: use one" }}
  {{- end }}
  {{- $_ := set $c.http.cors "allowed_origins" . }}
{{- end }}
{{- if and (or $c.frontend_url (dig "http" "cors" "allowed_origins" list $c)) (not $c.public_url) }}
  {{- fail "frontendUrl and cors.allowedOrigins need config.public_url (the API's own origin)" }}
{{- end }}
{{- /* asset origin and HTML caching (assetsUrl, htmlCacheControl) */}}
{{- range $name, $key := dict "assetsUrl" "assets_url" "htmlCacheControl" "html_cache_control" }}
  {{- with get $.Values $name }}
    {{- if not (kindIs "map" (get $c "http")) }}{{ $_ := set $c "http" dict }}{{ end }}
    {{- if hasKey $c.http $key }}
      {{- fail (printf "config.http.%s and %s are both set: use one" $key $name) }}
    {{- end }}
    {{- $_ := set $c.http $key . }}
  {{- end }}
{{- end }}
{{- if and $c.frontend_url (dig "http" "assets_url" "" $c) }}
  {{- fail "assetsUrl (http.assets_url) has no effect with frontendUrl (Hush serves no pages then): host the assets with the UI" }}
{{- end }}
{{- /* file sweep */}}
{{- $sweep := .Values.files | default dict }}
{{- if or (eq (toString $sweep.sweep) "false") $sweep.sweepInterval }}
  {{- if not (kindIs "map" (get $c "files")) }}{{ $_ := set $c "files" dict }}{{ end }}
  {{- if eq (toString $sweep.sweep) "false" }}
    {{- if hasKey $c.files "sweep" }}
      {{- fail "config.files.sweep and files.sweep are both set: use one" }}
    {{- end }}
    {{- $_ := set $c.files "sweep" false }}
  {{- end }}
  {{- with $sweep.sweepInterval }}
    {{- if $c.files.sweep_interval }}
      {{- fail "config.files.sweep_interval and files.sweepInterval are both set: use one" }}
    {{- end }}
    {{- $secs := include "hush.seconds" . }}
    {{- if or (not $secs) (lt (int $secs) 60) (gt (int $secs) 86400) }}
      {{- fail (printf "files.sweepInterval %q must be a Go duration from 1m to 24h" (toString .)) }}
    {{- end }}
    {{- $_ := set $c.files "sweep_interval" (toString .) }}
  {{- end }}
{{- end }}
{{- if eq $mode.files "disk" }}
  {{- if not (kindIs "map" (get $c "files")) }}{{ $_ := set $c "files" dict }}{{ end }}
  {{- if not $c.files.dir }}{{ $_ := set $c.files "dir" "/data/files" }}{{ end }}
  {{- include "hush.checkDataPath" (dict "root" . "data" true "key" "config.files.dir" "path" $c.files.dir) }}
{{- end }}
{{- /* a file audit log is written by Hush, so it needs a volume too */}}
{{- if dig "audit" "enabled" true $c }}
  {{- $out := toString (dig "audit" "output" "" $c) }}
  {{- if not (has $out (list "" "stdout" "/dev/stdout" "stderr" "/dev/stderr")) }}
    {{- include "hush.checkDataPath" (dict "root" . "data" $mode.volume "key" "config.audit.output" "path" $out) }}
  {{- end }}
{{- end }}
{{- /* HUSH_* variables would override hush.yaml (HUSH_CONFIG: the file) behind the chart's checks */}}
{{- range $i, $e := (.Values.extraEnv | default list) }}
  {{- if hasPrefix "HUSH_" (upper (toString $e.name)) }}
    {{- fail (printf "extraEnv[%d]: %s would override the chart's hush.yaml, past its checks: set the matching config.* key instead (e.g. HUSH_HTTP_SHUTDOWN_TIMEOUT -> config.http.shutdown_timeout)" $i $e.name) }}
  {{- end }}
{{- end }}
{{- if $mode.multi }}
  {{- if ne $mode.database "redis" }}
    {{- fail (printf "replicaCount > 1 and autoscaling need Redis/Valkey for records (valkey.enabled or config.database.driver: redis), not %q" $mode.database) }}
  {{- end }}
  {{- if eq $mode.files "disk" }}
    {{- fail "replicaCount > 1 and autoscaling need S3 for files (config.files.driver: s3) or config.files.enabled: false, not the disk store" }}
  {{- end }}
  {{- if and (dig "auth" "enabled" false $c) (not (include "hush.credentialSet" .Values.secrets.sessionKey)) (not (dig "auth" "session_key_file" "" $c)) }}
    {{- fail "auth with more than one pod needs a fixed session key: set secrets.sessionKey (otherwise every pod signs sessions with its own random key)" }}
  {{- end }}
{{- end }}
{{- /* credentials -> *_file keys */}}
{{- range $name, $spec := $creds }}
  {{- if include "hush.credentialSet" (get $.Values.secrets $name) }}
    {{- $node := $c }}
    {{- range initial $spec.file }}
      {{- if not (kindIs "map" (get $node .)) }}{{ $_ := set $node . dict }}{{ end }}
      {{- $node = get $node . }}
    {{- end }}
    {{- if get $node (last $spec.file) }}
      {{- fail (printf "config.%s and secrets.%s are both set: use one" (join "." $spec.file) $name) }}
    {{- end }}
    {{- $_ := set $node (last $spec.file) (printf "%s/%s" $dir $name) }}
  {{- end }}
{{- end }}
{{- $hooks := $c.webhooks | default list }}
{{- range $name, $ref := (.Values.secrets.webhooks | default dict) }}
  {{- if not (regexMatch "^[A-Za-z0-9._-]+$" $name) }}
    {{- fail (printf "secrets.webhooks: %q is not a valid name (letters, digits, '.', '_', '-')" $name) }}
  {{- end }}
  {{- if not (include "hush.credentialSet" $ref) }}
    {{- fail (printf "secrets.webhooks.%s needs existingSecret or value (an empty entry would mount a key that no Secret has)" $name) }}
  {{- end }}
  {{- $found := false }}
  {{- range $hooks }}
    {{- if eq (toString .name) $name }}
      {{- $found = true }}
      {{- $_ := set . "secret_file" (printf "%s/webhook-%s" $dir $name) }}
    {{- end }}
  {{- end }}
  {{- if not $found }}
    {{- fail (printf "secrets.webhooks.%s: no webhook with that name in config.webhooks" $name) }}
  {{- end }}
{{- end }}
{{- /* metrics: always a separate listener (see hush.metricsAddr) */}}
{{- if and .Values.serviceMonitor.enabled (not (dig "metrics" "enabled" false $c)) }}
  {{- fail "serviceMonitor.enabled needs config.metrics.enabled: true" }}
{{- end }}
{{- $ma := include "hush.metricsAddr" . }}
{{- if $ma }}
  {{- $mp := include "hush.metricsPort" . }}
  {{- if not $mp }}
    {{- fail (printf "config.metrics.addr %q: use [host]:port, e.g. \":9090\"" $ma) }}
  {{- end }}
  {{- if eq (int $mp) (int .Values.containerPort) }}
    {{- fail (printf "config.metrics.addr (%s) must use another port than containerPort: /metrics stays off the public port" $ma) }}
  {{- end }}
  {{- $mh := lower (trimSuffix (printf ":%s" $mp) $ma) }}
  {{- if regexMatch "^(localhost|ip6-localhost|127\\.[0-9.]+|\\[(::1|0*:(0*:)*0*1|::ffff:127\\.[0-9.]+)\\])$" $mh }}
    {{- fail (printf "config.metrics.addr (%s) listens on loopback only: the metrics Service and Prometheus cannot reach it (use \":%s\")" $ma $mp) }}
  {{- end }}
  {{- $_ := set $c.metrics "addr" $ma }}
  {{- if and .Values.serviceMonitor.enabled .Values.networkPolicy.enabled (not .Values.networkPolicy.metricsFrom) }}
    {{- fail "serviceMonitor.enabled with networkPolicy.enabled needs networkPolicy.metricsFrom (Prometheus's namespace or pods), otherwise the scrapes are blocked" }}
  {{- end }}
{{- end }}
{{- /* shutdown budget */}}
{{- $budget := include "hush.seconds" (dig "http" "shutdown_timeout" "30s" $c) }}
{{- if and $budget (le (int .Values.terminationGracePeriodSeconds) (int $budget)) }}
  {{- fail (printf "terminationGracePeriodSeconds (%v) must exceed config.http.shutdown_timeout (%ss)" .Values.terminationGracePeriodSeconds $budget) }}
{{- end }}
{{- toYaml $c }}
{{- end }}

{{/* Chart-managed credential values (for the chart's Secret) */}}
{{- define "hush.secretData" -}}
{{- $creds := include "hush.credentials" . | fromYaml }}
{{- range $name, $_ := $creds }}
{{- $ref := get $.Values.secrets $name }}
{{- if and $ref $ref.value (not $ref.existingSecret) }}
{{ $name }}: {{ $ref.value | b64enc | quote }}
{{- end }}
{{- end }}
{{- range $name, $ref := (.Values.secrets.webhooks | default dict) }}
{{- if and $ref.value (not $ref.existingSecret) }}
webhook-{{ $name }}: {{ $ref.value | b64enc | quote }}
{{- end }}
{{- end }}
{{- end }}

{{/* Projected volume sources for every configured credential */}}
{{- define "hush.secretSources" -}}
{{- $creds := include "hush.credentials" . | fromYaml }}
{{- $own := include "hush.fullname" . }}
{{- range $name, $_ := $creds }}
{{- $ref := get $.Values.secrets $name }}
{{- if include "hush.credentialSet" $ref }}
- secret:
    name: {{ $ref.existingSecret | default $own }}
    items:
      - key: {{ ternary ($ref.key | default $name) $name (not (empty $ref.existingSecret)) }}
        path: {{ $name }}
{{- end }}
{{- end }}
{{- range $name, $ref := (.Values.secrets.webhooks | default dict) }}
- secret:
    name: {{ $ref.existingSecret | default $own }}
    items:
      - key: {{ ternary ($ref.key | default $name) (printf "webhook-%s" $name) (not (empty $ref.existingSecret)) }}
        path: webhook-{{ $name }}
{{- end }}
{{- if .Values.valkey.enabled }}
- secret:
    name: {{ .Values.valkey.auth.existingSecret | default (include "hush.valkeyName" .) }}
    items:
      - key: {{ ternary .Values.valkey.auth.passwordKey "password" (not (empty .Values.valkey.auth.existingSecret)) }}
        path: databasePassword
{{- end }}
{{- end }}

{{/* GOMEMLIMIT value ("" = unset) */}}
{{- define "hush.goMemLimit" -}}
{{- if .Values.goMemLimit }}
{{- .Values.goMemLimit }}
{{- else if dig "limits" "memory" "" (.Values.resources | default dict) }}
{{- $b := include "hush.bytes" .Values.resources.limits.memory | int64 }}
{{- printf "%dMiB" (div (div (mul $b 4) 5) 1048576) }}
{{- end }}
{{- end }}

{{/*
Valkey maxmemory in bytes (Valkey does not understand Kubernetes quantities
like 200Mi). Default: half the memory limit. An AOF rewrite forks Valkey, and
copy-on-write can duplicate every page written during the rewrite, so the
data set plus that copy (plus client buffers) must fit under the limit.
*/}}
{{- define "hush.valkeyMaxmemory" -}}
{{- $limit := dig "limits" "memory" "" (.Values.valkey.resources | default dict) }}
{{- $limitB := 0 }}
{{- if $limit }}{{ $limitB = include "hush.bytes" $limit | int64 }}{{ end }}
{{- if not (eq (toString .Values.valkey.maxmemory) "") }}
{{- $b := include "hush.bytes" .Values.valkey.maxmemory | int64 }}
{{- if le $b 0 }}
{{- fail "valkey.maxmemory must be above 0 (0 means no limit to Valkey)" }}
{{- end }}
{{- if and $limitB (ge $b $limitB) }}
{{- fail (printf "valkey.maxmemory (%v) must stay below valkey.resources.limits.memory (%v), with room for the AOF rewrite's copy-on-write" .Values.valkey.maxmemory $limit) }}
{{- end }}
{{- $b }}
{{- else if $limitB }}
{{- div $limitB 2 }}
{{- else }}
{{- fail "valkey needs valkey.maxmemory or valkey.resources.limits.memory (noeviction without a limit would let it grow until the OOM killer stops it)" }}
{{- end }}
{{- end }}

{{/*
Password of the bundled Valkey's user "hush" when the chart generates it:
the live Secret's (lookup, on upgrades), else a new random one. `helm
template` (GitOps tools) cannot look up and gets a new one on every render:
use valkey.auth.existingSecret there. Kept for the rest of the render, so
the Secret and the pods' checksums see the same password.
*/}}
{{- define "hush.valkeyPassword" -}}
{{- if not (hasKey .Values "__hushValkeyPassword") }}
{{- $live := lookup "v1" "Secret" .Release.Namespace (include "hush.valkeyName" .) }}
{{- $pw := "" }}
{{- if and $live $live.data (hasKey $live.data "password") }}
{{- $pw = index $live.data "password" | b64dec }}
{{- else }}
{{- $pw = randAlphaNum 48 }}
{{- end }}
{{- $_ := set .Values "__hushValkeyPassword" $pw }}
{{- end }}
{{- get .Values "__hushValkeyPassword" }}
{{- end }}

{{/*
What a credential rotation changes, for the pods' checksum annotations:
the chart's own Secret values and the generated Valkey password (salted, so
the annotation is not the ACL file's hash). Credentials in an existingSecret
are invisible to the chart: restart the pods yourself after changing them
(or use Stakater Reloader).
*/}}
{{- define "hush.valkeyPasswordChecksum" -}}
{{- if and .Values.valkey.enabled (not .Values.valkey.auth.existingSecret) }}
{{- printf "hush-chart-checksum:%s" (include "hush.valkeyPassword" .) | sha256sum }}
{{- end }}
{{- end }}

{{/*
Valkey ACL file for a password: only its SHA-256 is stored. `default` may
only PING (the probes); `hush` only touches its own keys and no dangerous or
admin commands (as examples/compose/init-secrets.sh).
*/}}
{{- define "hush.valkeyAcl" -}}
{{- $prefix := dig "database" "prefix" "hush:" (.root.Values.config | default dict) -}}
user default on nopass resetkeys resetchannels -@all +ping
user hush on #{{ sha256sum .password }} resetchannels ~{{ $prefix }}* -@all +@read +@write +@keyspace +@hash +@set +@sortedset +@transaction +@scripting +@connection -@dangerous
{{ end }}
