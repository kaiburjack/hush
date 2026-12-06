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
app.kubernetes.io/name: {{ include "hush.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
app.kubernetes.io/part-of: hush
{{- end }}

{{/* Selector labels of the Hush pods */}}
{{- define "hush.selectorLabels" -}}
app.kubernetes.io/name: {{ include "hush.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/component: server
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

{{/* repository:tag[@digest] */}}
{{- define "hush.imageRef" -}}
{{- $ref := printf "%s:%s" .image.repository (toString (.image.tag | default .default)) }}
{{- if .image.digest }}{{ $ref = printf "%s@%s" $ref .image.digest }}{{ end }}
{{- $ref }}
{{- end }}

{{/*
Memory quantity ("256Mi", "1G", "1048576") to bytes.
*/}}
{{- define "hush.bytes" -}}
{{- $q := toString . }}
{{- $units := dict "" 1 "Ki" 1024 "Mi" 1048576 "Gi" 1073741824 "Ti" 1099511627776 "k" 1000 "K" 1000 "M" 1000000 "G" 1000000000 "T" 1000000000000 }}
{{- $n := regexFind "^[0-9]+(\\.[0-9]+)?" $q }}
{{- $u := trimPrefix $n $q }}
{{- if or (not $n) (not (hasKey $units $u)) }}
{{- fail (printf "cannot parse the memory quantity %q (use e.g. 256Mi)" $q) }}
{{- end }}
{{- mulf (float64 $n) (get $units $u) | floor | int64 }}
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
s3SecretKey: {file: [files, s3, secret_key_file], plain: [files, s3, secret_key]}
oidcClientSecret: {file: [auth, client_secret_file], plain: [auth, client_secret]}
sessionKey: {file: [auth, session_key_file], plain: [auth, session_key]}
smtpPassword: {file: [smtp, password_file], plain: [smtp, password]}
apiTokens: {file: [auth, api_tokens_file], plain: [auth, api_tokens]}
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

{{/* Port of config.metrics.addr ("" when metrics share the main port) */}}
{{- define "hush.metricsPort" -}}
{{- $m := dig "metrics" dict (.Values.config | default dict) }}
{{- if and $m.enabled $m.addr }}
{{- regexFind "[0-9]+$" (toString $m.addr) }}
{{- end }}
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
  {{- if or (and $c.database.driver (ne $c.database.driver "redis")) $c.database.url $c.database.username $c.database.password_file }}
    {{- fail "valkey.enabled sets config.database (driver, url, username, password_file): remove them" }}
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
{{- else if eq $mode.database "sqlite" }}
  {{- if not $c.database.path }}{{ $_ := set $c.database "path" "/data/hush.db" }}{{ end }}
{{- end }}
{{- if eq $mode.files "disk" }}
  {{- if not (kindIs "map" (get $c "files")) }}{{ $_ := set $c "files" dict }}{{ end }}
  {{- if not $c.files.dir }}{{ $_ := set $c.files "dir" "/data/files" }}{{ end }}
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
{{- /* metrics */}}
{{- if and .Values.serviceMonitor.enabled (not (dig "metrics" "enabled" false $c)) }}
  {{- fail "serviceMonitor.enabled needs config.metrics.enabled: true" }}
{{- end }}
{{- $mp := include "hush.metricsPort" . }}
{{- if and $mp (eq (int $mp) (int .Values.containerPort)) }}
  {{- fail "config.metrics.addr must use another port than containerPort" }}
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

{{/* Valkey maxmemory in bytes */}}
{{- define "hush.valkeyMaxmemory" -}}
{{- if .Values.valkey.maxmemory }}
{{- .Values.valkey.maxmemory }}
{{- else if dig "limits" "memory" "" (.Values.valkey.resources | default dict) }}
{{- $b := include "hush.bytes" .Values.valkey.resources.limits.memory | int64 }}
{{- div (mul $b 3) 4 }}
{{- else }}
{{- fail "valkey needs valkey.maxmemory or valkey.resources.limits.memory (noeviction without a limit would let it grow until the OOM killer stops it)" }}
{{- end }}
{{- end }}

{{/*
Password of the bundled Valkey's user "hush" when the chart generates it:
the live Secret's (lookup, on upgrades), else a new random one. `helm
template` (GitOps tools) cannot look up and gets a new one on every render:
use valkey.auth.existingSecret there.
*/}}
{{- define "hush.valkeyPassword" -}}
{{- $live := lookup "v1" "Secret" .Release.Namespace (include "hush.valkeyName" .) }}
{{- if and $live $live.data (hasKey $live.data "password") }}
{{- index $live.data "password" | b64dec }}
{{- else }}
{{- randAlphaNum 48 }}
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
