{{/*
Runtime templates use the controller's merged entry point and the inputs in
docs/charts.md. The generated-*.yaml manifests are copied unchanged from
config/rbac, config/admission and config/webhook by scripts/charts/runtime.sh;
the exception ones render only with their switches.
*/}}
{{- define "konstapel.labels" -}}
app.kubernetes.io/name: konstapel
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/part-of: konstapel
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}

{{/* Stable selector across revisions: no version or template hash. */}}
{{- define "konstapel.controllerSelector" -}}
app.kubernetes.io/name: konstapel
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/component: controller
{{- end }}

{{/* Fail early on inputs the shipped RBAC and admission depend on. */}}
{{- define "konstapel.validate" -}}
{{- if ne .Release.Namespace "konstapel-system" -}}
{{- fail (printf "install the konstapel chart into the konstapel-system namespace (the generated RBAC and admission policies are scoped to it), not %q" .Release.Namespace) -}}
{{- end -}}
{{- if not .Values.image.digest -}}
{{- fail "image.digest is required: install a released chart (its packaging sets the verified digest) or set image.digest explicitly" -}}
{{- end -}}
{{- if ge (int .Values.controller.shutdownTimeoutSeconds) (int .Values.controller.terminationGracePeriodSeconds) -}}
{{- fail (printf "controller.shutdownTimeoutSeconds (%v) must be less than controller.terminationGracePeriodSeconds (%v)" .Values.controller.shutdownTimeoutSeconds .Values.controller.terminationGracePeriodSeconds) -}}
{{- end -}}
{{- if ge (int .Values.download.shutdownDrainSeconds) (int .Values.controller.terminationGracePeriodSeconds) -}}
{{- fail (printf "download.shutdownDrainSeconds (%v) must be less than controller.terminationGracePeriodSeconds (%v)" .Values.download.shutdownDrainSeconds .Values.controller.terminationGracePeriodSeconds) -}}
{{- end -}}
{{- if and (gt (int .Values.replicaCount) 1) .Values.podDisruptionBudget.enabled (ge (int .Values.podDisruptionBudget.minAvailable) (int .Values.replicaCount)) -}}
{{- fail (printf "podDisruptionBudget.minAvailable (%v) must be less than replicaCount (%v), or no voluntary eviction could ever proceed" .Values.podDisruptionBudget.minAvailable .Values.replicaCount) -}}
{{- end -}}
{{- if and .Values.download.enabled (gt (int .Values.download.replicaCount) 1) .Values.podDisruptionBudget.enabled (ge (int .Values.podDisruptionBudget.minAvailable) (int .Values.download.replicaCount)) -}}
{{- fail (printf "podDisruptionBudget.minAvailable (%v) must be less than download.replicaCount (%v), or no voluntary eviction could ever proceed" .Values.podDisruptionBudget.minAvailable .Values.download.replicaCount) -}}
{{- end -}}
{{- include "konstapel.validateCollection" . -}}
{{- include "konstapel.validateAttachments" . -}}
{{- include "konstapel.validateBundles" . -}}
{{- include "konstapel.validateMetrics" . -}}
{{- include "konstapel.validateDashboards" . -}}
{{- include "konstapel.validateExceptions" . -}}
{{- include "konstapel.validateExternalProviders" . -}}
{{- end }}

{{/*
ComplianceException admission webhooks and revocation processing
(docs/charts.md, "Exception admission webhooks"). The webhooks are off by
default and fail closed. Revocation processing grants the controller
update/patch on complianceexceptions, which only those webhooks confine to
releasing the revocation finalizer, so it is accepted only together with
them: no render grants the write without its protection.
*/}}
{{- define "konstapel.validateExceptions" -}}
{{- $e := .Values.exceptions -}}
{{- $w := $e.webhooks -}}
{{- if and $e.revocationProcessing.enabled (not $w.enabled) -}}
{{- fail "exceptions.revocationProcessing.enabled needs exceptions.webhooks.enabled: revocation processing grants the controller update/patch on complianceexceptions, which only the fail-closed ComplianceException admission webhooks confine to releasing the revocation finalizer. Enable the webhooks first (docs/charts.md, \"Exception admission webhooks\")" -}}
{{- end -}}
{{- if eq .Values.tls.mode "secret" -}}
{{- if and $w.enabled (or (not $w.tls.secretName) (not $w.tls.caBundle)) -}}
{{- fail "exceptions.webhooks.tls.secretName and exceptions.webhooks.tls.caBundle are required with tls.mode=secret: a kubernetes.io/tls Secret with tls.crt, tls.key and ca.crt for konstapel-webhook.<namespace>.svc, and the PEM CA the API server trusts for it" -}}
{{- end -}}
{{- else if or $w.tls.secretName $w.tls.caBundle -}}
{{- fail "exceptions.webhooks.tls.secretName and exceptions.webhooks.tls.caBundle are for tls.mode=secret: with tls.mode=certManager the chart issues konstapel-webhook-tls and cert-manager injects its CA" -}}
{{- end -}}
{{- end }}

{{/* The Secret holding the webhook server's tls.crt, tls.key, and ca.crt. */}}
{{- define "konstapel.webhookTLSSecret" -}}
{{- if eq .Values.tls.mode "secret" -}}
{{ .Values.exceptions.webhooks.tls.secretName }}
{{- else -}}
konstapel-webhook-tls
{{- end -}}
{{- end }}

{{/*
Evidence collection limits (docs/assessment-providers.md, "Collection
limits"); the schema checks each range. These mirror the controller's
startup checks (provider.Limits.ValidateConfiguration).
*/}}
{{- define "konstapel.validateCollection" -}}
{{- $c := .Values.controller.collection -}}
{{- $page := int64 $c.pageSize -}}
{{- $objects := int64 $c.maxObjects -}}
{{- if gt $page $objects -}}
{{- fail (printf "controller.collection.pageSize (%d) must not exceed controller.collection.maxObjects (%d): one page could pass the object limit" $page $objects) -}}
{{- end -}}
{{- $need := div (sub (add $objects $page) 1) $page -}}
{{- if lt (int64 $c.maxRequests) (int64 $need) -}}
{{- fail (printf "controller.collection.maxRequests (%d) is fewer than the %d list requests that maxObjects (%d) takes at pageSize (%d): raise it, or pageSize" (int64 $c.maxRequests) (int64 $need) $objects $page) -}}
{{- end -}}
{{- if lt (int64 $c.maxBytes) (mul $page 4096) -}}
{{- fail (printf "controller.collection.maxBytes (%d) must be at least %d: one page of pageSize (%d) objects of 4096 bytes" (int64 $c.maxBytes) (mul $page 4096) $page) -}}
{{- end -}}
{{- end }}

{{/*
Supporting-evidence transfer limits of the download server; the schema
checks their shapes. These mirror the server's own startup checks.
*/}}
{{- define "konstapel.validateAttachments" -}}
{{- if .Values.download.enabled -}}
{{- $a := .Values.download.attachments -}}
{{- if gt (int64 $a.maxBytes) (int64 .Values.download.maxTempBytes) -}}
{{- fail (printf "download.attachments.maxBytes (%v) must not exceed download.maxTempBytes (%v): an upload is staged in the temporary storage" (int64 $a.maxBytes) (int64 .Values.download.maxTempBytes)) -}}
{{- end -}}
{{- if gt (include "konstapel.durationSeconds" $a.timeout | int64) 3600 -}}
{{- fail (printf "download.attachments.timeout (%v) must be at most 1h" $a.timeout) -}}
{{- end -}}
{{- end -}}
{{- end }}

{{- define "konstapel.downloadSelector" -}}
app.kubernetes.io/name: konstapel
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/component: download
{{- end }}

{{/* The Secret holding the download server's tls.crt, tls.key, and ca.crt. */}}
{{- define "konstapel.downloadTLSSecret" -}}
{{- if eq .Values.tls.mode "secret" -}}
{{ .Values.tls.secret.name }}
{{- else -}}
konstapel-download-tls
{{- end -}}
{{- end }}

{{/*
OCI bundle values (docs/policy-bundles.md, "Controller wiring"). Nothing is
checked or rendered while bundles.sourcesConfigMap is empty, except that
access grants without the feature are refused.
*/}}
{{- define "konstapel.bundlesEnabled" -}}
{{- if (.Values.bundles | default dict).sourcesConfigMap -}}true{{- end -}}
{{- end }}

{{/* A schema-validated <n>Mi or <n>Gi quantity in MiB. */}}
{{- define "konstapel.mebibytes" -}}
{{- if hasSuffix "Gi" . -}}{{ mul (trimSuffix "Gi" . | int64) 1024 }}{{- else -}}{{ trimSuffix "Mi" . | int64 }}{{- end -}}
{{- end }}

{{- define "konstapel.validateBundles" -}}
{{- $b := .Values.bundles | default dict -}}
{{- if not (include "konstapel.bundlesEnabled" .) -}}
{{- if or $b.referencedSecrets $b.referencedConfigMaps -}}
{{- fail "bundles.referencedSecrets and bundles.referencedConfigMaps grant the controller access to objects only for OCI bundles: set bundles.sourcesConfigMap, or leave them empty" -}}
{{- end -}}
{{- else -}}
{{- if le (include "konstapel.mebibytes" $b.cache.sizeLimit | int64) (include "konstapel.mebibytes" $b.cache.capacity | int64) -}}
{{- fail (printf "bundles.cache.sizeLimit (%v) must be larger than bundles.cache.capacity (%v): the cache's block accounting only approximates disk use, and exceeding an emptyDir sizeLimit evicts the pod" $b.cache.sizeLimit $b.cache.capacity) -}}
{{- end -}}
{{- $refresh := $b.refreshInterval -}}
{{- $seconds := ternary (mul (trimSuffix "m" $refresh | int64) 60) (trimSuffix "s" $refresh | int64) (hasSuffix "m" $refresh) -}}
{{- if gt (int64 $seconds) 300 -}}
{{- fail (printf "bundles.refreshInterval (%v) must be at most 5m" $refresh) -}}
{{- end -}}
{{- if has $b.sourcesConfigMap $b.referencedConfigMaps -}}
{{- fail (printf "bundles.referencedConfigMaps must not list the sources ConfigMap %q: it is granted separately, and sources.yaml cannot reference itself" $b.sourcesConfigMap) -}}
{{- end -}}
{{- end -}}
{{- end }}

{{/*
Authenticated controller metrics (docs/charts.md, "Controller metrics").
*/}}
{{- define "konstapel.validateMetrics" -}}
{{- $m := .Values.metrics -}}
{{- if and (not $m.enabled) $m.readers -}}
{{- fail "metrics.readers grants scrape access only to the metrics endpoint: set metrics.enabled, or leave metrics.readers empty" -}}
{{- end -}}
{{- if and $m.enabled (eq .Values.tls.mode "secret") (not $m.tls.secretName) -}}
{{- fail "metrics.tls.secretName is required with tls.mode=secret: a kubernetes.io/tls Secret with tls.crt, tls.key and ca.crt for konstapel-controller-metrics.<namespace>.svc" -}}
{{- end -}}
{{- include "konstapel.validateMonitoring" . -}}
{{- end }}

{{/* The Secret holding the metrics server's tls.crt, tls.key, and ca.crt. */}}
{{- define "konstapel.metricsTLSSecret" -}}
{{- if eq .Values.tls.mode "secret" -}}
{{ .Values.metrics.tls.secretName }}
{{- else -}}
konstapel-controller-metrics-tls
{{- end -}}
{{- end }}

{{- define "konstapel.durationSeconds" -}}
{{- if hasSuffix "m" . -}}{{ mul (trimSuffix "m" . | int64) 60 }}{{- else -}}{{ trimSuffix "s" . | int64 }}{{- end -}}
{{- end }}

{{/*
Optional Prometheus Operator integrations (docs/charts.md, "Monitoring
integration"). Both need metrics.enabled and, when enabled, their own API.
*/}}
{{- define "konstapel.validateMonitoring" -}}
{{- $m := .Values.metrics -}}
{{- $sm := $m.serviceMonitor -}}
{{- $pr := $m.prometheusRule -}}
{{- if and (or $sm.enabled $pr.enabled) (not $m.enabled) -}}
{{- fail "metrics.serviceMonitor and metrics.prometheusRule monitor the metrics endpoint: set metrics.enabled, or leave both disabled" -}}
{{- end -}}
{{- if and $sm.enabled (not (.Capabilities.APIVersions.Has "monitoring.coreos.com/v1/ServiceMonitor")) -}}
{{- fail "metrics.serviceMonitor.enabled needs the monitoring.coreos.com/v1 ServiceMonitor API, which this cluster does not serve: install the Prometheus Operator CRDs (the chart never does), or disable it; offline helm template needs --api-versions monitoring.coreos.com/v1/ServiceMonitor" -}}
{{- end -}}
{{- if and $pr.enabled (not (.Capabilities.APIVersions.Has "monitoring.coreos.com/v1/PrometheusRule")) -}}
{{- fail "metrics.prometheusRule.enabled needs the monitoring.coreos.com/v1 PrometheusRule API, which this cluster does not serve: install the Prometheus Operator CRDs (the chart never does), or disable it; offline helm template needs --api-versions monitoring.coreos.com/v1/PrometheusRule" -}}
{{- end -}}
{{- range $key, $labels := dict "metrics.serviceMonitor.labels" $sm.labels "metrics.prometheusRule.labels" $pr.labels -}}
{{- range $k, $_ := $labels -}}
{{- if hasPrefix "app.kubernetes.io/" $k -}}
{{- fail (printf "%s must not set %s: the chart owns the app.kubernetes.io labels that scope this release" $key $k) -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- if $sm.enabled -}}
{{- $interval := include "konstapel.durationSeconds" $sm.interval | int64 -}}
{{- $timeout := include "konstapel.durationSeconds" $sm.scrapeTimeout | int64 -}}
{{- if ge $timeout $interval -}}
{{- fail (printf "metrics.serviceMonitor.scrapeTimeout (%s) must be shorter than metrics.serviceMonitor.interval (%s)" $sm.scrapeTimeout $sm.interval) -}}
{{- end -}}
{{- if gt $interval 120 -}}
{{- fail (printf "metrics.serviceMonitor.interval (%s) must be at most 2m: Prometheus marks series stale after 5m and the alert windows assume several scrapes" $sm.interval) -}}
{{- end -}}
{{- $ca := $sm.tls.ca | default dict -}}
{{- $set := list -}}
{{- if ($ca.secret | default dict).name -}}{{- $set = append $set "secret" -}}{{- end -}}
{{- if ($ca.configMap | default dict).name -}}{{- $set = append $set "configMap" -}}{{- end -}}
{{- if $ca.file -}}{{- $set = append $set "file" -}}{{- end -}}
{{- if gt (len $set) 1 -}}
{{- fail (printf "metrics.serviceMonitor.tls.ca sets %s: choose one CA source" (join ", " $set)) -}}
{{- end -}}
{{- $az := $sm.authorization -}}
{{- if and (eq $az.mode "secret") (not ($az.secret | default dict).name) -}}
{{- fail "metrics.serviceMonitor.authorization.secret.name is required with authorization.mode=secret" -}}
{{- end -}}
{{- if and (eq $az.mode "serviceAccountToken") ($az.secret | default dict).name -}}
{{- fail "metrics.serviceMonitor.authorization.secret.name conflicts with authorization.mode=serviceAccountToken: set mode=secret to use the Secret" -}}
{{- end -}}
{{- end -}}
{{- if $pr.enabled -}}
{{- $age := include "konstapel.durationSeconds" $pr.maxProjectionAge | int64 -}}
{{- $minAge := 121 -}}
{{- if $sm.enabled -}}{{- $minAge = add 120 (include "konstapel.durationSeconds" $sm.interval | int64) -}}{{- end -}}
{{- if lt $age (int64 $minAge) -}}
{{- fail (printf "metrics.prometheusRule.maxProjectionAge (%s) must exceed the controller's 2m maximum projection age plus the scrape interval" $pr.maxProjectionAge) -}}
{{- end -}}
{{- range $k, $_ := $pr.scope.matchers -}}
{{- if has $k (list "instance" "domain" "binding" "capability" "condition" "status" "view" "state" "operation" "result") -}}
{{- fail (printf "metrics.prometheusRule.scope.matchers must not match %s: it varies within one release, or is a Konstapel metric label" $k) -}}
{{- end -}}
{{- end -}}
{{- range $gname, $g := $pr.groups -}}
{{- range $rname, $r := $g.rules -}}
{{- if and (ne ($r.enabled | toString) "false") -}}
{{- if not $r.expr -}}
{{- fail (printf "metrics.prometheusRule.groups.%s.rules.%s has no expr" $gname $rname) -}}
{{- end -}}
{{- if and (contains "__threshold__" $r.expr) (not (hasKey $r "threshold")) -}}
{{- fail (printf "metrics.prometheusRule.groups.%s.rules.%s.expr uses __threshold__ but sets no threshold" $gname $rname) -}}
{{- end -}}
{{- if and (contains "__window__" $r.expr) (not $r.window) -}}
{{- fail (printf "metrics.prometheusRule.groups.%s.rules.%s.expr uses __window__ but sets no window" $gname $rname) -}}
{{- end -}}
{{- range $m := regexFindAll "__owner\\([^)]*\\)__" $r.expr -1 -}}
{{- if not (has (trimSuffix ")__" (trimPrefix "__owner(" $m)) (list "targeting" "assessment" "bundle_resolution" "evidence_storage")) -}}
{{- fail (printf "metrics.prometheusRule.groups.%s.rules.%s.expr uses %s: the domain must be targeting, assessment, bundle_resolution or evidence_storage" $gname $rname $m) -}}
{{- end -}}
{{- end -}}
{{- range $k, $_ := ($r.labels | default dict) -}}
{{- if or (eq $k "severity") (eq $k "alertname") -}}
{{- fail (printf "metrics.prometheusRule.groups.%s.rules.%s.labels must not set %s: use the severity field" $gname $rname $k) -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- end }}

{{/* Exact label matchers selecting this release's scraped series. */}}
{{- define "konstapel.metricsScopeMatchers" -}}
{{- $pr := .Values.metrics.prometheusRule -}}
{{- $m := dict -}}
{{- if $pr.scope.matchers -}}
{{- $m = $pr.scope.matchers -}}
{{- else -}}
{{- $m = dict "job" "konstapel-controller-metrics" "namespace" .Release.Namespace -}}
{{- if .Values.metrics.serviceMonitor.enabled -}}
{{- $_ := set $m "app_kubernetes_io_instance" .Release.Name -}}
{{- end -}}
{{- end -}}
{{- toJson $m -}}
{{- end }}

{{- define "konstapel.metricsScope" -}}
{{- $m := include "konstapel.metricsScopeMatchers" . | fromJson -}}
{{- $parts := list -}}
{{- range $k := keys $m | sortAlpha -}}
{{- $parts = append $parts (printf "%s=%s" $k (get $m $k | toJson)) -}}
{{- end -}}
{{- join "," $parts -}}
{{- end }}

{{/* The scope's label names, for aggregation (by) and joins (on). */}}
{{- define "konstapel.metricsScopeLabels" -}}
{{- keys (include "konstapel.metricsScopeMatchers" . | fromJson) | sortAlpha | join ", " -}}
{{- end }}

{{/*
The external assessment provider client (docs/charts.md, "External
assessment providers"). The Secret is mounted, never read through the API:
enabling it grants the controller nothing.
*/}}
{{- define "konstapel.validateExternalProviders" -}}
{{- $e := .Values.externalProviders | default dict -}}
{{- if and $e.enabled (not $e.clientCertSecretName) -}}
{{- fail "externalProviders.clientCertSecretName is required with externalProviders.enabled: a kubernetes.io/tls Secret (tls.crt, tls.key) in the release namespace holding the controller's client certificate for external providers" -}}
{{- end -}}
{{- if and (not $e.enabled) $e.clientCertSecretName -}}
{{- fail "externalProviders.clientCertSecretName is used only with externalProviders.enabled: set externalProviders.enabled, or leave it empty" -}}
{{- end -}}
{{- end }}

{{/*
Optional Grafana dashboard delivery (docs/charts.md, "Grafana dashboards").
The ConfigMap and GrafanaDashboard deliveries are off by default and
exclusive.
*/}}
{{- define "konstapel.validateDashboards" -}}
{{- $d := .Values.dashboards -}}
{{- $cm := $d.configMap -}}
{{- $go := $d.grafanaOperator -}}
{{- with $d.cluster -}}
{{- if not (regexMatch "^[a-zA-Z_][a-zA-Z0-9_]*$" .) -}}
{{- fail (printf "dashboards.cluster %q is not a Prometheus label name: use letters, digits and underscores, not starting with a digit" .) -}}
{{- end -}}
{{- if hasPrefix "__" . -}}
{{- fail (printf "dashboards.cluster %q is reserved by Prometheus (the __ prefix)" .) -}}
{{- end -}}
{{- if has . (list "job" "namespace" "instance" "binding" "view" "state" "status" "domain" "condition" "capability" "operation" "result" "le") -}}
{{- fail (printf "dashboards.cluster %q is a scrape or metric label of Konstapel: choose the label that tells the clusters apart in your datasource" .) -}}
{{- end -}}
{{- end -}}
{{- if and $cm.enabled $go.enabled -}}
{{- fail "dashboards.configMap.enabled and dashboards.grafanaOperator.enabled are mutually exclusive: enable one delivery, or two provisioners would own the same dashboards" -}}
{{- end -}}
{{- if or $cm.enabled $go.enabled -}}
{{- if not $d.datasource.uid -}}
{{- fail "dashboards.datasource.uid is required with a dashboard delivery: the UID of the Prometheus datasource in Grafana" -}}
{{- end -}}
{{- end -}}
{{- if $cm.enabled -}}
{{- if not $cm.labels -}}
{{- fail "dashboards.configMap.labels is required: the sidecar finds the ConfigMaps by these labels, for example grafana_dashboard: \"1\"" -}}
{{- end -}}
{{- range $k, $_ := $cm.labels -}}
{{- if hasPrefix "app.kubernetes.io/" $k -}}
{{- fail (printf "dashboards.configMap.labels must not set %s: the chart owns the app.kubernetes.io labels that scope this release" $k) -}}
{{- end -}}
{{- end -}}
{{- if and $cm.folder (not $cm.folderAnnotation) -}}
{{- fail "dashboards.configMap.folder needs dashboards.configMap.folderAnnotation, the annotation the sidecar reads the folder from" -}}
{{- end -}}
{{- end -}}
{{- if $go.enabled -}}
{{- if not (.Capabilities.APIVersions.Has "grafana.integreatly.org/v1beta1/GrafanaDashboard") -}}
{{- fail "dashboards.grafanaOperator.enabled needs the grafana.integreatly.org/v1beta1 GrafanaDashboard API, which this cluster does not serve: install the Grafana Operator (the chart never does), or disable it; offline helm template needs --api-versions grafana.integreatly.org/v1beta1/GrafanaDashboard" -}}
{{- end -}}
{{- $sel := $go.instanceSelector | default dict -}}
{{- if not (or $sel.matchLabels $sel.matchExpressions) -}}
{{- fail "dashboards.grafanaOperator.instanceSelector is required: set matchLabels or matchExpressions that select your Grafana instances (the chart never defaults to all Grafanas)" -}}
{{- end -}}
{{- range $e := ($sel.matchExpressions | default list) -}}
{{- if and (has $e.operator (list "In" "NotIn")) (not $e.values) -}}
{{- fail (printf "dashboards.grafanaOperator.instanceSelector.matchExpressions: operator %s on %s needs values" $e.operator $e.key) -}}
{{- end -}}
{{- if and (has $e.operator (list "Exists" "DoesNotExist")) $e.values -}}
{{- fail (printf "dashboards.grafanaOperator.instanceSelector.matchExpressions: operator %s on %s takes no values" $e.operator $e.key) -}}
{{- end -}}
{{- end -}}
{{- if and $go.folder $go.folderUID -}}
{{- fail "dashboards.grafanaOperator.folder and dashboards.grafanaOperator.folderUID are mutually exclusive: set one" -}}
{{- end -}}
{{- end -}}
{{- end }}

{{/*
UID prefix of this release's dashboards. An explicit dashboards.uidPrefix is
used as it is (the schema limits it to 20 characters, so every UID fits the
40 of the GrafanaDashboard API). The default is the release name. A name
that is longer than 20 characters or has characters a UID cannot hold is cut
to 11 characters plus a hash of the whole name, so that two releases do not
collide on a shared prefix.
*/}}
{{- define "konstapel.dashboardUIDPrefix" -}}
{{- if .Values.dashboards.uidPrefix -}}
{{- .Values.dashboards.uidPrefix -}}
{{- else -}}
{{- $n := .Release.Name -}}
{{- $clean := regexReplaceAll "[^a-zA-Z0-9_-]" $n "-" -}}
{{- if or (ne $clean $n) (gt (len $n) 20) -}}
{{- printf "%s-%s" (trunc 11 $clean | trimSuffix "-") (trunc 8 (sha256sum $n)) -}}
{{- else -}}
{{- $n -}}
{{- end -}}
{{- end -}}
{{- end }}

{{/*
The dashboard JSON for one dashboard (argument: dict "root" . "name" <file base
name>). It is the canonical JSON with three documented substitutions and no
other change: this release's UID, the explicit datasource UID as the current
value of the datasource variable, and, only with dashboards.cluster, the
cluster form. The cluster form repeats the plain-text rewrite of the reference
renderer clusterForm (internal/observability/dashboard_scope_test.go), which
a test compares with this output: the cluster variable after datasource,
label=~"$cluster" before every job matcher, the label before every
"(job, namespace" grouping or join, and the cluster-scoped job variable
query. A query or variable without a scope matcher fails the render.
*/}}
{{- define "konstapel.dashboardJSON" -}}
{{- $doc := .root.Files.Get (printf "dashboards/%s.json" .name) | fromJson -}}
{{- $ds := .root.Values.dashboards.datasource.uid -}}
{{- $label := .root.Values.dashboards.cluster -}}
{{- $_ := set $doc "uid" (printf "%s-%s" (include "konstapel.dashboardUIDPrefix" .root) .name) -}}
{{- if $label -}}
{{- range $p := $doc.panels -}}
{{- range $t := ($p.targets | default list) -}}
{{- $r := $t.expr | replace `job=~"$job"` (printf `%s=~"$cluster", job=~"$job"` $label) | replace "(job, namespace" (printf "(%s, job, namespace" $label) -}}
{{- if eq $r $t.expr -}}
{{- fail (printf "dashboard %s: a query has no scope matcher for the cluster form: %s" $.name $t.expr) -}}
{{- end -}}
{{- $_ := set $t "expr" $r -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- $vars := list -}}
{{- range $v := $doc.templating.list -}}
{{- if eq $v.name "datasource" -}}
{{- $_ := set $v "current" (dict "selected" true "text" $ds "value" $ds) -}}
{{- $vars = append $vars $v -}}
{{- if $label -}}
{{- $vars = append $vars (dict "name" "cluster" "label" "Cluster" "description" (printf "Values of the %s label in the datasource. Selectors are navigation, not access control." $label) "type" "query" "datasource" (dict "type" "prometheus" "uid" "${datasource}") "query" (dict "qryType" 1 "query" (printf "label_values(konstapel_observation_ready, %s)" $label) "refId" "cluster-variable") "refresh" 2 "sort" 1 "multi" true "includeAll" true "current" (dict "selected" true "text" "All" "value" "$__all") "allValue" ".*") -}}
{{- end -}}
{{- else -}}
{{- if $label -}}
{{- if eq $v.name "job" -}}
{{- if ne $v.query.query "label_values(konstapel_observation_ready, job)" -}}
{{- fail (printf "dashboard %s: the job variable query is not the canonical query" $.name) -}}
{{- end -}}
{{- $_ := set $v.query "query" (printf `label_values(konstapel_observation_ready{%s=~"$cluster"}, job)` $label) -}}
{{- else -}}
{{- $r := $v.query.query | replace `job=~"$job"` (printf `%s=~"$cluster", job=~"$job"` $label) | replace "(job, namespace" (printf "(%s, job, namespace" $label) -}}
{{- if eq $r $v.query.query -}}
{{- fail (printf "dashboard %s: variable %s has no scope matcher for the cluster form" $.name $v.name) -}}
{{- end -}}
{{- $_ := set $v.query "query" $r -}}
{{- end -}}
{{- end -}}
{{- $vars = append $vars $v -}}
{{- end -}}
{{- end -}}
{{- $_ := set $doc.templating "list" $vars -}}
{{- toJson $doc -}}
{{- end }}
