{{- define "ks.image" -}}
{{- $r := index . 0 -}}{{- $n := index . 1 -}}
{{ printf "%s/%s:%s" ($r.Values.registry | trimSuffix "/") $n $r.Values.tag | quote }}
{{- end -}}
{{- define "ks.pod" -}}
runAsNonRoot: true
runAsUser: {{ . }}
runAsGroup: {{ . }}
fsGroup: {{ . }}
fsGroupChangePolicy: OnRootMismatch
seccompProfile: {type: RuntimeDefault}
{{- end -}}
{{- define "ks.container" -}}
allowPrivilegeEscalation: false
privileged: false
readOnlyRootFilesystem: true
capabilities: {drop: ['ALL']}
{{- end -}}
{{- define "ks.class" -}}
{{- if .Values.storage.className }}storageClassName: {{ .Values.storage.className | quote }}{{ end }}
{{- end -}}
{{- define "ks.probes" -}}
startupProbe:
  httpGet: {path: /healthz, port: http, scheme: {{ . }}}
  failureThreshold: 40
  periodSeconds: 5
readinessProbe:
  httpGet: {path: /readyz, port: http, scheme: {{ . }}}
  periodSeconds: 10
  timeoutSeconds: 5
livenessProbe:
  httpGet: {path: /healthz, port: http, scheme: {{ . }}}
  periodSeconds: 20
  timeoutSeconds: 5
{{- end -}}
