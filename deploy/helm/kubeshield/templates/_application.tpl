{{- define "ks.service" -}}
{{- $r := .root }}{{- $c := $r.Values }}{{- $name := .name }}
{{- $ui := eq .name "dashboard" }}{{- $engine := eq .name "detection-engine" }}{{- $ctrl := eq .name "response-controller" }}{{- $api := eq .name "api-gateway" }}
{{- $port := ternary 8090 8080 $ctrl }}{{- $webhook := and $ctrl $c.response.admission }}
apiVersion: apps/v1
kind: Deployment
metadata:
  name: {{ $name }}
  namespace: {{ $c.namespace }}
  labels: {app: {{ $name }}, app.kubernetes.io/part-of: kubeshield}
spec:
  replicas: {{ .replicas }}
  revisionHistoryLimit: 4
  selector: {matchLabels: {app: {{ $name }}}}
  {{- if $ctrl }}
  strategy: {type: Recreate}
  {{- else }}
  strategy: {type: RollingUpdate, rollingUpdate: {maxUnavailable: 0, maxSurge: 1}}
  {{- end }}
  template:
    metadata:
      labels: {app: {{ $name }}, app.kubernetes.io/part-of: kubeshield}
      annotations:
        prometheus.io/scrape: 'true'
        prometheus.io/port: {{ $port | quote }}
        prometheus.io/scheme: {{ ternary "https" "http" $webhook }}
        checksum/settings: {{ omit $c "secrets" | toJson | sha256sum }}
    spec:
      serviceAccountName: {{ $name }}
      automountServiceAccountToken: {{ not $ui }}
      enableServiceLinks: false
      terminationGracePeriodSeconds: 60
      securityContext: {{ include "ks.pod" (ternary 101 10001 $ui) | nindent 8 }}
      topologySpreadConstraints:
        - maxSkew: 1
          topologyKey: kubernetes.io/hostname
          whenUnsatisfiable: ScheduleAnyway
          labelSelector: {matchLabels: {app: {{ $name }}}}
      containers:
        - name: {{ $name }}
          image: {{ include "ks.image" (list $r .image) }}
          imagePullPolicy: {{ $c.pullPolicy }}
          securityContext: {{ include "ks.container" . | nindent 12 }}
          ports:
            - {name: http, containerPort: {{ $port }}}
            {{- if $engine }}
            - {name: grpc, containerPort: 50051}
            {{- end }}
          {{- if $ui }}
          readinessProbe: {httpGet: {path: /healthz, port: http}}
          livenessProbe: {httpGet: {path: /healthz, port: http}}
          {{- else }}
          {{- include "ks.probes" (ternary "HTTPS" "HTTP" $webhook) | nindent 10 }}
          envFrom:
            - configMapRef: {name: kubeshield-config}
            - secretRef: {name: {{ $c.secrets.runtime }}}
            {{- if and $ctrl $c.response.credentialsSecret }}
            - secretRef: {name: {{ $c.response.credentialsSecret }}}
            {{- end }}
          env:
            - {name: KS_SERVICE, value: {{ .role }}}
            {{- if and $api $c.jwt.publicKeyConfigMap }}
            - {name: JWT_PUBLIC_KEY_FILE, value: /etc/kubeshield/issuer/public.pem}
            {{- end }}
            {{- if $engine }}
            - {name: MODEL_DIR, value: /srv/detection-engine/app/models}
            {{- end }}
            {{- if $ctrl }}
            - {name: EVIDENCE_BUCKET, value: {{ $c.response.evidenceBucket | quote }}}
            - {name: S3_ENDPOINT, value: {{ $c.response.s3Endpoint | quote }}}
            {{- if $c.response.webhookSecret }}
            - {name: INCIDENT_WEBHOOK, valueFrom: {secretKeyRef: {name: {{ $c.response.webhookSecret }}, key: url}}}
            - {name: INCIDENT_TOKEN, valueFrom: {secretKeyRef: {name: {{ $c.response.webhookSecret }}, key: token}}}
            {{- end }}
            {{- end }}
          {{- end }}
          resources: {{ toYaml (index $c.resources $name) | nindent 12 }}
          volumeMounts:
            - {name: tmp, mountPath: /tmp}
            {{- if or $api $engine }}
            - {name: policies, mountPath: /srv/rules, readOnly: true}
            {{- end }}
            {{- if or $engine $webhook }}
            - {name: tls, mountPath: /etc/kubeshield/tls, readOnly: true}
            {{- end }}
            {{- if and $engine $c.detection.modelClaim }}
            - {name: models, mountPath: /srv/detection-engine/app/models, readOnly: true}
            {{- end }}
            {{- if and $api $c.jwt.publicKeyConfigMap }}
            - {name: issuer, mountPath: /etc/kubeshield/issuer, readOnly: true}
            {{- end }}
            {{- if $ctrl }}
            - {name: evidence, mountPath: /var/lib/kubeshield/evidence}
            {{- end }}
      volumes:
        - {name: tmp, emptyDir: {sizeLimit: 128Mi}}
        {{- if or $api $engine }}
        - {name: policies, configMap: {name: detection-rules}}
        {{- end }}
        {{- if or $engine $webhook }}
        - {name: tls, secret: {secretName: {{ ternary $c.secrets.detectorTLS $c.secrets.admissionTLS $engine }}, defaultMode: 0440}}
        {{- end }}
        {{- if and $engine $c.detection.modelClaim }}
        - {name: models, persistentVolumeClaim: {claimName: {{ $c.detection.modelClaim }}}}
        {{- end }}
        {{- if and $api $c.jwt.publicKeyConfigMap }}
        - {name: issuer, configMap: {name: {{ $c.jwt.publicKeyConfigMap }}}}
        {{- end }}
        {{- if $ctrl }}
        - {name: evidence, persistentVolumeClaim: {claimName: evidence}}
        {{- end }}
{{- end -}}
