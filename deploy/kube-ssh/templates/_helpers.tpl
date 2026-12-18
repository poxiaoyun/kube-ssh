{{- define "kube-ssh.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "kube-ssh.nodeCRIEnabled" -}}
{{- if eq .Values.kubeSsh.managed.transport "cri" -}}true{{- end -}}
{{- end -}}

{{- define "kube-ssh.nodeHostEnabled" -}}
{{- if .Values.kubeSsh.node.host.enabled -}}true{{- end -}}
{{- end -}}

{{- define "kube-ssh.nodeDaemonSetEnabled" -}}
{{- if or (eq .Values.kubeSsh.managed.transport "cri") .Values.kubeSsh.node.host.enabled -}}true{{- end -}}
{{- end -}}

{{- define "kube-ssh.nodeEnabled" -}}
{{- if or (eq .Values.kubeSsh.managed.transport "cri") .Values.kubeSsh.nodeSSH.enabled .Values.kubeSsh.node.host.enabled -}}true{{- end -}}
{{- end -}}

{{- define "kube-ssh.nodeTLSSecretName" -}}
{{- if .Values.kubeSsh.node.tls.existingSecret -}}
{{- .Values.kubeSsh.node.tls.existingSecret -}}
{{- else -}}
{{- printf "%s-node-tls" (include "kube-ssh.fullname" .) -}}
{{- end -}}
{{- end -}}

{{- define "kube-ssh.nodeServerName" -}}
{{- $override := default .Values.kubeSsh.managed.node.serverName .Values.kubeSsh.node.serverName -}}
{{- default (printf "%s-node.%s.svc" (include "kube-ssh.fullname" .) .Release.Namespace) $override -}}
{{- end -}}

{{- define "kube-ssh.nodeServiceAccountName" -}}
{{- if .Values.kubeSsh.node.serviceAccount.create -}}
{{- default (printf "%s-node" (include "kube-ssh.fullname" .)) .Values.kubeSsh.node.serviceAccount.name -}}
{{- else -}}
{{- default "default" .Values.kubeSsh.node.serviceAccount.name -}}
{{- end -}}
{{- end -}}

{{- define "kube-ssh.nodeAuthSubject" -}}
{{- printf "system:serviceaccount:%s:%s" .Release.Namespace (include "kube-ssh.serviceAccountName" .) -}}
{{- end -}}

{{- define "kube-ssh.fullname" -}}
{{- if .Values.fullnameOverride -}}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- $name := include "kube-ssh.name" . -}}
{{- if contains $name .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- define "kube-ssh.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "kube-ssh.labels" -}}
helm.sh/chart: {{ include "kube-ssh.chart" . }}
app.kubernetes.io/name: {{ include "kube-ssh.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- with .Values.kubeSsh.commonLabels }}
{{- toYaml . | nindent 0 }}
{{- end }}
{{- end -}}

{{- define "kube-ssh.selectorLabels" -}}
app.kubernetes.io/name: {{ include "kube-ssh.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/component: gateway
{{- end -}}

{{- define "kube-ssh.serviceAccountName" -}}
{{- if .Values.kubeSsh.serviceAccount.create -}}
{{- default (include "kube-ssh.fullname" .) .Values.kubeSsh.serviceAccount.name -}}
{{- else -}}
{{- default "default" .Values.kubeSsh.serviceAccount.name -}}
{{- end -}}
{{- end -}}

{{- define "kube-ssh.image" -}}
{{- $registry := default .Values.global.imageRegistry .Values.kubeSsh.image.registry -}}
{{- $repository := .Values.kubeSsh.image.repository -}}
{{- if .Values.global.imageRepository -}}
{{- $repository = printf "%s/%s" .Values.global.imageRepository (base $repository) -}}
{{- end -}}
{{- $tag := default .Chart.AppVersion .Values.kubeSsh.image.tag -}}
{{- if $registry -}}
{{- printf "%s/%s:%s" $registry $repository $tag -}}
{{- else -}}
{{- printf "%s:%s" $repository $tag -}}
{{- end -}}
{{- end -}}

{{- define "kube-ssh.imagePullSecrets" -}}
{{- $secrets := concat (.Values.global.imagePullSecrets | default list) (.Values.kubeSsh.image.pullSecrets | default list) -}}
{{- if $secrets }}
imagePullSecrets:
{{- range $secrets }}
  - name: {{ . | quote }}
{{- end }}
{{- end }}
{{- end -}}

{{- define "kube-ssh.hostKeySecretName" -}}
{{- if .Values.kubeSsh.hostKey.existingSecret -}}
{{- .Values.kubeSsh.hostKey.existingSecret -}}
{{- else -}}
{{- printf "%s-host-key" (include "kube-ssh.fullname" .) -}}
{{- end -}}
{{- end -}}
