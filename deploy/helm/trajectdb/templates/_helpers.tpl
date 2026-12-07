{{- define "trajectdb.fullname" -}}
{{- if .Release.Name -}}
{{- printf "%s" .Release.Name | trunc 48 | trimSuffix "-" -}}
{{- else -}}
trajectdb
{{- end -}}
{{- end -}}

{{- define "trajectdb.image" -}}
{{- $tag := default .Chart.AppVersion .Values.image.tag -}}
{{- if .Values.image.digest -}}
{{- printf "%s@%s" .Values.image.repository .Values.image.digest -}}
{{- else -}}
{{- printf "%s:%s" .Values.image.repository $tag -}}
{{- end -}}
{{- end -}}

{{- define "trajectdb.serviceAccountName" -}}
{{- if .Values.serviceAccount.create -}}
{{- default (printf "%s-sa" (include "trajectdb.fullname" .)) .Values.serviceAccount.name -}}
{{- else -}}
{{- default "default" .Values.serviceAccount.name -}}
{{- end -}}
{{- end -}}

{{- define "trajectdb.shardScheme" -}}
{{- if .Values.tls.enabled -}}https{{- else -}}http{{- end -}}
{{- end -}}

{{- define "trajectdb.shardPrefixes" -}}
{{- $full := include "trajectdb.fullname" . -}}
{{- $root := .Values.objectStore.prefixRoot -}}
{{- $list := list -}}
{{- range $i := until (int .Values.shards.replicas) -}}
{{- $list = append $list (printf "%s/%s-shard-%d" $root $full $i) -}}
{{- end -}}
{{- join "," $list -}}
{{- end -}}

{{- define "trajectdb.shardEndpoints" -}}
{{- $full := include "trajectdb.fullname" . -}}
{{- $ns := .Release.Namespace -}}
{{- $scheme := include "trajectdb.shardScheme" . -}}
{{- $list := list -}}
{{- range $i := until (int .Values.shards.replicas) -}}
{{- $list = append $list (printf "%d=%s://%s-shard-%d.%s-shards.%s.svc.cluster.local:4318" $i $scheme $full $i $full $ns) -}}
{{- end -}}
{{- join "," $list -}}
{{- end -}}

{{- define "trajectdb.raftPeers" -}}
{{- $full := include "trajectdb.fullname" . -}}
{{- $ns := .Release.Namespace -}}
{{- $list := list -}}
{{- range $i := until (int .Values.raft.replicas) -}}
{{- $id := add $i 1 -}}
{{- $list = append $list (printf "%d=%s-raft-%d.%s-raft.%s.svc.cluster.local:7000" $id $full $i $full $ns) -}}
{{- end -}}
{{- join "," $list -}}
{{- end -}}

{{- define "trajectdb.raftHttpEndpoints" -}}
{{- $full := include "trajectdb.fullname" . -}}
{{- $ns := .Release.Namespace -}}
{{- $scheme := include "trajectdb.shardScheme" . -}}
{{- $port := ternary 7001 8081 .Values.tls.enabled -}}
{{- $list := list -}}
{{- range $i := until (int .Values.raft.replicas) -}}
{{- $list = append $list (printf "%s://%s-raft-%d.%s-raft.%s.svc.cluster.local:%d" $scheme $full $i $full $ns $port) -}}
{{- end -}}
{{- join "," $list -}}
{{- end -}}

{{- define "trajectdb.commonLabels" -}}
app.kubernetes.io/name: trajectdb
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}
