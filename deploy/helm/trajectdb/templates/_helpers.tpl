{{- define "trajectdb.fullname" -}}
{{- if .Release.Name -}}
{{- printf "%s" .Release.Name | trunc 48 | trimSuffix "-" -}}
{{- else -}}
trajectdb
{{- end -}}
{{- end -}}

{{- define "trajectdb.image" -}}
{{- $defaultTag := printf "v%s" (trimPrefix "v" .Chart.AppVersion) -}}
{{- $tag := default $defaultTag .Values.image.tag -}}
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

{{/* Keep the maintenance list physical. Readers group the same pod prefixes by Raft shard. */}}
{{- define "trajectdb.readerPrefixes" -}}
{{- $prefixes := include "trajectdb.shardPrefixes" . -}}
{{- if .Values.multiRaft.enabled -}}
{{- $rps := int (max 1 (int .Values.multiRaft.replicasPerShard)) -}}
{{- $mounts := list -}}
{{- range $i, $prefix := splitList "," $prefixes -}}
{{- $mounts = append $mounts (printf "%d=%s" (div $i $rps) $prefix) -}}
{{- end -}}
{{- join "," $mounts -}}
{{- else -}}
{{- $prefixes -}}
{{- end -}}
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

{{/* Optional private object-store CA (objectStore.caSecret). The ConfigMap points TRAJECTDB_S3_CA_CERT at this file. */}}
{{- define "trajectdb.objectStoreCaMount" -}}
- name: object-store-ca
  mountPath: /etc/trajectdb/object-store-ca
  readOnly: true
{{- end -}}

{{- define "trajectdb.objectStoreCaVolume" -}}
- name: object-store-ca
  secret:
    secretName: {{ .Values.objectStore.caSecret | quote }}
    items:
      - key: ca.crt
        path: ca.crt
{{- end -}}

{{- define "trajectdb.validateMeshTls" -}}
{{- if .Values.tls.enabled -}}
{{- $perPod := true -}}
{{- if and .Values.meshTls (hasKey .Values.meshTls "perPodCerts") (not (kindIs "invalid" .Values.meshTls.perPodCerts)) -}}
{{- $perPod = .Values.meshTls.perPodCerts -}}
{{- end -}}
{{- $useCsi := false -}}
{{- if and $perPod .Values.meshTls .Values.meshTls.csi (hasKey .Values.meshTls.csi "enabled") (not (kindIs "invalid" .Values.meshTls.csi.enabled)) -}}
{{- $useCsi = .Values.meshTls.csi.enabled -}}
{{- end -}}
{{- $shardSecret := trim (default "" (and .Values.meshTls .Values.meshTls.existingSecret)) -}}
{{- if and (not $useCsi) (empty $shardSecret) -}}
{{- fail "tls.enabled=true without meshTls.csi.enabled=true requires a non-empty meshTls.existingSecret" -}}
{{- end -}}
{{- if .Values.multiRaft.enabled -}}
{{- if not $perPod -}}
{{- fail "tls.enabled=true with multiRaft.enabled=true requires meshTls.perPodCerts=true so shard pods present individual per-pod peer certificates instead of a shared leaf" -}}
{{- end -}}
{{- $coordSecret := trim (default "" (and .Values.meshTls .Values.meshTls.coordinatorSecret)) -}}
{{- $readersSecret := trim (default "" (and .Values.meshTls .Values.meshTls.readersSecret)) -}}
{{- $backupSecret := trim (default "" (and .Values.meshTls .Values.meshTls.backupVerifySecret)) -}}
{{- if or (empty $coordSecret) (and (not (empty $shardSecret)) (eq $coordSecret $shardSecret)) -}}
{{- fail "tls.enabled=true with multiRaft.enabled=true requires a dedicated non-empty meshTls.coordinatorSecret distinct from meshTls.existingSecret so coordinator pods never authenticate as shard Raft peers" -}}
{{- end -}}
{{- if or (empty $readersSecret) (and (not (empty $shardSecret)) (eq $readersSecret $shardSecret)) -}}
{{- fail "tls.enabled=true with multiRaft.enabled=true requires a dedicated non-empty meshTls.readersSecret distinct from meshTls.existingSecret so reader pods never authenticate as shard Raft peers" -}}
{{- end -}}
{{- if or (empty $backupSecret) (and (not (empty $shardSecret)) (eq $backupSecret $shardSecret)) -}}
{{- fail "tls.enabled=true with multiRaft.enabled=true requires a dedicated non-empty meshTls.backupVerifySecret distinct from meshTls.existingSecret so backup-verify pods never authenticate as shard Raft peers" -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- end -}}
