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

{{- /*
Render a whole number from values as plain decimal digits. Numbers in a values file decode as
float64, which `quote` prints in exponent form from 1000000 up (2592000 becomes "2.592e+06"), a form
the server does not parse. Null and an empty string render as an empty string, which the server
reads as unset. Anything else that is not a non-negative whole number fails the render.
Call with (dict "name" "engine.gcGraceSecs" "value" .Values.engine.gcGraceSecs).
*/ -}}
{{- define "trajectdb.uint" -}}
{{- $v := .value -}}
{{- if kindIs "string" $v -}}
{{- $s := toString $v | trim -}}
{{- if not (regexMatch "^([+]?[0-9]+)?$" $s) -}}
{{- fail (printf "%s must be a non-negative whole number, got %q" .name $s) -}}
{{- end -}}
{{- $s -}}
{{- else if or (kindIs "float64" $v) (kindIs "int64" $v) (kindIs "int" $v) -}}
{{- $n := int64 $v -}}
{{- if or (lt $n 0) (ne (float64 $v) (float64 $n)) -}}
{{- fail (printf "%s must be a non-negative whole number, got %v" .name $v) -}}
{{- end -}}
{{- $n -}}
{{- else if not (kindIs "invalid" $v) -}}
{{- fail (printf "%s must be a non-negative whole number, got %v" .name $v) -}}
{{- end -}}
{{- end -}}

{{- /*
objectStore.uri names a bucket. Every role gets its object prefix from objectStore.prefixRoot, and an
explicit prefix makes the server ignore a path in the URI. Refuse such a path instead of dropping it:
two releases that differ only in the path would share their objects. The path is never prepended to
the prefixes, because existing objects live at <prefixRoot>/<release>-shard-<ordinal>.
*/ -}}
{{- define "trajectdb.validateObjectStoreUri" -}}
{{- $uri := toString (.Values.objectStore.uri | default "") | trim -}}
{{- if regexMatch "^(s3|gs)://" $uri -}}
{{- $path := regexReplaceAll "^(s3|gs)://[^/]*" $uri "" | trimAll "/" -}}
{{- if $path -}}
{{- $root := toString .Values.objectStore.prefixRoot -}}
{{- $bucket := regexFind "^(s3|gs)://[^/]*" $uri -}}
{{- fail (printf "objectStore.uri must name only the bucket, got %q: the chart stores objects under objectStore.prefixRoot and never uses the path %q. Set objectStore.uri=%s. For a new release, put the path into objectStore.prefixRoot (for example %s/%s). For an existing release, keep objectStore.prefixRoot=%s, because its objects are at %s/%s-shard-<ordinal>" $uri $path $bucket $path $root $root $root (include "trajectdb.fullname" .)) -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- /*
Checksum of the tuning settings that one role reads from the ConfigMap. Pods take the ConfigMap
through envFrom, which Kubernetes resolves only when a container starts, so this pod template
annotation is what makes `helm upgrade` roll a workload after one of its settings changed.

A role lists only settings that it uses, so other changes never restart it: a shard without replicas
is unavailable while its pod restarts. The bucket, its endpoint and region and the shard list are left
out on purpose. They decide where data is, so this checksum restarts no pod for them. A container that
starts later, for any reason, reads the new value. Raft members and the PostgreSQL mirror use
none of these settings.
Call with (dict "root" $ "role" "shard").
*/ -}}
{{- define "trajectdb.configChecksum" -}}
{{- $query := list "TRAJECTDB_BLOCK_CACHE_MB" "TRAJECTDB_MAX_QUERY_MS" "TRAJECTDB_MAX_QUERY_MEMORY_MB" "TRAJECTDB_RATE_LIMIT_RPS" -}}
{{- $shard := concat $query (list "TRAJECTDB_WORKERS" "TRAJECTDB_DRAIN_SECS" "TRAJECTDB_SCRUB_INTERVAL_SECS") -}}
{{- if .root.Values.statelessS3.enabled -}}
{{- $shard = append $shard "TRAJECTDB_GC_GRACE_SECS" -}}
{{- else -}}
{{- $shard = append $shard "TRAJECTDB_OBJECT_STORE_PUBLISH_INTERVAL_MS" -}}
{{- end -}}
{{- $coordinator := list -}}
{{- if .root.Values.pgwire.enabled -}}
{{- $shard = append $shard "TRAJECTDB_PG_MAX_CONNS" -}}
{{- $coordinator = append $coordinator "TRAJECTDB_PG_MAX_CONNS" -}}
{{- end -}}
{{- $compactor := list "TRAJECTDB_COMPACT_INTERVAL_SECS" "TRAJECTDB_GC_GRACE_SECS" "TRAJECTDB_KEEP_MANIFESTS" "TRAJECTDB_OBJECT_STORE_PREFIXES" -}}
{{- $roles := dict "shard" $shard "reader" $query "coordinator" $coordinator "compactor" $compactor -}}
{{- $config := include (print .root.Template.BasePath "/configmap.yaml") .root | fromYaml -}}
{{- if not (kindIs "map" (get $config "data")) -}}
{{- fail (printf "cannot read the rendered ConfigMap for the config checksum: %v" (get $config "Error")) -}}
{{- end -}}
{{- $read := dict -}}
{{- range get $roles .role -}}
{{- $_ := set $read . (get $config.data .) -}}
{{- end -}}
{{- toJson $read | sha256sum -}}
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

{{- /*
In-cluster Host headers for TRAJECTDB_ALLOWED_HOSTS. A server without API keys rejects any
non-loopback Host header (DNS-rebinding guard) unless it is listed there, exactly as sent, so each
name is given with and without :4318: the shard FQDNs the coordinator forwards to (see
trajectdb.shardEndpoints), and the coordinator Service names in-cluster clients use. The
<svc>.<namespace> short form is left out on purpose: with a namespace such as "app" or "io" it is a
public domain name, which would reopen DNS rebinding. The coordinator resolves reader pods via the
headless Service and sends the reader Service FQDN (or pod IP on older coordinators) as Host;
readers-deployment.yaml adds the reader headless Service FQDN, per-pod FQDN, and pod IP to this
list.
Once the list is set, a server on 0.0.0.0 accepts only listed hosts, so the loopback names come
first, without a port (any port matches), for `kubectl port-forward` to a local port.
*/ -}}
{{- define "trajectdb.inClusterHosts" -}}
{{- $full := include "trajectdb.fullname" . -}}
{{- $ns := .Release.Namespace -}}
{{- $loopback := list "localhost" "127.0.0.1" "[::1]" -}}
{{- $names := list -}}
{{- range $i := until (int .Values.shards.replicas) -}}
{{- $names = append $names (printf "%s-shard-%d.%s-shards.%s.svc.cluster.local" $full $i $full $ns) -}}
{{- end -}}
{{- $names = concat $names (list $full (printf "%s.%s.svc" $full $ns) (printf "%s.%s.svc.cluster.local" $full $ns)) -}}
{{- $list := $loopback -}}
{{- range $h := $names -}}
{{- $list = append $list $h -}}
{{- $list = append $list (printf "%s:4318" $h) -}}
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
{{- $port := 7001 -}}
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

{{- /*
Resolve whether shards use per-pod mesh leaf certificates (`<pod-name>.crt`/`.key`) or the
v1.12.0 shared leaf (`tls.crt`/`tls.key`). Explicit `meshTls.perPodCerts` always wins; when
unset (such as `helm upgrade --reuse-values` from v1.12.0, which defined only
`meshTls.existingSecret`), fresh installs default to `true` and upgrades default to `false`
so existing shared-leaf Secrets continue to mount until the operator migrates.
*/ -}}
{{- define "trajectdb.meshTlsPerPod" -}}
{{- if and .Values.meshTls (hasKey .Values.meshTls "perPodCerts") (not (kindIs "invalid" .Values.meshTls.perPodCerts)) -}}
{{- .Values.meshTls.perPodCerts -}}
{{- else if .Release.IsUpgrade -}}
false
{{- else -}}
true
{{- end -}}
{{- end -}}

{{- define "trajectdb.validateMeshTls" -}}
{{- if .Values.tls.enabled -}}
{{- $perPod := eq (include "trajectdb.meshTlsPerPod" .) "true" -}}
{{- $meshTls := .Values.meshTls | default dict -}}
{{- $csi := $meshTls.csi | default dict -}}
{{- $useCsi := false -}}
{{- if and $perPod (hasKey $csi "enabled") (not (kindIs "invalid" $csi.enabled)) -}}
{{- $useCsi = $csi.enabled -}}
{{- end -}}
{{- $shardSecret := trim (default "" $meshTls.existingSecret) -}}
{{- $coordSecret := trim (default "" $meshTls.coordinatorSecret) -}}
{{- $readersSecret := trim (default "" $meshTls.readersSecret) -}}
{{- $backupSecret := trim (default "" $meshTls.backupVerifySecret) -}}
{{- if and (not $useCsi) (empty $shardSecret) -}}
{{- fail "tls.enabled=true without meshTls.csi.enabled=true requires a non-empty meshTls.existingSecret" -}}
{{- end -}}
{{- if .Values.multiRaft.enabled -}}
{{- if not $perPod -}}
{{- fail "tls.enabled=true with multiRaft.enabled=true requires meshTls.perPodCerts=true so shard pods present individual per-pod peer certificates instead of a shared leaf (upgrading from v1.12.0? see docs/operations/upgrades.md#mesh-tls)" -}}
{{- end -}}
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
{{- if and .Release.IsUpgrade (not $useCsi) (not (empty $shardSecret)) -}}
{{- $full := include "trajectdb.fullname" . -}}
{{- $ns := .Release.Namespace -}}
{{- $shardSecretObj := lookup "v1" "Secret" $ns $shardSecret -}}
{{- if and $shardSecretObj (hasKey $shardSecretObj "data") $shardSecretObj.data -}}
{{- $remediation := "issue per-pod shard certificates and dedicated role Secrets before upgrading, or keep the v1.12.0 shared Secret by passing --set meshTls.perPodCerts=false --set meshTls.coordinatorSecret= --set meshTls.readersSecret= --set meshTls.backupVerifySecret=" -}}
{{- if .Values.multiRaft.enabled -}}
{{- $remediation = "with multiRaft.enabled=true, issue per-pod shard certificates and dedicated role Secrets distinct from meshTls.existingSecret before upgrading" -}}
{{- end -}}
{{- if and $perPod (gt (int .Values.shards.replicas) 0) -}}
{{- $pod0Cert := printf "%s-shard-0.crt" $full -}}
{{- $pod0Key := printf "%s-shard-0.key" $full -}}
{{- if and (or (not (hasKey $shardSecretObj.data $pod0Cert)) (not (hasKey $shardSecretObj.data $pod0Key))) (hasKey $shardSecretObj.data "tls.crt") (hasKey $shardSecretObj.data "tls.key") -}}
{{- fail (printf "meshTls.perPodCerts=true expects per-pod leaf keys (%s, %s) in Secret %q, but it contains v1.12.0 shared-leaf keys (tls.crt, tls.key); %s (see docs/operations/upgrades.md#mesh-tls)" $pod0Cert $pod0Key $shardSecret $remediation) -}}
{{- end -}}
{{- end -}}
{{- $missingRole := list -}}
{{- if and (not (empty $coordSecret)) (ne $coordSecret $shardSecret) -}}
{{- if not (lookup "v1" "Secret" $ns $coordSecret) -}}
{{- $missingRole = append $missingRole (printf "meshTls.coordinatorSecret=%s" $coordSecret) -}}
{{- end -}}
{{- end -}}
{{- if and (dig "enabled" false (.Values.readers | default dict)) (not (empty $readersSecret)) (ne $readersSecret $shardSecret) -}}
{{- if not (lookup "v1" "Secret" $ns $readersSecret) -}}
{{- $missingRole = append $missingRole (printf "meshTls.readersSecret=%s" $readersSecret) -}}
{{- end -}}
{{- end -}}
{{- if and (dig "enabled" false (.Values.backupVerify | default dict)) (not (empty $backupSecret)) (ne $backupSecret $shardSecret) -}}
{{- if not (lookup "v1" "Secret" $ns $backupSecret) -}}
{{- $missingRole = append $missingRole (printf "meshTls.backupVerifySecret=%s" $backupSecret) -}}
{{- end -}}
{{- end -}}
{{- if $missingRole -}}
{{- fail (printf "dedicated mesh TLS role Secret(s) not found in namespace %q: %s; %s (see docs/operations/upgrades.md#mesh-tls)" $ns (join ", " $missingRole) $remediation) -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- /*
Resolve workload spec.replicas when an HPA may manage the workload.
When HPA is disabled, render the static configured replica count.
When HPA is enabled, query the live Deployment or StatefulSet with `lookup` and keep its
current `spec.replicas` only when it is greater than 0 so upgrades do not scale an active
fleet down to 1 or back to the base size (while still bringing a workload scaled to 0
back up so the HPA can scale it); when no live workload exists (fresh install or offline
`helm template`) or live `spec.replicas` is 0, fall back to `max(hpa.minReplicas, replicas)`
(or the configured static replica count if `minReplicas` is unset).
*/ -}}
{{- define "trajectdb.hpaReplicas" -}}
{{- $hpa := .hpa | default dict -}}
{{- if dig "enabled" false $hpa -}}
{{- $live := lookup "apps/v1" .kind .namespace .name -}}
{{- $liveReplicas := 0 -}}
{{- if and $live (kindIs "map" $live) (hasKey $live "spec") (kindIs "map" $live.spec) (hasKey $live.spec "replicas") (not (kindIs "invalid" $live.spec.replicas)) -}}
{{- $liveReplicas = int $live.spec.replicas -}}
{{- end -}}
{{- if gt $liveReplicas 0 -}}
{{- $liveReplicas -}}
{{- else -}}
{{- $base := int (.replicas | default 1) -}}
{{- if and (hasKey $hpa "minReplicas") (not (kindIs "invalid" $hpa.minReplicas)) (ne (toString $hpa.minReplicas) "") -}}
{{- max (int $hpa.minReplicas) $base -}}
{{- else -}}
{{- $base -}}
{{- end -}}
{{- end -}}
{{- else if not (kindIs "invalid" .replicas) -}}
{{- int .replicas -}}
{{- else -}}
1
{{- end -}}
{{- end -}}

{{- /*
Resolve the fallback Raft PodDisruptionBudget `minAvailable` shared by `templates/pdb.yaml`
and the legacy `podDisruptionBudget.enabled` path in `templates/raft.yaml`.
An explicit `raft.minAvailable` always wins. Otherwise, enforce the Raft quorum floor
(`floor(raft.replicas/2) + 1`) only when there are 3 or more Raft members, and allow
draining smaller clusters (`max(0, raft.replicas - 1)` for 1 or 2 members).
*/ -}}
{{- define "trajectdb.raftPdbMinAvailable" -}}
{{- $raft := .Values.raft | default dict -}}
{{- $replicas := int (dig "replicas" 3 $raft) -}}
{{- $hasExplicit := and (hasKey $raft "minAvailable") (not (kindIs "invalid" $raft.minAvailable)) (ne (toString $raft.minAvailable) "") -}}
{{- if $hasExplicit -}}
{{- $raft.minAvailable -}}
{{- else if ge $replicas 3 -}}
{{- add (div $replicas 2) 1 -}}
{{- else -}}
{{- max 0 (sub $replicas 1) -}}
{{- end -}}
{{- end -}}

{{- /*
Without Raft, a state-dir claim means exactly one coordinator: the claim is ReadWriteOnce, and the
coordinator refuses live rebalance when it may have peers. Returns "true" or "false".
*/ -}}
{{- define "trajectdb.singleCoordinator" -}}
{{- $stateDir := .Values.coordinator.stateDir | default dict -}}
{{- if and (not .Values.raft.enabled) $stateDir.existingClaim }}true{{ else }}false{{ end }}
{{- end -}}

{{- /*
Env entry that holds storage formats at the level of the previous release. Every container that opens
/data has to carry it, because the first start without it cannot be undone. A value that is neither
true/1 nor false/0/empty fails the render; "off" renders nothing, so a variable that an operator keeps
in the object-store Secret still applies.
*/ -}}
{{- define "trajectdb.preserveDowngradeEnv" -}}
{{- $v := toString (.Values.shards.preserveDowngrade | default false) | trim | lower -}}
{{- if or (eq $v "true") (eq $v "1") -}}
- name: TRAJECTDB_RAFT_PRESERVE_DOWNGRADE
  value: "1"
{{- else if not (or (eq $v "false") (eq $v "0") (eq $v "")) -}}
{{- fail (printf "shards.preserveDowngrade must be true or false, got %q" (toString .Values.shards.preserveDowngrade)) -}}
{{- end -}}
{{- end -}}

{{- /*
Bytes of a Kubernetes storage quantity (`.value`, named `.name` in errors) as a decimal number.
*/ -}}
{{- define "trajectdb.quantityBytes" -}}
{{- $s := toString .value | trim -}}
{{- if not (regexMatch "^[0-9]+([.][0-9]+)?(Ki|Mi|Gi|Ti|Pi|k|M|G|T|P)?$" $s) -}}
{{- fail (printf "%s must be a storage quantity such as 50Gi, got %q" .name $s) -}}
{{- end -}}
{{- $unit := regexFind "[A-Za-z]+$" $s -}}
{{- $factor := get (dict "x" 1 "xKi" 1024 "xMi" 1048576 "xGi" 1073741824 "xTi" 1099511627776 "xPi" 1125899906842624 "xk" 1000 "xM" 1000000 "xG" 1000000000 "xT" 1000000000000 "xP" 1000000000000000) (printf "x%s" $unit) -}}
{{- printf "%.0f" (mulf (float64 (trimSuffix $unit $s)) (float64 $factor)) -}}
{{- end -}}
