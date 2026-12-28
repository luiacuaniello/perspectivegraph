{{/* Common name helpers */}}
{{- define "perspectivegraph.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "perspectivegraph.fullname" -}}
{{- printf "%s-%s" .Release.Name (include "perspectivegraph.name" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "perspectivegraph.labels" -}}
app.kubernetes.io/name: {{ include "perspectivegraph.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ .Chart.Name }}-{{ .Chart.Version }}
{{- end -}}

{{/* The name of an image. Without a tag it is this release's. A tag can carry a digest
     (v1.2.3@sha256:...), and a digest alone takes no colon before it. Called with
     (list $ repository tag). */}}
{{- define "perspectivegraph.image" -}}
{{- $tag := index . 2 | default (printf "v%s" (index . 0).Chart.AppVersion) -}}
{{- index . 1 }}{{ ternary "" ":" (hasPrefix "@" $tag) }}{{ $tag -}}
{{- end -}}

{{/* A setting that may be a number, for the ConfigMap. Empty is the backend's own default, and
     a zero is not empty (`default ""` dropped it). A number from a values file is a float,
     which would print as 1e+06 from a million on, and the backend reads no such thing. */}}
{{- define "perspectivegraph.setting" -}}
{{- if kindIs "invalid" . -}}
""
{{- else if and (kindIs "float64" .) (eq (floor .) .) -}}
{{- int64 . | quote -}}
{{- else -}}
{{- quote . -}}
{{- end -}}
{{- end -}}

{{/* A credential for the chart's Secret: the value given, or - with secrets.generate - the
     one this release already holds, or a new one. Kept across upgrades the way the database
     and NATS passwords are, by reading the Secret back; "hex" is 64 hex characters (256
     bits: the raw form of STORE_ENCRYPTION_KEY and EXPORT_SIGNING_KEY), "admin-token" one
     of those as an admin bearer token. Without secrets.generate an empty value stays
     empty, so a default render is what it always was.
     Called with (list $ "KEY" value "hex"|"admin-token"). */}}
{{- define "perspectivegraph.generated" -}}
{{- $root := index . 0 -}}
{{- $key := index . 1 -}}
{{- $explicit := index . 2 -}}
{{- $kind := index . 3 -}}
{{- if $explicit -}}
{{- $explicit -}}
{{- else if $root.Values.secrets.generate -}}
{{- $existing := lookup "v1" "Secret" $root.Release.Namespace (printf "%s-secrets" (include "perspectivegraph.fullname" $root)) -}}
{{- if and $existing $existing.data (index $existing.data $key) -}}
{{- index $existing.data $key | b64dec -}}
{{- else if eq $kind "admin-token" -}}
{{- printf "%s:admin" (randAlphaNum 64 | sha256sum) -}}
{{- else -}}
{{- randAlphaNum 64 | sha256sum -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{/* Whether the chart generates the credentials (secrets.generate, and no existingSecret
     to take them from instead). */}}
{{- define "perspectivegraph.generatesSecrets" -}}
{{- if and .Values.secrets.generate (not .Values.secrets.existingSecret) -}}yes{{- end -}}
{{- end -}}

{{/* Whether the backend reads the cluster it runs in: the Kubernetes connector, in its
     incluster mode. Only then does the backend get read access to the cluster, and a
     Kubernetes API token to use it with. */}}
{{- define "perspectivegraph.readsCluster" -}}
{{- if and (has "kubernetes" .Values.connectors.enabled) (eq (.Values.connectors.kubernetes.mode | default "incluster") "incluster") -}}yes{{- end -}}
{{- end -}}

{{/* The backend's service account: the chart's own unless serviceAccount.create is off,
     then the one named, or the namespace's default. */}}
{{- define "perspectivegraph.serviceAccountName" -}}
{{- if .Values.serviceAccount.create -}}
{{- .Values.serviceAccount.name | default (printf "%s-backend" (include "perspectivegraph.fullname" .)) -}}
{{- else -}}
{{- .Values.serviceAccount.name | default "default" -}}
{{- end -}}
{{- end -}}

{{/* Where the database comes from. Three answers, and every template that cares asks
     these two helpers rather than reading postgres.enabled: CloudNativePG wins when it is
     enabled - one switch, not two that must agree - then the bundled pod, then an
     external endpoint the operator supplies. Each returns "yes" or nothing. */}}
{{- define "perspectivegraph.cnpg" -}}
{{- if .Values.postgres.cloudnativepg.enabled -}}yes{{- end -}}
{{- end -}}
{{- define "perspectivegraph.bundledPostgres" -}}
{{- if and .Values.postgres.enabled (not .Values.postgres.cloudnativepg.enabled) -}}yes{{- end -}}
{{- end -}}
{{/* The CloudNativePG Cluster's name. The operator derives the rest from it: the
     <name>-rw Service that always points at the primary, <name>-app holding the
     application role's credentials, <name>-ca holding the CA that signs the server. */}}
{{- define "perspectivegraph.cnpgCluster" -}}{{ include "perspectivegraph.fullname" . | trunc 60 | trimSuffix "-" }}-pg{{- end -}}

{{/* The Secret whose ca.crt the database's certificate is checked against: the operator's
     under CloudNativePG, the one postgres.caSecret names otherwise. Nothing without either. */}}
{{- define "perspectivegraph.databaseCA" -}}
{{- if include "perspectivegraph.cnpg" . -}}
{{- include "perspectivegraph.cnpgCluster" . }}-ca
{{- else -}}
{{- .Values.postgres.caSecret | default "" -}}
{{- end -}}
{{- end -}}

{{/* Component service names. postgresHost/postgresPort and natsUrl resolve to
     the bundled in-cluster service when enabled, or to the operator-supplied
     external endpoint when the bundled component is disabled. postgres.dsn names the
     database by itself, so with it no host is asked for. */}}
{{- define "perspectivegraph.postgresHost" -}}
{{- if include "perspectivegraph.cnpg" . -}}
{{- include "perspectivegraph.cnpgCluster" . }}-rw
{{- else if .Values.postgres.enabled -}}
{{- include "perspectivegraph.fullname" . }}-postgres
{{- else if .Values.postgres.dsn -}}
{{- .Values.postgres.externalHost -}}
{{- else -}}
{{- required "postgres.externalHost is required when postgres.enabled=false and postgres.dsn is empty" .Values.postgres.externalHost -}}
{{- end -}}
{{- end -}}
{{- define "perspectivegraph.postgresPort" -}}
{{- if or (include "perspectivegraph.cnpg" .) .Values.postgres.enabled -}}5432{{- else -}}{{ .Values.postgres.externalPort | default 5432 }}{{- end -}}
{{- end -}}
{{- define "perspectivegraph.natsHost" -}}{{ include "perspectivegraph.fullname" . }}-nats{{- end -}}
{{- define "perspectivegraph.natsUrl" -}}
{{- if .Values.nats.enabled -}}
nats://{{ include "perspectivegraph.natsHost" . }}:4222
{{- else -}}
{{- required "nats.externalUrl is required when nats.enabled=false" .Values.nats.externalUrl -}}
{{- end -}}
{{- end -}}
{{- define "perspectivegraph.backendHost" -}}{{ include "perspectivegraph.fullname" . }}-backend{{- end -}}

{{/* The key of backend.tls.secretName with the authority the dashboard checks the backend's
     certificate against. Nothing without in-pod TLS, nor where that is a public one. */}}
{{- define "perspectivegraph.backendCAKey" -}}
{{- if .Values.backend.tls.enabled -}}{{- dig "caKey" "ca.crt" .Values.backend.tls -}}{{- end -}}
{{- end -}}

{{/* The port of backend.metricsAddr, where another pod can reach it: nothing while /metrics
     shares the API port, nor for an address on the pod's own loopback. */}}
{{- define "perspectivegraph.metricsPort" -}}
{{- $addr := .Values.backend.metricsAddr | default "" -}}
{{- if not (regexMatch `^(127\.|localhost:|\[::1\]:)` $addr) -}}
{{- regexFind `[0-9]+$` $addr -}}
{{- end -}}
{{- end -}}

{{/* The claim with the file-backed governance stores and the audit log. */}}
{{- define "perspectivegraph.dataClaim" -}}{{ include "perspectivegraph.fullname" . }}-data{{- end -}}

{{/* Whether this upgrade turns persistence off under a backend that still mounts the claim.
     Asked of the running Deployment, which Helm changes after the claim: an upgrade that
     fails in between gets the same answer when it is repeated. */}}
{{- define "perspectivegraph.leavesVolume" -}}
{{- if not .Values.persistence.enabled -}}
{{- $running := lookup "apps/v1" "Deployment" .Release.Namespace (include "perspectivegraph.backendHost" .) -}}
{{- range dig "spec" "template" "spec" "volumes" list $running -}}
{{- if eq (dig "persistentVolumeClaim" "claimName" "" .) (include "perspectivegraph.dataClaim" $) -}}yes{{- end -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{/* Whether an upgrade stops the old backend pod before it starts the new one. */}}
{{- define "perspectivegraph.stopsFirst" -}}
{{- if or .Values.persistence.enabled .Values.crypto.sealExisting -}}yes{{- end -}}
{{- end -}}

{{/* What the dashboard's page may call: its own server and, with SSO, the identity
     provider's token endpoint, where the browser ends the sign-in. As in the image's
     frontend/sign-in-csp.sh: a policy names an address without its query, one that could
     end the nginx directive it lands in is refused, and a path is on this server already. */}}
{{- define "perspectivegraph.connectSrc" -}}
'self'
{{- with .Values.auth.oidc.tokenUrl }}
{{- if not (regexMatch `\A/([^/]|\z)` .) }}
{{- $url := regexReplaceAll "(?s)[?#].*" . "" }}
{{- if not (regexMatch `\Ahttps?://[A-Za-z0-9.-]+(:[0-9]+)?(/[A-Za-z0-9.:/_~%+@=-]*)?\z` $url) }}
{{- fail (printf "auth.oidc.tokenUrl=%s: the dashboard's Content-Security-Policy cannot name this address, so every SSO sign-in would stop at its last step. It has to be http(s)://host[:port]/path, with a host name or an IPv4 address." .) }}
{{- end }} {{ $url }}
{{- end }}
{{- end }}
{{- end -}}

{{/* Name of the Secret the backend reads credentials from: an operator-supplied
     existing Secret (e.g. managed by External Secrets / Sealed Secrets / Vault)
     when secrets.existingSecret is set, otherwise the one this chart creates. */}}
{{- define "perspectivegraph.secretName" -}}
{{- if .Values.secrets.existingSecret -}}
{{- .Values.secrets.existingSecret -}}
{{- else -}}
{{- include "perspectivegraph.fullname" . }}-secrets
{{- end -}}
{{- end -}}

{{/* Whether the chart creates that Secret itself. */}}
{{- define "perspectivegraph.createsSecret" -}}
{{- if and (or .Values.secrets.create .Values.secrets.generate) (not .Values.secrets.existingSecret) -}}yes{{- end -}}
{{- end -}}

{{/* The Secret of that name as it is in the cluster, when this release wrote it, the values no
     longer ask for it, and it does not yet carry the annotation that keeps it: Helm would
     delete it. */}}
{{- define "perspectivegraph.leavesSecret" -}}
{{- if not (include "perspectivegraph.createsSecret" .) -}}
{{- $live := lookup "v1" "Secret" .Release.Namespace (printf "%s-secrets" (include "perspectivegraph.fullname" .)) -}}
{{- $notes := dig "metadata" "annotations" dict $live | default dict -}}
{{- if and (eq (get $notes "meta.helm.sh/release-name") .Release.Name) (ne (get $notes "helm.sh/resource-policy") "keep") -}}
{{- $live.data | default dict | toYaml -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{/* A number that grows when one of the values given to it changes in an object. The pods that
     read the object carry the number, so a new token or password replaces them. A hash of a
     Secret would replace them too, but whoever may read pods, who is not always allowed to
     read Secrets, could test guesses of a password against it; the number says nothing about
     the value. It is an annotation of the object itself, so the two change together even in
     an upgrade that fails halfway. It is empty until the first change, and wherever the chart
     is rendered without the cluster (helm template, Argo CD): the old value cannot be read
     there, and the pods have to be restarted by hand. Called with (list $ kind name values). */}}
{{- define "perspectivegraph.revision" -}}
{{- $root := index . 0 -}}
{{- $kind := index . 1 -}}
{{- $live := lookup "v1" $kind $root.Release.Namespace (index . 2) -}}
{{- /* Without a live object: 1 for an install; for an upgrade, a number no pod has yet. */ -}}
{{- $revision := $root.Release.Revision -}}
{{- if $live -}}
{{- $revision = dig "metadata" "annotations" "perspectivegraph/revision" "1" $live | int -}}
{{- $changed := false -}}
{{- range $key, $value := index . 3 -}}
{{- $was := get ($live.data | default dict) $key -}}
{{- if eq $kind "Secret" -}}{{- $was = b64dec $was -}}{{- end -}}
{{- if ne $was ($value | default "" | toString) -}}{{- $changed = true -}}{{- end -}}
{{- end -}}
{{- if $changed -}}{{- $revision = max (add1 $revision) $root.Release.Revision -}}{{- end -}}
{{- end -}}
{{- if gt (int $revision) 1 -}}{{- $revision -}}{{- end -}}
{{- end -}}

{{/* The revisions of what the chart itself writes: its Secret, the NATS password's, and the
     addresses in the ConfigMap. A Secret of the operator's own
     (secrets.existingSecret, nats.auth.existingSecret) is not looked at: it can change at any
     moment, not only in an upgrade. */}}
{{- define "perspectivegraph.secretRevision" -}}
{{- if include "perspectivegraph.createsSecret" . -}}
{{- include "perspectivegraph.revision" (list . "Secret" (include "perspectivegraph.secretName" .) (include "perspectivegraph.secretData" . | fromYaml)) -}}
{{- end -}}
{{- end -}}
{{- define "perspectivegraph.natsRevision" -}}
{{- if and (include "perspectivegraph.natsAuth" .) (not .Values.nats.auth.existingSecret) -}}
{{- $password := include "perspectivegraph.natsPassword" . -}}
{{- include "perspectivegraph.revision" (list . "Secret" (include "perspectivegraph.natsAuthSecret" .) (dict "NATS_PASSWORD" $password)) -}}
{{- end -}}
{{- end -}}
{{- define "perspectivegraph.configRevision" -}}
{{- $settings := include "perspectivegraph.configParts" . | fromYaml -}}
{{- include "perspectivegraph.revision" (list . "ConfigMap" (printf "%s-config" (include "perspectivegraph.fullname" .)) $settings.counted) -}}
{{- end -}}

{{/* All three, for the backend, which reads them all. */}}
{{- define "perspectivegraph.revisions" -}}
{{- $revisions := list -}}
{{- with include "perspectivegraph.secretRevision" . -}}{{- $revisions = append $revisions (printf "secrets-%s" .) -}}{{- end -}}
{{- with include "perspectivegraph.natsRevision" . -}}{{- $revisions = append $revisions (printf "nats-%s" .) -}}{{- end -}}
{{- with include "perspectivegraph.configRevision" . -}}{{- $revisions = append $revisions (printf "config-%s" .) -}}{{- end -}}
{{- join "." $revisions -}}
{{- end -}}

{{/* Whether the backend runs the production profile, compared the way the backend itself
     reads PG_ENV: without case, and without the space around it. */}}
{{- define "perspectivegraph.production" -}}
{{- if eq (lower (trim (toString .Values.backend.env))) "production" -}}yes{{- end -}}
{{- end -}}

{{/* Whether this install knows where its credentials come from: a Secret the operator
     supplies (which the chart cannot read, so it is trusted), the chart generating them,
     or both halves given as values - an API credential and an ingest secret, the two the
     production profile refuses to start without. */}}
{{- define "perspectivegraph.credentialsSourced" -}}
{{- if or .Values.secrets.existingSecret (include "perspectivegraph.generatesSecrets" .) -}}
yes
{{- else if and (or .Values.auth.apiTokens .Values.auth.oidc.jwksUrl) (or .Values.ingest.hmacSecret .Values.ingest.hmacSecrets) -}}
yes
{{- end -}}
{{- end -}}

{{/* Whether this install carries a credential, for the guards that fire when it becomes
     reachable. Non-empty means "configured, or deliberately waived, or supplied through a
     Secret this chart cannot read". Kept in one place because it is asked from two
     surfaces - the ingress and the Service type - and two copies would drift. */}}
{{- define "perspectivegraph.credentialsConfigured" -}}
{{- if or .Values.ingress.allowUnauthenticated (include "perspectivegraph.credentialsSourced" .) -}}yes{{- end -}}
{{- end -}}


{{/* Whether the backend authenticates to NATS. The bundled server always requires it
     unless nats.auth.enabled is false; an external NATS gets credentials only when some
     were given - it may well need none, and inventing a password would lock the backend
     out of it. */}}
{{- define "perspectivegraph.natsAuth" -}}
{{- if .Values.nats.enabled -}}
{{- if .Values.nats.auth.enabled -}}yes{{- end -}}
{{- else if and .Values.nats.auth.user (or .Values.nats.auth.password .Values.nats.auth.existingSecret) -}}
yes
{{- end -}}
{{- end -}}

{{/* The Secret holding NATS_PASSWORD: the operator's, or the one this chart creates. It is
     separate from the backend's credentials Secret on purpose, so an install that brings
     its own (secrets.existingSecret) gains NATS authentication without adding a key to it. */}}
{{- define "perspectivegraph.natsAuthSecret" -}}
{{- if .Values.nats.auth.existingSecret -}}
{{- .Values.nats.auth.existingSecret -}}
{{- else -}}
{{- include "perspectivegraph.fullname" . }}-nats-auth
{{- end -}}
{{- end -}}

{{/* The password in that Secret. */}}
{{- define "perspectivegraph.natsPassword" -}}
{{- include "perspectivegraph.stableSecret" (list . (include "perspectivegraph.natsAuthSecret" .) "NATS_PASSWORD" .Values.nats.auth.password) -}}
{{- end -}}

{{/* A generated credential that survives upgrades: the value set in values.yaml if any,
     else the one already in the named Secret (read from the cluster), else a new random
     one. Rendering without a cluster - `helm template`, which is what Argo CD runs -
     cannot read the Secret, so it draws a new one on every render: set the value (or an
     existing Secret) there. Arguments: (list $ secretName key explicitValue). */}}
{{- define "perspectivegraph.stableSecret" -}}
{{- $root := index . 0 -}}
{{- $name := index . 1 -}}
{{- $key := index . 2 -}}
{{- $explicit := index . 3 -}}
{{- if $explicit -}}
{{- $explicit -}}
{{- else -}}
{{- $existing := lookup "v1" "Secret" $root.Release.Namespace $name -}}
{{- if and $existing $existing.data (index $existing.data $key) -}}
{{- index $existing.data $key | b64dec -}}
{{- else -}}
{{- randAlphaNum 32 -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{/* The Postgres password written into the chart's Secret. The bundled Postgres gets a
     generated one when none is set - it used to default to "perspective", the same on
     every install. An existing install keeps the password it has: Postgres only reads
     POSTGRES_PASSWORD when it initialises its data directory, so changing it here would
     lock the backend out of its own database. An external Postgres gets nothing invented:
     it needs the password it actually has. */}}
{{- define "perspectivegraph.postgresPassword" -}}
{{- $name := printf "%s-secrets" (include "perspectivegraph.fullname" .) -}}
{{- if include "perspectivegraph.cnpg" . -}}
{{- /* Nothing: under CloudNativePG the operator generates the password and the backend
     reads it from <cluster>-app, so a value here would be one nobody uses. */ -}}
{{- else if .Values.postgres.enabled -}}
{{- include "perspectivegraph.stableSecret" (list . $name "POSTGRES_PASSWORD" .Values.postgres.auth.password) -}}
{{- else if or .Values.postgres.auth.password .Values.postgres.dsn -}}
{{- .Values.postgres.auth.password -}}
{{- else -}}
{{- $existing := lookup "v1" "Secret" .Release.Namespace $name -}}
{{- if and $existing $existing.data (index $existing.data "POSTGRES_PASSWORD") -}}
{{- index $existing.data "POSTGRES_PASSWORD" | b64dec -}}
{{- else -}}
{{- fail "postgres.auth.password is required for an external Postgres (postgres.enabled=false): set it, or postgres.dsn, or bring the credentials in secrets.existingSecret" -}}
{{- end -}}
{{- end -}}
{{- end -}}
