{{- /*
Split policy deployment: the broker asks a separate `policy` service for its
decisions (JENTIC__POLICY__MODE=remote), and each of the two connects to the
database as its own role, so a compromised broker cannot read policy and a
compromised policy service cannot read credential material.

Switch: global.policy.enabled (also the condition of the `policy` subchart).
Off, every helper here renders nothing and the broker decides in-process.

What the operator supplies (global.policy.existingSecret — keys below). The
chart cannot mint the signing pair: it needs the public half as SPKI PEM, which
the template language cannot derive.
  internal-token               bearer the broker presents to the policy service
  decision-signing-key.pem     EC P-256 private key (policy service only)
  decision-verification-key.pem  its public half, SPKI PEM (broker only)
Neither pod gets the other's half: the broker never holds the private key.

Database roles: `broker_user` and `policy_user` (the names in
docker/local-setup/surface-grants.sql, which the grants Job applies). Their
passwords are the generated app-secrets keys db-password-broker /
db-password-policy, or global.policy.roles.<name>.password.
*/ -}}

{{- define "common.policy-split.enabled" -}}
{{- if (((.Values.global).policy).enabled) -}}true{{- end -}}
{{- end -}}

{{- /* The role this chart's pods connect as in split mode: "broker" or "policy", else empty. */ -}}
{{- define "common.policy-split.role" -}}
{{- if and (include "common.policy-split.enabled" .) (has .Chart.Name (list "broker" "policy")) -}}
{{- .Chart.Name -}}
{{- end -}}
{{- end -}}

{{- define "common.policy-split.secret-name" -}}
{{- include "common.require-install" (dict "root" . "value" (((.Values.global).policy).existingSecret) "message" "global.policy.existingSecret is required when global.policy.enabled — a Secret holding internal-token, decision-signing-key.pem and decision-verification-key.pem (docs/installation/helm.md \"Split policy service\")") -}}
{{- end -}}

{{- define "common.policy-split.url" -}}
{{- $port := ((((.Values.global).policy).service).port) | default 8000 -}}
{{- printf "http://%s-policy:%v" .Release.Name $port -}}
{{- end -}}

{{- /* Env for the broker and policy pods; nothing for any other chart. */ -}}
{{- define "common.policy-env" -}}
{{- $role := include "common.policy-split.role" . -}}
{{- if $role }}
{{- $pol := (.Values.global).policy | default dict }}
{{- $secret := include "common.policy-split.secret-name" . }}
{{- $kid := $pol.keyId | default "decision-1" }}
- name: JENTIC__POLICY__INTERNAL_TOKEN
  valueFrom:
    secretKeyRef:
      name: {{ $secret }}
      key: internal-token
- name: JENTIC__POLICY__ISSUER
  value: {{ $pol.issuer | default "jentic-one:policy" | quote }}
- name: JENTIC__POLICY__AUDIENCE
  value: {{ $pol.audience | default "jentic-one:broker" | quote }}
{{- if eq $role "broker" }}
- name: JENTIC__POLICY__MODE
  value: remote
- name: JENTIC__POLICY__URL
  value: {{ include "common.policy-split.url" . | quote }}
- name: JENTIC__POLICY__DECISION_VERIFICATION__0__KID
  value: {{ $kid | quote }}
- name: JENTIC__POLICY__DECISION_VERIFICATION__0__SPKI_PEM
  valueFrom:
    secretKeyRef:
      name: {{ $secret }}
      key: decision-verification-key.pem
{{- else }}
- name: JENTIC__POLICY__DECISION_SIGNING__0__KID
  value: {{ $kid | quote }}
- name: JENTIC__POLICY__DECISION_SIGNING__0__PRIVATE_KEY_PEM
  valueFrom:
    secretKeyRef:
      name: {{ $secret }}
      key: decision-signing-key.pem
{{- end }}
{{- end }}
{{- end -}}
