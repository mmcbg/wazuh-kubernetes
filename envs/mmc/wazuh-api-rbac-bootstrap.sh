#!/usr/bin/env bash
#
# Idempotent bootstrap of Wazuh manager API auth-context rules for the
# Keycloak SSO integration. Maps two AD/Keycloak group memberships to
# Wazuh API roles:
#
#   Wazuh-Admins  → administrator (Wazuh role 1) — full Wazuh API access
#   Wazuh-Viewers → readonly      (Wazuh role 2) — read-only Wazuh API
#
# Why this script exists:
# With wazuh.yml `run_as: true` (the image default), the dashboard
# forwards the SSO user's auth_context — including their OpenSearch
# `backend_roles` — to the Wazuh manager API on every request. The
# manager API ships only two pre-existing rules (matching the legacy
# `elastic` and `admin` usernames), so SSO users get zero Wazuh API
# privileges and the Agents page comes up empty until these rules are
# added. NB: the auth_context field is `backend_roles`, NOT `groups` —
# the latter is the OIDC claim name; the dashboard maps it onto
# `backend_roles` before forwarding.
#
# Where this lives in the cluster:
# `/var/ossec/api/configuration/security/rbac.yaml` on the Wazuh master
# pod's PVC. Survives pod restarts. Lost only on cluster rebuild from
# manifests with a fresh PVC, in which case re-run this script.
#
# Run from the operator's workstation. Re-run safe.
# Dependencies: bash, kubectl (with mmc-hci context), python3, curl.

set -euo pipefail

NS=wazuh
LOCAL_PORT=55000
MGR="https://localhost:$LOCAL_PORT"

require() {
  command -v "$1" >/dev/null 2>&1 \
    || { echo "ERROR: '$1' not found in PATH" >&2; exit 1; }
}
require kubectl
require python3
require curl

# Pull credentials straight from the K8s Secret. Same source the dashboard
# Deployment reads at startup, so they always match.
USER=$(kubectl -n "$NS" get secret wazuh-api-cred -o jsonpath='{.data.username}' | base64 -d)
PASS=$(kubectl -n "$NS" get secret wazuh-api-cred -o jsonpath='{.data.password}' | base64 -d)

# The manager API is only reachable inside the cluster. Open a
# port-forward and tear it down on exit (incl. ^C and errors).
kubectl -n "$NS" port-forward wazuh-manager-master-0 "$LOCAL_PORT:55000" \
  >/dev/null 2>&1 &
PF=$!
trap 'kill $PF 2>/dev/null || true' EXIT

# Wait up to ~10s for the port-forward to come up.
for _ in $(seq 1 20); do
  curl -sk --max-time 1 "$MGR" >/dev/null 2>&1 && break
  sleep 0.5
done

token() {
  curl -sk -u "$USER:$PASS" -X POST "$MGR/security/user/authenticate?raw=true"
}

api() {
  local method=$1 path=$2 body=${3:-}
  local t; t=$(token)
  if [[ -n $body ]]; then
    curl -sk -H "Authorization: Bearer $t" -H "Content-Type: application/json" \
      -X "$method" "$MGR$path" -d "$body"
  else
    curl -sk -H "Authorization: Bearer $t" -X "$method" "$MGR$path"
  fi
}

find_rule_id() {
  local name=$1
  api GET /security/rules | python3 -c '
import sys, json
target = sys.argv[1]
for r in json.load(sys.stdin).get("data", {}).get("affected_items", []):
    if r["name"] == target:
        print(r["id"]); break
' "$name"
}

upsert_rule() {
  local name=$1 backend_role=$2
  local body
  body=$(python3 -c '
import json, sys
print(json.dumps({"name": sys.argv[1],
                  "rule": {"FIND": {"backend_roles": sys.argv[2]}}}))
' "$name" "$backend_role")

  local id; id=$(find_rule_id "$name")
  if [[ -n $id ]]; then
    echo "  rule '$name' exists (id $id) — updating" >&2
    api PUT "/security/rules/$id" "$body" >/dev/null
  else
    echo "  creating rule '$name'" >&2
    id=$(api POST "/security/rules" "$body" \
      | python3 -c "import sys,json; print(json.load(sys.stdin)['data']['affected_items'][0]['id'])")
  fi
  printf '%s' "$id"
}

link() {
  local rule_id=$1 role_id=$2
  echo "  linking rule $rule_id -> role $role_id" >&2
  # Idempotent: server returns 200 even if the link already exists.
  api POST "/security/roles/$role_id/rules?rule_ids=$rule_id" >/dev/null
}

echo "Wazuh manager API auth-context rule bootstrap"
echo "  api endpoint: $MGR (via kubectl port-forward)"
echo "  api user:     $USER"
echo

echo "[1/2] Wazuh-Admins  -> administrator (role 1)"
id=$(upsert_rule wazuh_admins_keycloak Wazuh-Admins)
link "$id" 1

echo
echo "[2/2] Wazuh-Viewers -> readonly      (role 2)"
id=$(upsert_rule wazuh_viewers_keycloak Wazuh-Viewers)
link "$id" 2

echo
echo "Done. SSO users with Wazuh-Admins or Wazuh-Viewers AD/Keycloak group"
echo "membership now have Wazuh API privileges. Existing dashboard sessions"
echo "pick up the new rules on next API request — no restart required."
