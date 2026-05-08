#!/usr/bin/env bash
#
# Interactive helper that turns the committed *.example templates into the
# gitignored secret patch files and internal_users.yml. Prompts for each
# plaintext credential, computes the matching base64 (Secret data) and
# bcrypt hash (internal_users.yml), writes the files with mode 0600.
#
# The cluster key is generated automatically (32 chars from openssl rand)
# and printed at the end — save it somewhere durable; you'll need it if a
# manager pod ever has to be redeployed standalone.
#
# Re-run safe: refuses to overwrite existing files unless --overwrite is given.
#
# Dependencies: bash, openssl, base64, tr, htpasswd
# (htpasswd ships pre-installed on macOS; on Linux install apache2-utils
#  / httpd-tools.)

set -euo pipefail

OVERWRITE=false
case "${1:-}" in
  --overwrite|-f) OVERWRITE=true ;;
  -h|--help)
    sed -n '/^# /,/^$/p' "$0" | sed 's/^# \?//'
    exit 0
    ;;
  '') ;;
  *) echo "Unknown arg: $1 (use --overwrite or --help)" >&2; exit 2 ;;
esac

# Run from the script's own directory so relative paths work.
cd "$(dirname "${BASH_SOURCE[0]}")"

require() {
  command -v "$1" >/dev/null 2>&1 \
    || { echo "ERROR: '$1' not found in PATH" >&2; exit 1; }
}
require openssl
require base64
require tr
require htpasswd
require python3

target_files=(
  internal_users.yml
  opensearch_dashboards.yml
  secrets/indexer-cred-patch.yaml
  secrets/dashboard-cred-patch.yaml
  secrets/wazuh-api-cred-patch.yaml
  secrets/wazuh-authd-pass-patch.yaml
  secrets/wazuh-cluster-key-patch.yaml
)

if ! $OVERWRITE; then
  existing=()
  for f in "${target_files[@]}"; do
    [[ -e $f ]] && existing+=("$f")
  done
  if (( ${#existing[@]} > 0 )); then
    echo "ERROR: these files already exist:" >&2
    printf '  %s\n' "${existing[@]}" >&2
    echo "Re-run with --overwrite to replace them." >&2
    exit 1
  fi
fi

prompt_secret() {
  # $1 = label shown to user, $2 = name of variable to set in caller
  local label=$1 var=$2 input
  while :; do
    read -r -s -p "  $label: " input
    echo
    [[ -n $input ]] && break
    echo "    (empty — try again)"
  done
  printf -v "$var" '%s' "$input"
}

b64()    { printf %s "$1" | base64 | tr -d '\n'; }
bcrypt() { htpasswd -bnBC 12 "" "$1" | tr -d ':\n'; }

echo "Enter passwords (input hidden). Empty input is rejected."
echo

prompt_secret "admin password (indexer admin / securityadmin)"     ADMIN_PW
prompt_secret "kibanaserver password (dashboard service account)" KIBANASERVER_PW
prompt_secret "snapshotrestore password"                           SNAPSHOTRESTORE_PW
prompt_secret "wazuh-wui API password (manager API)"               WAZUH_API_PW
prompt_secret "authd agent enrollment secret"                      AUTHD_PASS
prompt_secret "Keycloak OIDC client secret (wazuh-dashboard)"     KEYCLOAK_CLIENT_SECRET

CLUSTER_KEY=$(openssl rand -hex 16)   # 32 hex chars exactly

# Compute encoded forms.
ADMIN_USER_B64=$(b64 "admin")
ADMIN_PW_B64=$(b64 "$ADMIN_PW")
KIBANASERVER_USER_B64=$(b64 "kibanaserver")
KIBANASERVER_PW_B64=$(b64 "$KIBANASERVER_PW")
WAZUH_API_USER_B64=$(b64 "wazuh-wui")
WAZUH_API_PW_B64=$(b64 "$WAZUH_API_PW")
AUTHD_PASS_B64=$(b64 "$AUTHD_PASS")
CLUSTER_KEY_B64=$(b64 "$CLUSTER_KEY")

ADMIN_HASH=$(bcrypt "$ADMIN_PW")
KIBANASERVER_HASH=$(bcrypt "$KIBANASERVER_PW")
SNAPSHOTRESTORE_HASH=$(bcrypt "$SNAPSHOTRESTORE_PW")

write() {
  # $1 = path, stdin = contents
  local path=$1
  cat > "$path"
  chmod 600 "$path"
}

write secrets/indexer-cred-patch.yaml <<EOF
apiVersion: v1
kind: Secret
metadata:
  name: indexer-cred
  namespace: wazuh
data:
  username: $ADMIN_USER_B64
  password: $ADMIN_PW_B64
EOF

write secrets/dashboard-cred-patch.yaml <<EOF
apiVersion: v1
kind: Secret
metadata:
  name: dashboard-cred
  namespace: wazuh
data:
  username: $KIBANASERVER_USER_B64
  password: $KIBANASERVER_PW_B64
EOF

write secrets/wazuh-api-cred-patch.yaml <<EOF
apiVersion: v1
kind: Secret
metadata:
  name: wazuh-api-cred
  namespace: wazuh
data:
  username: $WAZUH_API_USER_B64
  password: $WAZUH_API_PW_B64
EOF

write secrets/wazuh-authd-pass-patch.yaml <<EOF
apiVersion: v1
kind: Secret
metadata:
  name: wazuh-authd-pass
  namespace: wazuh
data:
  authd.pass: $AUTHD_PASS_B64
EOF

write secrets/wazuh-cluster-key-patch.yaml <<EOF
apiVersion: v1
kind: Secret
metadata:
  name: wazuh-cluster-key
  namespace: wazuh
data:
  key: $CLUSTER_KEY_B64
EOF

write internal_users.yml <<EOF
---
_meta:
  type: "internalusers"
  config_version: 2

admin:
  hash: "$ADMIN_HASH"
  reserved: true
  backend_roles:
  - "admin"
  description: "MMC admin user"

kibanaserver:
  hash: "$KIBANASERVER_HASH"
  reserved: true
  description: "Dashboard service account"

snapshotrestore:
  hash: "$SNAPSHOTRESTORE_HASH"
  reserved: false
  backend_roles:
  - "snapshotrestore"
  description: "Snapshot restore role user"
EOF

python3 - "$KEYCLOAK_CLIENT_SECRET" <<'PY' > opensearch_dashboards.yml
import sys
secret = sys.argv[1]
with open("opensearch_dashboards.yml.example") as f:
    sys.stdout.write(f.read().replace("<KEYCLOAK_CLIENT_SECRET>", secret))
PY
chmod 600 opensearch_dashboards.yml

echo
echo "Wrote (mode 0600):"
printf '  %s\n' "${target_files[@]}"
echo
echo "Cluster key — save this somewhere durable (password manager, vault):"
echo "  $CLUSTER_KEY"
echo
echo "Next: kubectl kustomize envs/mmc/   # verify the build"
echo "      kubectl apply -k envs/mmc/    # deploy"
