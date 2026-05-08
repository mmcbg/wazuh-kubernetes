# Keycloak OIDC SSO for Wazuh Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Wire Keycloak (realm `MMC`, host `auth.mmcbg.org`) as the OIDC identity provider for the Wazuh dashboard deployed via the `envs/mmc` Kustomize overlay, with `Wazuh-Admins` and `Wazuh-Viewers` AD groups driving Wazuh role assignment, and the local `admin` user preserved as a basicauth break-glass.

**Architecture:** Add the OIDC `authc` domain to the OpenSearch Security `config.yml` and the AD-group-to-role bindings to `roles_mapping.yml`, both shipped via the existing `indexer-conf` ConfigMap merge with two new volumeMounts on the indexer StatefulSet. Append OIDC keys to the dashboard's `opensearch_dashboards.yml`; commit a `.example` template and gitignore the real file (which holds the Keycloak client secret) — same pattern the overlay already uses for `internal_users.yml`. One-time `securityadmin.sh` bootstrap pushes the new security config to the live cluster.

**Tech Stack:** Kustomize, Kubernetes (Wazuh chart 4.14.5), OpenSearch Security plugin, Keycloak (already deployed and configured), AD via Keycloak LDAP user federation.

---

## Pre-flight

- [ ] **Step 0a: Verify Keycloak side is ready**

The Keycloak realm `MMC` already has:
- Client `wazuh-dashboard` (confidential, standard flow on)
- Redirect URIs: `https://wazuh.mmcbg.org/*`
- A `groups` mapper on the dedicated client scope (Group Membership, full path OFF, in ID + access + userinfo tokens)
- AD-federated groups `Wazuh-Admins` and `Wazuh-Viewers` visible under Groups

Confirm by visiting `https://auth.mmcbg.org/realms/MMC/.well-known/openid-configuration` in a browser — it should return JSON with `authorization_endpoint`, `token_endpoint`, `jwks_uri`.

Confirmed by user 2026-05-08 (proceed even if not re-checking).

- [ ] **Step 0b: Capture the Keycloak client secret somewhere durable**

Get it once from Keycloak admin UI: Clients → `wazuh-dashboard` → Credentials → Client Secret. Save in your password manager. You'll paste it into the dashboard config later via `populate-secrets.sh`.

- [ ] **Step 0c: Stash or commit unrelated in-flight changes on `mmc-deploy`**

`git status` currently shows several modified/untracked files in `envs/mmc/` from prior work (`indexer-storage-patch.yaml`, `manager-resources-patch.yaml`, etc.). Decide before starting:

- If those are ready to ship: commit them on a separate commit *before* Task 1.
- If still WIP: `git stash push envs/mmc/indexer-storage-patch.yaml envs/mmc/manager-resources-patch.yaml envs/mmc/manager-storage-patch.yaml envs/mmc/dashboard-httproute.yaml envs/mmc/dashboard-svc-patch.yaml envs/mmc/kustomization.yml`.

This plan only touches `envs/mmc/kustomization.yml`, so a clean working tree avoids accidental cross-task commits.

---

## Task 1: Extract upstream OpenSearch security config from a live indexer

**Why:** `securityadmin.sh -cd` overwrites entire resource types in the `.opendistro_security` index. To avoid wiping upstream Wazuh defaults (e.g., `wazuh_admin`, `wazuh_ui_user` role mappings; `own_index` user mappings), we need the current files as the starting point.

**Files:**
- Create (temporary, NOT committed): `/tmp/wazuh-security-baseline/config.yml`
- Create (temporary, NOT committed): `/tmp/wazuh-security-baseline/roles_mapping.yml`

- [ ] **Step 1: Pull the current files from indexer-0**

```bash
mkdir -p /tmp/wazuh-security-baseline
kubectl -n wazuh exec wazuh-indexer-0 -- \
  cat /usr/share/wazuh-indexer/config/opensearch-security/config.yml \
  > /tmp/wazuh-security-baseline/config.yml

kubectl -n wazuh exec wazuh-indexer-0 -- \
  cat /usr/share/wazuh-indexer/config/opensearch-security/roles_mapping.yml \
  > /tmp/wazuh-security-baseline/roles_mapping.yml
```

- [ ] **Step 2: Verify both files have content and look sane**

```bash
head -40 /tmp/wazuh-security-baseline/config.yml
head -60 /tmp/wazuh-security-baseline/roles_mapping.yml
```

Expected: `config.yml` starts with `_meta:` and contains `basic_internal_auth_domain` under `config.dynamic.authc`. `roles_mapping.yml` starts with `_meta:` and contains entries like `all_access`, `kibana_user`, `readall`, plus Wazuh-specific roles such as `wazuh_admin`, `wazuh_ui_user`, `kibanaserver`.

- [ ] **Step 3: No commit (these are working copies)**

These files do not get committed — they are the source for Tasks 2 and 3.

---

## Task 2: Add `envs/mmc/config.yml` with OIDC domain

**Files:**
- Create: `envs/mmc/config.yml`

- [ ] **Step 1: Copy the baseline as the starting point**

```bash
cp /tmp/wazuh-security-baseline/config.yml \
   envs/mmc/config.yml
```

- [ ] **Step 2: Add the `openid_auth_domain` block**

Open `envs/mmc/config.yml` and insert the OIDC block under `config.dynamic.authc`, **as a sibling of** `basic_internal_auth_domain` (do not nest it inside, do not remove the existing block). Use `order: 1` (basicauth stays at `order: 0`):

```yaml
      openid_auth_domain:
        description: "Authenticate via Keycloak OIDC"
        http_enabled: true
        transport_enabled: false
        order: 1
        http_authenticator:
          type: openid
          challenge: false
          config:
            subject_key: preferred_username
            roles_key: groups
            openid_connect_url: https://auth.mmcbg.org/realms/MMC/.well-known/openid-configuration
        authentication_backend:
          type: noop
```

- [ ] **Step 3: YAML lint sanity check**

```bash
python3 -c "import yaml; yaml.safe_load(open('envs/mmc/config.yml'))"
echo "yaml ok: $?"
```

Expected: `yaml ok: 0`. Any other output indicates an indentation error — fix and retry before continuing.

- [ ] **Step 4: Verify both auth domains are present**

```bash
grep -E "basic_internal_auth_domain|openid_auth_domain" envs/mmc/config.yml
```

Expected: both lines printed.

- [ ] **Step 5: Commit**

```bash
git add envs/mmc/config.yml
git commit -m "✨ feat(mmc): add OIDC auth domain to OpenSearch security config"
```

---

## Task 3: Add `envs/mmc/roles_mapping.yml` with `Wazuh-Admins` and `Wazuh-Viewers` bindings

**Files:**
- Create: `envs/mmc/roles_mapping.yml`

- [ ] **Step 1: Copy the baseline as the starting point**

```bash
cp /tmp/wazuh-security-baseline/roles_mapping.yml \
   envs/mmc/roles_mapping.yml
```

- [ ] **Step 2: Add `Wazuh-Admins` to the `all_access` mapping**

Open `envs/mmc/roles_mapping.yml`. Locate the `all_access:` key. Add `"Wazuh-Admins"` to its `backend_roles:` list, keeping any existing entries (typically `"admin"`):

```yaml
all_access:
  reserved: false
  backend_roles:
    - "admin"
    - "Wazuh-Admins"
```

- [ ] **Step 3: Add `Wazuh-Viewers` to `kibana_user` and `readall`**

Locate `kibana_user:`. Add `"Wazuh-Viewers"` to its `backend_roles:` list (create the list if it doesn't exist; keep the existing `users:` list, e.g., `kibanaserver`, intact):

```yaml
kibana_user:
  reserved: false
  backend_roles:
    - "Wazuh-Viewers"
  # users: keep whatever was already here (typically "kibanaserver")
```

Locate `readall:`. Add the same backend role:

```yaml
readall:
  reserved: false
  backend_roles:
    - "Wazuh-Viewers"
```

If either role mapping is absent from the baseline (some Wazuh images strip them), add the full block as shown.

- [ ] **Step 4: Verify Wazuh-specific defaults are still present**

```bash
grep -E "^[a-zA-Z_]+:$" envs/mmc/roles_mapping.yml
```

Expected output: a list of role names that includes (at minimum) `all_access`, `kibana_user`, `readall`, `kibanaserver`, `own_index`, and any Wazuh-shipped roles like `wazuh_admin`, `wazuh_ui_user`. If any of these are missing compared to the baseline file in `/tmp/wazuh-security-baseline/roles_mapping.yml`, restore them — losing them on apply will revoke access for service accounts and built-in Wazuh users.

- [ ] **Step 5: YAML lint**

```bash
python3 -c "import yaml; yaml.safe_load(open('envs/mmc/roles_mapping.yml'))"
echo "yaml ok: $?"
```

Expected: `yaml ok: 0`.

- [ ] **Step 6: Commit**

```bash
git add envs/mmc/roles_mapping.yml
git commit -m "✨ feat(mmc): map Wazuh-Admins and Wazuh-Viewers AD groups to roles"
```

---

## Task 4: Add the indexer security mounts patch

**Files:**
- Create: `envs/mmc/indexer-security-mounts-patch.yaml`

- [ ] **Step 1: Write the patch**

```yaml
# Mounts the overlay's config.yml and roles_mapping.yml into the indexer
# pod's opensearch-security/ directory. The indexer-conf volume is already
# declared by the base StatefulSet; we only add subPath mounts.
apiVersion: apps/v1
kind: StatefulSet
metadata:
  name: wazuh-indexer
spec:
  template:
    spec:
      containers:
        - name: wazuh-indexer
          volumeMounts:
            - name: indexer-conf
              mountPath: /usr/share/wazuh-indexer/config/opensearch-security/config.yml
              subPath: config.yml
              readOnly: true
            - name: indexer-conf
              mountPath: /usr/share/wazuh-indexer/config/opensearch-security/roles_mapping.yml
              subPath: roles_mapping.yml
              readOnly: true
```

- [ ] **Step 2: Commit (kustomization wiring comes in Task 7)**

```bash
git add envs/mmc/indexer-security-mounts-patch.yaml
git commit -m "✨ feat(mmc): mount OIDC security config into indexer pod"
```

---

## Task 5: Add `envs/mmc/opensearch_dashboards.yml.example` with the OIDC block

**Why:** Mirrors the existing `internal_users.yml` / `internal_users.yml.example` pattern. The committed template carries an obvious placeholder; `populate-secrets.sh` (extended in Task 8) renders the real file from it.

**Files:**
- Create: `envs/mmc/opensearch_dashboards.yml.example`

- [ ] **Step 1: Write the template**

```yaml
server.host: 0.0.0.0
server.port: 5601
opensearch.hosts: https://indexer:9200
opensearch.ssl.verificationMode: none
opensearch.requestHeadersWhitelist: [ authorization, securitytenant ]
opensearch_security.multitenancy.enabled: false
opensearch_security.readonly_mode.roles: ["kibana_read_only"]
server.ssl.enabled: false
opensearch.ssl.certificateAuthorities: ["/usr/share/wazuh-dashboard/certs/root-ca.pem"]
uiSettings.overrides.defaultRoute: /app/wz-home
# Session expiration settings
opensearch_security.cookie.ttl: 900000
opensearch_security.session.ttl: 900000
opensearch_security.session.keepalive: true

# OIDC SSO (Keycloak realm "MMC"). Populated by populate-secrets.sh from
# this template; the real opensearch_dashboards.yml is gitignored.
opensearch_security.auth.type: ["openid", "basicauth"]
opensearch_security.auth.multiple_auth_enabled: true
opensearch_security.openid.connect_url: https://auth.mmcbg.org/realms/MMC/.well-known/openid-configuration
opensearch_security.openid.client_id: wazuh-dashboard
opensearch_security.openid.client_secret: <KEYCLOAK_CLIENT_SECRET>
opensearch_security.openid.base_redirect_url: https://wazuh.mmcbg.org
opensearch_security.openid.scope: "openid profile groups"
opensearch_security.openid.logout_url: https://auth.mmcbg.org/realms/MMC/protocol/openid-connect/logout
```

- [ ] **Step 2: Commit**

```bash
git add envs/mmc/opensearch_dashboards.yml.example
git commit -m "✨ feat(mmc): template opensearch_dashboards.yml with OIDC block"
```

---

## Task 6: Update root `.gitignore` to exclude the real dashboard config

**Files:**
- Modify: `.gitignore`

- [ ] **Step 1: Add the new ignore rule**

Append to the existing block of MMC overlay ignore rules in `.gitignore` (currently after `envs/mmc/internal_users.yml`):

```
envs/mmc/opensearch_dashboards.yml
```

The relevant section should look like:

```
# MMC overlay — actual secret files (created from *.example templates).
# Templates with placeholder values stay committed.
envs/mmc/secrets/*.yaml
envs/mmc/internal_users.yml
envs/mmc/opensearch_dashboards.yml
```

- [ ] **Step 2: Verify the ignore takes effect**

The current `envs/mmc/opensearch_dashboards.yml` is currently tracked by git. After the `.gitignore` change, removing it from the index (without deleting the working file) is needed:

```bash
git rm --cached envs/mmc/opensearch_dashboards.yml
```

This stages a deletion of the tracked file. The working-tree copy stays in place — `kubectl kustomize` keeps working until we re-render it from the template in Task 12.

- [ ] **Step 3: Confirm git status**

```bash
git status
```

Expected: `.gitignore` modified; `envs/mmc/opensearch_dashboards.yml` deleted (from index). The actual file on disk still exists — `ls envs/mmc/opensearch_dashboards.yml` succeeds.

- [ ] **Step 4: Commit**

```bash
git add .gitignore envs/mmc/opensearch_dashboards.yml
git commit -m "🔒 chore(mmc): gitignore real opensearch_dashboards.yml"
```

---

## Task 7: Wire new files into `envs/mmc/kustomization.yml`

**Files:**
- Modify: `envs/mmc/kustomization.yml`

- [ ] **Step 1: Extend the indexer-conf configMapGenerator merge**

Find this block in `envs/mmc/kustomization.yml` (around line 30):

```yaml
  - name: indexer-conf
    behavior: merge
    files:
      - opensearch.yml
      - internal_users.yml
```

Add the two new files:

```yaml
  - name: indexer-conf
    behavior: merge
    files:
      - opensearch.yml
      - internal_users.yml
      - config.yml
      - roles_mapping.yml
```

- [ ] **Step 2: Add the indexer-security mounts patch**

In the `patches:` section, add a new entry. Order doesn't matter much, but put it next to the other indexer patches. After the existing `indexer-storage-patch.yaml` block:

```yaml
  - path: indexer-security-mounts-patch.yaml
    target:
      kind: StatefulSet
      name: wazuh-indexer
```

- [ ] **Step 3: Build the overlay and confirm it renders**

```bash
kubectl kustomize envs/mmc/ > /tmp/mmc-render.yaml
echo "exit: $?"
```

Expected: `exit: 0`, no errors. If kustomize complains about a missing file, re-check Tasks 2/3/4 file paths.

- [ ] **Step 4: Confirm the new content is in the rendered output**

```bash
grep -c "openid_auth_domain"   /tmp/mmc-render.yaml
grep -c "Wazuh-Admins"         /tmp/mmc-render.yaml
grep -c "client_id: wazuh-dashboard" /tmp/mmc-render.yaml
grep -A1 "opensearch-security/config.yml" /tmp/mmc-render.yaml | head
```

Expected:
- `openid_auth_domain`: at least `1` (in the indexer-conf ConfigMap data)
- `Wazuh-Admins`: at least `1`
- `client_id: wazuh-dashboard`: at least `1` (in the dashboard-conf ConfigMap data)
- The grep with `-A1` shows the corresponding `subPath: config.yml` mount on the StatefulSet

- [ ] **Step 5: Commit**

```bash
git add envs/mmc/kustomization.yml
git commit -m "✨ feat(mmc): wire OIDC config + security mounts into overlay"
```

---

## Task 8: Extend `populate-secrets.sh` to render `opensearch_dashboards.yml`

**Files:**
- Modify: `envs/mmc/populate-secrets.sh`

- [ ] **Step 1: Add the new prompt**

Find the existing `prompt_secret` calls (currently around line 83-87) and add a new one after them:

```bash
prompt_secret "Keycloak OIDC client secret (wazuh-dashboard)" KEYCLOAK_CLIENT_SECRET
```

- [ ] **Step 2: Add the file to the `target_files` array**

In the array near the top (around line 43):

```bash
target_files=(
  internal_users.yml
  opensearch_dashboards.yml
  secrets/indexer-cred-patch.yaml
  secrets/dashboard-cred-patch.yaml
  secrets/wazuh-api-cred-patch.yaml
  secrets/wazuh-authd-pass-patch.yaml
  secrets/wazuh-cluster-key-patch.yaml
)
```

- [ ] **Step 3: Add the rendering step**

After the existing `write internal_users.yml <<EOF ... EOF` block, add:

```bash
# Render opensearch_dashboards.yml from the committed template, replacing
# the <KEYCLOAK_CLIENT_SECRET> placeholder. Use a heredoc-free approach so
# we don't accidentally interpret backticks/dollars in the template body.
sed "s|<KEYCLOAK_CLIENT_SECRET>|${KEYCLOAK_CLIENT_SECRET}|g" \
    opensearch_dashboards.yml.example > opensearch_dashboards.yml
chmod 600 opensearch_dashboards.yml
```

If the client secret may contain `|` (Keycloak by default emits URL-safe characters; rare but possible), swap the `sed` delimiter to a character that cannot appear (e.g., `^A` via `$'\x01'`).

- [ ] **Step 4: Test the script in isolation (dry-run-ish)**

```bash
# Run with --overwrite, paste a dummy secret in the new prompt
envs/mmc/populate-secrets.sh --overwrite
# enter throwaway test passwords for all prompts; for the OIDC secret enter
# something obviously fake like "TEST-NOT-REAL"
```

Then verify:

```bash
grep "client_secret" envs/mmc/opensearch_dashboards.yml
```

Expected: shows `opensearch_security.openid.client_secret: TEST-NOT-REAL` (no `<KEYCLOAK_CLIENT_SECRET>` placeholder remaining).

- [ ] **Step 5: Re-run with the REAL client secret**

```bash
envs/mmc/populate-secrets.sh --overwrite
# this time use the actual passwords from your password manager and the
# real Keycloak client secret captured in step 0b
```

- [ ] **Step 6: Confirm gitignore is doing its job**

```bash
git status envs/mmc/opensearch_dashboards.yml
```

Expected: empty / "no changes" — the file is ignored.

- [ ] **Step 7: Commit the script change**

```bash
git add envs/mmc/populate-secrets.sh
git commit -m "✨ feat(mmc): populate-secrets.sh renders opensearch_dashboards.yml"
```

---

## Task 9: Add the SSO runbook `envs/mmc/keycloak-sso.md`

**Files:**
- Create: `envs/mmc/keycloak-sso.md`

- [ ] **Step 1: Write the runbook**

```markdown
# Keycloak SSO for the Wazuh dashboard

This document describes how the Keycloak OIDC integration is wired into the
MMC overlay and how to operate it. Design rationale lives in
`docs/superpowers/specs/2026-05-08-keycloak-sso-design.md`.

## What's configured

- IdP: Keycloak realm `MMC` at `https://auth.mmcbg.org`.
- Client: `wazuh-dashboard` (confidential, standard flow).
- OIDC discovery URL:
  `https://auth.mmcbg.org/realms/MMC/.well-known/openid-configuration`.
- Group claim: `groups` (Group Membership mapper, full path off).
- AD-federated groups → Wazuh roles:
  - `Wazuh-Admins`  → `all_access`
  - `Wazuh-Viewers` → `kibana_user` + `readall`
- Local `admin` user remains usable as a basicauth break-glass.

## Files

- `envs/mmc/config.yml` — adds the `openid_auth_domain` to the OpenSearch
  Security `authc` chain. Basicauth (internal users) is kept at order 0
  so the local `admin` keeps working.
- `envs/mmc/roles_mapping.yml` — backend role to security role bindings.
  Includes upstream Wazuh defaults plus the two new entries.
- `envs/mmc/opensearch_dashboards.yml.example` — committed template.
- `envs/mmc/opensearch_dashboards.yml` — gitignored, generated by
  `populate-secrets.sh`. Holds the Keycloak client secret.
- `envs/mmc/indexer-security-mounts-patch.yaml` — mounts `config.yml` and
  `roles_mapping.yml` into the indexer container.

## Keycloak setup (one-time, in the admin UI)

Realm `MMC` → Clients → Create:
- Client ID: `wazuh-dashboard`
- Client authentication: ON; Standard flow: ON; everything else: OFF
- Root URL: `https://wazuh.mmcbg.org`
- Valid redirect URIs: `https://wazuh.mmcbg.org/*`
- Valid post logout redirect URIs: `https://wazuh.mmcbg.org/*`
- Web origins: `https://wazuh.mmcbg.org`

Client → Credentials → copy the Client Secret. Paste it when
`populate-secrets.sh` prompts for it.

Client → Client scopes → `wazuh-dashboard-dedicated` → Add mapper → By
configuration → Group Membership:
- Name: `groups`; Token Claim Name: `groups`; Full group path: OFF
- Add to ID token: ON; Add to access token: ON; Add to userinfo: ON

Confirm AD groups `Wazuh-Admins` and `Wazuh-Viewers` are visible under
realm Groups (federated via the existing LDAP user federation + Group
LDAP mapper).

## Bootstrap (first time SSO is enabled)

The mounted security YAML is auto-loaded by the indexer only on first
cluster boot. An existing cluster has the security config persisted in
the `.opendistro_security` index, so a one-time `securityadmin.sh` push
is required.

```bash
# 1. Apply the overlay (rolls dashboard, mounts new files on indexer)
kubectl apply -k envs/mmc/

# 2. Wait for indexer pods to remount config
kubectl -n wazuh rollout status sts/wazuh-indexer

# 3. Push security config from indexer-0
kubectl -n wazuh exec -it wazuh-indexer-0 -- bash -lc '
  /usr/share/wazuh-indexer/plugins/opensearch-security/tools/securityadmin.sh \
    -cd /usr/share/wazuh-indexer/config/opensearch-security/ \
    -icl -nhnv \
    -cacert /usr/share/wazuh-indexer/config/certs/root-ca.pem \
    -cert   /usr/share/wazuh-indexer/config/certs/admin.pem \
    -key    /usr/share/wazuh-indexer/config/certs/admin-key.pem \
    -h localhost
'
```

Expected output ends with `Done with success`.

## Future config changes (post-bootstrap)

When you edit `envs/mmc/config.yml` or `envs/mmc/roles_mapping.yml`:

1. `kubectl apply -k envs/mmc/` (refreshes the ConfigMap; pods auto-mount)
2. Re-run step 3 above (`securityadmin.sh` push). Idempotent.

When you edit `envs/mmc/opensearch_dashboards.yml`:

1. Re-render via `populate-secrets.sh --overwrite` if the client secret
   changed, or hand-edit the file if not.
2. `kubectl apply -k envs/mmc/`.
3. Restart the dashboard pod: `kubectl -n wazuh rollout restart deploy/wazuh-dashboard`.

## Verification

```bash
# OIDC backend visible in the cluster security config
kubectl -n wazuh exec wazuh-indexer-0 -- curl -sk \
  --cert /usr/share/wazuh-indexer/config/certs/admin.pem \
  --key  /usr/share/wazuh-indexer/config/certs/admin-key.pem \
  https://localhost:9200/_plugins/_security/api/securityconfig | jq .

# Role mapping for all_access shows Wazuh-Admins
kubectl -n wazuh exec wazuh-indexer-0 -- curl -sk \
  --cert /usr/share/wazuh-indexer/config/certs/admin.pem \
  --key  /usr/share/wazuh-indexer/config/certs/admin-key.pem \
  https://localhost:9200/_plugins/_security/api/rolesmapping/all_access | jq .
```

Manual smoke tests in a browser:

1. Open `https://wazuh.mmcbg.org` in incognito → redirects to
   `auth.mmcbg.org` → log in as a `Wazuh-Admins` user → returns to
   `/app/wz-home` with full nav.
2. Same flow as a `Wazuh-Viewers` user → can browse dashboards / Wazuh
   app views; cannot access Security → Internal users; cannot edit
   detection rules.
3. Log in as a user in neither group → Keycloak login succeeds,
   dashboard returns "Missing role" / no tenant access.
4. Open `https://wazuh.mmcbg.org/app/login?auth_type=basicauth` in
   incognito → local-user form appears → `admin` + password works.

## Rollback

The local `admin` user keeps working throughout — log in via
`?auth_type=basicauth` if the OIDC config breaks.

To fully revert SSO:
1. Drop the OIDC block from `envs/mmc/opensearch_dashboards.yml` (keep
   the rest of the file).
2. In `envs/mmc/kustomization.yml` remove `config.yml` and
   `roles_mapping.yml` from the `indexer-conf` files list, and remove
   the `indexer-security-mounts-patch.yaml` patch entry.
3. `kubectl apply -k envs/mmc/`.
4. Re-run the `securityadmin.sh` step from Bootstrap above to push the
   reverted config.
```

- [ ] **Step 2: Commit**

```bash
git add envs/mmc/keycloak-sso.md
git commit -m "📝 docs(mmc): add Keycloak SSO runbook"
```

---

## Task 10: Update `envs/mmc/README.md` to link the runbook

**Files:**
- Modify: `envs/mmc/README.md`

- [ ] **Step 1: Add `keycloak-sso.md` and the new files to the file tree**

In the `## Files` section of `envs/mmc/README.md`, update the directory listing block to include the new entries (preserve existing alignment style):

Current relevant lines:
```
├── opensearch_dashboards.yml                      # server.ssl.enabled: false
├── internal_users.yml.example                     # bcrypt hashes for admin, kibanaserver, snapshotrestore
```

Add after `opensearch_dashboards.yml`:
```
├── opensearch_dashboards.yml.example              # template; real file gitignored, holds Keycloak client_secret
├── config.yml                                     # OpenSearch Security authc — adds OIDC domain
├── roles_mapping.yml                              # AD-group → Wazuh role bindings
├── indexer-security-mounts-patch.yaml             # mounts config.yml + roles_mapping.yml on the indexer
├── keycloak-sso.md                                # SSO runbook (Keycloak setup, bootstrap, rollback)
```

Also update the line just below the directory tree mentioning `*.yaml.example` files — extend the sentence so it covers `opensearch_dashboards.yml` and `internal_users.yml`:

Existing:
```
`*.yaml.example` files are committed templates with `CHANGEME` placeholders.
Their non-example counterparts (`*.yaml`) hold the real credentials and are
gitignored — they must be created locally before `kubectl apply`.
```

Change to:
```
`*.example` files (`*.yaml.example`, `internal_users.yml.example`,
`opensearch_dashboards.yml.example`) are committed templates with
`CHANGEME` / `<KEYCLOAK_CLIENT_SECRET>` placeholders. Their non-example
counterparts hold the real credentials and are gitignored — they must
be created locally before `kubectl apply` (most easily via
`populate-secrets.sh`).
```

- [ ] **Step 2: Cross-link from "Reload OpenSearch security config"**

In the existing section `## Reload OpenSearch security config (only on rotation)`, append a paragraph:

```markdown
For **OIDC SSO config changes** (`config.yml`, `roles_mapping.yml`,
`opensearch_dashboards.yml`), see [`keycloak-sso.md`](keycloak-sso.md) —
the bootstrap procedure and edit workflow are documented there.
```

- [ ] **Step 3: Commit**

```bash
git add envs/mmc/README.md
git commit -m "📝 docs(mmc): link keycloak-sso.md and document new template files"
```

---

## Task 11: Final build verification (dry-run only)

**Files:** none modified.

- [ ] **Step 1: Render the full overlay**

```bash
kubectl kustomize envs/mmc/ > /tmp/mmc-render-final.yaml
echo "exit: $?"
wc -l /tmp/mmc-render-final.yaml
```

Expected: exit 0, render is non-empty (~1000+ lines).

- [ ] **Step 2: Spot-check critical content**

```bash
# OIDC config in indexer-conf
grep -A2 "openid_auth_domain" /tmp/mmc-render-final.yaml | head -10

# OIDC config in dashboard-conf
grep -B0 -A1 "openid.client_id" /tmp/mmc-render-final.yaml

# Role mapping
grep -B0 -A3 "^.*all_access:" /tmp/mmc-render-final.yaml | head -20

# Indexer mounts
grep -B0 -A1 "opensearch-security/config.yml" /tmp/mmc-render-final.yaml
grep -B0 -A1 "opensearch-security/roles_mapping.yml" /tmp/mmc-render-final.yaml

# Local admin still mapped
grep -B1 -A4 "kibana_user:" /tmp/mmc-render-final.yaml | head -10
```

Expected: each section produces output. The client_secret should be the real Keycloak secret (you ran `populate-secrets.sh` in Task 8). If you see `<KEYCLOAK_CLIENT_SECRET>` literal, re-run `populate-secrets.sh --overwrite`.

- [ ] **Step 3: Confirm no committed file accidentally has the secret**

```bash
git grep -i client_secret -- 'envs/mmc/*' || echo "no committed file references client_secret"
```

Expected: matches in `opensearch_dashboards.yml.example` (placeholder) and `keycloak-sso.md` (documentation), but nothing with a real value, and no match in `opensearch_dashboards.yml` itself (since it's gitignored).

```bash
git ls-files envs/mmc/opensearch_dashboards.yml
```

Expected: empty output (file is not tracked).

---

## Task 12: Apply the overlay

**Files:** none modified.

This is the cluster-side step. **Run during a maintenance window** — the indexer StatefulSet will roll one pod at a time when the new mount is added.

- [ ] **Step 1: Apply**

```bash
kubectl apply -k envs/mmc/
```

Expected: `dashboard configmap unchanged or configured`, `wazuh-indexer statefulset configured`, etc. No errors.

- [ ] **Step 2: Wait for rollouts**

```bash
kubectl -n wazuh rollout status sts/wazuh-indexer --timeout=10m
kubectl -n wazuh rollout status deploy/wazuh-dashboard --timeout=5m
```

Expected: both report rollout complete. If an indexer pod fails to start, check `kubectl -n wazuh logs wazuh-indexer-0` for YAML parse errors in `config.yml` or `roles_mapping.yml` (most common failure mode).

- [ ] **Step 3: Confirm new files are mounted**

```bash
kubectl -n wazuh exec wazuh-indexer-0 -- ls -l \
  /usr/share/wazuh-indexer/config/opensearch-security/config.yml \
  /usr/share/wazuh-indexer/config/opensearch-security/roles_mapping.yml
```

Expected: both files exist; sizes match what you wrote in Tasks 2 and 3.

```bash
kubectl -n wazuh exec wazuh-indexer-0 -- \
  grep -c openid_auth_domain \
  /usr/share/wazuh-indexer/config/opensearch-security/config.yml
```

Expected: `1` (the new OIDC domain is present in the mounted file).

---

## Task 13: Bootstrap — push security config to the live cluster

**Files:** none modified.

The existing cluster has the security config persisted in
`.opendistro_security`. Mounted file changes don't take effect until
`securityadmin.sh` writes them into that index.

- [ ] **Step 1: Run the bootstrap command**

```bash
kubectl -n wazuh exec -it wazuh-indexer-0 -- bash -lc '
  /usr/share/wazuh-indexer/plugins/opensearch-security/tools/securityadmin.sh \
    -cd /usr/share/wazuh-indexer/config/opensearch-security/ \
    -icl -nhnv \
    -cacert /usr/share/wazuh-indexer/config/certs/root-ca.pem \
    -cert   /usr/share/wazuh-indexer/config/certs/admin.pem \
    -key    /usr/share/wazuh-indexer/config/certs/admin-key.pem \
    -h localhost
'
```

Expected output ends with `Done with success`.

- [ ] **Step 2: Verify OIDC config landed**

```bash
kubectl -n wazuh exec wazuh-indexer-0 -- curl -sk \
  --cert /usr/share/wazuh-indexer/config/certs/admin.pem \
  --key  /usr/share/wazuh-indexer/config/certs/admin-key.pem \
  https://localhost:9200/_plugins/_security/api/securityconfig \
  | python3 -m json.tool | grep -A1 openid
```

Expected: shows the `openid_auth_domain` block with the Keycloak discovery URL.

- [ ] **Step 3: Verify role mappings landed**

```bash
kubectl -n wazuh exec wazuh-indexer-0 -- curl -sk \
  --cert /usr/share/wazuh-indexer/config/certs/admin.pem \
  --key  /usr/share/wazuh-indexer/config/certs/admin-key.pem \
  https://localhost:9200/_plugins/_security/api/rolesmapping/all_access \
  | python3 -m json.tool

kubectl -n wazuh exec wazuh-indexer-0 -- curl -sk \
  --cert /usr/share/wazuh-indexer/config/certs/admin.pem \
  --key  /usr/share/wazuh-indexer/config/certs/admin-key.pem \
  https://localhost:9200/_plugins/_security/api/rolesmapping/kibana_user \
  | python3 -m json.tool
```

Expected: `all_access` lists `admin` and `Wazuh-Admins` in `backend_roles`; `kibana_user` lists `Wazuh-Viewers` in `backend_roles`.

---

## Task 14: Smoke test SSO end-to-end (manual browser)

**Files:** none modified.

- [ ] **Step 1: OIDC happy path (Wazuh-Admins user)**

In a fresh incognito window, open `https://wazuh.mmcbg.org`.

Expected:
- Redirects to `https://auth.mmcbg.org/realms/MMC/...`
- After logging in as a user in `Wazuh-Admins`, redirects back to `/app/wz-home`
- Top-right shows the Keycloak username
- Full Wazuh nav and Security menu accessible

- [ ] **Step 2: Read-only path (Wazuh-Viewers user)**

In a new incognito window, log in as a user in `Wazuh-Viewers` only.

Expected:
- Reaches dashboards and Wazuh app views
- Security → Internal users is hidden or returns 403
- Detection rule edit operations return permission denied

- [ ] **Step 3: Unauthorized user**

In a new incognito window, log in as a user in neither group (e.g., a regular AD user).

Expected: Keycloak login succeeds, dashboard returns "Missing role" / no tenant access page.

- [ ] **Step 4: Break-glass basicauth**

Open `https://wazuh.mmcbg.org/app/login?auth_type=basicauth` in a new incognito window.

Expected: local-user login form appears. `admin` + the password set via `populate-secrets.sh` works.

- [ ] **Step 5: Logout flow**

In the dashboard, click the user menu → Log out.

Expected: redirects to a Keycloak logout page or back to `wazuh.mmcbg.org`. Re-visiting `wazuh.mmcbg.org` re-prompts for credentials at Keycloak (no auto-relogin).

- [ ] **Step 6: Review and tag**

If all smoke tests pass:

```bash
git log --oneline -10
```

Confirm the SSO commits look good. Optionally tag:

```bash
git tag -a mmc-sso-v1 -m "Keycloak OIDC SSO live"
```

If anything fails, capture indexer/dashboard logs and consult the rollback section in `envs/mmc/keycloak-sso.md`.

---

## Self-Review Notes

- **Spec coverage:** Every section of `2026-05-08-keycloak-sso-design.md` is reflected in tasks. The Keycloak side is in pre-flight (already done by user). Files in Section 3 of the spec map to Tasks 2-7 + 9. Bootstrap (Section 4) → Tasks 12-13. Verification (Section 5) → Tasks 11 + 14. Rollback is documented inline in Task 9's runbook.
- **Type / name consistency:** `Wazuh-Admins`, `Wazuh-Viewers`, `wazuh-dashboard` (client ID), `auth.mmcbg.org`, `wazuh.mmcbg.org` used identically across tasks and the spec.
- **No placeholders:** every step shows the exact command or YAML to write. The only `<KEYCLOAK_CLIENT_SECRET>` token in the plan is in the committed `.example` template — that's intentional and documented as substituted by `populate-secrets.sh`.
