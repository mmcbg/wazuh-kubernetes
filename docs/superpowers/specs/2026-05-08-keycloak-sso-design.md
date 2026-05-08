# Keycloak OIDC SSO for Wazuh (MMC overlay) — Design

Date: 2026-05-08
Branch: `mmc-deploy`
Scope: integrate the existing Keycloak realm `MMC` (at `https://auth.mmcbg.org`) as
the OIDC identity provider for the Wazuh dashboard deployed via the
`envs/mmc` Kustomize overlay.

## Goal

Replace per-user local password login on the Wazuh dashboard with Keycloak
SSO, while keeping the local `admin` account as a break-glass fallback. AD
group membership (`Wazuh-Admins`, `Wazuh-Viewers`), federated into Keycloak
via existing LDAP user federation, drives Wazuh role assignment.

In scope: dashboard UI authentication only. Out of scope: direct OIDC for
the indexer REST API (still authenticated via dashboard service account)
and the Wazuh manager API (auth delegated through the dashboard session).

## Why

LDAPS would centralise auth but each app still prompts for credentials.
OIDC against the existing Keycloak gives true SSO (one login, many apps),
makes future MFA enforcement realm-wide, and keeps identity management in
one place — Keycloak (which already federates AD).

## Architecture

```
                                 ┌─────────────────────────┐
   user @ wazuh.mmcbg.org  ──►   │ Traefik (Gateway API)   │
                                 │  TLS at vlan24-gateway  │
                                 └────────────┬────────────┘
                                              │ HTTP :5601
                                              ▼
                          ┌─────────────────────────────────┐
   redirect to            │  wazuh-dashboard pod            │
   auth.mmcbg.org   ◄──── │  OpenSearch Security plugin     │
                          │  auth.type: openid + basicauth  │
                          │  client_id: wazuh-dashboard     │
                          └────────────┬────────────────────┘
                                       │ ID token (JWT) on request
                                       ▼ (mTLS over indexer-cluster CA)
                          ┌─────────────────────────────────┐
                          │  wazuh-indexer (3 nodes)        │
                          │  Security config:               │
                          │   - openid_auth_domain          │
                          │     verifies JWT via JWKS       │
                          │   - roles_mapping               │
                          │     Wazuh-Admins  → all_access  │
                          │     Wazuh-Viewers → kibana_user │
                          │                     + readall   │
                          └─────────────────────────────────┘
```

### Login flow

1. User opens `https://wazuh.mmcbg.org` → dashboard sees no session →
   redirects to
   `https://auth.mmcbg.org/realms/MMC/protocol/openid-connect/auth?client_id=wazuh-dashboard&...`.
2. Keycloak authenticates against AD via existing user federation. The ID
   token's `groups` claim lists the user's AD groups (`Wazuh-Admins`
   and/or `Wazuh-Viewers` for authorised users).
3. Dashboard receives the token at `https://wazuh.mmcbg.org/auth/openid/login`,
   validates the signature against Keycloak's JWKS, and starts a session.
4. On every request to the indexer, the dashboard forwards the JWT. The
   indexer's security plugin re-validates and applies the role mapping.
5. Local `admin` (basicauth) remains usable for break-glass via
   `https://wazuh.mmcbg.org/app/login?auth_type=basicauth`.

### Role mapping

| Keycloak / AD group | Backend role     | OpenSearch security role(s)    |
|---------------------|------------------|--------------------------------|
| `Wazuh-Admins`      | `Wazuh-Admins`   | `all_access`                   |
| `Wazuh-Viewers`     | `Wazuh-Viewers`  | `kibana_user`, `readall`       |

The local `admin` user keeps its existing `all_access` mapping via the
internal `admin` backend role.

## Keycloak-side configuration (one-time, in the admin UI)

Realm: `MMC` (existing).

1. **Create the OIDC client.**
   - Client type: `OpenID Connect`
   - Client ID: `wazuh-dashboard`
   - Client authentication: ON (confidential — gets a client_secret)
   - Standard flow: ON; Direct access grants: OFF; Implicit flow: OFF
   - Root URL: `https://wazuh.mmcbg.org`
   - Valid redirect URIs: `https://wazuh.mmcbg.org/*`
   - Valid post logout redirect URIs: `https://wazuh.mmcbg.org/*`
   - Web origins: `https://wazuh.mmcbg.org`

2. **Copy the client secret** from the client's `Credentials` tab. It
   gets pasted into `opensearch_dashboards.yml` later.

3. **Add a `groups` claim mapper.**
   Clients → `wazuh-dashboard` → Client scopes →
   `wazuh-dashboard-dedicated` → Add mapper → By configuration → Group
   Membership.
   - Name: `groups`
   - Token Claim Name: `groups`
   - Full group path: OFF (claim values must be `Wazuh-Admins`, not
     `/Wazuh-Admins`)
   - Add to ID token: ON; Add to access token: ON; Add to userinfo: ON

4. **Confirm AD-federated groups exist.** `Wazuh-Admins` and
   `Wazuh-Viewers` must be visible under Groups (synced via the existing
   LDAP user federation + Group LDAP mapper).

5. **Discovery URL** (used by indexer and dashboard):
   `https://auth.mmcbg.org/realms/MMC/.well-known/openid-configuration`.

## Overlay changes

Approach chosen: **file-overlay only** (no Job, no Secret-mounted config).
Rationale: matches the overlay's existing patterns — committed `.example`
templates, gitignored real files, manual `securityadmin.sh` for one-time
config pushes.

### New committed files

```
envs/mmc/
├── config.yml                         # OpenSearch Security authc/authz
├── roles_mapping.yml                  # backend role → security role
├── opensearch_dashboards.yml.example  # template; real file gitignored
├── indexer-security-mounts-patch.yaml # adds 2 volumeMounts to indexer STS
└── keycloak-sso.md                    # standalone runbook
```

### Modified committed files

- `envs/mmc/kustomization.yml` — extend the `indexer-conf`
  `configMapGenerator` `files:` list with `config.yml` and
  `roles_mapping.yml`; add the indexer mounts patch under `patches:`.
  No change to the `dashboard-conf` merge — it already lists
  `opensearch_dashboards.yml`.
- `envs/mmc/populate-secrets.sh` — add a prompt for the Keycloak client
  secret, render `opensearch_dashboards.yml` from
  `opensearch_dashboards.yml.example` with the placeholder substituted.
- `envs/mmc/README.md` — add `keycloak-sso.md` to the file list and
  cross-link from the existing "Reload OpenSearch security config"
  section.

### Gitignore changes

Add to root `.gitignore`:

```
envs/mmc/opensearch_dashboards.yml
```

### File contents

**`envs/mmc/config.yml`** — defines the auth chain. Internal-users
domain stays first so that local `admin` keeps working as break-glass.
Same overwrite caveat as `roles_mapping.yml`: this file replaces the
cluster's entire dynamic auth config, so any other `authc` /  `authz`
domains the upstream Wazuh image ships need to be preserved here.
The implementation step starts by extracting the current file:

```bash
kubectl -n wazuh exec wazuh-indexer-0 -- \
  cat /usr/share/wazuh-indexer/config/opensearch-security/config.yml \
  > envs/mmc/config.yml
```

Then add the `openid_auth_domain` block (shown below) into
`config.dynamic.authc`, leaving the existing
`basic_internal_auth_domain` (and any other `authc` / `authz` blocks)
untouched.

Reference shape:

```yaml
---
_meta:
  type: "config"
  config_version: 2

config:
  dynamic:
    authc:
      basic_internal_auth_domain:
        description: "Authenticate via internal users db"
        http_enabled: true
        transport_enabled: true
        order: 0
        http_authenticator:
          type: basic
          challenge: false
        authentication_backend:
          type: internal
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

**`envs/mmc/roles_mapping.yml`** — **important gotcha:**
`securityadmin.sh` overwrites the entire `rolesmapping` resource type.
Any mapping not in this file is removed from the cluster (including
upstream defaults like `own_index`, `manage_snapshots`,
`security_rest_api_access`, and Wazuh's custom `wazuh_admin` /
`wazuh_ui_user` mappings).

The implementation step for this file is therefore:

1. Extract the live mappings from a running indexer pod:
   ```bash
   kubectl -n wazuh exec wazuh-indexer-0 -- \
     cat /usr/share/wazuh-indexer/config/opensearch-security/roles_mapping.yml \
     > envs/mmc/roles_mapping.yml
   ```
2. Append (or merge into existing entries) the additions below.

The two new entries we are adding:

```yaml
all_access:
  reserved: false
  backend_roles:
    - "admin"          # keep existing — local admin via internal_users
    - "Wazuh-Admins"   # NEW — Keycloak/AD group

# kibana_user already exists (used by the kibanaserver service account).
# Add Wazuh-Viewers as an additional backend role to its existing entry.
kibana_user:
  backend_roles:
    - "Wazuh-Viewers"  # NEW
  # ... keep all existing fields (users, hosts, etc.)

readall:
  backend_roles:
    - "Wazuh-Viewers"  # NEW
  # ... keep all existing fields
```

**`envs/mmc/opensearch_dashboards.yml.example`** — the existing committed
config plus the OIDC block. The real `opensearch_dashboards.yml` is
gitignored; `populate-secrets.sh` produces it from this template.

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
opensearch_security.cookie.ttl: 900000
opensearch_security.session.ttl: 900000
opensearch_security.session.keepalive: true

# OIDC SSO (Keycloak realm "MMC")
opensearch_security.auth.type: ["openid", "basicauth"]
opensearch_security.auth.multiple_auth_enabled: true
opensearch_security.openid.connect_url: https://auth.mmcbg.org/realms/MMC/.well-known/openid-configuration
opensearch_security.openid.client_id: wazuh-dashboard
opensearch_security.openid.client_secret: <KEYCLOAK_CLIENT_SECRET>
opensearch_security.openid.base_redirect_url: https://wazuh.mmcbg.org
opensearch_security.openid.scope: "openid profile groups"
opensearch_security.openid.logout_url: https://auth.mmcbg.org/realms/MMC/protocol/openid-connect/logout
```

`auth.type: ["openid", "basicauth"]` + `multiple_auth_enabled: true`
makes OIDC the default while preserving the `?auth_type=basicauth`
fallback for local logins.

**`envs/mmc/indexer-security-mounts-patch.yaml`** — strategic-merge patch
appending two `volumeMounts` to the indexer container. The `indexer-conf`
volume is already declared in the base STS, so no new volume entry is
needed — only the additional mount paths.

```yaml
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

## Bootstrap procedure (documented in `envs/mmc/keycloak-sso.md`)

The mounted security YAML is auto-loaded by the indexer only on first
cluster boot. An existing cluster has the security config persisted in
the `.opendistro_security` index, so a one-time `securityadmin.sh` run
is required to push the new files. After that, normal
`kubectl apply -k envs/mmc/` rollouts pick up dashboard changes
automatically.

```bash
# 1. Apply overlay (rolls dashboard, mounts new files on indexer)
kubectl apply -k envs/mmc/

# 2. Wait for indexer pods
kubectl -n wazuh rollout status sts/wazuh-indexer

# 3. Push security config from inside indexer-0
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

`securityadmin.sh` is idempotent — safe to re-run after edits to
`config.yml` or `roles_mapping.yml`.

## Verification

```bash
# OIDC backend visible in cluster security config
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

Manual smoke tests after deploy + bootstrap:

1. **Build dry-run** — `kubectl kustomize envs/mmc/` renders without
   error and includes `openid_auth_domain` in the indexer-conf ConfigMap
   and `client_id: wazuh-dashboard` in dashboard-conf.
2. **Indexer accepted the config** — `securityadmin.sh` prints
   `Done with success`; the `securityconfig` API returns
   `openid_auth_domain`.
3. **OIDC happy path** (incognito, user in `Wazuh-Admins`) — redirects
   to `auth.mmcbg.org/realms/MMC/...`, returns to `/app/wz-home` with
   full admin nav, top-right shows the Keycloak username.
4. **Read-only path** (user in `Wazuh-Viewers` only) — reaches
   dashboards and Wazuh app views; cannot access Security → Internal
   users; cannot edit detection rules.
5. **Unauthorized user** (in neither group) — Keycloak login succeeds,
   dashboard returns "Missing role" / no tenant access.
6. **Break-glass** — `https://wazuh.mmcbg.org/app/login?auth_type=basicauth`
   shows the local-user login form; `admin` + password works.
7. **Logout** — clicking logout ends both the dashboard session and the
   Keycloak session (next visit re-prompts).

## Rollback

The local `admin` user keeps working throughout — log in via
`?auth_type=basicauth` if the OIDC config is broken.

To fully revert SSO:

1. Drop the OIDC block from `opensearch_dashboards.yml`.
2. Remove `config.yml` and `roles_mapping.yml` from
   `kustomization.yml`'s `indexer-conf` merge.
3. Remove the indexer mounts patch.
4. `kubectl apply -k envs/mmc/`.
5. Re-run `securityadmin.sh` (step 3 of the bootstrap) to push the
   reverted config to the cluster.
