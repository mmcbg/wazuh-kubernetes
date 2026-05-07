# ADCS Certificates & Dashboard HTTPRoute Migration

Notes for a planned fork that does two things differently from upstream:

1. Issues all Wazuh TLS certificates from a Windows AD CS (ADCS) Enterprise CA
   instead of the bundled `openssl` script.
2. Moves the Wazuh Dashboard off `Service type: LoadBalancer` and onto Gateway
   API `HTTPRoute` via the existing Traefik gateway controller.

Everything else (indexer REST, manager API, agent ports 1514/1515) stays on
`Service type: LoadBalancer` for now — see "Why dashboard only" below.

## Cluster context

- On-prem / bare-metal Kubernetes
- **MetalLB** in `metallb-system` for `LoadBalancer` IP allocation (5 speakers,
  one per node)
- **Traefik** as the Gateway API controller, `controllerName:
  traefik.io/gateway-controller`, GatewayClass `traefik` is `Accepted: True`
- Gateway API CRDs installed: **standard channel only** —
  `gateways`, `gatewayclasses`, `httproutes`, `grpcroutes`,
  `referencegrants`, `backendtlspolicies`. **No** `tlsroutes`,
  `tcproutes`, `udproutes`. This is why only the dashboard is migrated:
  it's the only HTTP(S) endpoint where HTTPRoute fits cleanly without needing
  the experimental routes.

---

## Part 1 — Issuing certificates from Windows AD CS

The bundled script
[wazuh/certs/indexer_cluster/generate_certs.sh](wazuh/certs/indexer_cluster/generate_certs.sh)
creates a self-signed root and issues five leaf certs from it, all with
`Subject: /C=US/L=California/O=Company/CN=...`. We're replacing this with
ADCS-issued certs.

### Certificates needed and their constraints

OpenSearch Security pins identity by Subject DN
([opensearch.yml:20-25](wazuh/indexer_stack/wazuh-indexer/indexer_conf/opensearch.yml#L20-L25)):

```yaml
plugins.security.authcz.admin_dn:
  - CN=admin,O=Company,L=California,C=US
plugins.security.nodes_dn:
  - CN=indexer,O=Company,L=California,C=US
```

These DNs are arbitrary strings — **you can change them to your own
organisation** (e.g. `O=MMC,C=BG`) as long as:

- The cert's Subject and the YAML match exactly after RFC 2253 normalisation
  (verify with `openssl x509 -in cert.pem -noout -subject -nameopt RFC2253`)
- Admin DN and node DN are clearly distinguishable (OpenSearch refuses to start
  if a node cert matches an admin DN)

| File | Purpose | Subject (must match `opensearch.yml`) | EKU |
|---|---|---|---|
| `root-ca.pem` | Trust anchor (Windows Enterprise Root CA cert) | n/a | n/a |
| `admin.pem` / `admin-key.pem` | `securityadmin.sh` admin client | `CN=admin,O=MMC,C=BG` | Client Auth |
| `node.pem` / `node-key.pem` | Indexer transport + REST HTTPS | `CN=indexer,O=MMC,C=BG` + SANs | **Server Auth + Client Auth** |
| `filebeat.pem` / `filebeat-key.pem` | Filebeat → indexer client | `CN=filebeat,O=MMC,C=BG` | Client Auth |
| `dashboard.pem` / `dashboard-key.pem` | Dashboard → indexer client | `CN=dashboard,O=MMC,C=BG` | Client Auth |

The browser-facing dashboard HTTPS cert is **not** issued through this
workflow. The pod no longer terminates TLS — Traefik does, via the Gateway
listener (Part 2), and that cert is provisioned by cert-manager directly into
a Kubernetes Secret. Nothing to enroll manually for it.

### ADCS templates to create

Open `certtmpl.msc`, duplicate the listed built-in template, then publish via
`certsrv.msc → Certificate Templates → New → Certificate Template to Issue`.

#### Crypto profile (applies to both templates)

On each template's **Cryptography** tab:

- **Provider Category:** Key Storage Provider (CNG — required for ECC; legacy
  CSPs don't support ECDSA)
- **Algorithm name:** ECDSA_P384
- **Request hash:** SHA384
- **Providers:** tick at least *Microsoft Software Key Storage Provider* (any
  CNG provider with ECC support is acceptable)

The leaf certs end up signed by the CA's existing RSA key. That's a normal
mixed-algorithm chain (ECDSA leaf, RSA issuer, RSA root); every modern TLS
stack — Java/OpenSearch, Go/Filebeat, Node.js/Dashboard, Traefik, browsers —
validates it without issue. ECDSA P-384 gives ~192-bit security strength,
faster signing than RSA, and smaller certs/signatures.

#### Templates

1. **Wazuh-Indexer-Node** — duplicate of *Web Server*
   - Compatibility: Windows Server 2012 R2+ (CA and recipient)
   - Request Handling → **Allow private key to be exported**
   - Subject Name → **Supply in the request**
   - Extensions → Application Policies → add **Client Authentication** (Server
     Auth is already there; OpenSearch transport requires both)

2. **Wazuh-Client** — duplicate of *Web Server* (NOT *User* or *Workstation
   Authentication* — those parents enforce a DNS-against-AD validation on SAN
   entries that rejects non-AD-registered DNS values like `admin` / `filebeat`
   / `dashboard` with `0x8009480f "The DNS name is unavailable and cannot be
   added to the Subject Alternate name"`. Web Server has no such validation
   and is the same parent used for `Wazuh-Indexer-Node`.)
   - Compatibility: Windows Server 2012 R2+
   - Request Handling → **Allow private key to be exported**
   - Subject Name → **Supply in the request** (Web Server default — no AD lookup)
   - Extensions → Application Policies → Edit:
     - **Remove** *Server Authentication*
     - **Add** *Client Authentication*
     - End state: Client Authentication only
   - Used for `admin`, `filebeat`, and `dashboard` (the dashboard's *client*
     cert that authenticates to the indexer — distinct from the
     browser-facing cert, which cert-manager handles)

> **All certs need at least one SAN.** Modern Windows Enterprise CAs reject
> requests with no SAN regardless of EKU. Add a `DNS:` SAN to every cert
> during enrollment — for the indexer node cert these are the real pod
> hostnames; for client certs (`admin`, `filebeat`, `dashboard`) any value
> works (DNS matching the CN is fine) because OpenSearch only ever matches
> client identity by **Subject DN**, never by SAN.

### Validity period

The original script uses 3650 days (10 years) — unusual. Pick what your policy
allows. Cert validity is capped by the CA's own validity and by:

```cmd
certutil -setreg ca\ValidityPeriodUnits 2
certutil -setreg ca\ValidityPeriod "Years"
net stop certsvc & net start certsvc
```

Recommended:

- Root CA: 10–20 years (use existing enterprise root)
- Internal infra certs: 2–5 years (not browser-trusted; rotate accordingly)

**MMC's choice: 2 years.** Set this on each template's **General** tab →
**Validity period: 2 years** (and a sensible **Renewal period**, e.g. 6
weeks). The Web Server template defaults to 2 years already, so this may
already be set on both `Wazuh-Indexer-Node` and `Wazuh-Client`. The validity
comes from the template, not the per-enrollment wizard — so it applies
uniformly to every cert issued from these templates. Add a calendar
reminder ~6 weeks before expiry to re-enroll the leaf certs and roll them
through the cluster.

The browser-facing dashboard cert's validity is set by cert-manager's
`Certificate.spec.duration` — out of scope here.

### Enrolling certificates from the Certificates MMC snap-in

Run on a **domain-joined Windows admin workstation** (or any domain member
server). The same workflow issues every cert — only the template, Subject CN,
and SANs change per cert.

#### One-time setup

1. Confirm the CA admin has **published** the templates created in the previous
   section (`certsrv.msc → Certificate Templates → New → Certificate Template
   to Issue`). Until then they won't appear in the enrollment wizard.
2. Open the **Local Computer** certificate store: `Win+R` → `certlm.msc` →
   Enter. Use this rather than `certmgr.msc` (Current User) so the private keys
   are protected by the machine account, not your roaming profile.

#### Per-certificate enrollment (repeat for indexer, admin, filebeat, dashboard)

1. Navigate to **Personal → Certificates** in the left pane.
2. Right-click **Certificates** (or the empty right pane) → **All Tasks** →
   **Request New Certificate…**
3. **Before You Begin** → Next. **Active Directory Enrollment Policy** →
   Next.
4. The list of available templates appears. **Tick the template** you want
   (`Wazuh-Indexer-Node` for the indexer; `Wazuh-Client` for the admin,
   filebeat, and dashboard client certs).
5. Below the ticked template, click the yellow ⚠ **"More information is
   required to enroll for this certificate. Click here to configure settings"**
   link. The **Certificate Properties** dialog opens.
6. **Subject tab — Subject name** (this is the part OpenSearch pins on, so
   build it carefully):
   - **Type → Common Name**, **Value → `indexer`** (or `admin` / `filebeat` /
     `dashboard`), click **Add**.
   - **Type → Organization**, **Value → `MMC`**, click **Add**.
   - **Type → Country**, **Value → `BG`**, click **Add**.
   - Add CN first, O second, C last — the resulting DN should read
     `CN=indexer,O=MMC,C=BG` when printed by
     `openssl x509 -noout -subject -nameopt RFC2253`. If a Windows policy
     module reorders RDNs, you'll see it on verification (Part 1, "Verification
     before deploying") and you can adjust `opensearch.yml` to match the actual
     output.
7. **Subject tab — Alternative name** (required on every cert — see SAN
   note above):
   - For `Wazuh-Indexer-Node`: **Type → DNS**, then **Add** each of:
     `indexer`, `wazuh-indexer`, `wazuh-indexer-0.wazuh-indexer`,
     `wazuh-indexer-0.wazuh-indexer.wazuh.svc.cluster.local`. If you run
     more than one indexer replica, add an entry per replica
     (`wazuh-indexer-1.wazuh-indexer.…`, etc.). Cross-reference
     [indexer-sts.yaml](wazuh/indexer_stack/wazuh-indexer/cluster/indexer-sts.yaml)
     for the StatefulSet pod DNS names.
   - For `Wazuh-Client` (admin, filebeat, dashboard): **Type → DNS**, add
     a single entry matching the CN — `admin` / `filebeat` / `dashboard`.
     Value is irrelevant to OpenSearch (which matches Subject DN only); it
     just satisfies the CA's "must have a SAN" requirement.
8. **Private Key tab** → expand **Key options** → tick **Make private key
   exportable**. (The template already allows this; the checkbox makes it
   explicit for this enrollment.) Under **Cryptographic Service Provider**,
   leave the default selection — only CNG providers (e.g. *Microsoft Software
   Key Storage Provider*) will appear because the template uses ECDSA. If you
   see legacy CSPs in the list, the template's Cryptography tab isn't set to
   KSP — fix that before continuing.
9. **Extensions tab** (sanity check, optional): expand **Extended Key Usage
   (application policies)** and confirm the EKUs match the table above —
   Server + Client Auth for `Wazuh-Indexer-Node`, Client Auth only for
   `Wazuh-Client`.
10. **OK** to close the properties dialog → back at the template list, click
    **Enroll**.
11. The request goes to the Enterprise CA over RPC. After a few seconds the
    **Certificate Installation Results** screen shows **STATUS: Succeeded**.
    Click **Finish**.

The issued cert now lives in **Personal → Certificates**. Double-click it to
verify Subject, SANs, EKUs, and that it chains to the Enterprise Root CA.

#### Export each cert as PFX

For every cert just enrolled:

1. Right-click the cert → **All Tasks** → **Export…**
2. **Yes, export the private key** → Next.
3. **Personal Information Exchange — PKCS #12 (.PFX)**. Leave defaults; you
   may un-tick *Include all certificates in the certification path if
   possible* (the conversion step below extracts the leaf cleanly either way).
   Next.
4. **Password** — set one. You'll re-enter it in the OpenSSL conversion
   below. Next.
5. Save to e.g. `C:\wazuh-certs\indexer.pfx`. Finish.

Repeat for `admin.pfx`, `filebeat.pfx`, `dashboard.pfx`.

#### Export the root CA certificate

You also need `root-ca.pem` for the Wazuh trust bundle:

1. In `certlm.msc`, open **Trusted Root Certification Authorities →
   Certificates**.
2. Find the Enterprise Root CA entry (its *Issued To* matches your CA name).
3. Right-click → **All Tasks** → **Export…** → **No, do not export the
   private key** → **Base-64 encoded X.509 (.CER)** → save as `root-ca.cer`,
   then rename to `root-ca.pem`.

If your CA hierarchy includes an intermediate (issuing) CA, export it the
same way from **Intermediate Certification Authorities → Certificates** and
concatenate it into `root-ca.pem` *above* the root cert (the file should read
issuing CA first, root last).

### Convert to the PEM/PKCS#8 format Wazuh expects

The original script produces unencrypted PKCS#8 keys
([generate_certs.sh:20](wazuh/certs/indexer_cluster/generate_certs.sh#L20)).
OpenSearch Security requires this format. Using OpenSSL (Git Bash, WSL, or
Linux):

```bash
# Convert PFX to PEM cert + PKCS#1 key
openssl pkcs12 -in indexer.pfx -clcerts -nokeys -out node.pem
openssl pkcs12 -in indexer.pfx -nocerts -nodes -out node-key-temp.pem

# Re-wrap key as unencrypted PKCS#8
openssl pkcs8 -topk8 -inform PEM -outform PEM -nocrypt \
  -in node-key-temp.pem -out node-key.pem

# Strip bag attributes from the cert
openssl x509 -in node.pem -out node.pem
```

Repeat for `admin`, `filebeat`, `dashboard`. Export the Windows root CA chain
as Base64 `.cer` and rename to `root-ca.pem`.

### Drop-in locations (no manifest changes needed)

The `kustomization.yml` `secretGenerator` reads from this path:

- `wazuh/certs/indexer_cluster/` — `root-ca.pem`, `node.pem`, `node-key.pem`,
  `admin.pem`, `admin-key.pem`, `filebeat.pem`, `filebeat-key.pem`,
  `dashboard.pem`, `dashboard-key.pem`

The `wazuh/certs/dashboard_http/` directory is no longer used — the gateway
terminates TLS for the dashboard (Part 2), so the pod doesn't carry its own
server cert. Delete that directory and remove its `secretGenerator` entry
from `kustomization.yml` as part of the migration.

### Update `opensearch.yml` to match new DNs

Edit
[wazuh/indexer_stack/wazuh-indexer/indexer_conf/opensearch.yml:20-25](wazuh/indexer_stack/wazuh-indexer/indexer_conf/opensearch.yml#L20-L25):

```yaml
plugins.security.authcz.admin_dn:
  - CN=admin,O=MMC,C=BG
plugins.security.nodes_dn:
  - CN=indexer,O=MMC,C=BG
```

Re-apply the security configuration after restart (`securityadmin.sh` from
inside an indexer pod, or a rolling restart of the StatefulSet if the chart
runs it as init).

### Verification before deploying

```bash
openssl x509 -in node.pem -noout -subject -nameopt RFC2253
# Must print: subject=CN=indexer,O=MMC,C=BG

openssl x509 -in node.pem -noout -ext subjectAltName,extendedKeyUsage
# Must show TLS Web Server + Client Authentication, plus all DNS SANs

openssl verify -CAfile root-ca.pem node.pem admin.pem filebeat.pem dashboard.pem
```

If the Windows-issued cert has the RDNs in the wrong order
(`C=BG,O=MMC,CN=indexer` vs `CN=indexer,O=MMC,C=BG`), either reissue with the
correct Subject string, or update `admin_dn`/`nodes_dn` in `opensearch.yml` to
the exact RFC 2253 form that OpenSSL prints.

---

## Part 2 — Migrating the dashboard to HTTPRoute

### Current state

The dashboard exposes a `Service type: LoadBalancer`
([dashboard-svc.yaml](wazuh/indexer_stack/wazuh-dashboard/dashboard-svc.yaml)):

```yaml
spec:
  type: LoadBalancer
  selector:
    app: wazuh-dashboard
  ports:
    - name: dashboard
      port: 443
      targetPort: 5601
```

MetalLB hands it a VIP from the configured pool. The pod itself terminates TLS
on `:5601` using the self-signed cert from
[dashboard_http/cert.pem](wazuh/certs/dashboard_http/) — see
[dashboard-deploy.yaml:83-88](wazuh/indexer_stack/wazuh-dashboard/dashboard-deploy.yaml#L83-L88):

```yaml
- name: SERVER_SSL_ENABLED
  value: "true"
- name: SERVER_SSL_CERTIFICATE
  value: /usr/share/wazuh-dashboard/certs/cert.pem
- name: SERVER_SSL_KEY
  value: /usr/share/wazuh-dashboard/certs/key.pem
```

Browser hits `https://<MetalLB IP>` → MetalLB → kube-proxy → pod → self-signed
TLS warning.

The dashboard's *upstream* connections are cluster-internal:
- `INDEXER_URL=https://indexer:9200`
- `WAZUH_API_URL=https://wazuh-manager-master-0.wazuh-cluster`

These are not affected by the migration.

### Why dashboard only

| Service | Port | Migrate to HTTPRoute? |
|---|---|---|
| `dashboard` | 443→5601 | **Yes** — HTTPS, no client mTLS, browser-only |
| `indexer` | 9200 | No — would lose external mTLS unless TLSRoute (not installed) |
| `wazuh` (API) | 55000 | Possible later via HTTPRoute + BackendTLSPolicy, not in this scope |
| `wazuh` (authd) | 1515 | Custom TLS-wrapped TCP — needs TLSRoute (not installed) |
| `wazuh-workers` | 1514 | Same |

The dashboard is the lowest-risk migration: agents and admin tooling don't
talk to it, only humans-with-browsers, and rollback is one Service field
flip.

### Two flavours

| Option | Pod TLS | Gateway TLS | Trade-off |
|---|---|---|---|
| **A. Terminate at Traefik, plaintext to pod** | off | terminated | Simplest. Pod listens HTTP on 5601. Gateway-to-pod hop is inside the cluster network. |
| **B. Terminate at Traefik, re-encrypt to pod** | on (current) | terminated | Keeps the pod's existing self-signed cert. Adds a `BackendTLSPolicy` so Traefik trusts it. Requires Traefik v3.1+. |

Recommended: **Option A** for an internal observability tool. The encryption
that matters is at the network edge. Simpler config, simpler mental model.

### Required changes (Option A)

1. **`wazuh/indexer_stack/wazuh-dashboard/dashboard-svc.yaml`**
   - `type: LoadBalancer` → `type: ClusterIP`
   - Drop the AWS annotations
   - Keep `port: 443, targetPort: 5601` *or* change to `port: 5601, targetPort:
     5601` — `HTTPRoute.backendRef` references the Service port number, so be
     consistent.

2. **`wazuh/indexer_stack/wazuh-dashboard/dashboard-deploy.yaml`**
   - Set `SERVER_SSL_ENABLED=false`
   - Remove `SERVER_SSL_CERTIFICATE` and `SERVER_SSL_KEY` envs
   - Remove the `cert.pem` and `key.pem` volume mounts (lines 45-52)
   - Keep `root-ca.pem` mount (still needed for upstream indexer/manager TLS
     verification)
   - Optionally drop the `dashboard_http` cert directory entirely (no longer
     mounted)

3. **`wazuh/indexer_stack/wazuh-dashboard/dashboard_conf/opensearch_dashboards.yml`**
   - Lines 9-11 currently set `server.ssl.enabled: true` and the cert paths.
     Set `server.ssl.enabled: false` (env var would override but be consistent)
     and remove the `server.ssl.key` and `server.ssl.certificate` lines, or
     ensure the env var is the source of truth.

4. **New: `Gateway` listener** (in Traefik's namespace)

   Either extend Traefik's existing `Gateway` with a new listener, or create a
   dedicated one. Listener spec:

   ```yaml
   - name: dashboard-https
     hostname: wazuh-dashboard.<your-domain>
     port: 443
     protocol: HTTPS
     tls:
       mode: Terminate
       certificateRefs:
         - kind: Secret
           name: wazuh-dashboard-tls
           namespace: <traefik-ns>
     allowedRoutes:
       namespaces:
         from: Selector
         selector:
           matchLabels:
             kubernetes.io/metadata.name: wazuh
   ```

5. **New: `HTTPRoute`** (in `wazuh` namespace)

   ```yaml
   apiVersion: gateway.networking.k8s.io/v1
   kind: HTTPRoute
   metadata:
     name: wazuh-dashboard
     namespace: wazuh
   spec:
     parentRefs:
       - name: <traefik-gateway-name>
         namespace: <traefik-ns>
         sectionName: dashboard-https
     hostnames:
       - wazuh-dashboard.<your-domain>
     rules:
       - backendRefs:
           - name: dashboard
             port: 5601    # or 443 if you keep the Service port that way
   ```

6. **New: `ReferenceGrant`** (in Traefik's namespace, allowing
   cross-namespace `parentRef` from `wazuh` HTTPRoutes)

   ```yaml
   apiVersion: gateway.networking.k8s.io/v1beta1
   kind: ReferenceGrant
   metadata:
     name: dashboard-route-from-wazuh
     namespace: <traefik-ns>
   spec:
     from:
       - group: gateway.networking.k8s.io
         kind: HTTPRoute
         namespace: wazuh
     to:
       - group: ""
         kind: Service
   ```

7. **TLS Secret** — create `wazuh-dashboard-tls` in Traefik's namespace from
   either:
   - cert-manager `Certificate` resource (preferred long-term)
   - `kubectl create secret tls` with a cert from the Windows ADCS chain
     (Subject CN = `wazuh-dashboard.<your-domain>`, server-auth EKU,
     `Wazuh-Dashboard-HTTP` template from Part 1)

8. **DNS** — point `wazuh-dashboard.<your-domain>` at Traefik's MetalLB IP:

   ```bash
   kubectl get svc -A -l app.kubernetes.io/name=traefik -o wide
   ```

### What to verify post-migration

- `kubectl get svc -n wazuh dashboard` — type is `ClusterIP`, no external IP
- `kubectl get httproute -n wazuh wazuh-dashboard` — `Accepted: True` and
  `ResolvedRefs: True` in status conditions
- `curl -kIv https://wazuh-dashboard.<your-domain>` — Traefik's cert presented,
  not the dashboard pod's self-signed one
- Dashboard login works, indexer queries succeed (upstream cluster-internal
  paths unchanged)
- One MetalLB IP freed back to the pool

### Rollback

```bash
kubectl patch svc -n wazuh dashboard -p '{"spec":{"type":"LoadBalancer"}}'
kubectl delete httproute -n wazuh wazuh-dashboard
# Revert the deployment env changes if applied
# DNS back to the dashboard's LoadBalancer IP
```

---

## Open questions for the new conversation

To finalise the manifests, the following need to be answered:

1. **Traefik namespace** — what namespace is the Traefik deployment in?
   Used for `Gateway`, `ReferenceGrant`, and TLS Secret placement.
2. **Traefik version** — relevant only if Option B (re-encrypt) is chosen;
   needs v3.1+ for `BackendTLSPolicy`. For Option A, any version with Gateway
   API support works.
3. **Dashboard hostname** — final FQDN to put on the cert and in DNS.
4. **TLS cert source for the gateway** — cert-manager Issuer? ADCS-issued?
   Wildcard or per-host?
5. **MetalLB pool layout** — confirm the dashboard freeing its IP is
   acceptable (vs. pinning Traefik's own LB IP for stability).
6. **Future scope** — same migration for indexer REST and manager API would
   require either accepting loss of external mTLS or installing the
   experimental Gateway API channel for `TLSRoute`. Out of scope here.
