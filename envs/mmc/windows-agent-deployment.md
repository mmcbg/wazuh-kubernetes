# Deploying the Wazuh agent to Windows 11 endpoints

Notes for MMC's environment, where Windows endpoints are managed via
Ansible over WinRM (with GPOs as a secondary tool). The recommendation
below is the path to take for new deployments and re-applies cleanly
to already-deployed agents.

## What we're aiming at

After this is in place, every Windows 11 host in scope will:

- Have the Wazuh agent service (`WazuhSvc`) installed and running
- Self-enroll against `wazuh-manager.mmcbg.org:1515` using a shared
  pre-enrollment secret (the `authd.pass` value from the cluster's
  `wazuh-authd-pass` Secret)
- Stream events to `wazuh-workers.mmcbg.org:1514` over TCP
- Appear in the Wazuh dashboard's *Agents* view with the host's
  computer name as the agent name

## Prerequisites

- DNS records already in place (see `wazuh-manager.mmcbg.org`,
  `wazuh-workers.mmcbg.org` in `envs/mmc/README.md` — both A records
  pointing at the MetalLB-allocated IPs of the manager and workers
  Services).
- WinRM working from the Ansible control host to the targets (HTTPS
  on 5986 with cert-based auth is the typical MMC setup; HTTP/5985
  with Kerberos also works for AD-joined machines).
- Ansible >= 2.15 with the `ansible.windows` collection installed:
  `ansible-galaxy collection install ansible.windows`
- The `authd.pass` plaintext from the cluster, stored in
  `ansible-vault` (not in plaintext in your inventory).

## What does and doesn't get "downloaded"

Two different things, often confused:

### `ansible.windows.win_package` — the install module

This is an **Ansible module** that ships in the `ansible.windows`
collection. You install the collection once on the Ansible **control
node**, never on the Windows targets:

```bash
ansible-galaxy collection install ansible.windows
```

Pin it via `requirements.yml` so the version is reproducible across
control nodes:

```yaml
# requirements.yml
collections:
  - name: ansible.windows
    version: ">=2.0.0"
```

```bash
ansible-galaxy collection install -r requirements.yml
```

Verify the collection is available and `win_package` resolves:

```bash
ansible-galaxy collection list ansible.windows
ansible-doc ansible.windows.win_package | head -20
```

At play time, Ansible serialises the module over WinRM to each target
on each task — there's no separate per-host install of `win_package`.

### The Wazuh agent MSI — the file `win_package` installs

This is the actual binary that gets pushed to each Windows endpoint.
Wazuh publishes signed MSIs at `packages.wazuh.com`. URL pattern:

```
https://packages.wazuh.com/4.x/windows/wazuh-agent-<version>.msi
```

For the version in this repo's `VERSION.json` (4.14.5):

```
https://packages.wazuh.com/4.x/windows/wazuh-agent-4.14.5-1.msi
```

The matching SHA512 lives at:

```
https://packages.wazuh.com/4.x/checksums/wazuh/4.14.5/wazuh-agent-4.14.5-1.msi.sha512
```

Pin one of these checksums in `group_vars/windows/wazuh.yml` so a
tampered or partial download fails the `win_get_url` step before
`win_package` ever runs. The example playbook below uses SHA256; if
you'd rather use SHA512 (what Wazuh publishes directly), change the
`checksum:` line in the play to `"sha512:{{ wazuh_msi_sha512 }}"` and
add the corresponding var.

### Hosting the MSI internally (optional)

To avoid every endpoint reaching out to `packages.wazuh.com`, mirror
the MSI to an internal artifact server (Artifactory, a plain Nginx,
an SMB share, S3 with a signed URL, etc.) and point `wazuh_msi_url`
at it:

```yaml
# group_vars/windows/wazuh.yml
wazuh_msi_url: "https://artifacts.mmcbg.org/wazuh/wazuh-agent-{{ wazuh_msi_version }}.msi"
wazuh_msi_sha256: "<sha256 of the mirrored file — same as upstream if you didn't repackage>"
```

Same pattern works for `\\fileserver\share\wazuh\...` if you prefer
SMB; `win_get_url` handles both.

## Recommended approach — Ansible role pattern

### 1. Stash the enrollment password in ansible-vault

Pull the plaintext from the cluster (the value lives in the
gitignored secret patch you populated via `populate-secrets.sh`):

```bash
kubectl -n wazuh get secret wazuh-authd-pass \
  -o jsonpath='{.data.authd\.pass}' | base64 -d
```

Then add it to your Ansible vault:

```bash
ansible-vault edit group_vars/windows/vault.yml
```

```yaml
# group_vars/windows/vault.yml (encrypted)
vault_wazuh_registration_password: "<the plaintext from kubectl above>"
```

Reference the vault var from a non-encrypted file so plays can use it:

```yaml
# group_vars/windows/wazuh.yml
wazuh_registration_password: "{{ vault_wazuh_registration_password }}"
wazuh_manager:               "wazuh-workers.mmcbg.org"   # event streaming (1514)
wazuh_registration_server:   "wazuh-manager.mmcbg.org"   # enrollment via authd (1515)
wazuh_protocol:              "tcp"
wazuh_agent_group:           "windows-workstations"      # see "Agent groups" below
wazuh_msi_version:           "4.14.5-1"
wazuh_msi_url: >-
  https://packages.wazuh.com/4.x/windows/wazuh-agent-{{ wazuh_msi_version }}.msi
wazuh_msi_sha256:            "<sha256 of the MSI from packages.wazuh.com>"
```

The MSI version should match the manager version in this repo's
`VERSION.json`. The SHA256 lives next to the MSI on
`packages.wazuh.com` — copy it once per release and pin it in vars so
the install fails if the file is tampered with mid-flight.

### 2. The playbook

```yaml
# playbooks/wazuh-agent.yml
---
- name: Install / update the Wazuh agent on Windows endpoints
  hosts: windows
  gather_facts: true
  tasks:

    - name: Stage Wazuh agent MSI in C:\Windows\Temp
      ansible.windows.win_get_url:
        url: "{{ wazuh_msi_url }}"
        dest: 'C:\Windows\Temp\wazuh-agent.msi'
        checksum: "sha256:{{ wazuh_msi_sha256 }}"
        force: false

    - name: Install (or upgrade) the Wazuh agent
      ansible.windows.win_package:
        path: 'C:\Windows\Temp\wazuh-agent.msi'
        state: present
        arguments: >-
          /q
          WAZUH_MANAGER='{{ wazuh_manager }}'
          WAZUH_REGISTRATION_SERVER='{{ wazuh_registration_server }}'
          WAZUH_PROTOCOL='{{ wazuh_protocol }}'
          WAZUH_REGISTRATION_PASSWORD='{{ wazuh_registration_password }}'
          WAZUH_AGENT_GROUP='{{ wazuh_agent_group }}'
          WAZUH_AGENT_NAME='{{ ansible_hostname }}'
      register: wazuh_install
      no_log: true   # keep the password out of any verbose output

    - name: Ensure Wazuh service is started and set to auto-start
      ansible.windows.win_service:
        name: WazuhSvc
        state: started
        start_mode: auto

    - name: Remove the staged MSI
      ansible.windows.win_file:
        path: 'C:\Windows\Temp\wazuh-agent.msi'
        state: absent
```

Run it:

```bash
ansible-playbook -i inventory/windows.ini \
                 --ask-vault-pass \
                 playbooks/wazuh-agent.yml
```

`win_package` is idempotent — running the play against an already-
correct host is a no-op. When you upgrade `wazuh_msi_version`, the
MSI's product code changes and Windows handles the in-place upgrade.

### 3. Inventory groups

Use Ansible inventory groups to map hosts to Wazuh agent groups. Same
group name on both sides keeps the mental model clean:

```ini
# inventory/windows.ini
[windows:children]
windows_workstations
windows_servers

[windows_workstations]
ws01.mmcbg.local
ws02.mmcbg.local

[windows_servers]
file01.mmcbg.local
dc01.mmcbg.local
```

Per-group overrides:

```yaml
# group_vars/windows_workstations.yml
wazuh_agent_group: "windows-workstations"

# group_vars/windows_servers.yml
wazuh_agent_group: "windows-servers"
```

The `windows` parent group inherits the common defaults from
`group_vars/windows/wazuh.yml`.

## Agent groups (manager side)

`WAZUH_AGENT_GROUP` is recorded in the agent's `ossec.conf` and sent
to the manager during enrollment. The named group has to exist on the
manager *before* agents are assigned to it, otherwise authd registers
the agent into `default` and ignores the group label.

Create groups once via `kubectl exec` on the master pod:

```bash
kubectl -n wazuh exec wazuh-manager-master-0 -- \
  /var/ossec/bin/agent_groups -a -g windows-workstations -q

kubectl -n wazuh exec wazuh-manager-master-0 -- \
  /var/ossec/bin/agent_groups -a -g windows-servers -q
```

Then the per-group `agent.conf` for centralised settings (sysmon
config, log file paths, custom integrations) lives at
`/var/ossec/etc/shared/<group-name>/agent.conf` inside the manager
pod. Agents poll for it on startup and refresh.

## Verifying an agent registered correctly

On the agent host:

```powershell
Get-Service WazuhSvc                                    # should be Running
Get-Content 'C:\Program Files (x86)\ossec-agent\ossec.log' -Tail 30
# expect lines like:
#   "INFO: (4102): Valid key received."
#   "INFO: Connected to the server [wazuh-workers.mmcbg.org/<ip>:1514/tcp]"
```

In the cluster:

```bash
kubectl -n wazuh exec wazuh-manager-master-0 -- \
  /var/ossec/bin/agent_control -l | head -30
# the agent appears in the list with its hostname and "Active" status
```

In the dashboard: **Wazuh → Agents** — the host appears with status
`active`, group `windows-workstations`, OS `Windows 11`.

## Upgrades

Bump `wazuh_msi_version` (and `wazuh_msi_sha256`) in
`group_vars/windows/wazuh.yml`, then re-run the playbook. The new MSI
upgrades the existing agent in place and `WazuhSvc` is restarted by
the installer. The `<server>` and enrollment config in `ossec.conf`
is preserved across upgrades.

Keep the agent version close to the manager version. Wazuh supports
agents one minor version older than the manager but not the other way
around.

## Uninstalling

```yaml
- name: Remove Wazuh agent
  hosts: decommissioned
  tasks:
    - name: Uninstall Wazuh agent
      ansible.windows.win_package:
        product_id: "{{ wazuh_agent_product_id }}"
        state: absent
```

`wazuh_agent_product_id` is the MSI's product code (a GUID); you can
read it once from a target host with PowerShell
`Get-WmiObject Win32_Product | Where-Object { $_.Name -like 'Wazuh*' }`
and pin it as a fact, or use the per-version GUID published by Wazuh
release notes.

After uninstall, also remove the agent record on the manager so its
agent ID can be reused:

```bash
kubectl -n wazuh exec wazuh-manager-master-0 -- \
  /var/ossec/bin/manage_agents -r <agent-id>
```

## Notes and edge cases

### Authd TLS during enrollment

By default, the Wazuh manager generates a self-signed cert for the
authd listener on 1515. Agents installed with the MSI parameters
above use `auto_negotiate=yes` semantics — they'll trust whatever the
manager presents on first connect. That's adequate for an internal
fleet on a managed network, since the enrollment password is the
real authenticator.

If you want strict TLS verification on enrollment, add
`WAZUH_REGISTRATION_CA='C:\path\to\ca.pem'` to the install arguments
and ship the manager's authd CA cert via a file copy task before the
install task. Out of scope for the typical MMC deploy.

### Hostname / agent name collisions

`WAZUH_AGENT_NAME='{{ ansible_hostname }}'` uses the Windows computer
name. If two machines have the same name (rare on AD-joined kit, but
possible after VM cloning), the second one to enroll overwrites the
first's manager-side record. Fix: either rename one (preferred) or
set `wazuh_agent_name` to `{{ inventory_hostname }}` and use unique
inventory names.

### Re-enrolling an existing agent

If the manager loses the agent's keys (cluster rebuild, manager pod
volume gone) the agent will fail to authenticate with `Invalid agent
key`. To force re-enrollment:

```powershell
Remove-Item 'C:\Program Files (x86)\ossec-agent\client.keys'
Restart-Service WazuhSvc
```

The `<enrollment>` block in `ossec.conf` will re-register against
authd using the password and write a fresh `client.keys`.

### Firewall and outbound rules

Windows hosts initiate the connection — the cluster never connects
inbound. From the Windows endpoint, allow outbound TCP to:

- `wazuh-manager.mmcbg.org:1515` (enrollment, intermittent)
- `wazuh-workers.mmcbg.org:1514` (events, persistent)

Both IPs sit inside the MMC LAN per the MetalLB pool layout, so for
on-LAN endpoints the default outbound stance is usually open. For
roaming laptops connecting over VPN, ensure the VPN routes those
addresses to the cluster.

## Alternative: GPO-based MSI deployment

If you ever need to deploy without WinRM in scope, GPO Software
Installation can push the MSI to AD-joined machines, but it doesn't
accept MSI parameters per-target. The workaround is to repackage the
MSI as a transform (`.mst`) with the manager / registration values
baked in, then assign it via GPO. That's a one-off transform per
parameter set — workable for a homogeneous fleet, awkward when
groups diverge.

For MMC, Ansible/WinRM is the better fit. Keep this in mind only as
a fallback path for hosts where WinRM isn't available.
