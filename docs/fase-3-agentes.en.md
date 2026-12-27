# Phase 3 — Agent deployment: the fleet joins the SOC

**Goal:** enrol the three endpoints in the St4t10n manager — the server itself (internal agent 000), P10n33r (Fedora) and V0y4g3r (Windows 11 + Sysmon) — with all agent traffic travelling over the tailnet.

## 1. Preliminary decision: the manager's address

Three candidates for `WAZUH_MANAGER`: public IP, tailnet IP, MagicDNS hostname.

- **Public IP: ruled out by the design itself.** ufw only accepts 1514/1515 on the `tailscale0` interface; with the public one the agent does not even connect. The Phase 1 firewall enforcing the architecture.
- **Chosen: MagicDNS hostname** (`st4t10n.tailXXXX.ts.net`) over the tailnet IP: it points to the *node*, not to an address — it survives future IP changes and only resolves inside the tailnet.

## 2. The enrolment protocol live

The deployment exercised for the first time the flow designed in the Phase 1 access matrix:

1. **Port 1515 (enrolment, once):** the agent introduces itself, the manager assigns it an identity (agent ID) and shared keys.
2. **Port 1514 (continuous conversation):** AES-encrypted events, forever.

The separation became visible in a real intermediate state: V0y4g3r appeared in the dashboard with an **ID assigned but "never connected"** — enrolment completed (1515 ✔), conversation not yet established (1514 ✘). That state ruled out the network as the culprit in one stroke (both ports share the same path) and pointed to the local agent. The agent's log revealed that it was a false alarm: the connection was established seconds later and the dashboard was showing an old picture. Triage lesson: **before investigating, refresh the source** — but reasoning by ruling out layers is still the right approach.

## 3. P10n33r (Fedora)

Official repo added with GPG verification (same pattern as the [keyring incident](incidentes/2026-07-16-keyring-gpg-vacio.en.md), dnf version) and installation with the enrolment variable:

```bash
sudo rpm --import https://packages.wazuh.com/key/GPG-KEY-WAZUH
# + alta de /etc/yum.repos.d/wazuh.repo (gpgcheck=1)
sudo WAZUH_MANAGER="st4t10n.tailXXXX.ts.net" dnf install wazuh-agent -y
sudo systemctl daemon-reload && sudo systemctl enable --now wazuh-agent
```

Result: agent 001, active, reporting over its tailnet IP (verifiable in the dashboard's IP column: 100.x — the telemetry travels through the tunnel, as designed).

Note: Fedora is not on the agent's official list of supported OSs; the yum package works without issues.

### Instructive side effect: bootstrapping SSH keys

When testing administration SSH over the tailnet from P10n33r: `Permission denied (publickey)`. Cause obvious in hindsight: St4t10n's `authorized_keys` only knew the key of the original administration machine; P10n33r was knocking without a key. With password auth disabled since the hardening, the only way to add one is to **use the already established channel**: append P10n33r's public key to `authorized_keys` from an existing session (with `>>`, not `>` — a single redirection would clobber the file and leave the other keys out: a classic self-lockout). The hardening's security forcing additions to go through the secure channel: feature, not bug.

The same attempt left another lesson: SSH's TOFU (*trust on first use*) prompt — "authenticity can't be established, fingerprint SHA256:..." — is **the same identity problem as the Phase 2 self-signed certificate in a different disguise**. It was accepted and verified afterwards against `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub` on the server. Three versions of the same problem in a single project: CA/certificate (dashboard), TOFU (SSH), 1515 enrolment (agents) — different solutions to "who am I really talking to?".



## 4. V0y4g3r (Windows 11 + Sysmon)

Agent deployed with the dashboard wizard (MSI + `WAZUH_MANAGER` + `WazuhSvc` service). Agent 002, active.

### First real triage

On first start, the agent's own log served as an analysis exercise:

```
WARNING: The file 'C:\ProgramData\Windhawk\Engine\Mods\32\dark-menus_*.dll' is not signed or its signature is invalid.
```

Reasoning applied: what was detected? (unsigned DLL being injected) → what software explains it? (Windhawk: Windows customisation that works by injecting community mods as unsigned DLLs) → did I install it? (yes). Verdict: **true positive, benign** — the detection is technically correct (the same pattern malware would use), the context resolves it. This three-step reasoning is the core of level 1 triage in a SOC.

### Sysmon: forensic telemetry

The default Windows event log is poor for detection. Sysmon (Sysinternals) adds the telemetry on which most MITRE ATT&CK detections on Windows are written: process creation with full command line and hashes, network connections per process, injections, driver loads.

Installed with the community's standard curated configuration (SwiftOnSecurity `sysmonconfig-export.xml` — Sysmon without a config is a firehose of noise):

```powershell
C:\Sysmon\Sysmon64.exe -accepteula -i C:\Sysmon\sysmonconfig.xml
```

The Wazuh agent does not read the Sysmon channel by default; it was added to its `ossec.conf` next to the other event channels:

```xml
<localfile>
  <location>Microsoft-Windows-Sysmon/Operational</location>
  <log_format>eventchannel</log_format>
</localfile>
```

End-to-end verification: alert groups `sysmon_eid1_detections` (process creation), `sysmon_eid11` (file creation) and `sysmon_eid8` (CreateRemoteThread) appearing in the dashboard — including "Powershell process created" alerts generated by the installation session itself. **The SIEM watched its own telemetry source being installed.**

## 5. Final state and operational notes

| ID | Agent | OS | Particularity |
|----|--------|-----|----------------|
| 000 | St4t10n | Ubuntu 24.04 | Self-monitored manager + public SSH sensor |
| 001 | P10n33r | Fedora | Laptop: intermittent connection expected |
| 002 | V0y4g3r | Windows 11 | Sysmon with SwiftOnSecurity config |

- Powered-off endpoints generate neither telemetry nor a pending queue (the agent's buffer covers network outages, not shutdowns). Correct behaviour for personal machines.
- "Agent disconnected" alerts from P10n33r/V0y4g3r will be everyday noise in this environment; in a corporate one they would be a signal to investigate (legitimate shutdown or an attacker blinding the SOC?). **The same signal is an alert or noise depending on the context** — number one candidate for the Phase 4 tuning.
