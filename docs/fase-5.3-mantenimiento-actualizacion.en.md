# Phase 5.3 — Maintenance: upgrading Wazuh and patch management

**Period:** 2026-10-08 → 2026-12-16 · **System:** St4t10n (Hetzner CX33, Ubuntu 24.04) · **Status:** completed

This phase covers the homelab's **ongoing operation** work: upgrading the SIEM without breaking it, keeping the operating system patched and fixing a process failure that happened three times (patches installed but not applied). It adds no new functionality; it shows that the lab can be **maintained** like a production system.

---

## 1. Wazuh upgrade 4.14.6 → 4.14.8 (2026-10-08)

### 1.1 Preparation

| Step | Detail | Why |
|---|---|---|
| Read the official guide | *Central components* procedure for the target version (4.14.8) | The upgrade order matters: indexer → manager → Filebeat → dashboard |
| Export saved objects | Dashboard Management → Saved objects → Export all (191 KB `.ndjson`) | The custom Phase 4 dashboard is lost if the upgrade fails |
| Hetzner snapshot | Taken **live** (server powered on) | Restore point. Taken live it is *crash-consistent*: the indexer would recover as if after a power cut |
| Check versions | `apt-cache policy wazuh-indexer wazuh-manager wazuh-dashboard` → installed 4.14.6, candidate 4.14.8 | Know exactly what is going to be installed |
| Frozen packages | `apt-mark showhold` → all three on *hold* | They are released **one by one**, only that of the component being upgraded at each step |

I remove the hold only from the component I am upgrading. That way the others cannot change by accident, I follow the guide's order (indexer, manager, dashboard) and, if something fails, I know at which step it happened.

### 1.2 Indexer

```bash
sudo apt-mark unhold wazuh-indexer
sudo cp /etc/wazuh-indexer/jvm.options /etc/wazuh-indexer/jvm.options.old
sudo systemctl stop filebeat wazuh-dashboard          # nadie escribe ni lee mientras se cambia el motor
sudo /usr/share/wazuh-indexer/bin/indexer-security-init.sh --options "-backup /etc/wazuh-indexer/opensearch-security -icl -nhnv"
curl -k -u admin -X PUT "https://127.0.0.1:9200/_cluster/settings" -H 'Content-Type: application/json' \
  -d '{"persistent":{"cluster.routing.allocation.enable":"primaries"}}'
curl -k -u admin -X POST "https://127.0.0.1:9200/_flush"
sudo systemctl stop wazuh-manager wazuh-indexer
sudo apt-get install wazuh-indexer=4.14.8-1           # versión fijada: se instala exactamente la comprobada
```

**Finding — the memory (heap) setting was in the vendor's file.** In Phase 2 the Java heap was set to 2 GB by editing `/etc/wazuh-indexer/jvm.options`. The guide says to accept the new version of that file, which would have wiped the setting. In this upgrade `dpkg` did not ask (the vendor had not changed the file between 4.14.6 and 4.14.8; no `.dpkg-dist` appeared), but that was luck, not design. The setting was moved to a file of its own that upgrades do not touch:

```bash
# /etc/wazuh-indexer/jvm.options.d/heap.options   (wazuh-indexer:wazuh-indexer, 660)
-Xms2g
-Xmx2g
```

Verification **of the effect, not of the file**: `curl -k -u admin "https://127.0.0.1:9200/_cat/nodes?v&h=name,version,heap.max"` → `heap.max 2gb`.

After starting, the indexer replied `OpenSearch Security not initialized` until the security configuration was restored from the backup (`indexer-security-init.sh` → `Done with success`). OpenSearch went from **2.19.5 to 2.19.6**. Shard allocation was then re-enabled (`"enable":"all"`).

**Cluster status: `yellow` with 31 unassigned shards.** Investigated with `_cat/shards`: all of them were **replicas** (`r`) of internal `.opendistro-ism-*` indices, reason `CLUSTER_RECOVERED`. A single-node cluster cannot host replicas (a replica is never stored on the same node as its original). `yellow` = all primaries active, data complete.

> Lesson: **no baseline was taken** of `_cluster/health` before upgrading, so it was impossible to know whether the 31 were there before. Since then it has been on the list of pre-checks.

### 1.3 Manager

```bash
sudo apt-mark unhold wazuh-manager
sudo apt-get install wazuh-manager=4.14.8-1
sudo systemctl daemon-reload && sudo systemctl start wazuh-manager
sudo /var/ossec/bin/wazuh-control info      # WAZUH_VERSION="v4.14.8"
sudo grep disable_scan_manager /var/ossec/etc/local_internal_options.conf   # =0, sobrevivió
```

The Phase 5.2 setting (`disable_scan_manager=0`) survived because it was in `local_internal_options.conf`, not in the vendor's file. None of the guide's conditional steps applied when coming from 4.14.6 (CDB lists ≤4.12, vulnerability block ≤4.7, 4.8/4.9 mapping, `data.user` ≥4.14.1).

**Regression detected in the manager log:** the AbuseIPDB integration stopped working. See incident [2026-10-08 — AbuseIPDB launcher deleted by the upgrade](incidentes/2026-10-08-lanzador-abuseipdb-borrado.en.md).

### 1.4 Filebeat and dashboard

```bash
curl -s https://packages.wazuh.com/4.x/filebeat/wazuh-filebeat-0.5.tar.gz | sudo tar -xvz -C /usr/share/filebeat/module
sudo curl -so /etc/filebeat/wazuh-template.json https://raw.githubusercontent.com/wazuh/wazuh/v4.14.8/extensions/elasticsearch/7.x/wazuh-template.json
sudo filebeat setup --pipelines
sudo filebeat setup --index-management -E output.logstash.enabled=false
sudo filebeat test output                    # talk to server... OK
```

Filebeat was already on its latest version (7.10.2-2). The dashboard was upgraded to 4.14.8 keeping `opensearch_dashboards.yml` (there was no `dpkg` prompt) and the custom Phase 4 dashboard appeared intact.

### 1.5 Closure and verification

```bash
sudo apt-mark hold wazuh-manager wazuh-indexer wazuh-dashboard
dpkg -l | grep -E "wazuh|filebeat"          # tres componentes en 4.14.8, hold (hi)
sudo systemctl is-active wazuh-manager wazuh-indexer wazuh-dashboard filebeat
sudo /var/ossec/bin/agent_control -l
```

The final verification detected that **the dashboard step had been skipped** (it was still on 4.14.6 and `inactive`). It was completed and verified again. Without the final verification, the SIEM would have been left without an interface.

### 1.6 Execution failures during the upgrade

| Failure | How it was detected | Lesson |
|---|---|---|
| A `curl` returned `Unauthorized` (mistyped password) and work carried on | Reviewing the output | Read every output looking for errors **before** continuing |
| Commands run without reviewing their output | `apt` replied "already the newest version" when repeating them | Check the real state (`wazuh-control info`) instead of assuming it |
| Dashboard step skipped | Final verification (`dpkg -l`) | This is what the final verification exists for |

---

## 2. Maintenance on 2026-10-28

| Check | Result | Action |
|---|---|---|
| Services, memory, disk | 4/4 `active`, 4.2 GB available, 49 GB free | — |
| `ossec.log` without errors | The log **rotates every midnight**: an empty `grep` only covers the current day | Check integrations by their **results**, not by the log |
| AbuseIPDB | 2 alerts (100010/100011) in 7 days after the fix, 0 the previous week | Works |
| Kernel | Running 6.8.0-146 with 147 installed; `/var/run/reboot-required` present | Reboot → 147 |
| V0y4g3r agent | `Disconnected` | Cause: Tailscale turned off on the machine (known limitation: without Tailscale the endpoint is not monitored) |
| V0y4g3r agent 4.14.6 | Remote upgrade from the manager | `agent_upgrade -a 002` → `Upgrade was successful` (WPK, ~5 min) |

The remote upgrade via WPK avoids touching the endpoint and, in the case of P10n33r (Fedora), avoids re-enabling the Wazuh repository that was disabled in Phase 5.2.

---

## 3. Maintenance on 2026-12-16 and fixing the patching process

### 3.1 State found

- **49 days** without a reboot, running kernel 6.8.0-147 with **149, 151 and 155** installed, plus `libc6` and `dbus` pending a reboot.
- 41 updates from `noble-updates` and Tailscale pending (unattended-upgrades only installs the security repository).
- Wazuh 4.14.11 available; the *holds* prevented it from being installed without control.

### 3.2 Upgrade

Prior snapshot → `sudo apt update && sudo apt upgrade` (Wazuh held) → reboot → `uname -r` = `6.8.0-155-generic`, services `active`, `/var/run/reboot-required` absent, *holds* intact.

### 3.3 Root fix: automatic reboot

It was the **third time** that a kernel had been left installed but not applied: a process failure, not an oversight. unattended-upgrades does two things and by default only the first: **install** (enabled) and **reboot** (disabled).

Options evaluated: (A) automatic reboot, (B) alert in Wazuh when `/var/run/reboot-required` exists, (C) Ubuntu Pro Livepatch. A weekly reboot was ruled out: it barely reduces the number of reboots (they only happen when something is pending) and extends the exposure by up to 7 days.

**Decision: (A) daily, only if needed, at 04:30 UTC** (05:30 mainland Spain time in winter).

```
# /etc/apt/apt.conf.d/50unattended-upgrades
Unattended-Upgrade::Automatic-Reboot "true";
Unattended-Upgrade::Automatic-Reboot-WithUsers "true";
Unattended-Upgrade::Automatic-Reboot-Time "04:30";
```

Verification with `apt-config dump | grep -i "Automatic-Reboot"`. The first attempt left the lines with `//` in front (commented out): it would have given no error and done nothing. `apt-config dump` would have detected it; reading the file would not.

**Accepted residual risk:** if an automatic reboot fails in the middle of the night, Wazuh cannot alert on its own downtime. Low probability, mitigated by the snapshot and by frequent access to the lab. In a business environment it would require an external monitor.

During the reboot the SIEM, the honeypot and my job application app stop, so the attacks of those minutes are not recorded. I accept it because at that hour I neither use the app nor review alerts, and the bots attack continuously and repetitively. The bigger risk is that some service does not come back up.

Checked on 26 December: after the 04:30 UTC reboot, the services came back without intervention.

### 3.4 Snapshot policy

The account had accumulated five snapshots from old phases. None would ever be restored (restoring one from Phase 1 would lose everything after it). Policy adopted:

- **One fixed:** `St4t10n-Hardening`, clean reference state (0.85 GB).
- **One rotating:** created before each major change, it replaces the previous one **after** checking that the new one is `Available`.

### 3.5 Wazuh 4.14.11: evaluated and postponed

Reviewed the notes for 4.14.9, 4.14.10 and 4.14.11. 4.14.10 fixes security flaws in the API's RBAC and in the Maltiverse integration (low exposure in this lab: a single administrator, no Maltiverse, API not exposed). There are useful fixes to the vulnerability scanner. Decision: upgrade **before publishing** the documentation, with the procedure in section 1.

---

## 4. Lessons from the phase

1. **Installed is not applied.** Kernel on disk ≠ running kernel (`uname -r` versus `/var/run/reboot-required`); saved rule ≠ loaded rule; written parameter ≠ read parameter.
2. **Custom settings go outside the vendor's files.** `local_internal_options.conf`, `jvm.options.d/`, `sshd_config.d/`: the pattern repeats across the whole system.
3. **Verify the effect, not the configuration.** `heap.max` in the API, `apt-config dump`, `wazuh-control info`.
4. **An empty `grep` proves nothing if the log rotates.** Integrations are verified by their results.
5. **Take a baseline before changing.** Without it, there is no way of knowing whether an anomaly is new.

## 5. Pending

- [ ] Upgrade the P10n33r agent (`agent_upgrade -a 001`).
- [ ] Wazuh 4.14.11 (postponed).
- [x] Cowrie image pinned by digest (27-12-2026).

---

## References

- Wazuh. *Upgrading the Wazuh central components* (4.14). https://documentation.wazuh.com/current/upgrade-guide/upgrading-central-components.html
- Wazuh. *Upgrading the Wazuh agent*. https://documentation.wazuh.com/current/upgrade-guide/wazuh-agent/index.html
- Wazuh. *Release notes 4.14.9, 4.14.10 and 4.14.11*. https://documentation.wazuh.com/current/release-notes/index.html
- OpenSearch. *Cluster health API*. https://docs.opensearch.org/latest/api-reference/cluster-api/cluster-health/
- Debian Wiki. *UnattendedUpgrades*. https://wiki.debian.org/UnattendedUpgrades
- Ubuntu Server documentation. *Automatic updates*. https://documentation.ubuntu.com/server/how-to/software/automatic-updates/
