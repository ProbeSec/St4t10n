# Phase 5.2 — Vulnerability management

**Date:** 2026-10-07 · **Systems:** St4t10n (manager, agent 000), P10n33r (001), V0y4g3r (002)

**Goal:** use Wazuh's vulnerability detection module to go through the full vulnerability management cycle — **detect → prioritise → remediate → verify** — on the real fleet.

> Difference from what has been built so far: *threat* detection (Phases 3-4) answers "I am being attacked"; *vulnerability* detection answers "I have weak doors through which I could be attacked". One is reactive, the other preventive.

---

## 1. Starting state of the module

The module **already came enabled as standard** in Wazuh 4.14 (there was no need to "set it up"):

```xml
<vulnerability-detection>
  <enabled>yes</enabled>
  <index-status>yes</index-status>
  <feed-update-interval>60m</feed-update-interval>
</vulnerability-detection>
```

How it works: it cross-references the **software inventory** that `syscollector` collects on each agent with a **CVE** database that it downloads and updates every hour. It does not observe activity: it compares lists ("installed version" vs "versions with known flaws").

### Resource cost

| Resource | Measurement | Reading |
|---|---|---|
| Disk — CVE database (`/var/ossec/queue/vd`) | **13 GB** | More than half of the 23 GB used on the whole server |
| Total disk (`df -h /`) | 23 GB of 75 GB (33%) | Comfortable; the future honeypot fits without trouble |
| RAM | already using swap (825 MB) | The real limiting resource of the CX33, not the disk |

**Retention note:** the 90-day ISM policy (Phase 2) only covers `wazuh-alerts-*`. The vulnerability indices **must not** have age-based retention: they are **state** data (which vulnerabilities exist now), not **event** data. Deleting them by age would remove the current state. General rule: age-based retention for events, not for state.

---

## 2. Initial dashboard reading (before)

| Severity | Critical | High | Medium | Low | Pending |
|---|---|---|---|---|---|
| Fleet total | 31 | 98 | 104 | 19 | 9 |

| Agent | Vulnerabilities |
|---|---|
| P10n33r (Fedora) | 236 |
| V0y4g3r (Windows 11) | 25 |
| St4t10n (Ubuntu) | **does not appear** |

Why Fedora "has 10 times more" than Windows — **not because it is worse**:
- On Linux the inventory sees **each package and library** separately (`libsoup3`, `libssh`, `curl`...); on Windows it mostly sees installed applications, not each DLL. Different things are being measured.
- P10n33r had been **powered off for 74 days**: no updates and with its data **frozen** at the last connection.

---

## 3. Finding 1 — Kernel installed but not applied

Initial hypothesis: "the server has 0 vulnerabilities because it patches itself with unattended-upgrades". It was checked against two sources independent of Wazuh:

```
$ apt list --upgradable      → ~39 paquetes pendientes (incluido el kernel)
$ uname -r                   → 6.8.0-134-generic
```

| Kernel | Version |
|---|---|
| Running | 134 |
| Installed | 142 |
| Available | 146 |

**Causes:**
1. **unattended-upgrades only installs from the `noble-security` channel** by default. The pending ones came from `noble-updates` (general fixes) or from **third-party repositories** (Wazuh's `stable`, Tailscale), which it never touches. Wazuh and Tailscale are patched by hand or not patched at all.
2. **A new kernel is only activated on reboot.** unattended-upgrades installed 142, but the server had not been rebooted for months (134 was already running in July). The patch was on disk, not in use.

> Lesson: **installed ≠ applied.** The internet-facing server had spent months without a patched kernel applied while it was assumed that "it updated itself".

### Remediation (order and reasons)

1. **Snapshot**
2. **Freeze Wazuh** — essential before `apt upgrade`, which would upgrade the SIEM (4.14.6 → 4.14.8) outside a controlled procedure:
   ```bash
   sudo apt-mark hold wazuh-manager wazuh-indexer wazuh-dashboard
   ```
3. **Upgrade the rest** — verified in the output that Wazuh appeared as `kept back`:
   ```bash
   sudo apt update && sudo apt upgrade     # 36 actualizados + kernel 146 nuevo
   ```
   During the upgrade, `keyboard-configuration` asked for a keyboard layout → **Spanish**: it does not affect SSH, but it does affect Hetzner's web console, which is the rescue route in case of a lockout (wrongly mapped symbols = not even being able to log in).
4. **Reboot and verify**:
   ```
   uname -r                                   → 6.8.0-146-generic ✅
   wazuh-control status                       → manager running ✅
   systemctl is-active wazuh-indexer wazuh-dashboard → active active ✅
   tailscale status                           → v0y4g3r "direct ...:41641" ✅
   ```
   Note: `wazuh-control status` **only covers the manager**; indexer and dashboard are separate services.

Observation after the reboot: the log showed `IndexerConnector initialization failed ... retrying` followed one minute later by `initialized successfully`. It is a **startup race** (the manager starts before the indexer, which is Java and takes longer). A WARNING followed by success is not a problem; one that repeats without success is.

---

## 4. Finding 2 — The server was a blind spot for the scanner

The most exposed machine in the fleet (the only one open to the internet) did not appear in the module.

### Layered investigation

| Layer | Question | Check | Result |
|---|---|---|---|
| 1 | Does Wazuh know the server? | `agent_control -l` | ✅ ID 000, Active/Local |
| 2 | Does it collect its inventory? | `<wodle name="syscollector">` | ✅ active, `packages yes` |
| 3 | Does the inventory reach the indexer? | `curl` to the indexer API | ❌ 000 → **0** packages |
| — | **Control group** | same query for 002 | 177 → the query is reliable |

Direct query to the indexer (bypassing the dashboard):

```bash
curl -k -u admin "https://127.0.0.1:9200/wazuh-states-inventory-packages-*/_count?q=agent.id:000"
```

(Password not typed on the line → it does not end up in the bash history.)

### Root cause

Search with precise terms → **GitHub issue wazuh/wazuh#37989**: exactly the same case (4.14.6, all-in-one, Ubuntu 24.04, agent 000 missing from the inventory indices). In the thread, the maintainer suggests `vulnerability-detection.disable_scan_manager=1`, and it does not work for the user.

Checking the default value:

```
$ sudo grep -i disable_scan_manager /var/ossec/etc/internal_options.conf
vulnerability-detection.disable_scan_manager=1
```

Read literally: **"disable the manager scan: yes"**, and it is the factory value. The `=1` suggested in the issue changes nothing. To enable it: **`=0`**.

### Fix

In the customisation file (not in `internal_options.conf`, which is overwritten on every upgrade — same philosophy as `local_rules.xml`):

```bash
echo "vulnerability-detection.disable_scan_manager=0" | sudo tee -a /var/ossec/etc/local_internal_options.conf
sudo systemctl restart wazuh-manager
```

### Verification

Cause in the log:
```
vulnerability-scanner: INFO: Policy changed. Performing re-scan over the manager.
```

Effect on the indexer:

| Query (agent 000) | Before | After |
|---|---|---|
| `wazuh-states-vulnerabilities-*` | 0 | **3,817** |
| `wazuh-states-inventory-packages-*` | 0 | **0** |

Conclusion: `=0` **enables the vulnerability scan of the manager**, but **not** the indexing of its inventory. They are separate mechanisms; the issue's original problem remains open. This detail does not appear in the GitHub thread.

---

## 5. Remediation of P10n33r

```bash
sudo dnf upgrade --refresh     # se lanzó SIN --exclude=wazuh-agent
```

### Incident: agent newer than the manager

`rpm -q wazuh-agent` → **4.14.8-1**, with the manager frozen at 4.14.6. Wazuh does not support agents with a higher version than the manager.

Fix and prevention:
```bash
sudo dnf downgrade wazuh-agent-4.14.6-1
sudo sed -i "s/^enabled=1/enabled=0/" /etc/yum.repos.d/wazuh.repo   # equivalente a apt-mark hold
sudo systemctl restart wazuh-agent
```

Verified: agent 4.14.6-1, 001 `Active` on the manager, running kernel = last installed.

> Lesson: the fleet has **two package managers** (apt and dnf) and both need their own freezing mechanism. When upgrading Wazuh to 4.14.8, re-enable the repo on purpose.

### Result (after)

| P10n33r | Before | After |
|---|---|---|
| Vulnerabilities | **236** | **7** |

Cycle closed: detect → remediate → **verify that it goes down**.

---

## 6. Prioritisation

Breakdown of the server's vulnerabilities with an aggregation directly on the indexer:

```bash
curl -k -u admin -H 'Content-Type: application/json' \
  "https://127.0.0.1:9200/wazuh-states-vulnerabilities-*/_search?size=0" \
  -d '{"query":{"term":{"agent.id":"000"}},"aggs":{"severidad":{"terms":{"field":"vulnerability.severity"}},"paquetes":{"terms":{"field":"package.name","size":5}}}}'
```

| Severity | Unscored (`-`) | High | Medium | Critical | Low |
|---|---|---|---|---|---|
| Server (000) | 1,614 | 1,371 | 541 | 242 | 49 |

**All 3,817 come from a single package: `linux-image-6.8.0-146-generic`**, the latest available kernel, freshly installed. The 1,614 unscored ones are 2026 CVEs that do not have a CVSS score yet.

### False positives from backporting

Ubuntu keeps the kernel's base version (`6.8.0`) and **puts the patches inside**, raising only the final number (`-146`). The scanner compares "Linux 6.8" with every CVE affecting that branch without knowing that many are already fixed in Ubuntu's version. In vulnerability scanning **false positives do exist**: not of behaviour, but of version comparison.

### Criteria and triage table

Criteria: **severity (CVSS)**, **exposure** of the machine, **real exploitation** (CISA's KEV catalogue) and **patch availability**.

| Priority | When | Deadline |
|---|---|---|
| P1 | Critical/High + exposed + in KEV + patch exists | 24-72 h |
| P2 | Critical/High with patch, internal machine | This week |
| P3 | Medium, no known exploitation | Monthly cycle |
| P4 | Low, no patch or false positive | Accept, document, watch |

### Result

| Finding | Machine | Priority | Action |
|---|---|---|---|
| Kernel `linux-image-146` (3,817) | St4t10n | P4 | Already on the latest version; accept and verify a sample in Ubuntu's tracker |
| Oracle VirtualBox 7.2.12 | V0y4g3r | P2 | Update |
| Wazuh Agent 4.14.6 | V0y4g3r | P2/P3 | Included in the planned upgrade to 4.14.8 |
| Steam | V0y4g3r | P3 | Updates itself when opened |

> Lesson: **a big number is not a big problem.** 3,817 was one up-to-date package and mostly noise; the real priorities were on another machine.

---

## 7. Cross-cutting technical lessons

- **Asterisk expansion before `sudo`.** In `sudo du -sh /var/ossec/queue/*`, the `*` is expanded by the user's shell (without permissions) *before* `sudo` acts. Alternatives: `sudo du -h --max-depth=1 /var/ossec/queue` or `sudo sh -c '...'`.
- **Do not silence errors while diagnosing.** The `2>/dev/null` hid the error that explained the empty output.
- **`du` vs `df`:** size of a folder vs free disk space.
- **Two data pipelines in Wazuh:** events (decoder → rule → `wazuh-alerts-*`) and inventory/state (no rules → `wazuh-states-*`).
- **DQL and leading zeros:** `agent.id:000` is interpreted as the number 0; `agent.id:"000"` must be used.
- **Control group:** before drawing conclusions from a 0, check that the instrument returns data where we know there is some.
- **Evaluate search engine/AI answers against your own evidence.** Two generic answers solved a different problem (one because of the ambiguity of "packages": software vs events). Searching with exact terms found the issue.
- **`<logall>yes</logall>`** stores all the raw logs; with the volume of SSH attacks it would fill the disk quickly. Only temporarily and for diagnosis.

---

## Pending

- [ ] Confirm whether a snapshot was taken before the `apt upgrade`
- [ ] Sanitised before/after screenshots (P10n33r 236 → 7; dashboard with the server included)
- [ ] Comment on issue wazuh/wazuh#37989 with the evidence for `=0`
- [ ] Cross-check the Critical ones with CISA's KEV catalogue
- [ ] Verify a sample of kernel CVEs in Ubuntu's security tracker
- [ ] Update VirtualBox on V0y4g3r
- [ ] Planned upgrade of Wazuh to 4.14.8 (snapshot, component order, re-enable P10n33r's repo, reassess `apt-mark hold`)
- [ ] Repeat the package inventory query for 000 (still at 0)
- [ ] Maintenance routine: review `apt list --upgradable` and whether `uname -r` matches the installed kernel



---

## References

- Wazuh — Vulnerability detection (official documentation): https://documentation.wazuh.com/current/user-manual/capabilities/vulnerability-detection/index.html
- Wazuh — Internal configuration (`internal_options.conf` / `local_internal_options.conf`): https://documentation.wazuh.com/current/user-manual/reference/internal-options.html
- GitHub — wazuh/wazuh issue #37989, "Agent 000 (local manager) is missing from all wazuh-states-inventory-* indices": https://github.com/wazuh/wazuh/issues/37989
- Wazuh mailing list — thread on vulnerability detection in deb packages (4.14.7): https://groups.google.com/g/wazuh/c/x4zXS4VPcyY
- Debian Wiki — UnattendedUpgrades: https://wiki.debian.org/UnattendedUpgrades
- Ubuntu — Security CVE tracker: https://ubuntu.com/security/cves
- CISA — Known Exploited Vulnerabilities Catalog: https://www.cisa.gov/known-exploited-vulnerabilities-catalog
- NIST — National Vulnerability Database: https://nvd.nist.gov/
- FIRST — Common Vulnerability Scoring System (CVSS): https://www.first.org/cvss/
