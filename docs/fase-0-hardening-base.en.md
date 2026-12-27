# Phase 0 — Base VPS hardening

**Date:** 16 July 2026 · **System:** St4t10n (Hetzner CX33: 4 vCPU, 8 GB RAM, 80 GB · Ubuntu 24.04 LTS · Nuremberg) · **Status:** completed

> This document was written after the fact. Verification was done on 27 December 2026, against the final state of the server.

A newly created VPS is exposed to the internet from the first minute, with root access over SSH. Before installing anything, this phase reduces the attack surface to a minimum and leaves a clean restore point.

## 1. Measures applied

| Measure | What was done | What it protects |
|---|---|---|
| Non-root user | User `mauro` with `sudo`; root is not used for day-to-day work | Least privilege and traceability: every privileged action goes through `sudo` and is logged |
| Key-only SSH | **ed25519** key; password authentication disabled | Password brute force: with no password to try, the attack cannot succeed |
| Root access over SSH | `PermitRootLogin no` | Removes the bots' number one target user |
| Firewall | **ufw** with an inbound *default deny* policy | Only what a rule explicitly allows gets through |
| fail2ban | `sshd` jail (Ubuntu default configuration) | Temporary ban of IPs with repeated failures |
| Automatic patches | **unattended-upgrades** (security repository) | Security patches without manual intervention |
| Swap | 2 GB in `/swapfile` (`chmod 600`, permanent in `/etc/fstab`) | Cushion against memory spikes once Wazuh arrives (prevents the kernel from killing processes for lack of RAM) |
| Snapshot | `St4t10n-Hardening` | Restore point to a clean system |

## 2. Verification (27-12-2026)

```bash
sudo sshd -T | grep -Ei '^(port|permitrootlogin|passwordauthentication|pubkeyauthentication|kbdinteractiveauthentication|maxauthtries)'
# port 2222 · permitrootlogin no · pubkeyauthentication yes
# passwordauthentication no · kbdinteractiveauthentication no · maxauthtries 6
sudo ufw status verbose          # activo; deny (incoming); SSH y Wazuh solo en tailscale0; 41641/udp abierto
swapon --show                    # /swapfile 2G
grep swap /etc/fstab             # /swapfile none swap sw 0 0
groups mauro                     # mauro sudo users (no pertenece a docker)
cat /etc/apt/apt.conf.d/20auto-upgrades   # Update-Package-Lists "1"; Unattended-Upgrade "1"
```

fail2ban used the default limit (`maxretry` 5) until it was disabled.

## 3. Later evolution of these measures

Several decisions from this phase were revisited later. They are listed here so that the document reflects the real state:

| Measure | Change | Where |
|---|---|---|
| SSH on public port 22 | Kept as an attack sensor | [ADR-002](adr/ADR-002-ssh-publico-como-sensor.en.md) |
| unattended-upgrades | It was found to install but **not reboot**: kernels left unapplied for weeks. Automatic reboot was enabled at 04:30 UTC | [Phase 5.3](fase-5.3-mantenimiento-actualizacion.en.md) |
| Real SSH | Moves to port 2222, reachable only over the tailnet; public port 22 is taken by Cowrie | [Phase 5.4](fase-5.4-honeypot-cowrie.en.md), [ADR-005](adr/ADR-005-cowrie-sustituye-sensor-sshd.en.md) |
| fail2ban | Disabled: it no longer protects any exposed service | [ADR-005](adr/ADR-005-cowrie-sustituye-sensor-sshd.en.md) |
| Snapshots | Policy: a fixed clean base + a rotating one before each major change | [Phase 5.3](fase-5.3-mantenimiento-actualizacion.en.md) |

## 4. Lessons

- **Configuring is not understanding.** unattended-upgrades was enabled by accepting a configuration window without knowing exactly what it did; months later it turned out that it did not reboot. Since then, every change is verified with the program itself (`apt-config dump`, `sshd -T`).
- **Order matters:** hardening and the clean snapshot first; software afterwards.

**The most important measures.** The three I consider most important cover different moments. Key-only SSH access **prevents**: password brute force stops being viable. Automatic security updates **reduce the exposure window** for already known vulnerabilities. The clean snapshot makes it possible to **recover** the server if something goes wrong.

## References

- Ubuntu Server documentation. *OpenSSH server*. https://documentation.ubuntu.com/server/how-to/security/openssh-server/
- Ubuntu Server documentation. *Firewall (ufw)*. https://documentation.ubuntu.com/server/how-to/security/firewalls/
- Ubuntu Server documentation. *Automatic updates*. https://documentation.ubuntu.com/server/how-to/software/automatic-updates/
- fail2ban. https://github.com/fail2ban/fail2ban
- CIS. *CIS Ubuntu Linux 24.04 LTS Benchmark*. https://www.cisecurity.org/benchmark/ubuntu_linux
