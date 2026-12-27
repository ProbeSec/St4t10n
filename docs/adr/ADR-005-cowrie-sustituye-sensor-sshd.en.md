# ADR-005 — Cowrie replaces the real SSH as the port 22 sensor

**Status:** accepted · **Date:** 2026-12-16 · **Phase:** 5.4 · **Supersedes:** [ADR-002](ADR-002-ssh-publico-como-sensor.en.md) · **Modifies:** [ADR-003](ADR-003-fail2ban-vs-wazuh-active-response.en.md)

## Context

Since Phase 0, the server's real `sshd` has been listening on public port 22, key-only and with fail2ban, as a deliberate attack sensor (ADR-002). After months of data, that sensor has two limits:

1. **Little information.** `sshd` only records user, IP and result. It does not show passwords, commands or intentions. ADR-004 attributed the distributed traffic to coordinated campaigns, but could not prove it.
2. **Real attack surface.** A serious OpenSSH flaw (such as regreSSHion, CVE-2024-6387) would be exploitable from the internet against the SIEM's administration service.

Constraints: Hetzner's terms (nothing may leave the server towards third parties: clause 5.2 and Cloud policies), 8 GB of RAM shared with Wazuh, and daily automatic reboots since Phase 5.3.

## Options considered

**A) Keep the `sshd` sensor.** No cost, but it keeps both limitations.

**B) Cowrie on an alternative port (e.g. 2222) and `sshd` on 22.** It does not touch administration, but bots look for 22: the honeypot would receive hardly any traffic, and the real `sshd` would remain exposed.

**C) Cowrie on public port 22 and `sshd` reachable only over the tailnet (chosen).**

## Decision

Option C:

- `sshd` moves to **port 2222**, listening on all interfaces and filtered by ufw (`on tailscale0`) and by the Tailscale ACL. Having `sshd` listen only on the tailnet IP was ruled out: after an automatic reboot it could start before Tailscale, not find that IP and leave the server without SSH.
- **Cowrie** in Docker, published only on the public IP, port 22, with a dedicated user (not the image's UID 999, which on the host belongs to the indexer), no *capabilities*, read-only, with CPU, RAM and process limits, and **no new outbound connections** (rule in `DOCKER-USER`, persistent via `/etc/ufw/after.rules`).
- **fail2ban is disabled**: its only jail protected an `sshd` that is no longer on the internet, and it could ban the administrator.
- **No Cowrie rule triggers the *active response***: in a honeypot there is no banning; every banned IP stops providing data.

## Consequences

- (+) **More threat intelligence:** passwords, commands and download attempts. In the first hour the mdrfckr campaign (Outlaw/Dota) was identified by its key and its SHA-256, confirming the ADR-004 hypothesis.
- (+) **Less surface:** the administration service is no longer reachable from the internet.
- (+) **Verifiable compliance** with the provider's contract: the outbound blocking was tested with a control group.
- (−) **New exposed software** (Cowrie). Mitigated by the container's isolation.
- (−) **Limited samples:** downloads from the internet fail by design (only the URL is kept); the files the attacker uploads or writes are stored.
- (−) **End of the `sshd` sensor's historical series:** the Phase 4 dashboard remains as a historical record. Rule 100001 and its *active response* (ADR-003) are left without public traffic and become dormant.
- (−) **Dependence on the tailnet for administration.** Rescue route: Hetzner web console (verified).
- Accepted residual risk: possible exfiltration over DNS, since Docker resolves names from the host.

## Future review

Reassess if the provider changes, if malware samples are needed (it would imply a different isolated environment, not this server) or if another service with authentication is exposed, which would justify re-enabling fail2ban.

**Balance.** I gained visibility: with the real SSH I only saw failed attempts, and with Cowrie I see what the bots do when they think they have got in (commands, keys they plant and downloads). I lost public administration access: if Tailscale fails, I am left with the Hetzner console. The dashboard and the detections based on the real SSH were also left without data, and fail2ban stopped making sense. In exchange, my server no longer exposes its real access to the internet.

## References

- Cowrie. https://github.com/cowrie/cowrie
- Docker. *Packet filtering and firewalls*. https://docs.docker.com/engine/network/packet-filtering-firewalls/
- Qualys. *regreSSHion: Remote Unauthenticated Code Execution Vulnerability in OpenSSH server* (CVE-2024-6387). https://blog.qualys.com/vulnerabilities-threat-research/2024/07/01/regresshion-remote-unauthenticated-code-execution-vulnerability-in-openssh-server
- Hetzner. *Terms and Conditions* and *System policies: Cloud*. https://www.hetzner.com/legal/terms-and-conditions · https://www.hetzner.com/legal/cloud-server/
