# ADR-002 — Public SSH kept as an attack sensor

> **Note (27-12-2026):** historical document. Since December 2026 port 22 has been taken by Cowrie and the real SSH is reachable only over the tailnet ([ADR-005](ADR-005-cowrie-sustituye-sensor-sshd.en.md)).

**Status:** accepted · **Date:** 2026-07-16 · **Phase:** 1

## Context

A VPS at Hetzner receives automated SSH attacks from the first minute (~190 failed attempts and 14 banned IPs in the first few hours). With Tailscale operational, public port 22 could be closed completely and administration done over the tailnet only — the option of maximum surface reduction. But that hostile traffic is exactly the raw material a learning SIEM needs: real attack data, not simulated.

## Residual risk analysis

With authentication exclusively by ed25519 key (passwords and root login disabled), the remaining vectors against public port 22:

| Vector | Active mitigation |
|--------|-------------------|
| Pre-auth vulnerability in `sshd` (real precedent: regreSSHion, CVE-2024-6387) | unattended-upgrades: automatic security patching |
| Noise / log flooding / low-level DoS | fail2ban (automatic ban on retries) |
| Configuration drift over time | Configuration documented in this repo; review at the close of each phase |



## Decision

Port 22 stays open to the internet, reclassified: it stops being a residual administration risk and becomes a **deliberate sensor** — the primary source of telemetry for phases 2 and 4 (ingestion into Wazuh, detection engineering, MITRE ATT&CK mapping). Risk formally accepted with the mitigations in the table.

## Consequences

- (+) Genuine and continuous attack telemetry at no additional cost.
- (+) Administration has a redundant route (public 22 with key + 22 over the tailnet).
- (−) The pre-auth risk is never zero: it depends on the window between disclosure and automatic patch.
- Review: if the project comes to host real sensitive data, this decision is reassessed (possible evolution: close the real port 22 and replace the sensor with a dedicated honeypot in phase 5).
