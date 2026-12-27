# ADR-003 — Coordinating fail2ban / Wazuh active response

**Status:** accepted · **Date:** 2026-08-27 · **Phase:** 4

## Context

Since Phase 0, fail2ban has been banning IPs for SSH brute force. Phase 4 introduces Wazuh active response, which is also able to ban IPs. Two systems with blocking capability over the same vector (SSH) raise the question of how they relate to each other.

## Options considered

**A) Duplicate.** Both watch SSH and both ban. Ruled out: it does not add protection, it adds failure surface — two systems writing firewall rules, two configurations to maintain, two places to diagnose. Redundancy without a purpose.

**B) Replace.** Remove fail2ban, Wazuh does everything. Ruled out for this lab: fail2ban's immediate local response is lost (Wazuh has somewhat more latency: event → agent → manager → rule → response).

**C) Coordinate by domains (chosen).** Each tool where it is strong:
- **fail2ban** → immediate, local tactical response to basic SSH brute force. It is fast and local, but blind to context: it only sees this machine's sshd log.
- **Wazuh active response** → responses that require the SIEM's view: long-term correlations (rule 100001), multi-endpoint events, Sysmon telemetry. Granular and with a global view.

## Decision

Architecture C. Wazuh's active response is tied **exclusively to rule 100001** (long-term persistent attacker), a pattern that fail2ban cannot distinguish because it does not correlate bursts over the course of an hour. fail2ban keeps the immediate brute force. No overlap at the same level.

## Consequences

- (+) No double banning or double firewall management over the same event.
- (+) Each tool contributes what the other cannot: fail2ban immediacy, Wazuh context.
- (−) Two systems to maintain (accepted: they serve different functions).
- (−) It requires being clear about the boundary: if more active response rules are added in the future, check that they do not step on fail2ban's domain.
- The home public IP is dynamic and is not whitelisted; the safety net against self-lockout is Tailscale (Phase 1).
