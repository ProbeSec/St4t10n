# ADR-001 — Single tailnet segmented with ACLs

**Status:** accepted · **Date:** 2026-07-16 · **Phase:** 1

## Context

The pre-existing tailnet was used for gaming with 5 invited external users (6+ Windows machines not administered by me), with Tailscale's default ACL: everyone-to-everyone. The homelab introduces a sensitive asset (St4t10n: SIEM, dashboard, agent ports) that must not be reachable by machines I do not control.

## Options considered

**A) Separate tailnet for the lab.** Ruled out by a technical limitation: a device can only be connected to one tailnet at a time (switching profile is a toggle, not simultaneity). V0y4g3r and P10n33r could not play over the gaming tailnet and send Wazuh telemetry at the same time.

**B) Single tailnet with ACLs and tags (chosen).** It requires writing policy, but it is the real least-privilege exercise: tagged nodes, user groups, implicit deny.

**C) Bringing the external users' machines into the SIEM ("protecting them").** Ruled out by design, not out of laziness:

- Technically, a Wazuh agent does not protect from outside: it collects logs from the endpoint (processes, sessions, software, activity). "Protecting them" = having total visibility into other people's machines.
- Ethically/legally, that is monitoring third parties: it requires explicit and documented consent, a defined scope, and would make me the custodian of their data.
- For the goal (learning blue team) it adds nothing that three heterogeneous machines of my own do not already give (Linux server, Linux desktop, Windows).

It remains as a possible advanced future phase, with signed consent and a defined scope — the "onboarding a third party" exercise has value, but consent would be the centrepiece.

## Decision

Single tailnet. St4t10n joins as a tagged node (`tag:lab-server`), reachable only from V0y4g3r and P10n33r on the ports of the access matrix. Gaming is preserved with a single symmetric group rule (Barony's port). External users are left with no route to the lab, and the lab with no route to them.

## Consequences

- (+) Verifiable segmentation: St4t10n does not even see the external nodes in its netmap.
- (+) Gaming is left untouched; a single rule covers it whoever hosts.
- (−) Policy maintenance: new games or port changes require editing the ACL. Accepted: it is the same trade-off as in any least-privilege network.
- (−) The policy lives in the Tailscale console: versioned copy in this repo after each change.
