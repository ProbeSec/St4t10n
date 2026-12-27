# ADR-004 — Rule 100001 does not fire: threat model vs real traffic

**Status:** accepted · **Date:** 2026-08-27 · **Phase:** 4 (review)

## Context

After some 6 weeks of data on the SSH sensor, custom rule **100001** (persistent attacker) shows **0 triggers**. Investigation in Discover: the base rule **5712** (brute force, 8 failures from the same IP in 120s) **has never fired either**. 100001 depends on 5712 (`if_matched_sid`), so if 5712 does not fire, 100001 cannot.

## Analysis

5712 requires **concentration**: 8 failures from the *same* IP in 2 minutes. The real traffic observed is the opposite — **distributed**: thousands of attempts spread across hundreds of IPs, each with few attempts, trickling in over weeks. What does concentrate are the **usernames** (`admin` ~3,955, `androsmeda` ~3,066, `ubuntu` ~2,424), besieged from scattered IPs.

Two causes of the distributed pattern:

1. **fail2ban (Phase 0) prevents bursts.** It bans IPs after a few failures, cutting them off *before* they accumulate 8 attempts in 120s. One layer of defence (fail2ban) makes another (rule 5712) look silent — defence in depth working, not a failure.
2. **"Low and slow" bots.** Many modern bots attack slowly and in a distributed way on purpose, to evade thresholds and bans: few attempts per IP, rotating origin.

**Conclusion:** the threat model assumed when writing 5712/100001 (concentrated, aggressive attacker) does not match the one this environment actually suffers (distributed campaign against common accounts). The mismatch is the finding, not an error in the rule.

## Options considered

**A) Lower the threshold of 5712/100001.** It would capture smaller bursts, but would probably still not catch the distributed pattern. More false positives in exchange for little.

**B) New "besieged user" rule** (X failures against the same `srcuser` from different IPs). It fits the real traffic, but it would be **informative, not actionable**: faced with 5,000 attempts against `admin` from 800 distributed IPs there is no possible action (you do not ban 800 changing IPs, the account is not even used — login is by key). An alert with no associated action is noise for the analyst.

**C) Leave 100001 alone, document the finding (chosen).**

## Decision

Keep 100001 intact. Reasons:

- It is **correct and actionable**: when a concentrated attacker arrives, it fires and active response bans the IP. It is a net for a pattern that is not suffered today but could come.
- An actionable detection that works is not swapped for an informative one that would only add noise. The first question of any detection is "what will I do when it fires?", not "can I detect this?".
- The value lies in the **documented reasoning**, not in forcing a trigger.

## Consequences

- (+) 100001 remains as a valid safeguard for a future change in the attack pattern.
- (+) Complete detection engineering finding for the portfolio: observation → detection of a model/reality mismatch → reasoned decision not to act.
- (−) The dashboard will not show triggers of 100001 while the traffic remains distributed (expected and explained, not a failure).
- Future review: if the attack profile changes to concentrated, or if a separate informative rule for analysis is decided on (option B, explicitly marked as non-actionable), reassess.

**Why leave it alone.** I kept rule 100001 even though it had not fired at that point. It detects a specific pattern, an insistent attacker from a single IP, and has an associated response: banning it. My real traffic was distributed across hundreds of IPs, and an alert about that would not have made it possible to do anything, only add noise. Before creating or changing a detection, the question is what I will do when it fires.

## Update (27-12-2026)

On 7 November rule 100001 fired, with a burst against `admin` from a single IP, and the *active response* blocked it. See the case in [Phase 4](../fase-4-ingenieria-deteccion.en.md).
