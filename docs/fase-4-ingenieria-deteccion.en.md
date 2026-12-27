# Phase 4 — Detection engineering

**Goal:** move from *operating* a SIEM that observes to *doing detection engineering* on it: understand how an alert is generated, analyse the SSH sensor's real attacks, write custom rules, make use of the MITRE mapping, and close the loop with automatic response. It is the phase that turns the homelab from "I installed Wazuh" into "I operate a SOC".

> A phase of continuous work by nature. All five blocks are implemented; detection engineering is not "finished", it is iterated.

## Block 1 — The rule engine

Processing chain of a log in Wazuh:

```
raw log → decoder (extracts fields) → rule (evaluates fields, assigns level and groups) → alert
```

Lab tool: `sudo /var/ossec/bin/wazuh-logtest` — lets you paste a log line by hand and see the three phases without touching production.

Real example analysed (`Invalid user androsmeda from 157.245.50.190`):

- **Phase 1 (pre-decoding):** recognises the syslog structure (timestamp, hostname, program_name=sshd).
- **Phase 2 (decoding):** the `sshd` decoder extracts named fields — `srcip`, `srcport`, `srcuser`. This is what makes later aggregation and correlation possible.
- **Phase 3 (rules):** fires rule **5710**, level 5, groups `authentication_failed`/`invalid_login`, and already comes with a MITRE mapping (`T1110.001` Password Guessing).

Key limitation of logtest: **it analyses each line in isolation, with no memory between events.** That is why it cannot test temporal correlation rules (which do need persistent state, available only in the real engine).

The decoder turns a line of text into **named fields**, such as the source IP or the user. Rules evaluate those fields, and thanks to them it is possible to group in dashboards and correlate events, for example several failures from the same IP. If the decoder does not extract a piece of data, for the SIEM it is as if it did not exist.

## Block 2 — Attacker analysis and dashboard

From manual `grep` to systematic analysis. Six visualisations built on `wazuh-alerts-*`, all filtered by `rule.groups: "authentication_failed"`:

| Visualisation | Type | Key field | What it reveals |
|---|---|---|---|
| Top 10 attacking IPs | Data Table | `data.srcip` | Repeat offenders by volume |
| Top 10 usernames tried | Data Table | `data.srcuser` | What the campaigns are after |
| Attacks over time | Line | `timestamp` (date histogram) | Temporal pattern / automation |
| Attack origin | Coordinate Map | `GeoLocation.location` | Geographic distribution |
| Origin by country | Pie | country (GeoIP) | Split by region |
| Persistent attacker alerts | Metric | `rule.id: 100001` | Watch the custom detection |

Assembled into a single dashboard (`Dashboard Principal`) with a shared time filter and cross-interactivity (clicking an IP filters all the panels → pivoting on an indicator, a basic investigation gesture in a SOC).

### Analysis findings

- **Usernames reveal the campaign.** The most-tried usernames point to specific services: AI agent accounts (`claude`, `openclaw`), ERPNext (`frappe`) and Ubiquiti devices (`ubnt`). The bots do not limit themselves to generic accounts: they look for installations of specific software with weak or default credentials. A username is a clue to what the attacker wants.
- **Blind spot with `root`.** `root` did not appear among the most-tried usernames, and at first I attributed it to `PermitRootLogin no`. On checking it with `wazuh-logtest` (4.14.8) I saw that the connection close of an existing user falls into rule 5722 (level 0), with no alert and no user extracted, whereas a non-existent user also generates 5710. The panel was not counting those attempts against `root`.
- **Temporal pattern:** dense and constant attack with a reproducible dip (~18:00–21:30) — hypothesis: botnet cycle or the operator's time zone.
- **Geography = show, not action.** The map is eye-catching (attackers on 6 continents; dominant red dot in Romania, ~4000+ attempts) but **an IP's geolocation says where the machine is, never where the attacker is** — they are almost always rented VPSs or compromised machines used as a springboard. The map is good for reports; the IP/username tables are good for defending yourself.

![Dashboard of the real SSH (90 days): attacks drop to zero when public access is removed and port 22 is handed to Cowrie.](img/05-dashboard-ssh-90d.png)

*Dashboard of the real SSH (90 days): attacks drop to zero when public access is removed and port 22 is handed to Cowrie.*

## Block 3 — Custom rule: persistent attacker

Study of the native rule **5712** (brute force) as a model — its three correlation ingredients:

- `frequency="8"` + `timeframe="120"` → how many events in how much time
- `<if_matched_sid>5710</if_matched_sid>` → built on top of the child rule
- `<same_source_ip />` → all 8 from the *same* IP (without this, 8 different IPs would give a false positive)
- Result: `level="10"` (vs 5 for an isolated attempt) — Wazuh distinguishes "an attempt" from "an attack".

Custom rule written in `/var/ossec/etc/rules/local_rules.xml` (user file, separate from the system ruleset so that it survives upgrades). It detects the **long-term persistent attacker** that flies under the radar of 5712 (short bursts):

```xml
<group name="local,syslog,sshd,">
  <rule id="100001" level="12" frequency="3" timeframe="3600" ignore="600">
    <if_matched_sid>5712</if_matched_sid>
    <same_source_ip />
    <description>SSH: atacante persistente - IP con multiples rafagas de fuerza bruta en 1 hora</description>
    <mitre><id>T1110</id></mitre>
  </rule>
</group>
```

Design decisions (my own criteria, defensible in an interview):

- **ID 100001+**: range reserved for the user; 0–99999 belongs to the system and an upgrade could collide. Same principle as keeping `local_rules.xml` separate.
- **level 12** (above the 10 of 5712, below 14–15): persistent is more serious than a burst, but headroom is left for the critical (e.g. a *successful* login after brute force).
- **frequency 3 on top of 5712**: 3 bursts ≈ 24 accumulated failures. Enough to state "this is no coincidence, it is someone coming back".
- **Chained to 5712, not to 5710**: avoids competing for the same events and detects long-term recurrence, not the one-off burst.

Validation with `wazuh-logtest -v` (syntax) → `systemctl restart wazuh-manager` (production). The correlation cannot be tested in logtest (no memory between lines); the rule is left hunting real attackers.

## Block 4 — MITRE ATT&CK

Mapping built in as standard: alerts already arrive tagged with technique/tactic. Examples observed in real data:

- `T1110.001` (Password Guessing) → isolated SSH attempt
- `T1110` (Brute Force) → burst / persistent rule
- `T1055.003` / `T1055.012` (Process Injection) → Windhawk events on V0y4g3r (see the triage note below)

The framework's escalation mirrors that of the attack: one attempt is "password guessing"; eight in a row is "brute force".

### The Windhawk thread (recurring triage)

Windhawk (a Windows customiser that injects DLLs into processes) showed up as a benign true positive **three times**, each detected by a different Sysmon source: invalid DLL signature, file creation (eid11), and CreateRemoteThread/injection (eid8, T1055). It illustrates level 1 triage: what was detected? → what software explains it? → did I install it? The detection is always technically correct; the context resolves it.

## Block 5 — Active response

Closing the loop: from detecting to **responding automatically**. `firewall-drop` command (bans the IP at firewall level, with auto-release by timeout), tied to the custom rule 100001:

```xml
<active-response>
  <command>firewall-drop</command>
  <location>local</location>
  <rules_id>100001</rules_id>
  <timeout>600</timeout>
</active-response>
```

### Safety of the automatic response (first things first, always)

The central risk of any automatic response is **false positive → ban → self-lockout**: the worst case is banning yourself from the server you administer. Safeguards applied:

- **Whitelist** (`<white_list>` in `<global>`): 127.0.0.1 + the fleet's tailnet IPs (St4t10n, P10n33r, V0y4g3r). These IPs are never banned — verified in the manual test, where the active response runs `check_keys` against the whitelist *before* acting.
- **timeout 600s**: temporary ban, not permanent. A false positive corrects itself in 10 minutes.
- **Only fires with 100001**, not with generic brute force (see [ADR-003](adr/ADR-003-fail2ban-vs-wazuh-active-response.en.md)).
- **Architectural safety net:** administration over Tailscale in addition to public port 22. A self-ban of the home public IP (dynamic, cannot be whitelisted) always leaves the tailnet route open. The Phase 1 network design turns out to be the active response's anti-lockout insurance.

### Note on the test

The manual test (`echo JSON | firewall-drop`) validates script + parsing + whitelist lookup, but **not the actual ban**: firewall-drop talks over stdin with `wazuh-execd` (which confirms the whitelist), and that counterpart only takes part in triggers from a real alert. The manual test shows `check_keys` + `Cannot read input from stdin` — correct behaviour, not a failure. Full validation requires a real trigger of 100001.

The three errors taught me to validate the configuration before restarting, to check that a guide matches my version and to respect the order of definitions. Wazuh refusing to start is preferable to it starting while ignoring part of the configuration: a visible failure gets fixed, a detection that fails silently gives a false sense of security.

## Real case: detection and response

On 7 November 2026, a burst against `admin` from `203.124.40.82` triggered rule **100001** (level 12) and, about 2 seconds after the burst, the *active response* blocked the IP (rule 651).

![Alert 100001: persistent attacker (MITRE T1110).](img/06-alerta-100001.png)

*Alert 100001: persistent attacker (MITRE T1110).*

## Phase closure

- [x] Rule engine understood (decoder → rule)
- [x] 6 visualisations + `Dashboard Principal` dashboard
- [x] Custom rule 100001 in production
- [x] MITRE mapping put to use
- [x] Active response armed with whitelist and timeout
- Snapshot `st4t10n-fase4-deteccion`: ruled out by the Phase 5.3 snapshot policy.
- [x] Real trigger of 100001 and automatic ban (7 November 2026)
