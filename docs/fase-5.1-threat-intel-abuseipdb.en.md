# Phase 5.1 — Threat Intelligence: enrichment with AbuseIPDB

> **Note (27-12-2026):** rule 100001 fired on 7 November 2026 (see [ADR-004](adr/ADR-004-100001-modelo-amenaza-vs-trafico-real.en.md)).

**Goal:** have Wazuh automatically query the reputation of attacking IPs in AbuseIPDB and add the result to the alerts, turning "IP X failed login" into "IP X, confirmed bot with 100/100 reputation, Mexican residential ISP, failed login". First step of Phase 5 — chosen for being low risk and for teaching the custom integration mechanism that Cowrie later reuses.

## Design decision: which alerts to enrich?

Constraint: AbuseIPDB's free plan gives **1,000 queries/day**. Enriching every SSH attempt (rule 5710, thousands/day) would exhaust the quota in minutes.

The original ADR (phase 4) proposed tying the enrichment to rule **100001** (persistent attacker). But it was discovered (see [ADR-004](adr/ADR-004-100001-modelo-amenaza-vs-trafico-real.en.md)) that 100001 does not fire with the current distributed traffic. Solution adopted: **tie the enrichment to an alert level (≥ 10)** instead of a specific rule. That way it only queries serious alerts (few), respects the quota, and does not depend on a specific rule firing. A variant of the principle "only enrich what matters", adapted to the reality of the traffic.

## Pipeline architecture (5 stages)

```
alert (level ≥10) → integratord filters it → runs the custom script
  → script queries AbuseIPDB API → sends enriched JSON to the Wazuh socket
  → JSON_Decoder parses the fields → rule 100010/100011 fires → enriched alert
```

## Components

### 1. Integration script — `/var/ossec/integrations/custom-abuseipdb.py`

Wazuh conventions (not guessable, documented):
- Name with the `custom-` prefix (mandatory for user integrations).
- Wazuh invokes it passing: `argv[1]` = path to the alert's JSON file, `argv[2]` = api_key (from ossec.conf), `argv[3]` = hook_url (not used).
- Permissions: `chown root:wazuh` + `chmod 750` (Wazuh runs as the `wazuh` user).
- Uses Wazuh's embedded Python (`/var/ossec/framework/python/bin/python3`), which already ships `requests`.

Script logic:
1. Reads and parses the alert file.
2. Extracts `data.srcip`; if it does not exist (e.g. Sysmon events without an IP), `sys.exit(0)` — spends no quota.
3. Queries `https://api.abuseipdb.com/api/v2/check` with the IP and `maxAgeInDays=90`.
4. Keeps the chosen fields: `abuseConfidenceScore`, `totalReports`, `numDistinctUsers`, `isp`, `usageType`, `lastReportedAt`.
5. Sends the enriched JSON to the socket `/var/ossec/queue/sockets/queue` with the format `1:abuseipdb:{json}` (queue type 1 = local log/integration).

Selected fields and why (analyst criteria): score (verdict at a glance), total_reports + distinct_users together (credibility of the verdict — 12,986 reports from 262 sources ≠ from 1 source), isp + usage_type (attribution: residential=compromised machine vs datacenter=malicious VPS), last_reported (is it still active?).

### 2. Integration block — `ossec.conf`

```xml
<integration>
  <name>custom-abuseipdb</name>
  <api_key>REDACTADO</api_key>
  <level>10</level>
  <alert_format>json</alert_format>
</integration>
```

`<level>10</level>` is the design decision above. **The API key turns ossec.conf into a file with a credential — never to the public repo.**

Verifying that it loaded: `wazuh-control status | grep integratord` must go from `not running` to `running` (integratord only starts when an integration is configured).

### 3. Rules — `local_rules.xml`

```xml
<group name="threat_intel,abuseipdb,">
  <rule id="100010" level="12">
    <field name="integration">abuseipdb</field>
    <field name="abuseipdb.score">100</field>
    <description>AbuseIPDB: IP con reputacion maxima de abuso ($(abuseipdb.queried_ip)) - $(abuseipdb.isp)</description>
  </rule>
  <rule id="100011" level="8">
    <field name="integration">abuseipdb</field>
    <description>AbuseIPDB: enriquecimiento de reputacion IP ($(abuseipdb.queried_ip))</description>
  </rule>
</group>
```

- 100010 (level 12): only if `abuseipdb.score` = 100 (maximum abuse reputation). A big alert for the worst case.
- 100011 (level 8): general catch-all for any other enrichment.
- `$(campo)` inserts the real value into the alert's headline — the analyst sees IP and ISP without opening the event (analyst UX).

## Debugging incident (valuable for the portfolio)

When testing, the enrichment did not generate an alert even though everything looked correct. Layered debugging:

1. **Isolate the API query:** run only the AbuseIPDB call with Wazuh's Python → it returned `200` + correct JSON. The "query" half worked.
2. **Check the socket:** it exists (`srw-rw---- wazuh wazuh`), correct path.
3. **Root cause of the first failed attempt:** when testing the script with `sudo`, it ran as root and the event sent to the socket did not become an alert because **the decoder and rule** that would recognise the enriched JSON **were missing**. The script "worked" (no error) but its output fell on deaf ears.
4. **Second finding (decoder):** when adding a custom decoder with `<prematch>`, Wazuh still used its **generic JSON_Decoder** (`name: 'json'`), which beats custom ones for valid JSON logs. The rules with `<decoded_as>abuseipdb</decoded_as>` did not match because the decoder was not called "abuseipdb".
5. **Elegant solution:** instead of fighting the decoder, work *with* the generic JSON_Decoder — change the rules from `<decoded_as>` to `<field name="integration">abuseipdb</field>`. The generic JSON one already extracts that field, so the rule matches. Less code, more robust.

Lesson: when a tool already does part of the work (parsing JSON), hooking into its output is better than duplicating the function with a custom decoder. And validating decoders/rules with `wazuh-logtest` by pasting the event by hand tests the logic without depending on the API or the socket.

## End-to-end verification

Real test (not simulated): run the script by hand with a known IP, wait for processing, and look for the alert:

```bash
echo '{"data":{"srcip":"186.96.145.241"}}' | sudo tee /tmp/test_alert.json
sudo /var/ossec/framework/python/bin/python3 /var/ossec/integrations/custom-abuseipdb.py /tmp/test_alert.json <API_KEY> x
sudo tail -30 /var/ossec/logs/alerts/alerts.json | grep -o '"description":"AbuseIPDB[^"]*"'
```

Result: `"description":"AbuseIPDB: IP con reputacion maxima de abuso (186.96.145.241) - TOTAL PLAY TELECOMUNICACIONES SA DE CV"` — full pipeline confirmed with real data.

## Threat intel data point observed

The top IP (186.96.145.241): score 100/100, **from 3,409 reports to 12,986 in the course of one session** (262 distinct sources), Mexican residential ISP (Total Play), "Fixed Line ISP". Interpretation: a compromised home machine belonging to a user who does not know it, acting as a bot in a massive campaign active right now. The IP is at once victim (the owner) and weapon (the bot).

## Status and pending items

- [x] Script, integration and rules in production; integratord + analysisd running
- [x] Verified end to end with real data
- [ ] Clean up `/tmp/test_alert.json`
- [ ] Hetzner snapshot after this extension
- [ ] (Optional) "IPs by abuse reputation" visualisation in the dashboard
- [ ] Note: with the current distributed traffic, few automatic triggers (level ≥10 scarce); it will activate more with the honeypot or against concentrated attackers



## References

- Wazuh — External API integration: https://documentation.wazuh.com/current/user-manual/manager/manual-integration.html
- Wazuh — Standard message format (socket queue types): https://documentation.wazuh.com/current/development/message-format.html
- AbuseIPDB — CHECK endpoint: https://docs.abuseipdb.com/#check-endpoint
