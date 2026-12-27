# Incident — Three ways to break Wazuh's startup by editing ossec.conf

**Date:** 2026-08-27 · **System:** St4t10n · **Impact:** manager down between edits (data not affected) · **Interest:** didactic collection of XML parsing errors

In a single session (GeoIP + active response) the three typical ways in which an edit of `ossec.conf` prevents the manager from starting all appeared. All three share a root cause: **Wazuh's XML parser is literal and unforgiving; it prefers not to start rather than misinterpret.**

## Error 1 — Deprecated tag

Adding `<geoip_db_path>` in `<global>` to enable geolocation. Result:

```
ERROR: (1226): Error reading XML file 'etc/ossec.conf' (line 0)
```

**Cause:** the GeoIP configuration in `ossec.conf` (`geoip_db_path` + `use_geoip`) has been **deprecated since v2.0** and only works when compiling from source with `LIBGEOIP_ENABLED`. In modern Wazuh, geo-enrichment is done by the **indexer** (ingest pipeline), not the manager — and in all-in-one it comes enabled as standard (the `GeoLocation` field was already in the alerts without configuring anything). Lesson: check the documentation for the current version, do not follow recipes from old forums.

## Error 2 — Use before definition

Placing `<active-response>` (which uses the `firewall-drop` command) higher up in the file than where `<command><name>firewall-drop</name>` is defined. Result:

```
ERROR: (1303): Invalid command 'firewall-drop' in the active response.
```

**Cause:** Wazuh parses from top to bottom; the command must be **defined before it is used**. Same principle as "function used before it is declared". Solution: move the `<active-response>` below the definition of the `<command>` (in the place of the commented-out template that ossec.conf ships as an example).

## Error 3 — Closing tag that does not match

When rewriting the block, the opening was left as `<active-response>` and the closing as `</active_response>` (underscore vs normal hyphen). Result:

```
ERROR: (1226): Error reading XML file 'etc/ossec.conf' (line 0)
```

**Cause:** in XML the closing tag must be **identical character by character** to the opening one. `-` ≠ `_`, so for the parser an `<active-response>` was left open and unclosed → malformed document. The "line 0" is Wazuh saying "the XML does not add up as a whole", not the literal line.

## Cross-cutting lessons

- **XML vs HTML:** both are markup languages, but XML is strict where HTML is lenient. A browser guesses; the XML parser rejects. Wazuh chose it on purpose — better not to start than to misinterpret the security config.
- **Validate before restarting, always:** `sudo /var/ossec/bin/wazuh-logtest -v` loads the config and reports syntax errors *without* taking down the service. Restarting blindly is what turns a typo into downtime. (Note: logtest is interactive — do not chain it with `&&`, it hangs waiting for input.)
- **A commented-out block (`<!-- -->`) starts without error but does nothing:** the worst failure, the silent one. "It starts" does not prove "it works" — you have to verify the effect, not just the service status.
- **Diagnosis:** `sudo tail /var/ossec/logs/ossec.log` gives the real error with its code; `grep -n` on the file locates unbalanced tags by line number. Read the error (and its timestamp, so as not to confuse attempts) before touching anything.
