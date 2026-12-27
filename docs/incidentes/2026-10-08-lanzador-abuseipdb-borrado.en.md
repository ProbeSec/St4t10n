# Incident — The Wazuh upgrade deleted the AbuseIPDB integration launcher

**Date:** 2026-10-08 · **System:** St4t10n · **Impact:** alerts without reputation enrichment for ~40 minutes · **Detection:** review of the manager log after the 4.14.6 → 4.14.8 upgrade

## Symptom

After upgrading the manager, `ossec.log` showed (time in UTC):

```
2026/10/08 13:25:56 wazuh-integratord: ERROR: Unable to enable integration for: 'custom-abuseipdb'. File not found inside 'integrations'.
```

The time matched exactly the startup of the new manager: the error was caused by the upgrade.

## Diagnosis

```bash
sudo ls -la /var/ossec/integrations/
sudo find / -xdev -name 'custom-abuseipdb*'
```

- The `custom-abuseipdb.py` script **still existed**.
- Official integrations have **two files**: the code (`slack.py`) and a **launcher** without an extension (`slack`, 1343 bytes) that runs the `.py` of the same name using Wazuh's Python.
- `ossec.conf` references `custom-abuseipdb` (without an extension). **The launcher had disappeared** with the upgrade.

Before copying an official launcher, it was verified that they are generic:

```bash
sudo md5sum /var/ossec/integrations/slack /var/ossec/integrations/virustotal /var/ossec/integrations/pagerduty
# d75e1e510f5da12c43d51c84afc9c58d en los tres
```

## Solution

```bash
sudo cp /var/ossec/integrations/slack /var/ossec/integrations/custom-abuseipdb
sudo chown root:wazuh /var/ossec/integrations/custom-abuseipdb
sudo chmod 750 /var/ossec/integrations/custom-abuseipdb
sudo systemctl restart wazuh-manager
```

Result: `wazuh-integratord: INFO: Enabling integration for: 'custom-abuseipdb'`. Verified on 2026-10-28 by results: alerts 100010/100011 being generated again.

## Root cause

The custom files lived in `/var/ossec/integrations/`, a directory **managed by the package**. It is the same pattern as the heap in `jvm.options` and Phase 5.2's `disable_scan_manager`: a custom setting in a place controlled by the vendor.

## Preventive actions

- After every Wazuh upgrade: `sudo grep -i integratord /var/ossec/logs/ossec.log | tail` as a fixed verification step.
- Copy of the script and the launcher outside the managed directory (`/root/`).
- Documented in the upgrade procedure of [Phase 5.3](../fase-5.3-mantenimiento-actualizacion.en.md).

**What I learned.** The upgrade deleted the launcher because it lived in a directory managed by the package. Whatever I customise inside `/var/ossec` (integrations, rules and configuration) must have a copy outside, and after every upgrade the log has to be checked. The hold controls when I upgrade, but it replaces neither the copy nor the verification.

![Alert 100010: attacking IP enriched with AbuseIPDB (score 100 out of 100).](../img/03-alerta-abuseipdb.png)

*Alert 100010: attacking IP enriched with AbuseIPDB (score 100 out of 100).*

## References

- Wazuh. *Integration with external APIs (custom integrations)*. https://documentation.wazuh.com/current/user-manual/manager/integration-with-external-apis.html
- Wazuh. *Upgrading the Wazuh central components*. https://documentation.wazuh.com/current/upgrade-guide/upgrading-central-components.html
