# Incident — Heap sizing bug in the Wazuh 4.14.6 installer

**Date:** 2026-07-16 · **System:** St4t10n · **Impact:** none on the service (detected before going operational) · **Interest:** root cause analysis in third-party software

## Context

The Phase 2 plan included auditing the indexer's heap after installation, with the prediction that the installer would apply its "heap = RAM/2" rule → ~4 GB on an 8 GB machine (excessive for an all-in-one). The audit showed something else:

```bash
$ grep -E '^-Xm[sx]' /etc/wazuh-indexer/jvm.options
-Xms1024m
-Xmx1024m
```

Neither the 4 GB of the rule nor a value consistent with the hardware.

## Diagnosis

Through a lucky typo (`curl -s0` instead of `-sO`: the `-0` option is valid — it forces HTTP/1.0 — so curl did not fail and dumped the whole script to stdout), the installer's code was left in plain sight. In `indexer_configure()`:

```bash
ram_gb=$(free -m | awk 'FNR == 2 {print $2}')   # lee la RAM en ram_gb
ram="$(( ram_mb / 2 ))"                          # divide ram_mb, que NO existe

if [ "${ram}" -eq "0" ]; then
    ram=1024;                                     # fallback pensado para otro caso
fi
```

**Root cause:** variable name mismatch (`ram_gb` vs `ram_mb`). In bash arithmetic, an undefined variable is **silently worth 0** — there is no error. 0/2 = 0, the fallback is triggered, and every Wazuh 4.14.6 installation gets a 1024m heap regardless of the hardware.

## Resolution

The correct value for this deployment had already been calculated (2 GB, see [phase 2 §2](../fase-2-siem-wazuh.en.md)):

```bash
sudo sed -i 's/^-Xms1024m/-Xms2g/; s/^-Xmx1024m/-Xmx2g/' /etc/wazuh-indexer/jvm.options
sudo systemctl restart wazuh-indexer
```

Verified on the JVM process's command line (`-Xms2g -Xmx2g`).

## Lessons

- Official software also contains trivial bugs; "the official installer installed it" is no substitute for verifying the result.
- Undefined variables in bash fail **silently** — same pattern as the `A | B` pipeline where B runs even if A fails (see [keyring incident](2026-07-16-keyring-gpg-vacio.en.md)). In bash, the absence of an error is not evidence of correctness.
- Prediction → measurement → discrepancy → root cause: the prior prediction (4 GB) was what turned an "odd" number into a finding. Without a prior hypothesis, 1024m would have seemed normal.
