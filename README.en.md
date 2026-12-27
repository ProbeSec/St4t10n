# St4t10n: cybersecurity homelab (SOC / Blue Team)

[Versión en español](README.md)

**St4t10n** is my cybersecurity homelab: an internet-facing server running a honeypot (**Cowrie**) and a free, open-source SIEM (**Wazuh**).

When a bot attacks it, Wazuh detects it and stores its IP, the usernames it tries and, thanks to Cowrie, what it does once inside: which commands it runs and what it tries to download.

I was surprised by how many bots are constantly attacking, a threat many people are not aware of, and I enjoy being able to see what they do and analyse how they work.

![90 days of activity in Wazuh](docs/img/00-resumen-90d.png)

| Last 90 days (as of 27 December 2026) | |
|---|---|
| Total alerts | 222,404 |
| Authentication failures | 56,087 |
| Level 12 or higher alerts | 1,916 |
| Monitored machines | 3 (Linux server, Fedora laptop, Windows desktop with Sysmon) |

## Architecture

```mermaid
flowchart TB
    bots["Internet bots"]
    abuse["AbuseIPDB"]

    subgraph vps["St4t10n: VPS Hetzner CX33, Ubuntu 24.04"]
        cowrie["Cowrie (Docker)<br/>SSH honeypot"]
        wazuh["Wazuh 4.14.8<br/>manager + indexer + dashboard"]
        app["JustHireMeAlready (Docker)"]
    end

    subgraph tailnet["Private tailnet (Tailscale + ACLs)"]
        v["V0y4g3r: Windows 11 + Sysmon"]
        p["P10n33r: Fedora KDE"]
    end

    bots -- "public 22/tcp" --> cowrie
    cowrie -- "cowrie.json" --> wazuh
    wazuh -- "IP reputation" --> abuse
    v -- "agent 1514/1515 · web 443 · SSH 2222" --> vps
    p -- "agent 1514/1515 · web 443 · SSH 2222" --> vps
```

- **Public port 22 is the honeypot.** My real SSH listens on 2222 and is reachable only over the tailnet, with a key.
- **Docker bypasses `ufw`:** ports published by a container do not go through its rules. Outbound traffic from the Cowrie container is blocked in the `DOCKER-USER` chain.

## Main case: detect and respond

On 7 November 2026, a single IP fired a burst of attempts against `admin`. My rule **100001** (persistent attacker, level 12, MITRE T1110) triggered and, about 2 seconds after the burst, active response blocked the IP at the firewall.

![Rule 100001 alert](docs/img/06-alerta-100001.png)

The rule had gone weeks without triggering. I kept it because it detects a specific pattern and has a response attached to it: [ADR-004](docs/adr/ADR-004-100001-modelo-amenaza-vs-trafico-real.en.md).

## What the bots do

- **They plant their SSH key.** The `mdrfckr` campaign writes to `authorized_keys` so it can get back in. The file SHA-256 stays the same across IPs, so the events can be grouped (rule 100105, MITRE T1098.004).
- **They deliver the same payload from several IPs.** Four different addresses uploaded the same pair of files.
- **They fingerprint the machine.** The most frequent command is `uname -s -v -n -r -m`.
- **They hunt for specific software.** On the real SSH service they tried usernames such as `claude`, `openclaw`, `frappe` or `ubnt`.

![Cowrie dashboard, 7 days](docs/img/01-cowrie-dashboard-7d.png)

Every serious alert is enriched with the IP reputation:

![Alert enriched with AbuseIPDB](docs/img/03-alerta-abuseipdb.png)

## Phases

| Phase | Content |
|---|---|
| [0](docs/fase-0-hardening-base.en.md) | Base VPS hardening |
| [1](docs/fase-1-plano-de-red.en.md) | Network layer: Tailscale, ACLs and per-interface ufw |
| [2](docs/fase-2-siem-wazuh.en.md) | Single-node Wazuh tuned for 8 GB of RAM, with 90-day retention |
| [3](docs/fase-3-agentes.en.md) | Linux and Windows (Sysmon) agents |
| [4](docs/fase-4-ingenieria-deteccion.en.md) | Detection engineering: rules, MITRE ATT&CK and active response |
| [5.1](docs/fase-5.1-threat-intel-abuseipdb.en.md) | Alert enrichment with AbuseIPDB |
| [5.2](docs/fase-5.2-gestion-vulnerabilidades.en.md) | Vulnerability management |
| [5.3](docs/fase-5.3-mantenimiento-actualizacion.en.md) | Maintenance and upgrades |
| [5.4](docs/fase-5.4-honeypot-cowrie.en.md) | Cowrie honeypot |

## Decisions and incidents

| Document | In one line |
|---|---|
| [ADR-001](docs/adr/ADR-001-tailnet-unica-segmentada-con-acls.en.md) | A single tailnet, segmented with ACLs |
| [ADR-002](docs/adr/ADR-002-ssh-publico-como-sensor.en.md) | Public SSH as a sensor (superseded by ADR-005) |
| [ADR-003](docs/adr/ADR-003-fail2ban-vs-wazuh-active-response.en.md) | Splitting banning duties between fail2ban and Wazuh |
| [ADR-004](docs/adr/ADR-004-100001-modelo-amenaza-vs-trafico-real.en.md) | The rule that would not fire: threat model vs real traffic |
| [ADR-005](docs/adr/ADR-005-cowrie-sustituye-sensor-sshd.en.md) | Cowrie replaces real SSH as the sensor |
| [Empty keyring](docs/incidentes/2026-07-16-keyring-gpg-vacio.en.md) | Tailscale install failed because of an empty GPG key |
| [Installer heap](docs/incidentes/2026-07-16-bug-heap-instalador-wazuh.en.md) | Memory sizing bug in the Wazuh installer |
| [XML errors](docs/incidentes/2026-08-27-tres-errores-xml-ossec-conf.en.md) | Three ways to stop Wazuh from starting |
| [Broken integration](docs/incidentes/2026-10-08-lanzador-abuseipdb-borrado.en.md) | An upgrade deleted the AbuseIPDB launcher |
| [UID collision](docs/incidentes/2026-12-16-uid-cowrie-colision-indexer.en.md) | Cowrie would have shared a user with the SIEM data |

## Hosted services

- [JustHireMeAlready](https://github.com/ProbeSec/JustHireMeAlready): my job application tracker (Python and SQLite), running in Docker and reachable only over the tailnet.

## What I learned

- Validate the configuration before restarting: a visible failure gets fixed, a silently failing detection gives a false sense of security.
- Keep a copy of whatever I customise and check the log after every upgrade.
- Before creating a detection, ask myself what I will do when it fires.

## To do

- Upgrade Wazuh to 4.14.11 and update the laptop agent.
- New rules: uploaded files, `direct-tcpip` tunnels and password changes.

## References

- Wazuh official documentation: https://documentation.wazuh.com/
- Cowrie: https://github.com/cowrie/cowrie
- Docker, *Packet filtering and firewalls*: https://docs.docker.com/engine/network/packet-filtering-firewalls/
- Tailscale documentation: https://tailscale.com/kb
- MITRE ATT&CK: https://attack.mitre.org/
- AbuseIPDB: https://www.abuseipdb.com/

---

*Mauro Vento · [GitHub](https://github.com/ProbeSec)*
