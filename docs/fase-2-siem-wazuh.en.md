# Phase 2 — SIEM: single-node Wazuh tuned for 8 GB

**Goal:** deploy the full Wazuh 4.14.6 stack (all-in-one) on the CX33, with memory deliberately sized so that four components can coexist in 8 GB, and a data retention policy from day 1.

## 1. Anatomy of the stack

Single-node "Wazuh" is four pieces cooperating:

| Component | Function | Approx. usage |
|---|---|---|
| Wazuh manager | Receives events from the agents, applies detection rules, decides what is an alert | ~1 GB |
| Wazuh indexer | Fork of OpenSearch (2.19, itself a fork of Elasticsearch): stores the alerts and makes them searchable | 2 GB heap + cache |
| Wazuh dashboard | Web interface (HTTPS 443) on top of the indexer | ~0.8 GB |
| Filebeat | Ships the alerts from the manager to the indexer | ~0.2 GB |

## 2. Memory model and heap sizing

The indexer is the critical piece for RAM for two reasons:

1. **Inverted index:** a search engine does not search *in* the data; it builds structures similar to a book's analytical index that live in memory. Searching millions of events in milliseconds is possible because the product itself resides in RAM.
2. **JVM with a fixed heap:** the indexer runs on a JVM, which reserves its full heap at startup (`-XX:+AlwaysPreTouch` even touches it page by page) and lives inside it. If it is not set, it sizes itself without knowing that there are three more tenants on the machine.

**Counterintuitive rule:** more heap is not better. Index files on disk are read through the OS page cache — memory *outside* the heap — and Lucene is designed to lean on it. Maximum recommended heap: half of the RAM available to the indexer.

Budget for the CX33 (8 GB): OS ~0.7 + manager ~1 + dashboard ~0.8 + Filebeat ~0.2 → ~5 GB left for indexer and cache → **2 GB heap** (`-Xms2g -Xmx2g`, equal to avoid JVM resizing = ingestion pauses).



## 3. Installation

```bash
curl -sO https://packages.wazuh.com/4.14/wazuh-install.sh
less wazuh-install.sh          # inspección antes de ejecutar como root
sudo bash ./wazuh-install.sh -a
```

Download → inspect → run pattern, instead of `curl | sh`. The inspection proved decisive: it made it possible to detect the sizing bug documented in the [phase incident](incidentes/2026-07-16-bug-heap-instalador-wazuh.en.md).

The installer generates self-signed TLS certificates for communication between components and credentials in `wazuh-install-files.tar` (**sensitive material: kept out of the repo**, passwords go to the password manager).

## 4. Installer bug: miscalculated heap

The 4.14.6 installer intends to apply "heap = RAM/2" but divides a non-existent variable (`ram_mb` instead of `ram_gb`); in bash an undefined variable is worth 0 in arithmetic, the fallback kicks in and **everyone gets a 1024m heap** regardless of their hardware. Verified on this system and corrected to the budgeted 2 GB:

```bash
sudo sed -i 's/^-Xms1024m/-Xms2g/; s/^-Xmx1024m/-Xmx2g/' /etc/wazuh-indexer/jvm.options
sudo systemctl restart wazuh-indexer
```

Full analysis: [incident 2026-07-16](incidentes/2026-07-16-bug-heap-instalador-wazuh.en.md).

## 5. Verification

Final state validated at three levels:

- **Memory** (`free -h`): 3.4 GB in processes, 4.3 GB in buff/cache (page cache working for Lucene — it is not "spent" memory), 4.2 GB available. The split matches the budget.
- **Ports** (`ss -tlnp`): 9200 only on 127.0.0.1 (the indexer talks to nobody outside); 1514/1515/443 listen on 0.0.0.0 — **the only barrier between the dashboard and the internet is the ufw rule bound to `tailscale0`** (Phase 1). Defence in depth in action: the service knows nothing about a secure network, the firewall enforces it.
- **Services** (`systemctl status`): manager, indexer and dashboard active/running.

Dashboard access verified from the fleet via tailnet IP. First immediate operational result: **321 alerts in 24 h without any agent deployed** — the manager monitors itself (internal agent 000) and the sensor's real SSH attacks already appear as classified alerts in Threat Hunting.

## 6. Self-signed certificate: why the browser warning is acceptable here

The key question in TLS is not "is it encrypted?" but "who am I encrypting with?". The warning points to an identity that a CA cannot verify — the risk of an impostor on the path.

In this scenario that risk has nowhere to materialise: (1) the certificate's identity was verified through an alternative channel — its generation was witnessed on the machine itself during installation; (2) the home↔Nuremberg connection travels entirely inside Tailscale's WireGuard tunnel, encrypted and authenticated end to end before TLS comes into play: a man-in-the-middle would have to be inside the tailnet, which would already imply a compromised node (another threat model). On a public website, without a tunnel of one's own and with dozens of intermediate hops, the CA's endorsement is the only defence against the impostor — which is why the same warning is an alarm there.

Optional improvement pending: import `root-ca.pem` into the fleet's browsers (a home-made version of a corporate internal CA) so as not to normalise clicking "accept the risk".

## 7. Index retention (ISM policy)

Wazuh creates one alert index per day and deletes none by default; a full disk on an indexer locks the cluster into read-only. ISM policy applied — a state machine: indices are born in `hot` and after 90 days transition to `delete`:

```json
{
  "policy": {
    "description": "Retencion 90 dias para alertas Wazuh",
    "default_state": "hot",
    "states": [
      {"name": "hot", "actions": [], "transitions": [
        {"state_name": "delete", "conditions": {"min_index_age": "90d"}}]},
      {"name": "delete", "actions": [{"delete": {}}], "transitions": []}
    ],
    "ism_template": {"index_patterns": ["wazuh-alerts-*"], "priority": 1}
  }
}
```

The `ism_template` applies it automatically to new indices; it was attached manually to the pre-existing ones (Index Management → Indices → Apply policy).

## Phase closure

- [x] Stack operational with 2 GB heap verified on the JVM command line
- [x] Dashboard reachable only via the tailnet
- [x] 90d retention policy active
- [x] Hetzner snapshot: `st4t10n-fase2-wazuh`
