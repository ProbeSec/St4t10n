# Phase 5.4 — SSH honeypot with Cowrie

**Date:** 2026-12-16 · **System:** St4t10n · **Status:** completed · **Architecture decision:** [ADR-005](adr/ADR-005-cowrie-sustituye-sensor-sshd.en.md)

Until this phase, public port 22 was the server's real SSH, kept as an attack sensor ([ADR-002](adr/ADR-002-ssh-publico-como-sensor.en.md)). That sensor could only record user, IP and result. This phase replaces it with **Cowrie**, a medium-interaction SSH honeypot that lets the attacker into a simulated shell and records passwords, commands and download attempts, and connects that data to Wazuh.

> For sanitisation, in this document `<IP_PUBLICA>` is the server's public IP, `<IP_CASA>` the author's and `100.x.x.x` the tailnet addresses. Attacker IPs are published as indicators (IOCs).

---

## 1. Legal and contractual framework

Before exposing a honeypot, Hetzner's Terms and Conditions (v2.0.0) and its Cloud policies were reviewed, and confirmation was requested from the provider (answer: allowed "as long as it is not excessive").

| Clause | Requirement for the design |
|---|---|
| 5.2: do not compromise third-party networks or operate systems capable of DoS | **The container cannot initiate connections to the internet** |
| Cloud policies: mining, scanning other people's networks or spoofing IPs prohibited | Outbound blocking + CPU and RAM limits |
| 8.3: mining prohibited | Resource limits; Cowrie emulates, it does not execute |
| 2.7: blocking without notice if the infrastructure is harmed | Resource limits |
| 5.1: server security is the customer's responsibility | Isolation from the SIEM and the tailnet |
| 6.2: third parties' personal data | Publish statistics, not credential dumps |

Conclusion: the rules regulate what **leaves** the server, not what comes in. Being attacked breaches nothing; the honeypot attacking others does.

---

## 2. Part A — Taking the real SSH off the internet

### 2.1 Decision

The real SSH does not need to be on the internet: administration is already done over the tailnet. It becomes **reachable only over Tailscale**, and public port 22 is freed for Cowrie.

Two ways of closing it to the public:

| Option | After an automatic reboot (04:30 UTC) |
|---|---|
| `sshd` listens only on the tailnet IP | If `sshd` starts before Tailscale, the IP does not exist, `sshd` fails and there is no SSH until someone logs in via the console |
| **`sshd` on port 2222 on all interfaces, filtered by ufw** (chosen) | `sshd` always starts; ufw decides who gets through |

### 2.2 Rescue routes verified before touching anything

1. SSH over the tailnet (`ssh mauro@st4t10n`; `$SSH_CONNECTION` showed `100.x.x.x` IPs).
2. **Hetzner web console**: depends on neither SSH nor Tailscale. You log in with the user's password (the "key only" rule belongs to `sshd`, it does not apply to the console).

Migration order: check both routes → open the new port → move `sshd` → test a new session **without closing the current one** → close the old port.

### 2.3 Changing the port on Ubuntu 24.04

```bash
sudo ufw allow in on tailscale0 to any port 2222 proto tcp comment 'SSH admin: solo tailnet'
echo "Port 2222" | sudo tee /etc/ssh/sshd_config.d/10-puerto.conf
sudo sshd -t                                   # validar sin aplicar
sudo sshd -T | grep -iE '^(port|listenaddress)'   # configuración efectiva: 2222
sudo systemctl daemon-reload
sudo systemctl restart ssh.socket
sudo ss -tlnp | grep -E ':(22|2222)\s'        # escucha systemd en 2222; el 22 desaparece
```

On Ubuntu 24.04 `sshd` uses **socket activation**: it is systemd (`ssh.socket`) that listens on the port and starts `sshd` when a connection arrives. After changing `Port`, restarting the service is not enough: the socket has to be regenerated and restarted.

### 2.4 Tests and a two-layer diagnosis

| Test (from V0y4g3r) | Expected | Result |
|---|---|---|
| `ssh -p 2222 mauro@st4t10n` (tailnet) | Log in | ❌ **Timeout** |
| `ssh -p 2222 mauro@<IP_PUBLICA>` | Timeout | ✅ Timeout |
| `ssh mauro@<IP_PUBLICA>` (22) | Refused | ✅ Refused |

- **Refused**: the packet arrives, the firewall lets it through and there is no program listening; the system replies actively.
- **Timeout**: something silently drops the packet along the way.

ufw allowed 2222 on `tailscale0`, so the block was in another layer: the **Tailscale ACL** (Phase 1) only allowed 22, 443, 1514 and 1515 towards `tag:lab-server`. Once 2222 was added to the ACL, the connection worked. Defence in depth working as designed: both layers had to be opened.

Afterwards:

```bash
sudo ufw delete allow 22/tcp
```

Public port 22 went from *refused* to *timeout*: now it answers nothing, and does not reveal that the port exists. Port 22 was also removed from the Tailscale ACL so that my own machines do not end up connecting to the honeypot by mistake.


### 2.5 fail2ban disabled

Its only jail was `sshd`. With SSH reachable only over the tailnet, it protected nothing and added a risk: banning the administrator's own tailnet IP after several key failures.

```bash
sudo systemctl disable --now fail2ban
systemctl is-active fail2ban    # inactive: no funciona ahora
systemctl is-enabled fail2ban   # disabled: no arrancará tras reiniciar
```

This modifies the coordination decided in [ADR-003](adr/ADR-003-fail2ban-vs-wazuh-active-response.en.md); it is recorded in ADR-005.

---

## 3. Part B — Cowrie isolated in Docker

### 3.1 Docker

```bash
sudo apt install docker.io docker-compose-v2    # Docker 29.1.3, Compose 2.40.3
```

The Ubuntu package is used (it is maintained with the system) instead of the Docker repository. **The user is not added to the `docker` group**: the daemon runs as root and any member of the group can obtain root with `docker run -v /:/host -it ubuntu chroot /host`, without a password.

### 3.2 Finding: Cowrie's UID was that of the Wazuh indexer

The official image runs Cowrie as UID/GID **999**. On St4t10n that number belongs to `wazuh-indexer` (UID) and `systemd-journal` (GID). Docker does not translate identifiers: a container escape would have landed inside the SIEM. See incident [2026-12-16 — UID collision](incidentes/2026-12-16-uid-cowrie-colision-indexer.en.md). Solution: dedicated user.

```bash
sudo useradd --system --no-create-home --shell /usr/sbin/nologin cowrie   # uid=995 gid=987
sudo mkdir -p /opt/cowrie/etc /opt/cowrie/var/log/cowrie /opt/cowrie/var/lib/cowrie/{downloads,tty}
sudo chown -R cowrie:cowrie /opt/cowrie/var
```

### 3.3 Configuration

`/opt/cowrie/etc/cowrie.cfg` only overrides what is necessary on top of the default configuration:

```ini
[honeypot]
hostname = debian-4gb-nbg1-1
```

The default name (`svr04`) is known to bots that detect honeypots. The chosen one is consistent with the IP (Hetzner Nuremberg follows the format `imagen-tamaño-ubicación-número`, i.e. image-size-location-number) and with the system Cowrie simulates (Debian 12 banner and kernel). Nor does it resemble the naming of the rest of the lab (OPSEC).

`/opt/cowrie/docker-compose.yml`:

```yaml
services:
  cowrie:
    image: cowrie/cowrie@sha256:c1eb55a0c1786fb7e29dad77b51974c50ddc8363c6fbcc876cdcfbd79bedf284
    container_name: cowrie
    restart: unless-stopped
    user: "995:987"
    ports:
      - "<IP_PUBLICA>:22:2222"        # solo la IP pública: no alcanzable por la tailnet
    volumes:
      - ./etc/cowrie.cfg:/cowrie/cowrie-git/etc/cowrie.cfg:ro
      - ./var:/cowrie/cowrie-git/var
    networks:
      - cowrie_net
    cap_drop: [ALL]
    read_only: true
    security_opt: [no-new-privileges:true]
    mem_limit: 256m
    cpus: 0.5
    pids_limit: 100

networks:
  cowrie_net:
    ipam:
      config:
        - subnet: 172.30.0.0/24
```

| Measure | Protects against |
|---|---|
| `user: 995:987` | Escape with the SIEM's privileges |
| `cap_drop`, `read_only`, `no-new-privileges` | Escalation inside the container (recommendation of the Cowrie project itself) |
| `mem_limit`, `cpus`, `pids_limit` | Mining and fork bombs (clause 8.3) |
| Fixed subnet | Makes it possible to write the outbound blocking rule |

Prior validation: `sudo docker compose -f /opt/cowrie/docker-compose.yml config`. Detail checked: with `create_host_path: true`, if the mounted `cowrie.cfg` does not exist, Docker creates a **directory** with that name and Cowrie starts without configuration and without an error.

### 3.4 Outbound blocking

Container traffic **does not go through ufw's normal rules**. Docker reserves the `DOCKER-USER` chain for custom rules. Added at the end of `/etc/ufw/after.rules`, so that it persists across automatic reboots:

```
# Cowrie (ADR-005): bloquear conexiones nuevas salientes desde el contenedor
*filter
:DOCKER-USER - [0:0]
-A DOCKER-USER -s 172.30.0.0/24 -m conntrack --ctstate NEW -j DROP
-A DOCKER-USER -j RETURN
COMMIT
```

Only **new** connections originating in the Cowrie network are dropped. Attackers' connections come in with their own source IP, and Cowrie's replies belong to an already established connection: they are not affected.

**Test with a control group** (before starting Cowrie, with `docker compose create`):

| Test | Result |
|---|---|
| `busybox wget` from the Cowrie network | `download timed out` |
| `busybox wget` from the default network (control) | Successful download |
| Counter of the `DROP` rule | 0 → 5 packets |

The control rules out that the failure is due to a lack of connectivity on the server; the counter proves that it was this rule that blocked.

**Residual risk:** the error was *timeout* and not *bad address*: DNS resolution is done by Docker itself from the host. In theory, data could be leaked inside DNS queries. Low risk for a medium-interaction honeypot; it is accepted and documented.

### 3.5 Startup

```bash
sudo docker compose -f /opt/cowrie/docker-compose.yml up -d
sudo docker inspect cowrie --format 'Estado={{.State.Status}} Reinicios={{.RestartCount}} Salida={{.State.ExitCode}}'
sudo docker logs cowrie 2>&1 | tail -30
```

`Estado=running Reinicios=0`. The logs confirmed `Reading configuration from ['etc/cowrie.cfg']`, `Loaded output engine: jsonlog` and `Ready to accept SSH connections` (Cowrie 3.1.12). With `restart: unless-stopped`, a `docker ps` showing `Up` is not enough: a container in a crash loop also appears that way; you have to look at the restart counter.

### 3.6 First test of my own

```powershell
ssh -o UserKnownHostsFile=NUL -o StrictHostKeyChecking=no -o PubkeyAuthentication=no root@<IP_PUBLICA>
```

- `root/admin` accepted: the default configuration admits weak passwords in order to observe what the attacker does next.
- **OPSEC lesson:** in the first test, without `PubkeyAuthentication=no`, the SSH client offered the author's public key to the honeypot. A public key is not secret, but it is a unique identifier that makes it possible to link whoever connects across servers.

---

## 4. Integration with Wazuh

### 4.1 Reading the log

```xml
<!-- /var/ossec/etc/ossec.conf -->
<localfile>
  <log_format>json</log_format>
  <location>/opt/cowrie/var/log/cowrie/cowrie.json</location>
</localfile>
```

No custom decoder is needed: Wazuh's JSON decoder separates the fields (`eventid`, `src_ip`, `username`, `password`, `input`, `url`...).

### 4.2 Rule design

In a honeypot everything is hostile, so the level does not answer "is it malicious?" but "does it tell me something new?". Key criterion: from **level 3** upwards the event is stored as an alert in the indexer; with level 0, it is not.

| Rule | `eventid` | Level | MITRE | Reason |
|---|---|---|---|---|
| 100100 | `cowrie.*` (parent) | 0 | — | Recognises Cowrie events. `connect` and `closed` stay here: volume without added value |
| 100101 | `login.failed` | 3 | T1110 | Stored for statistics: usernames and passwords tried |
| 100102 | `login.success` | 5 | T1078 | The attacker goes from trying to getting in |
| 100103 | `command.input` | 6 | T1059 | Interacts with the system |
| 100104 | `session.file_download*` | 10 | T1105 | Tries to bring in tools; the URL is an IOC |
| 100105 | child of 100104, `destfile` = `authorized_keys` | 8 | T1098.004 | Persistence via SSH key |

`login.failed` goes at level 3 because it is low-priority noise, but I want to keep it: it makes it possible to count which usernames and passwords the bots try. With level 0 no alert would be generated and I would lose that metric in the dashboard.

`/var/ossec/etc/rules/cowrie_rules.xml` (`wazuh:wazuh`, 660):

```xml
<group name="cowrie,honeypot,">

  <rule id="100100" level="0">
    <decoded_as>json</decoded_as>
    <field name="eventid">^cowrie.</field>
    <description>Cowrie: evento del honeypot</description>
  </rule>

  <rule id="100101" level="3">
    <if_sid>100100</if_sid>
    <field name="eventid">^cowrie.login.failed$</field>
    <description>Cowrie: login fallido como $(username) desde $(src_ip)</description>
    <mitre><id>T1110</id></mitre>
  </rule>

  <rule id="100102" level="5">
    <if_sid>100100</if_sid>
    <field name="eventid">^cowrie.login.success$</field>
    <description>Cowrie: acceso a la shell falsa como $(username) desde $(src_ip)</description>
    <mitre><id>T1078</id></mitre>
  </rule>

  <rule id="100103" level="6">
    <if_sid>100100</if_sid>
    <field name="eventid">^cowrie.command.input$</field>
    <description>Cowrie: comando ejecutado desde $(src_ip): $(input)</description>
    <mitre><id>T1059</id></mitre>
  </rule>

  <rule id="100104" level="10">
    <if_sid>100100</if_sid>
    <field name="eventid">^cowrie.session.file_download</field>
    <description>Cowrie: intento de descarga desde $(src_ip): $(url)</description>
    <mitre><id>T1105</id></mitre>
  </rule>

  <rule id="100105" level="8">
    <if_sid>100104</if_sid>
    <field name="destfile">authorized_keys</field>
    <description>Cowrie: persistencia, clave SSH añadida a $(destfile) desde $(src_ip) (sha256 $(shasum))</description>
    <mitre><id>T1098.004</id></mitre>
  </rule>

</group>
```

No Cowrie rule triggers the *active response*: in a honeypot the attacker is not banned, because every banned IP stops providing data.

### 4.3 Adjustments that came out of the real data

1. **100104 was not firing.** With outbound blocking, every download fails and Cowrie logs it as `cowrie.session.file_download.failed`. The trailing `$` in the original rule prevented the match. Checked by counting `eventid` in the JSON before changing the rule.
2. **100105 was created** on discovering the campaign in section 5.
3. **100105 goes at level 8, not 10:** the AbuseIPDB integration triggers from level 10, and a campaign of ~10 events per hour, almost all duplicates, would exhaust the free quota.

### 4.4 AbuseIPDB for Cowrie's IPs

The integration script read `alert["data"]["srcip"]`; Cowrie uses `src_ip`. The existing `try/except` prevented a crash, but Cowrie's alerts were not being enriched. A one-line change, which keeps the protection of the `except` if neither of the two fields exists:

```python
src_ip = alert["data"].get("srcip") or alert["data"]["src_ip"]
```

Validation: `py_compile` with Wazuh's Python.

### 4.5 Validation and one last "saved ≠ applied"

```bash
sudo /var/ossec/bin/wazuh-analysisd -t       # reglas y decoders sin errores
sudo /var/ossec/bin/wazuh-logcollector -t    # localfile válido
sudo /var/ossec/bin/wazuh-logtest            # evento real → decoder json → regla 100102
```

After fixing 100104 the rule still did not fire. Layered diagnosis: Cowrie was logging the event and the rule was fine, but the manager had started at 21:32:03 UTC and the rules file was saved at 21:37:30. **The manager still had the old rules loaded.** Restart → solved.

End-to-end test: `wget` in the fake shell → `file_download.failed` → **100104** (level 10, T1105) → integration → **AbuseIPDB's 100011 1.7 seconds later** → indexer (`_count` with `rule.groups:cowrie` = 13) → dashboard.

> Wazuh's collector only reads the **new** lines of a file from the moment it starts watching it. Events before 21:32 UTC stayed in `cowrie.json` but not in the SIEM.

---

## 5. Finding: "mdrfckr" campaign (Outlaw / Dota)

In the first hour and a half, before Wazuh was reading the file, Cowrie logged **10 `cowrie.session.file_download` events from 10 different IPs**, without a `url` field:

| Field | Value |
|---|---|
| `destfile` | `/home/<usuario>/.ssh/authorized_keys`, with a different user for each IP (`admin`, `postgres`, `bitnami`, `developer`, `sshuser`, `csserver`, `ark`, `ftpuser1`, `alex`, `frappe`) |
| `shasum` (SHA-256) | `a8460f446be540410004b1a8db4083773fa46f7fe76fa84219c93daa1669f8f2`, identical in all 10 |
| `duplicate` | `false` in the first; `true` in the following nine |
| Content (`file`: *OpenSSH RSA public key*) | `ssh-rsa AAAAB3NzaC1yc2EAAAABJQAAAQEArDp4cun2lhr4KUhBGE7VvAcwdli2a8dbnrTOrbMz1+5O73fcBOx8NVbU...+oRw== mdrfckr` |

Source IPs (IOC): `14.116.189.74`, `66.116.253.148`, `37.235.23.132`, `129.121.101.166`, `87.106.87.87`, `116.71.136.125`, `66.116.253.243`, `217.154.228.0`, `50.84.211.204`, `187.141.71.166`.

**Interpretation:**

- They are not downloads: the bot **writes** its public key into `authorized_keys` from the shell. On a real server it could come back without a password even if all of them were changed. Technique **T1098.004**.
- The key with the comment `mdrfckr` has been associated since 2018 with the **Outlaw / Dota** family, a cryptocurrency mining botnet that exploits weak SSH credentials, and is widely documented by the community.
- **The IPs are volatile; the key belongs to the operator.** The SANS analysis observes that the campaign's `authorized_keys` file has not changed in years while its tooling has, and recommends detecting by the SHA-256, the key or the comment, not by IPs or by the HASSH fingerprint.
- **It validates the hypothesis of [ADR-004](adr/ADR-004-100001-modelo-amenaza-vs-trafico-real.en.md).** There, the distributed traffic (many IPs, few attempts each) was attributed to coordinated campaigns without being able to prove it. Here: same payload, ten IPs.

Hygiene applied: `file` before `cat` to check the type of the captured file; nothing that was downloaded is ever executed.

The SHA-256 is computed from the content of the file, not from who sends it. As long as the bots plant the same key, the hash matches even if they change IP or tool, and it lets me correlate those events as a single campaign. I would stop detecting it if they changed the key or any byte of the file.

![Alert 100105 (level 8): a bot writes its key into authorized_keys. MITRE ATT&CK T1098.004.](img/02-alerta-100105.png)

*Alert 100105 (level 8): a bot writes its key into authorized_keys. MITRE ATT&CK T1098.004.*

---

### Same payload from several IPs (24 to 26 December)

`5.2.69.82`, `185.246.188.74`, `185.220.101.99` and `45.138.12.70` uploaded the same pair of files (SHA-256 `e374a7ad…` and `f74a8b06…`), which points to a single campaign.

![Files uploaded by attackers: time (UTC), IP and SHA-256.](img/07-subidas-jq.png)

*Files uploaded by attackers: time (UTC), IP and SHA-256.*

## 6. "Cowrie - Dashboard" dashboard

![Cowrie activity over 7 days. 100101 failed login, 100102 successful login, 100103 command, 100104 download, 100105 write to authorized_keys.](img/01-cowrie-dashboard-7d.png)

*Cowrie activity over 7 days. 100101 failed login, 100102 successful login, 100103 command, 100104 download, 100105 write to authorized_keys.*

![Containers and firewall. Cowrie publishes port 22 (Docker bypasses ufw); the app, SSH and Wazuh are reachable only over the tailnet.](img/04-docker-ufw.png)

*Containers and firewall. Cowrie publishes port 22 (Docker bypasses ufw); the app, SSH and Wazuh are reachable only over the tailnet.*

After refreshing the field list of the `wazuh-alerts-*` index pattern, seven visualisations. All of them exclude the author's IP (`and not data.src_ip:"<IP_CASA>"`) so that my own tests do not distort the statistics.

| Visualisation | Type | Data |
|---|---|---|
| mdrfckr campaign | Metric | Count of 100105 |
| Activity by phase | Vertical bar | Time histogram split by `rule.description` |
| Most used passwords | Data table | Terms `data.password` (100101 + 100102) |
| Most tried usernames | Data table | Terms `data.username` |
| Most active IPs | Horizontal bar | Terms `data.src_ip` |
| Most used commands | Data table | Terms `data.input` (100103) |
| Download URLs | Data table | Terms `data.url` (100104) |

Automatic refresh every minute. Exported together with the Phase 4 dashboard in a single `.ndjson` (*Include related objects*). The Phase 4 dashboard is kept as a **historical record** of the `sshd` sensor: its chart shows the drop to zero at the moment of the change.

First real bot captured after enabling ingestion: `112.197.2.116`, credentials `user/qwerty123`, command `echo OK` (shell check before sending the payload).

---

## 7. Lessons from the phase

1. **Defence in depth has an operational cost:** a new port has to be opened in every layer. The timeout indicated that something was blocking; ufw was fine, so it was the other layer.
2. **Identifiers are shared between container and host.** Before mounting volumes, check who owns the image's UID on the host.
3. **A control is tested with a control group**, and a counter proves which rule acted.
4. **Rules are designed with real data.** The `$` in 100104 and the existence of 100105 came from looking at the JSON, not from the documentation.
5. **Saved is not applied**, again: comparing the save time with that of the last start solved the problem in a minute.
6. **OPSEC also applies to the defender:** the decoy must not resemble your network, and your SSH client must not offer your key to other people's servers.

## 8. Residual risks

| Risk | Treatment |
|---|---|
| Flaw in Cowrie (exposed software) | Unprivileged container, no *capabilities*, read-only, dedicated user |
| Exfiltration over DNS | Accepted (low interaction) |
| No real downloads | Accepted: it is the price of complying with clause 5.2. The URL is kept as an IOC |
| Docker publishes ports bypassing ufw | Known and used on purpose; any future container must be reviewed with this in mind |

## 9. Pending

- [ ] Sanitised screenshots of both dashboards with several days of data.
- [ ] Map of origins: Wazuh's geographic enrichment uses `srcip`, and Cowrie provides `src_ip`.
- [ ] Filter my own tests (IP and public key) out of any published extract.
- [ ] "Activity by phase" legend at the bottom and accents in the titles.

---

## References

- Cowrie. *Official repository and documentation*. https://github.com/cowrie/cowrie · https://docs.cowrie.org/
- Docker. *Packet filtering and firewalls* (`DOCKER-USER` chain). https://docs.docker.com/engine/network/packet-filtering-firewalls/
- Docker. *Docker daemon attack surface* (`docker` group). https://docs.docker.com/engine/security/#docker-daemon-attack-surface
- Ubuntu. *sshd now uses socket-based activation*. https://discourse.ubuntu.com/t/sshd-now-uses-socket-based-activation-ubuntu-22-10-and-later/30189
- Wazuh. *Local configuration: localfile*. https://documentation.wazuh.com/current/user-manual/reference/ossec-conf/localfile.html
- Wazuh. *Rules syntax*. https://documentation.wazuh.com/current/user-manual/ruleset/ruleset-xml-syntax/rules.html
- Wazuh. *Integration with external APIs*. https://documentation.wazuh.com/current/user-manual/manager/integration-with-external-apis.html
- Hetzner. *Terms and Conditions* (v2.0.0). https://www.hetzner.com/legal/terms-and-conditions
- Hetzner. *System policies: Cloud and vServer*. https://www.hetzner.com/legal/cloud-server/
- SANS Internet Storm Center. *New Malware Libraries means New Signatures* (2026). https://isc.sans.edu/diary/32986
- Kaspersky Securelist. *Outlaw botnet*. https://securelist.com/outlaw-botnet/116444/
- Elastic Security Labs. *Outlaw Linux Malware*. https://www.elastic.co/security-labs/outlaw-linux-malware
- MITRE ATT&CK: T1110 https://attack.mitre.org/techniques/T1110/ · T1078 https://attack.mitre.org/techniques/T1078/ · T1059 https://attack.mitre.org/techniques/T1059/ · T1105 https://attack.mitre.org/techniques/T1105/ · T1098.004 https://attack.mitre.org/techniques/T1098/004/
