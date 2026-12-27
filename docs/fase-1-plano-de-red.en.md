# Phase 1 — Network layer

> **Note (27-12-2026):** historical document. Since December 2026 port 22 has been taken by Cowrie and the real SSH is reachable only over the tailnet ([ADR-005](adr/ADR-005-cowrie-sustituye-sensor-sshd.en.md)).

**Goal:** connect St4t10n to the fleet's private network so that it is segmented from birth: access policy written and applied *before* the first connection, and a local firewall as an independent second layer.

## 1. Access matrix

Before writing any rule, the legitimate communications were defined. Anything that does not appear here is denied by default.

| Source | Destination | Port/proto | Reason |
|--------|---------|--------------|--------|
| V0y4g3r, P10n33r | St4t10n | TCP 1514, 1515 | Wazuh agents (1515 enrolment only; 1514 continuous communication) |
| V0y4g3r, P10n33r | St4t10n | TCP 443 | Wazuh dashboard |
| V0y4g3r, P10n33r | St4t10n | TCP 22 | Administration SSH over the tailnet |
| group:gaming ↔ group:gaming | — | 57165 TCP+UDP | Barony (any member hosts; the game's default port) |
| Internet | St4t10n | TCP 22 | Deliberate attack sensor ([ADR-002](adr/ADR-002-ssh-publico-como-sensor.en.md)) |

Decisions within the matrix:

- **Administration from two machines, not one.** Dashboard and SSH access was granted to V0y4g3r *and* P10n33r: a single administration door is a single point of failure (V0y4g3r recently spent weeks in RMA; with a single access point, a breakdown would have left the dashboard unreachable).
- **The gaming rule is symmetric within the group** because Barony has no dedicated server: one of the players hosts, and it can be anyone in each session. Accepted cost: the host must use the default port (57165); a custom port will not connect. Communicated to the group.
- **External users have no route to St4t10n**, nor between their traffic and the lab's. See [ADR-001](adr/ADR-001-tailnet-unica-segmentada-con-acls.en.md) for the full reasoning (including the ethical decision not to monitor other people's machines).



## 2. ACL policy in Tailscale

Concepts used:

- **`tag:lab-server`** — *machine* identity for St4t10n. A tagged node stops being a user's device: its key does not expire and it is reachable only through the rules that name it explicitly.
- **`group:gaming`** — *user* identity: the tailnet owner + 5 invited external accounts. (Tag/group contrast = service identity vs user identity.)
- **Implicit deny** — as soon as an `acls` section exists, Tailscale abandons the default everyone-to-everyone. No "deny" is ever written: the denial is everything the policy does not say.

```jsonc
{
	"groups": {
		"group:gaming": ["<propietario>", "<usuario-externo-1..5>"],
	},
	"tagOwners": {
		"tag:lab-server": ["autogroup:admin"],
	},
	"hosts": {
		"v0y4g3r": "100.x.x.x",
		"p10n33r": "100.x.x.x",
	},
	"acls": [
		// Lab: agentes Wazuh, dashboard y SSH, solo desde las máquinas propias
		{"action": "accept", "src": ["v0y4g3r", "p10n33r"], "dst": ["tag:lab-server:22,443,1514,1515"]},
		// Gaming: cualquiera del grupo puede hostear Barony en el puerto por defecto
		{"action": "accept", "src": ["group:gaming"], "dst": ["group:gaming:57165"]},
	],
}
```

*(Emails and tailnet IPs sanitised for publication.)*

The gaming rule does not specify `proto`, so it covers TCP and UDP at once — Barony requires both according to its official documentation.

### Verifying the segmentation

After applying the policy and joining St4t10n with `sudo tailscale up --advertise-tags=tag:lab-server`, the clearest evidence that the segmentation works:

```
$ tailscale status
100.x.x.x   st4t10n  st4t10n.tailXXXXX.ts.net  linux    -
100.x.x.x   p10n33r  <propietario>@            linux    offline
100.x.x.x   v0y4g3r  <propietario>@            windows  offline
```

Out of 8 nodes in the tailnet, St4t10n **sees only 3** (itself and the two machines with rules towards it). Tailscale does not even include in a node's network map the peers with no ACL rule in common: for St4t10n, the external users' machines do not exist — it is not that it rejects their connections, it is that there is no route.

- [x] St4t10n visible with `tag:lab-server` and "Expiry disabled" in the console
- [ ] SSH to St4t10n by tailnet IP verified from P10n33r
- [ ] Post-ACL Barony session without incidents

## 3. Mirror in ufw (defence in depth)

The local firewall replicates the matrix independently of the ACLs: if an ACL rule is relaxed by mistake tomorrow, ufw still limits what listens towards the tailnet; if ufw is reset, the ACLs still stand. Neither layer assumes the other is perfect.

```bash
sudo ufw allow in on tailscale0 to any port 443,1514,1515 proto tcp comment 'Wazuh: dashboard y agentes, solo tailnet'
sudo ufw allow 41641/udp comment 'Tailscale: WireGuard directo'
```

- The first rule binds the Wazuh ports **to the `tailscale0` interface**: towards the public interface they remain closed even if the service listens on all of them.
- The second allows direct inbound WireGuard connections. Tailscale would work without it (DERP relay), but a VPS with a public IP is the natural candidate to receive direct connections from the rest of the fleet: less latency, no dependence on the relay. It is UDP encrypted and authenticated by WireGuard; it exposes no service that can be talked to.

Review criterion for `ufw status verbose`: **every rule must be justifiable by pointing at a row of the matrix.** A rule without a row is one too many.

## Phase closure

- Hetzner snapshot: `st4t10n-fase1-tailscale`
- Incident documented during the installation: [empty GPG keyring + 404 URL](incidentes/2026-07-16-keyring-gpg-vacio.en.md)
