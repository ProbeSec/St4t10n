# Fase 1 — Plano de red

> **Nota (27-12-2026):** documento histórico. Desde diciembre de 2026 el puerto 22 lo ocupa Cowrie y el SSH real solo es accesible por la tailnet ([ADR-005](adr/ADR-005-cowrie-sustituye-sensor-sshd.md)).

**Objetivo:** conectar St4t10n a la red privada de la flota de forma que nazca segmentado: política de acceso escrita y aplicada *antes* de la primera conexión, y firewall local como segunda capa independiente.

## 1. Matriz de accesos

Antes de escribir ninguna regla se definió qué comunicaciones son legítimas. Todo lo que no aparece aquí queda denegado por defecto.

| Origen | Destino | Puerto/proto | Motivo |
|--------|---------|--------------|--------|
| V0y4g3r, P10n33r | St4t10n | TCP 1514, 1515 | Agentes Wazuh (1515 solo enrolamiento; 1514 comunicación continua) |
| V0y4g3r, P10n33r | St4t10n | TCP 443 | Dashboard Wazuh |
| V0y4g3r, P10n33r | St4t10n | TCP 22 | SSH de administración por tailnet |
| group:gaming ↔ group:gaming | — | 57165 TCP+UDP | Barony (hostea cualquier miembro; puerto por defecto del juego) |
| Internet | St4t10n | TCP 22 | Sensor deliberado de ataques ([ADR-002](adr/ADR-002-ssh-publico-como-sensor.md)) |

Decisiones dentro de la matriz:

- **Administración desde dos máquinas, no una.** El acceso a dashboard y SSH se concedió a V0y4g3r *y* P10n33r: una sola puerta de administración es un punto único de fallo (V0y4g3r pasó semanas en RMA hace poco; con acceso único, una avería habría dejado el dashboard inaccesible).
- **La regla de gaming es simétrica dentro del grupo** porque Barony no tiene servidor dedicado: hostea uno de los jugadores, y puede ser cualquiera en cada sesión. Coste asumido: el host debe usar el puerto por defecto (57165); un puerto custom no conectará. Comunicado al grupo.
- **Los usuarios externos no tienen ninguna ruta hacia St4t10n**, ni entre su tráfico y el del lab. Ver [ADR-001](adr/ADR-001-tailnet-unica-segmentada-con-acls.md) para el razonamiento completo (incluida la decisión ética de no monitorizar equipos ajenos).



## 2. Política ACL en Tailscale

Conceptos usados:

- **`tag:lab-server`** — identidad de *máquina* para St4t10n. Un nodo etiquetado deja de ser un dispositivo de usuario: no expira su clave y solo es alcanzable por las reglas que lo nombran explícitamente.
- **`group:gaming`** — identidad de *usuarios*: el propietario de la tailnet + 5 cuentas externas invitadas. (Contraste tag/grupo = identidad de servicio vs identidad de usuario.)
- **Deny implícito** — en cuanto existe una sección `acls`, Tailscale abandona el todos-con-todos por defecto. No se escribe ningún "deny": la denegación es todo lo que la política no dice.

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

*(Emails e IPs de tailnet sanitizados para publicación.)*

La regla de gaming no especifica `proto`, de modo que cubre TCP y UDP a la vez — Barony requiere ambos según su documentación oficial.

### Verificación de la segmentación

Tras aplicar la política y unir St4t10n con `sudo tailscale up --advertise-tags=tag:lab-server`, la evidencia más clara de que la segmentación funciona:

```
$ tailscale status
100.x.x.x   st4t10n  st4t10n.tailXXXXX.ts.net  linux    -
100.x.x.x   p10n33r  <propietario>@            linux    offline
100.x.x.x   v0y4g3r  <propietario>@            windows  offline
```

De 8 nodos en la tailnet, St4t10n **solo ve 3** (él mismo y las dos máquinas con reglas hacia él). Tailscale ni siquiera incluye en el mapa de red de un nodo a los peers sin ninguna regla ACL en común: para St4t10n, las máquinas de los usuarios externos no existen — no es que rechace sus conexiones, es que no hay ruta.

- [x] St4t10n visible con `tag:lab-server` y "Expiry disabled" en la consola
- [ ] SSH a St4t10n por IP de tailnet verificado desde P10n33r
- [ ] Sesión de Barony post-ACL sin incidencias

## 3. Espejo en ufw (defensa en profundidad)

El firewall local replica la matriz de forma independiente a las ACLs: si mañana una regla ACL se relaja por error, ufw sigue limitando qué escucha hacia la tailnet; si ufw se resetea, las ACLs siguen en pie. Ninguna capa asume que la otra es perfecta.

```bash
sudo ufw allow in on tailscale0 to any port 443,1514,1515 proto tcp comment 'Wazuh: dashboard y agentes, solo tailnet'
sudo ufw allow 41641/udp comment 'Tailscale: WireGuard directo'
```

- La primera regla liga los puertos de Wazuh **a la interfaz `tailscale0`**: hacia la interfaz pública siguen cerrados aunque el servicio escuche en todas.
- La segunda permite conexiones WireGuard entrantes directas. Tailscale funcionaría sin ella (relay DERP), pero un VPS con IP pública es el candidato natural para recibir conexión directa del resto de la flota: menos latencia, sin depender del relay. Es UDP cifrado y autenticado por WireGuard; no expone ningún servicio conversable.

Criterio de revisión de `ufw status verbose`: **cada regla debe poder justificarse señalando una fila de la matriz.** Una regla sin fila, sobra.

## Cierre de fase

- Snapshot Hetzner: `st4t10n-fase1-tailscale`
- Incidente documentado durante la instalación: [keyring GPG vacío + URL 404](incidentes/2026-07-16-keyring-gpg-vacio.md)


