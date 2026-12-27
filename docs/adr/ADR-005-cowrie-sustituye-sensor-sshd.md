# ADR-005 — Cowrie sustituye al SSH real como sensor del puerto 22

**Estado:** aceptada · **Fecha:** 2026-12-16 · **Fase:** 5.4 · **Sustituye a:** [ADR-002](ADR-002-ssh-publico-como-sensor.md) · **Modifica:** [ADR-003](ADR-003-fail2ban-vs-wazuh-active-response.md)

## Contexto

Desde la Fase 0, el `sshd` real del servidor escucha en el puerto 22 público, solo con clave y con fail2ban, como sensor deliberado de ataques (ADR-002). Tras meses de datos, ese sensor tiene dos límites:

1. **Poca información.** `sshd` solo registra usuario, IP y resultado. No muestra contraseñas, comandos ni intenciones. El ADR-004 atribuyó el tráfico distribuido a campañas coordinadas, pero no pudo probarlo.
2. **Superficie de ataque real.** Un fallo grave de OpenSSH (como regreSSHion, CVE-2024-6387) sería explotable desde internet contra el servicio de administración del SIEM.

Restricciones: términos de Hetzner (nada puede salir del servidor hacia terceros: cláusula 5.2 y políticas Cloud), 8 GB de RAM compartidos con Wazuh, y reinicios automáticos diarios desde la Fase 5.3.

## Opciones consideradas

**A) Mantener el sensor `sshd`.** Sin coste, pero conserva las dos limitaciones.

**B) Cowrie en un puerto alternativo (p. ej. 2222) y `sshd` en el 22.** No toca la administración, pero los bots buscan el 22: el honeypot apenas recibiría tráfico, y el `sshd` real seguiría expuesto.

**C) Cowrie en el 22 público y `sshd` solo accesible por la tailnet (elegida).**

## Decisión

Opción C:

- `sshd` pasa al **puerto 2222**, escuchando en todas las interfaces y filtrado por ufw (`on tailscale0`) y por la ACL de Tailscale. Se descartó hacer que `sshd` escuche solo en la IP de la tailnet: tras un reinicio automático podría arrancar antes que Tailscale, no encontrar esa IP y dejar el servidor sin SSH.
- **Cowrie** en Docker, publicado solo en la IP pública, puerto 22, con usuario dedicado (no el UID 999 de la imagen, que en el host pertenece al indexer), sin *capabilities*, solo lectura, con límites de CPU, RAM y procesos, y **sin conexiones salientes nuevas** (regla en `DOCKER-USER`, persistente vía `/etc/ufw/after.rules`).
- **fail2ban se desactiva**: su única jaula protegía un `sshd` que ya no está en internet, y podría banear al propio administrador.
- **Ninguna regla de Cowrie activa el *active response***: en un honeypot no se banea; cada IP baneada deja de aportar datos.

## Consecuencias

- (+) **Más inteligencia de amenazas:** contraseñas, comandos e intentos de descarga. En la primera hora se identificó la campaña mdrfckr (Outlaw/Dota) por su clave y su SHA-256, confirmando la hipótesis del ADR-004.
- (+) **Menos superficie:** el servicio de administración ya no es alcanzable desde internet.
- (+) **Cumplimiento verificable** del contrato del proveedor: el bloqueo de salida se probó con grupo de control.
- (−) **Nuevo software expuesto** (Cowrie). Mitigado por el aislamiento del contenedor.
- (−) **Muestras limitadas:** las descargas desde internet fallan por diseño (solo se conserva la URL); sí se guardan los ficheros que el atacante sube o escribe.
- (−) **Fin de la serie histórica del sensor `sshd`:** el dashboard de la Fase 4 queda como histórico. La regla 100001 y su *active response* (ADR-003) se quedan sin tráfico público y pasan a estar latentes.
- (−) **Dependencia de la tailnet para administrar.** Vía de rescate: consola web de Hetzner (verificada).
- Riesgo residual aceptado: posible exfiltración por DNS, ya que Docker resuelve nombres desde el host.

## Revisión futura

Reevaluar si cambia el proveedor, si se necesitan muestras de malware (implicaría un entorno aislado distinto, no este servidor) o si se expone otro servicio con autenticación, que justificaría reactivar fail2ban.

**Balance.** Gané visibilidad: con el SSH real solo veía intentos fallidos, y con Cowrie veo qué hacen los bots cuando creen haber entrado (comandos, claves que plantan y descargas). Perdí el acceso público de administración: si Tailscale falla, me queda la consola de Hetzner. También se quedaron sin datos el dashboard y las detecciones basadas en el SSH real, y fail2ban dejó de tener sentido. A cambio, mi servidor ya no expone su acceso real a internet.

## Bibliografía

- Cowrie. https://github.com/cowrie/cowrie
- Docker. *Packet filtering and firewalls*. https://docs.docker.com/engine/network/packet-filtering-firewalls/
- Qualys. *regreSSHion: Remote Unauthenticated Code Execution Vulnerability in OpenSSH server* (CVE-2024-6387). https://blog.qualys.com/vulnerabilities-threat-research/2024/07/01/regresshion-remote-unauthenticated-code-execution-vulnerability-in-openssh-server
- Hetzner. *Terms and Conditions* y *System policies: Cloud*. https://www.hetzner.com/legal/terms-and-conditions · https://www.hetzner.com/legal/cloud-server/
