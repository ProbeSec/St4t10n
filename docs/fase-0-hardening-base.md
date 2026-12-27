# Fase 0 — Hardening base del VPS

**Fecha:** 16 de julio de 2026 · **Sistema:** St4t10n (Hetzner CX33: 4 vCPU, 8 GB RAM, 80 GB · Ubuntu 24.04 LTS · Núremberg) · **Estado:** completada

> Este documento se escribe a posteriori. La verificación se hizo el 27 de diciembre de 2026, sobre el estado final del servidor.

Un VPS recién creado está expuesto a internet desde el primer minuto, con acceso root por SSH. Antes de instalar nada, esta fase reduce la superficie de ataque al mínimo y deja un punto de retorno limpio.

## 1. Medidas aplicadas

| Medida | Qué se hizo | Qué protege |
|---|---|---|
| Usuario sin root | Usuario `mauro` con `sudo`; root no se usa para trabajar | Mínimo privilegio y trazabilidad: cada acción privilegiada pasa por `sudo` y queda registrada |
| SSH solo con clave | Clave **ed25519**; autenticación por contraseña desactivada | Fuerza bruta de contraseñas: sin contraseña que probar, el ataque no puede tener éxito |
| Acceso root por SSH | `PermitRootLogin no` | Elimina el usuario objetivo número uno de los bots |
| Cortafuegos | **ufw** con política *default deny* de entrada | Solo llega lo que una regla permite expresamente |
| fail2ban | Jaula `sshd` (configuración por defecto de Ubuntu) | Baneo temporal de IPs con fallos repetidos |
| Parches automáticos | **unattended-upgrades** (repositorio de seguridad) | Parches de seguridad sin intervención manual |
| Swap | 2 GB en `/swapfile` (`chmod 600`, permanente en `/etc/fstab`) | Colchón ante picos de memoria cuando llegue Wazuh (evita que el kernel mate procesos por falta de RAM) |
| Snapshot | `St4t10n-Hardening` | Punto de retorno a un sistema limpio |

## 2. Verificación (27-12-2026)

```bash
sudo sshd -T | grep -Ei '^(port|permitrootlogin|passwordauthentication|pubkeyauthentication|kbdinteractiveauthentication|maxauthtries)'
# port 2222 · permitrootlogin no · pubkeyauthentication yes
# passwordauthentication no · kbdinteractiveauthentication no · maxauthtries 6
sudo ufw status verbose          # activo; deny (incoming); SSH y Wazuh solo en tailscale0; 41641/udp abierto
swapon --show                    # /swapfile 2G
grep swap /etc/fstab             # /swapfile none swap sw 0 0
groups mauro                     # mauro sudo users (no pertenece a docker)
cat /etc/apt/apt.conf.d/20auto-upgrades   # Update-Package-Lists "1"; Unattended-Upgrade "1"
```

fail2ban usaba el límite por defecto (`maxretry` 5) hasta su desactivación.

## 3. Evolución posterior de estas medidas

Varias decisiones de esta fase se revisaron más adelante. Se dejan aquí para que el documento refleje el estado real:

| Medida | Cambio | Dónde |
|---|---|---|
| SSH en el 22 público | Mantenido como sensor de ataques | [ADR-002](adr/ADR-002-ssh-publico-como-sensor.md) |
| unattended-upgrades | Se comprobó que instalaba pero **no reiniciaba**: kernels sin aplicar durante semanas. Se activó el reinicio automático a las 04:30 UTC | [Fase 5.3](fase-5.3-mantenimiento-actualizacion.md) |
| SSH real | Pasa al puerto 2222, solo accesible por la tailnet; el 22 público lo ocupa Cowrie | [Fase 5.4](fase-5.4-honeypot-cowrie.md), [ADR-005](adr/ADR-005-cowrie-sustituye-sensor-sshd.md) |
| fail2ban | Desactivado: ya no protege ningún servicio expuesto | [ADR-005](adr/ADR-005-cowrie-sustituye-sensor-sshd.md) |
| Snapshots | Política: base limpia fija + uno rotativo antes de cada cambio grande | [Fase 5.3](fase-5.3-mantenimiento-actualizacion.md) |

## 4. Lecciones

- **Configurar no es entender.** unattended-upgrades se activó aceptando una ventana de configuración sin saber exactamente qué hacía; meses después se descubrió que no reiniciaba. Desde entonces, cada cambio se verifica con el propio programa (`apt-config dump`, `sshd -T`).
- **El orden importa:** primero el hardening y el snapshot limpio; después, el software.

**Las medidas más importantes.** Las tres que considero más importantes cubren momentos distintos. El acceso SSH solo con clave **previene**: la fuerza bruta de contraseñas deja de ser viable. Las actualizaciones de seguridad automáticas **reducen la ventana de exposición** ante vulnerabilidades ya conocidas. La snapshot limpia permite **recuperar** el servidor si algo sale mal.

## Bibliografía

- Ubuntu Server documentation. *OpenSSH server*. https://documentation.ubuntu.com/server/how-to/security/openssh-server/
- Ubuntu Server documentation. *Firewall (ufw)*. https://documentation.ubuntu.com/server/how-to/security/firewalls/
- Ubuntu Server documentation. *Automatic updates*. https://documentation.ubuntu.com/server/how-to/software/automatic-updates/
- fail2ban. https://github.com/fail2ban/fail2ban
- CIS. *CIS Ubuntu Linux 24.04 LTS Benchmark*. https://www.cisecurity.org/benchmark/ubuntu_linux
