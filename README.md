# St4t10n: homelab de ciberseguridad (SOC / Blue Team)

[English version](README.en.md)

**St4t10n** es mi homelab de ciberseguridad: un servidor expuesto a internet con un honeypot (**Cowrie**) y un SIEM gratuito y de código abierto (**Wazuh**).

Cuando un bot lo ataca, Wazuh lo detecta y guarda su IP, los usuarios que prueba y, gracias a Cowrie, qué hace dentro: qué comandos ejecuta y qué intenta descargar.

Me ha sorprendido la cantidad de bots que atacan constantemente, una amenaza de la que mucha gente no es consciente, y me gusta poder ver qué hacen y analizar cómo funcionan.

![90 días de actividad en Wazuh](docs/img/00-resumen-90d.png)

| Últimos 90 días (a 27-12-2026) | |
|---|---|
| Alertas totales | 222.404 |
| Fallos de autenticación | 56.087 |
| Alertas de nivel 12 o superior | 1.916 |
| Equipos monitorizados | 3 (servidor Linux, portátil Fedora, sobremesa Windows con Sysmon) |

## Arquitectura

```mermaid
flowchart TB
    bots["Bots en internet"]
    abuse["AbuseIPDB"]

    subgraph vps["St4t10n: VPS Hetzner CX33, Ubuntu 24.04"]
        cowrie["Cowrie (Docker)<br/>honeypot SSH"]
        wazuh["Wazuh 4.14.8<br/>manager + indexer + dashboard"]
        app["JustHireMeAlready (Docker)"]
    end

    subgraph tailnet["Tailnet privada (Tailscale + ACL)"]
        v["V0y4g3r: Windows 11 + Sysmon"]
        p["P10n33r: Fedora KDE"]
    end

    bots -- "22/tcp público" --> cowrie
    cowrie -- "cowrie.json" --> wazuh
    wazuh -- "reputación de IP" --> abuse
    v -- "agente 1514/1515 · web 443 · SSH 2222" --> vps
    p -- "agente 1514/1515 · web 443 · SSH 2222" --> vps
```

- **El puerto 22 público es el honeypot.** Mi SSH real escucha en el 2222 y solo es accesible por la tailnet, con clave.
- **Docker se salta `ufw`:** los puertos que publica un contenedor no pasan por sus reglas. La salida del contenedor de Cowrie se bloquea en la cadena `DOCKER-USER`.

## Caso principal: detectar y responder

El 7 de noviembre de 2026, una IP lanzó una ráfaga de intentos contra `admin`. Mi regla **100001** (atacante persistente, nivel 12, MITRE T1110) saltó y, unos 2 segundos después de la ráfaga, el *active response* bloqueó la IP en el cortafuegos.

![Alerta 100001](docs/img/06-alerta-100001.png)

La regla llevaba semanas sin saltar. Decidí mantenerla porque detecta un patrón concreto y tiene una respuesta asociada: [ADR-004](docs/adr/ADR-004-100001-modelo-amenaza-vs-trafico-real.md).

## Qué hacen los bots

- **Plantan su clave SSH.** La campaña `mdrfckr` escribe en `authorized_keys` para volver a entrar. El SHA-256 del fichero es el mismo aunque cambie la IP, así que permite agrupar los eventos (regla 100105, MITRE T1098.004).
- **Reparten la misma carga desde varias IPs.** Cuatro direcciones distintas subieron la misma pareja de ficheros.
- **Reconocen la máquina.** El comando más repetido es `uname -s -v -n -r -m`.
- **Buscan software concreto.** En el SSH real probaban usuarios como `claude`, `openclaw`, `frappe` o `ubnt`.

![Dashboard de Cowrie, 7 días](docs/img/01-cowrie-dashboard-7d.png)

Cada alerta grave se enriquece con la reputación de la IP:

![Alerta enriquecida con AbuseIPDB](docs/img/03-alerta-abuseipdb.png)

## Fases

| Fase | Contenido |
|---|---|
| [0](docs/fase-0-hardening-base.md) | Hardening base del VPS |
| [1](docs/fase-1-plano-de-red.md) | Plano de red: Tailscale, ACL y ufw por interfaz |
| [2](docs/fase-2-siem-wazuh.md) | Wazuh en un solo nodo, ajustado a 8 GB de RAM, con retención de 90 días |
| [3](docs/fase-3-agentes.md) | Agentes en Linux y Windows (Sysmon) |
| [4](docs/fase-4-ingenieria-deteccion.md) | Ingeniería de detección: reglas, MITRE ATT&CK y *active response* |
| [5.1](docs/fase-5.1-threat-intel-abuseipdb.md) | Enriquecimiento de alertas con AbuseIPDB |
| [5.2](docs/fase-5.2-gestion-vulnerabilidades.md) | Gestión de vulnerabilidades |
| [5.3](docs/fase-5.3-mantenimiento-actualizacion.md) | Mantenimiento y actualizaciones |
| [5.4](docs/fase-5.4-honeypot-cowrie.md) | Honeypot Cowrie |

## Decisiones e incidentes

| Documento | En una línea |
|---|---|
| [ADR-001](docs/adr/ADR-001-tailnet-unica-segmentada-con-acls.md) | Una sola tailnet, segmentada con ACL |
| [ADR-002](docs/adr/ADR-002-ssh-publico-como-sensor.md) | SSH público como sensor (sustituida por ADR-005) |
| [ADR-003](docs/adr/ADR-003-fail2ban-vs-wazuh-active-response.md) | Cómo repartir el baneo entre fail2ban y Wazuh |
| [ADR-004](docs/adr/ADR-004-100001-modelo-amenaza-vs-trafico-real.md) | La regla que no saltaba: modelo de amenaza frente a tráfico real |
| [ADR-005](docs/adr/ADR-005-cowrie-sustituye-sensor-sshd.md) | Cowrie sustituye al SSH real como sensor |
| [Keyring vacío](docs/incidentes/2026-07-16-keyring-gpg-vacio.md) | Instalación de Tailscale fallida por una clave GPG vacía |
| [Heap del instalador](docs/incidentes/2026-07-16-bug-heap-instalador-wazuh.md) | Fallo de cálculo de memoria en el instalador de Wazuh |
| [Errores XML](docs/incidentes/2026-08-27-tres-errores-xml-ossec-conf.md) | Tres formas de impedir que Wazuh arranque |
| [Integración rota](docs/incidentes/2026-10-08-lanzador-abuseipdb-borrado.md) | Una actualización borró el lanzador de AbuseIPDB |
| [Colisión de UID](docs/incidentes/2026-12-16-uid-cowrie-colision-indexer.md) | Cowrie habría compartido usuario con los datos del SIEM |

## Servicios alojados

- [JustHireMeAlready](https://github.com/ProbeSec/JustHireMeAlready): mi aplicación para seguir candidaturas de empleo (Python y SQLite), en Docker y accesible solo por la tailnet.

## Qué he aprendido

- Validar la configuración antes de reiniciar: un fallo visible se corrige, una detección que falla en silencio da falsa seguridad.
- Guardar copia de lo que personalizo y comprobar el log tras cada actualización.
- Antes de crear una detección, preguntarme qué haré cuando salte.

## Pendiente

- Actualizar Wazuh a 4.14.11 y el agente del portátil.
- Reglas nuevas: ficheros subidos, túneles `direct-tcpip` y cambios de contraseña.

## Bibliografía

- Wazuh, documentación oficial: https://documentation.wazuh.com/
- Cowrie: https://github.com/cowrie/cowrie
- Docker, *Packet filtering and firewalls*: https://docs.docker.com/engine/network/packet-filtering-firewalls/
- Tailscale, documentación: https://tailscale.com/kb
- MITRE ATT&CK: https://attack.mitre.org/
- AbuseIPDB: https://www.abuseipdb.com/

---

*Mauro Vento · [GitHub](https://github.com/ProbeSec)*
