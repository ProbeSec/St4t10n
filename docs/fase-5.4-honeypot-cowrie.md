# Fase 5.4 — Honeypot SSH con Cowrie

**Fecha:** 2026-12-16 · **Sistema:** St4t10n · **Estado:** completada · **Decisión de arquitectura:** [ADR-005](adr/ADR-005-cowrie-sustituye-sensor-sshd.md)

Hasta esta fase, el puerto 22 público era el SSH real del servidor, mantenido como sensor de ataques ([ADR-002](adr/ADR-002-ssh-publico-como-sensor.md)). Ese sensor solo podía registrar usuario, IP y resultado. Esta fase lo sustituye por **Cowrie**, un honeypot SSH de interacción media que deja entrar al atacante en una shell simulada y registra contraseñas, comandos e intentos de descarga, y conecta esos datos con Wazuh.

> Por saneamiento, en este documento `<IP_PUBLICA>` es la IP pública del servidor, `<IP_CASA>` la del autor y `100.x.x.x` las direcciones de la tailnet. Las IPs de atacantes se publican como indicadores (IOC).

---

## 1. Marco legal y de contrato

Antes de exponer un honeypot se revisaron los Términos y Condiciones de Hetzner (v2.0.0) y sus políticas para Cloud, y se pidió confirmación al proveedor (respuesta: permitido "siempre que no sea exagerado").

| Cláusula | Exigencia para el diseño |
|---|---|
| 5.2: no comprometer redes de terceros ni operar sistemas capaces de DoS | **El contenedor no puede iniciar conexiones hacia internet** |
| Políticas Cloud: prohibido minar, escanear redes ajenas o falsear IPs | Bloqueo de salida + límites de CPU y RAM |
| 8.3: minería prohibida | Límites de recursos; Cowrie emula, no ejecuta |
| 2.7: bloqueo sin aviso si se perjudica la infraestructura | Límites de recursos |
| 5.1: la seguridad del servidor es responsabilidad del cliente | Aislamiento respecto al SIEM y la tailnet |
| 6.2: datos personales de terceros | Publicar estadísticas, no volcados de credenciales |

Conclusión: las normas regulan lo que **sale** del servidor, no lo que entra. Ser atacado no incumple nada; que el honeypot ataque a otros, sí.

---

## 2. Parte A — Sacar el SSH real de internet

### 2.1 Decisión

El SSH real no necesita estar en internet: la administración ya se hace por la tailnet. Queda **solo accesible por Tailscale**, y el 22 público queda libre para Cowrie.

Dos formas de cerrarlo al público:

| Opción | Tras un reinicio automático (04:30 UTC) |
|---|---|
| `sshd` escucha solo en la IP de la tailnet | Si `sshd` arranca antes que Tailscale, la IP no existe, `sshd` falla y no hay SSH hasta entrar por consola |
| **`sshd` en el puerto 2222 en todas las interfaces, filtrado por ufw** (elegida) | `sshd` arranca siempre; ufw decide quién llega |

### 2.2 Vías de rescate verificadas antes de tocar nada

1. SSH por la tailnet (`ssh mauro@st4t10n`; `$SSH_CONNECTION` mostró IPs `100.x.x.x`).
2. **Consola web de Hetzner**: no depende ni de SSH ni de Tailscale. Se entra con la contraseña del usuario (la regla "solo clave" es de `sshd`, no aplica a la consola).

Orden de la migración: comprobar las dos vías → abrir el puerto nuevo → mover `sshd` → probar una sesión nueva **sin cerrar la actual** → cerrar el puerto viejo.

### 2.3 Cambio de puerto en Ubuntu 24.04

```bash
sudo ufw allow in on tailscale0 to any port 2222 proto tcp comment 'SSH admin: solo tailnet'
echo "Port 2222" | sudo tee /etc/ssh/sshd_config.d/10-puerto.conf
sudo sshd -t                                   # validar sin aplicar
sudo sshd -T | grep -iE '^(port|listenaddress)'   # configuración efectiva: 2222
sudo systemctl daemon-reload
sudo systemctl restart ssh.socket
sudo ss -tlnp | grep -E ':(22|2222)\s'        # escucha systemd en 2222; el 22 desaparece
```

En Ubuntu 24.04 `sshd` usa **activación por socket**: quien escucha el puerto es systemd (`ssh.socket`) y arranca `sshd` al llegar una conexión. Cambiar `Port` no basta con reiniciar el servicio: hay que regenerar y reiniciar el socket.

### 2.4 Pruebas y un diagnóstico de dos capas

| Prueba (desde V0y4g3r) | Esperado | Resultado |
|---|---|---|
| `ssh -p 2222 mauro@st4t10n` (tailnet) | Entrar | ❌ **Timeout** |
| `ssh -p 2222 mauro@<IP_PUBLICA>` | Timeout | ✅ Timeout |
| `ssh mauro@<IP_PUBLICA>` (22) | Refused | ✅ Refused |

- **Refused**: el paquete llega, el cortafuegos lo deja pasar y no hay ningún programa escuchando; el sistema responde activamente.
- **Timeout**: algo descarta el paquete en silencio por el camino.

ufw permitía el 2222 en `tailscale0`, así que el bloqueo estaba en otra capa: la **ACL de Tailscale** (Fase 1) solo permitía 22, 443, 1514 y 1515 hacia `tag:lab-server`. Añadido el 2222 a la ACL, la conexión funcionó. Defensa en profundidad funcionando como se diseñó: había que abrir las dos capas.

Después:

```bash
sudo ufw delete allow 22/tcp
```

El 22 público pasó de *refused* a *timeout*: ahora no responde nada, y no revela que el puerto exista. Se quitó también el 22 de la ACL de Tailscale para que los equipos propios no acaben conectándose al honeypot por error.


### 2.5 fail2ban desactivado

Su única jaula era `sshd`. Con el SSH accesible solo por la tailnet, no protegía nada y añadía un riesgo: banear la IP de tailnet del propio administrador tras varios fallos de clave.

```bash
sudo systemctl disable --now fail2ban
systemctl is-active fail2ban    # inactive: no funciona ahora
systemctl is-enabled fail2ban   # disabled: no arrancará tras reiniciar
```

Esto modifica la coordinación decidida en el [ADR-003](adr/ADR-003-fail2ban-vs-wazuh-active-response.md); se registra en el ADR-005.

---

## 3. Parte B — Cowrie aislado en Docker

### 3.1 Docker

```bash
sudo apt install docker.io docker-compose-v2    # Docker 29.1.3, Compose 2.40.3
```

Se usa el paquete de Ubuntu (se mantiene con el sistema) en lugar del repositorio de Docker. **El usuario no se añade al grupo `docker`**: el demonio corre como root y cualquier miembro del grupo puede obtener root con `docker run -v /:/host -it ubuntu chroot /host`, sin contraseña.

### 3.2 Hallazgo: el UID de Cowrie era el del indexer de Wazuh

La imagen oficial ejecuta Cowrie como UID/GID **999**. En St4t10n ese número pertenece a `wazuh-indexer` (UID) y `systemd-journal` (GID). Docker no traduce identificadores: una fuga del contenedor habría caído dentro del SIEM. Ver incidente [2026-12-16 — Colisión de UID](incidentes/2026-12-16-uid-cowrie-colision-indexer.md). Solución: usuario dedicado.

```bash
sudo useradd --system --no-create-home --shell /usr/sbin/nologin cowrie   # uid=995 gid=987
sudo mkdir -p /opt/cowrie/etc /opt/cowrie/var/log/cowrie /opt/cowrie/var/lib/cowrie/{downloads,tty}
sudo chown -R cowrie:cowrie /opt/cowrie/var
```

### 3.3 Configuración

`/opt/cowrie/etc/cowrie.cfg` solo sobrescribe lo necesario sobre la configuración por defecto:

```ini
[honeypot]
hostname = debian-4gb-nbg1-1
```

El nombre por defecto (`svr04`) es conocido por los bots que detectan honeypots. El elegido es coherente con la IP (Hetzner Núremberg sigue el formato `imagen-tamaño-ubicación-número`) y con el sistema que Cowrie simula (banner y kernel de Debian 12). Tampoco recuerda a la nomenclatura del resto del lab (OPSEC).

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

| Medida | Protege frente a |
|---|---|
| `user: 995:987` | Fuga con privilegios del SIEM |
| `cap_drop`, `read_only`, `no-new-privileges` | Escalada dentro del contenedor (recomendación del propio proyecto Cowrie) |
| `mem_limit`, `cpus`, `pids_limit` | Minería y bombas de procesos (cláusula 8.3) |
| Subred fija | Permite escribir la regla de bloqueo de salida |

Validación previa: `sudo docker compose -f /opt/cowrie/docker-compose.yml config`. Detalle comprobado: con `create_host_path: true`, si el `cowrie.cfg` montado no existe, Docker crea un **directorio** con ese nombre y Cowrie arranca sin configuración y sin error.

### 3.4 Bloqueo de salida

El tráfico de los contenedores **no pasa por las reglas normales de ufw**. Docker reserva la cadena `DOCKER-USER` para reglas propias. Añadido al final de `/etc/ufw/after.rules`, para que persista tras los reinicios automáticos:

```
# Cowrie (ADR-005): bloquear conexiones nuevas salientes desde el contenedor
*filter
:DOCKER-USER - [0:0]
-A DOCKER-USER -s 172.30.0.0/24 -m conntrack --ctstate NEW -j DROP
-A DOCKER-USER -j RETURN
COMMIT
```

Solo se descartan las conexiones **nuevas** originadas en la red de Cowrie. Las conexiones de los atacantes entran con su propia IP de origen, y las respuestas de Cowrie pertenecen a una conexión ya establecida: no se ven afectadas.

**Prueba con grupo de control** (antes de arrancar Cowrie, con `docker compose create`):

| Prueba | Resultado |
|---|---|
| `busybox wget` desde la red de Cowrie | `download timed out` |
| `busybox wget` desde la red por defecto (control) | Descarga correcta |
| Contador de la regla `DROP` | 0 → 5 paquetes |

El control descarta que el fallo se deba a falta de conectividad del servidor; el contador demuestra que fue esta regla quien bloqueó.

**Riesgo residual:** el error fue *timeout* y no *bad address*: la resolución DNS la hace el propio Docker desde el host. En teoría podrían filtrarse datos dentro de consultas DNS. Riesgo bajo para un honeypot de interacción media; queda aceptado y documentado.

### 3.5 Arranque

```bash
sudo docker compose -f /opt/cowrie/docker-compose.yml up -d
sudo docker inspect cowrie --format 'Estado={{.State.Status}} Reinicios={{.RestartCount}} Salida={{.State.ExitCode}}'
sudo docker logs cowrie 2>&1 | tail -30
```

`Estado=running Reinicios=0`. Los logs confirmaron `Reading configuration from ['etc/cowrie.cfg']`, `Loaded output engine: jsonlog` y `Ready to accept SSH connections` (Cowrie 3.1.12). Con `restart: unless-stopped`, un `docker ps` en estado `Up` no basta: un contenedor en bucle de fallos también aparece así; hay que mirar el contador de reinicios.

### 3.6 Primera prueba propia

```powershell
ssh -o UserKnownHostsFile=NUL -o StrictHostKeyChecking=no -o PubkeyAuthentication=no root@<IP_PUBLICA>
```

- `root/admin` aceptado: la configuración por defecto admite contraseñas débiles para observar qué hace el atacante después.
- **Lección de OPSEC:** en la primera prueba, sin `PubkeyAuthentication=no`, el cliente SSH ofreció la clave pública del autor al honeypot. Una clave pública no es secreta, pero es un identificador único que permite relacionar a quien se conecta entre servidores.

---

## 4. Integración con Wazuh

### 4.1 Lectura del log

```xml
<!-- /var/ossec/etc/ossec.conf -->
<localfile>
  <log_format>json</log_format>
  <location>/opt/cowrie/var/log/cowrie/cowrie.json</location>
</localfile>
```

No hace falta decoder propio: el decoder JSON de Wazuh separa los campos (`eventid`, `src_ip`, `username`, `password`, `input`, `url`...).

### 4.2 Diseño de reglas

En un honeypot todo es hostil, así que el nivel no responde a "¿es malicioso?" sino a "¿cuenta algo nuevo?". Criterio clave: a partir del **nivel 3** el evento se guarda como alerta en el indexer; con nivel 0, no.

| Regla | `eventid` | Nivel | MITRE | Motivo |
|---|---|---|---|---|
| 100100 | `cowrie.*` (madre) | 0 | — | Reconoce eventos de Cowrie. `connect` y `closed` se quedan aquí: volumen sin valor añadido |
| 100101 | `login.failed` | 3 | T1110 | Se guarda para estadísticas: usuarios y contraseñas probados |
| 100102 | `login.success` | 5 | T1078 | El atacante pasa de probar a entrar |
| 100103 | `command.input` | 6 | T1059 | Interactúa con el sistema |
| 100104 | `session.file_download*` | 10 | T1105 | Intenta traer herramientas; la URL es un IOC |
| 100105 | hija de 100104, `destfile` = `authorized_keys` | 8 | T1098.004 | Persistencia por clave SSH |

`login.failed` va a nivel 3 porque es ruido de baja prioridad, pero quiero conservarlo: permite contar qué usuarios y contraseñas prueban los bots. Con nivel 0 no se generaría alerta y perdería esa métrica en el dashboard.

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

Ninguna regla de Cowrie activa el *active response*: en un honeypot no se banea al atacante, porque cada IP baneada deja de aportar datos.

### 4.3 Ajustes que salieron de los datos reales

1. **La 100104 no saltaba.** Con el bloqueo de salida, toda descarga falla y Cowrie la registra como `cowrie.session.file_download.failed`. El `$` final de la regla original impedía la coincidencia. Comprobado contando `eventid` en el JSON antes de cambiar la regla.
2. **La 100105 se creó** al descubrir la campaña de la sección 5.
3. **La 100105 va a nivel 8, no 10:** la integración AbuseIPDB se dispara desde nivel 10, y una campaña de ~10 eventos por hora, casi todos duplicados, agotaría la cuota gratuita.

### 4.4 AbuseIPDB para las IPs de Cowrie

El script de la integración leía `alert["data"]["srcip"]`; Cowrie usa `src_ip`. El `try/except` existente evitaba un fallo, pero las alertas de Cowrie no se enriquecían. Cambio de una línea, que mantiene la protección del `except` si no existe ninguno de los dos campos:

```python
src_ip = alert["data"].get("srcip") or alert["data"]["src_ip"]
```

Validación: `py_compile` con el Python de Wazuh.

### 4.5 Validación y un último "guardado ≠ aplicado"

```bash
sudo /var/ossec/bin/wazuh-analysisd -t       # reglas y decoders sin errores
sudo /var/ossec/bin/wazuh-logcollector -t    # localfile válido
sudo /var/ossec/bin/wazuh-logtest            # evento real → decoder json → regla 100102
```

Tras corregir la 100104 la regla seguía sin saltar. Diagnóstico por capas: Cowrie registraba el evento y la regla estaba bien, pero el manager había arrancado a las 21:32:03 UTC y el fichero de reglas se guardó a las 21:37:30. **El manager seguía con las reglas viejas cargadas.** Reinicio → resuelto.

Prueba de extremo a extremo: `wget` en la shell falsa → `file_download.failed` → **100104** (nivel 10, T1105) → integración → **100011 de AbuseIPDB 1,7 segundos después** → indexer (`_count` con `rule.groups:cowrie` = 13) → dashboard.

> El recolector de Wazuh solo lee las líneas **nuevas** de un fichero desde que empieza a vigilarlo. Los eventos anteriores a las 21:32 UTC quedaron en `cowrie.json` pero no en el SIEM.

---

## 5. Hallazgo: campaña "mdrfckr" (Outlaw / Dota)

En la primera hora y media, antes de que Wazuh leyera el fichero, Cowrie registró **10 eventos `cowrie.session.file_download` desde 10 IPs distintas**, sin campo `url`:

| Campo | Valor |
|---|---|
| `destfile` | `/home/<usuario>/.ssh/authorized_keys`, con un usuario distinto en cada IP (`admin`, `postgres`, `bitnami`, `developer`, `sshuser`, `csserver`, `ark`, `ftpuser1`, `alex`, `frappe`) |
| `shasum` (SHA-256) | `a8460f446be540410004b1a8db4083773fa46f7fe76fa84219c93daa1669f8f2`, idéntico en los 10 |
| `duplicate` | `false` en el primero; `true` en los nueve siguientes |
| Contenido (`file`: *OpenSSH RSA public key*) | `ssh-rsa AAAAB3NzaC1yc2EAAAABJQAAAQEArDp4cun2lhr4KUhBGE7VvAcwdli2a8dbnrTOrbMz1+5O73fcBOx8NVbU...+oRw== mdrfckr` |

IPs de origen (IOC): `14.116.189.74`, `66.116.253.148`, `37.235.23.132`, `129.121.101.166`, `87.106.87.87`, `116.71.136.125`, `66.116.253.243`, `217.154.228.0`, `50.84.211.204`, `187.141.71.166`.

**Interpretación:**

- No son descargas: el bot **escribe** su clave pública en `authorized_keys` desde la shell. En un servidor real podría volver sin contraseña aunque se cambiasen todas. Técnica **T1098.004**.
- La clave con el comentario `mdrfckr` está asociada desde 2018 a la familia **Outlaw / Dota**, una botnet de minería de criptomonedas que explota credenciales SSH débiles, y está ampliamente documentada por la comunidad.
- **Las IPs son volátiles; la clave es del operador.** El análisis de SANS observa que el fichero `authorized_keys` de la campaña no ha cambiado en años mientras su herramienta sí, y recomienda detectar por el SHA-256, la clave o el comentario, no por IPs ni por la huella HASSH.
- **Valida la hipótesis del [ADR-004](adr/ADR-004-100001-modelo-amenaza-vs-trafico-real.md).** Allí el tráfico distribuido (muchas IPs, pocos intentos cada una) se atribuyó a campañas coordinadas sin poder probarlo. Aquí: misma carga, diez IPs.

Higiene aplicada: `file` antes de `cat` para comprobar el tipo del fichero capturado; nunca se ejecuta nada de lo descargado.

El SHA-256 se calcula a partir del contenido del fichero, no de quién lo envía. Mientras los bots planten la misma clave, el hash coincide aunque cambien de IP o de herramienta, y me permite correlacionar esos eventos como una sola campaña. Dejaría de detectarla si cambiasen la clave o cualquier byte del fichero.

![Alerta 100105 (nivel 8): un bot escribe su clave en authorized_keys. MITRE ATT&CK T1098.004.](img/02-alerta-100105.png)

*Alerta 100105 (nivel 8): un bot escribe su clave en authorized_keys. MITRE ATT&CK T1098.004.*

---

### Misma carga desde varias IPs (24 a 26 de diciembre)

`5.2.69.82`, `185.246.188.74`, `185.220.101.99` y `45.138.12.70` subieron la misma pareja de ficheros (SHA-256 `e374a7ad…` y `f74a8b06…`), lo que apunta a una sola campaña.

![Ficheros subidos por atacantes: hora (UTC), IP y SHA-256.](img/07-subidas-jq.png)

*Ficheros subidos por atacantes: hora (UTC), IP y SHA-256.*

## 6. Dashboard "Cowrie - Dashboard"

![Actividad de Cowrie durante 7 días. 100101 login fallido, 100102 login correcto, 100103 comando, 100104 descarga, 100105 escritura en authorized_keys.](img/01-cowrie-dashboard-7d.png)

*Actividad de Cowrie durante 7 días. 100101 login fallido, 100102 login correcto, 100103 comando, 100104 descarga, 100105 escritura en authorized_keys.*

![Contenedores y firewall. Cowrie publica el 22 (Docker se salta ufw); la app, SSH y Wazuh solo son accesibles por la tailnet.](img/04-docker-ufw.png)

*Contenedores y firewall. Cowrie publica el 22 (Docker se salta ufw); la app, SSH y Wazuh solo son accesibles por la tailnet.*

Tras refrescar la lista de campos del index pattern `wazuh-alerts-*`, siete visualizaciones. Todas excluyen la IP del autor (`and not data.src_ip:"<IP_CASA>"`) para que las pruebas propias no falseen las estadísticas.

| Visualización | Tipo | Datos |
|---|---|---|
| Campaña mdrfckr | Metric | Recuento de 100105 |
| Actividad por fase | Vertical bar | Histograma temporal separado por `rule.description` |
| Contraseñas más usadas | Data table | Terms `data.password` (100101 + 100102) |
| Usuarios más probados | Data table | Terms `data.username` |
| IPs más activas | Horizontal bar | Terms `data.src_ip` |
| Comandos más usados | Data table | Terms `data.input` (100103) |
| URLs de descarga | Data table | Terms `data.url` (100104) |

Refresco automático cada minuto. Exportado junto al dashboard de la Fase 4 en un único `.ndjson` (*Include related objects*). El dashboard de la Fase 4 se conserva como **histórico** del sensor `sshd`: su gráfica muestra la caída a cero en el momento del cambio.

Primer bot real capturado tras activar la ingesta: `112.197.2.116`, credenciales `user/qwerty123`, comando `echo OK` (comprobación de shell antes de enviar la carga).

---

## 7. Lecciones de la fase

1. **Defensa en profundidad tiene un coste operativo:** un puerto nuevo hay que abrirlo en todas las capas. El timeout señaló que algo bloqueaba; ufw estaba bien, así que era la otra capa.
2. **Los identificadores se comparten entre contenedor y host.** Antes de montar volúmenes, comprobar a quién pertenece en el host el UID de la imagen.
3. **Un control se prueba con grupo de control**, y un contador demuestra qué regla actuó.
4. **Las reglas se diseñan con datos reales.** El `$` de la 100104 y la existencia de la 100105 salieron de mirar el JSON, no de la documentación.
5. **Guardado no es aplicado**, otra vez: comparar la hora de guardado con la del último arranque resolvió el problema en un minuto.
6. **OPSEC también se aplica al defensor:** el señuelo no debe parecerse a tu red, y tu cliente SSH no debe ofrecer tu clave a servidores ajenos.

## 8. Riesgos residuales

| Riesgo | Tratamiento |
|---|---|
| Fallo en Cowrie (software expuesto) | Contenedor sin privilegios, sin *capabilities*, solo lectura, usuario dedicado |
| Exfiltración por DNS | Aceptado (baja interacción) |
| Sin descargas reales | Aceptado: es el precio de cumplir la cláusula 5.2. Se conserva la URL como IOC |
| Docker publica puertos saltándose ufw | Conocido y usado a propósito; cualquier contenedor futuro debe revisarse con esto en mente |

## 9. Pendiente

- [ ] Capturas saneadas de los dos dashboards con varios días de datos.
- [ ] Mapa de orígenes: el enriquecimiento geográfico de Wazuh usa `srcip`, y Cowrie entrega `src_ip`.
- [ ] Filtrar las pruebas propias (IP y clave pública) de cualquier extracto publicado.
- [ ] Leyenda de "Actividad por fase" abajo y tildes en los títulos.

---

## Bibliografía

- Cowrie. *Repositorio y documentación oficial*. https://github.com/cowrie/cowrie · https://docs.cowrie.org/
- Docker. *Packet filtering and firewalls* (cadena `DOCKER-USER`). https://docs.docker.com/engine/network/packet-filtering-firewalls/
- Docker. *Docker daemon attack surface* (grupo `docker`). https://docs.docker.com/engine/security/#docker-daemon-attack-surface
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
