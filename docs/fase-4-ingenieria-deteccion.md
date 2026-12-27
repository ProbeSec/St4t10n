# Fase 4 — Ingeniería de detección

**Objetivo:** pasar de *operar* un SIEM que observa a *hacer ingeniería de detección* sobre él: entender cómo se genera una alerta, analizar los ataques reales del sensor SSH, escribir reglas propias, aprovechar el mapeo MITRE, y cerrar el ciclo con respuesta automática. Es la fase que convierte el homelab de "instalé Wazuh" en "opero un SOC".

> Fase de trabajo continuo por naturaleza. Los cinco bloques quedan implementados; la ingeniería de detección no se "termina", se itera.

## Bloque 1 — El motor de reglas

Cadena de procesamiento de un log en Wazuh:

```
log crudo → decoder (extrae campos) → regla (evalúa campos, asigna nivel y grupos) → alerta
```

Herramienta de laboratorio: `sudo /var/ossec/bin/wazuh-logtest` — permite pegar una línea de log a mano y ver las tres fases sin tocar producción.

Ejemplo real analizado (`Invalid user androsmeda from 157.245.50.190`):

- **Fase 1 (pre-decoding):** reconoce estructura syslog (timestamp, hostname, program_name=sshd).
- **Fase 2 (decoding):** el decoder `sshd` extrae campos con nombre — `srcip`, `srcport`, `srcuser`. Esto es lo que hace posible agregar y correlacionar después.
- **Fase 3 (rules):** dispara la regla **5710**, nivel 5, grupos `authentication_failed`/`invalid_login`, y ya trae mapeo MITRE (`T1110.001` Password Guessing).

Limitación clave de logtest: **analiza cada línea de forma aislada, sin memoria entre eventos.** Por eso no puede probar reglas de correlación temporal (que sí necesitan estado persistente, solo disponible en el motor real).

El decoder convierte una línea de texto en **campos con nombre**, como la IP de origen o el usuario. Las reglas evalúan esos campos, y gracias a ellos se puede agrupar en dashboards y correlacionar eventos, por ejemplo varios fallos desde una misma IP. Si el decoder no extrae un dato, para el SIEM es como si no existiera.

## Bloque 2 — Análisis de atacantes y dashboard

De `grep` manual a análisis sistemático. Seis visualizaciones construidas sobre `wazuh-alerts-*`, todas filtradas por `rule.groups: "authentication_failed"`:

| Visualización | Tipo | Campo clave | Qué revela |
|---|---|---|---|
| Top 10 IPs atacantes | Data Table | `data.srcip` | Reincidentes por volumen |
| Top 10 usuarios probados | Data Table | `data.srcuser` | Qué buscan las campañas |
| Ataques en el tiempo | Line | `timestamp` (date histogram) | Patrón temporal / automatización |
| Origen de ataques | Coordinate Map | `GeoLocation.location` | Distribución geográfica |
| Procedencia por país | Pie | país (GeoIP) | Reparto por región |
| Alertas atacante persistente | Metric | `rule.id: 100001` | Vigilar la detección propia |

Ensambladas en un dashboard único (`Dashboard Principal`) con filtro temporal compartido e interactividad cruzada (clic en una IP filtra todos los paneles → pivotar sobre un indicador, gesto básico de investigación en SOC).

### Hallazgos de análisis

- **Los usuarios revelan la campaña.** Los usuarios más probados apuntan a servicios concretos: cuentas de agentes de IA (`claude`, `openclaw`), ERPNext (`frappe`) y equipos Ubiquiti (`ubnt`). Los bots no se limitan a cuentas genéricas: buscan instalaciones de software específico con credenciales débiles o por defecto. Un nombre de usuario es una pista de qué quiere el atacante.
- **Punto ciego con `root`.** `root` no aparecía entre los usuarios más probados, y al principio lo atribuí a `PermitRootLogin no`. Al comprobarlo con `wazuh-logtest` (4.14.8) vi que el cierre de conexión de un usuario existente cae en la regla 5722 (nivel 0), sin alerta ni usuario extraído, mientras que un usuario inexistente genera además la 5710. El panel no contaba esos intentos contra `root`.
- **Patrón temporal:** ataque denso y constante con un valle reproducible (~18:00–21:30) — hipótesis: ciclo de botnet o huso horario del operador.
- **Geografía = espectáculo, no acción.** El mapa es vistoso (atacantes en 6 continentes; punto rojo dominante en Rumanía, ~4000+ intentos) pero **la geolocalización de una IP dice dónde está la máquina, nunca dónde está el atacante** — casi siempre son VPS alquilados o máquinas comprometidas usadas como trampolín. El mapa vale para informes; las tablas de IPs/usuarios valen para defenderse.

![Dashboard del SSH real (90 días): los ataques caen a cero al retirar el acceso público y pasar el puerto 22 a Cowrie.](img/05-dashboard-ssh-90d.png)

*Dashboard del SSH real (90 días): los ataques caen a cero al retirar el acceso público y pasar el puerto 22 a Cowrie.*

## Bloque 3 — Regla custom: atacante persistente

Estudio de la regla nativa **5712** (brute force) como modelo — sus tres ingredientes de correlación:

- `frequency="8"` + `timeframe="120"` → cuántos eventos en cuánto tiempo
- `<if_matched_sid>5710</if_matched_sid>` → construida sobre la regla hija
- `<same_source_ip />` → los 8 de la *misma* IP (sin esto, 8 IPs distintas darían falso positivo)
- Resultado: `level="10"` (vs 5 de un intento aislado) — Wazuh distingue "un intento" de "un ataque".

Regla propia escrita en `/var/ossec/etc/rules/local_rules.xml` (fichero de usuario, separado del ruleset del sistema para sobrevivir a actualizaciones). Detecta al **atacante persistente de largo plazo** que vuela bajo el radar de la 5712 (ráfagas cortas):

```xml
<group name="local,syslog,sshd,">
  <rule id="100001" level="12" frequency="3" timeframe="3600" ignore="600">
    <if_matched_sid>5712</if_matched_sid>
    <same_source_ip />
    <description>SSH: atacante persistente - IP con multiples rafagas de fuerza bruta en 1 hora</description>
    <mitre><id>T1110</id></mitre>
  </rule>
</group>
```

Decisiones de diseño (criterio propio, defendible en entrevista):

- **ID 100001+**: rango reservado a usuario; el 0–99999 es del sistema y una actualización podría colisionar. Mismo principio que separar `local_rules.xml`.
- **level 12** (por encima del 10 de la 5712, por debajo de 14–15): persistente es más grave que una ráfaga, pero se deja techo para lo crítico (p.ej. un login *exitoso* tras fuerza bruta).
- **frequency 3 sobre la 5712**: 3 ráfagas ≈ 24 fallos acumulados. Suficiente para afirmar "esto no es casualidad, es alguien que vuelve".
- **Encadenada a la 5712, no a la 5710**: evita competir por los mismos eventos y detecta reincidencia de largo plazo, no la ráfaga puntual.

Validación con `wazuh-logtest -v` (sintaxis) → `systemctl restart wazuh-manager` (producción). La correlación no se puede probar en logtest (sin memoria entre líneas); la regla queda cazando atacantes reales.

## Bloque 4 — MITRE ATT&CK

Mapeo integrado de serie: las alertas ya llegan etiquetadas con técnica/táctica. Ejemplos observados en datos reales:

- `T1110.001` (Password Guessing) → intento SSH aislado
- `T1110` (Brute Force) → ráfaga / regla persistente
- `T1055.003` / `T1055.012` (Process Injection) → eventos de Windhawk en V0y4g3r (ver nota de triaje abajo)

La escalada del framework refleja la del ataque: un intento es "adivinar contraseña"; ocho seguidos es "fuerza bruta".

### El hilo Windhawk (triaje recurrente)

Windhawk (personalizador de Windows que inyecta DLLs en procesos) apareció como verdadero positivo benigno **tres veces**, cada una detectada por una fuente Sysmon distinta: firma de DLL inválida, creación de fichero (eid11), y CreateRemoteThread/inyección (eid8, T1055). Ilustra el triaje de nivel 1: ¿qué se detectó? → ¿qué software lo explica? → ¿lo instalé yo? La detección es siempre técnicamente correcta; el contexto la resuelve.

## Bloque 5 — Active response

Cierre del ciclo: de detectar a **responder automáticamente**. Comando `firewall-drop` (banea IP a nivel de firewall, con auto-liberación por timeout), atado a la regla propia 100001:

```xml
<active-response>
  <command>firewall-drop</command>
  <location>local</location>
  <rules_id>100001</rules_id>
  <timeout>600</timeout>
</active-response>
```

### Seguridad de la respuesta automática (lo primero, siempre)

El riesgo central de toda respuesta automática es el **falso positivo → baneo → auto-lockout**: el peor caso es banearte a ti mismo del servidor que administras. Salvaguardas aplicadas:

- **Whitelist** (`<white_list>` en `<global>`): 127.0.0.1 + las IPs de tailnet de la flota (St4t10n, P10n33r, V0y4g3r). Estas IPs nunca se banean — verificado en la prueba manual, donde el active response ejecuta `check_keys` contra la whitelist *antes* de actuar.
- **timeout 600s**: baneo temporal, no permanente. Un falso positivo se corrige solo en 10 minutos.
- **Solo dispara con la 100001**, no con brute-force genérico (ver [ADR-003](adr/ADR-003-fail2ban-vs-wazuh-active-response.md)).
- **Red de rescate arquitectónica:** administración por Tailscale además del 22 público. Un auto-baneo de la IP pública de casa (dinámica, no whitelisteable) deja siempre la vía tailnet abierta. El diseño de red de la Fase 1 resulta ser el seguro anti-lockout del active response.

### Nota sobre la prueba

La prueba manual (`echo JSON | firewall-drop`) valida script + parseo + consulta de whitelist, pero **no el baneo efectivo**: firewall-drop dialoga por stdin con `wazuh-execd` (que confirma la whitelist), y ese interlocutor solo interviene en disparos por alerta real. La prueba manual muestra `check_keys` + `Cannot read input from stdin` — comportamiento correcto, no fallo. La validación completa requiere un disparo real de la 100001.

Los tres errores me enseñaron a validar la configuración antes de reiniciar, a revisar que una guía corresponda a mi versión y a respetar el orden de las definiciones. Que Wazuh se niegue a arrancar es preferible a que arranque ignorando parte de la configuración: un fallo visible se corrige, una detección que falla en silencio da una falsa sensación de seguridad.

## Caso real: detección y respuesta

El 7 de noviembre de 2026, una ráfaga contra `admin` desde `203.124.40.82` disparó la regla **100001** (nivel 12) y, unos 2 segundos después de la ráfaga, el *active response* bloqueó la IP (regla 651).

![Alerta 100001: atacante persistente (MITRE T1110).](img/06-alerta-100001.png)

*Alerta 100001: atacante persistente (MITRE T1110).*

## Cierre de fase

- [x] Motor de reglas comprendido (decoder → regla)
- [x] 6 visualizaciones + dashboard `Dashboard Principal`
- [x] Regla custom 100001 en producción
- [x] Mapeo MITRE aprovechado
- [x] Active response armado con whitelist y timeout
- Snapshot `st4t10n-fase4-deteccion`: descartado por la política de snapshots de la Fase 5.3.
- [x] Disparo real de la 100001 y baneo automático (7 de noviembre de 2026)
