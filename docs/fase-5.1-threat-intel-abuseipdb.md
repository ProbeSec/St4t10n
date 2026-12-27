# Fase 5.1 — Threat Intelligence: enriquecimiento con AbuseIPDB

> **Nota (27-12-2026):** la regla 100001 disparó el 7 de noviembre de 2026 (ver [ADR-004](adr/ADR-004-100001-modelo-amenaza-vs-trafico-real.md)).

**Objetivo:** que Wazuh consulte automáticamente la reputación de las IPs atacantes en AbuseIPDB y añada el resultado a las alertas, convirtiendo "IP X falló login" en "IP X, bot confirmado con reputación 100/100, ISP residencial mexicano, falló login". Primer paso de la Fase 5 — elegido por ser de bajo riesgo y por enseñar el mecanismo de integraciones custom que luego reutiliza Cowrie.

## Decisión de diseño: ¿a qué alertas enriquecer?

Restricción: el plan gratuito de AbuseIPDB da **1.000 consultas/día**. Enriquecer cada intento SSH (regla 5710, miles/día) agotaría la cuota en minutos.

El ADR original (fase 4) proponía atar el enriquecimiento a la regla **100001** (atacante persistente). Pero se descubrió (ver [ADR-004](adr/ADR-004-100001-modelo-amenaza-vs-trafico-real.md)) que la 100001 no dispara con el tráfico distribuido actual. Solución adoptada: **atar el enriquecimiento a un nivel de alerta (≥ 10)** en vez de a una regla concreta. Así solo consulta las alertas graves (pocas), respeta la cuota, y no depende de que una regla específica dispare. Variante del principio "solo enriquece lo que importa", adaptada a la realidad del tráfico.

## Arquitectura del pipeline (5 etapas)

```
alerta (nivel ≥10) → integratord la filtra → ejecuta el script custom
  → script consulta API AbuseIPDB → envía JSON enriquecido al socket de Wazuh
  → JSON_Decoder parsea los campos → regla 100010/100011 dispara → alerta enriquecida
```

## Componentes

### 1. Script de integración — `/var/ossec/integrations/custom-abuseipdb.py`

Convenciones de Wazuh (no adivinables, documentadas):
- Nombre con prefijo `custom-` (obligatorio para integraciones de usuario).
- Wazuh lo invoca pasando: `argv[1]` = ruta al fichero JSON de la alerta, `argv[2]` = api_key (desde ossec.conf), `argv[3]` = hook_url (no usado).
- Permisos: `chown root:wazuh` + `chmod 750` (Wazuh ejecuta como usuario `wazuh`).
- Usa el Python embebido de Wazuh (`/var/ossec/framework/python/bin/python3`), que ya trae `requests`.

Lógica del script:
1. Lee y parsea el fichero de alerta.
2. Extrae `data.srcip`; si no existe (p.ej. eventos Sysmon sin IP), `sys.exit(0)` — no gasta cuota.
3. Consulta `https://api.abuseipdb.com/api/v2/check` con la IP y `maxAgeInDays=90`.
4. Se queda con los campos elegidos: `abuseConfidenceScore`, `totalReports`, `numDistinctUsers`, `isp`, `usageType`, `lastReportedAt`.
5. Envía el JSON enriquecido al socket `/var/ossec/queue/sockets/queue` con formato `1:abuseipdb:{json}` (tipo de cola 1 = log local/integración).

Campos seleccionados y su porqué (criterio de analista): score (veredicto de un vistazo), total_reports + distinct_users juntos (credibilidad del veredicto — 12.986 reportes de 262 fuentes ≠ de 1 fuente), isp + usage_type (atribución: residencial=equipo comprometido vs datacenter=VPS malicioso), last_reported (¿sigue activa?).

### 2. Bloque de integración — `ossec.conf`

```xml
<integration>
  <name>custom-abuseipdb</name>
  <api_key>REDACTADO</api_key>
  <level>10</level>
  <alert_format>json</alert_format>
</integration>
```

`<level>10</level>` es la decisión de diseño de arriba. **La API key convierte ossec.conf en fichero con credencial — nunca al repo público.**

Verificación de que cargó: `wazuh-control status | grep integratord` debe pasar de `not running` a `running` (integratord solo arranca cuando hay una integración configurada).

### 3. Reglas — `local_rules.xml`

```xml
<group name="threat_intel,abuseipdb,">
  <rule id="100010" level="12">
    <field name="integration">abuseipdb</field>
    <field name="abuseipdb.score">100</field>
    <description>AbuseIPDB: IP con reputacion maxima de abuso ($(abuseipdb.queried_ip)) - $(abuseipdb.isp)</description>
  </rule>
  <rule id="100011" level="8">
    <field name="integration">abuseipdb</field>
    <description>AbuseIPDB: enriquecimiento de reputacion IP ($(abuseipdb.queried_ip))</description>
  </rule>
</group>
```

- 100010 (nivel 12): solo si `abuseipdb.score` = 100 (máxima reputación de abuso). Alerta gorda para el peor caso.
- 100011 (nivel 8): cajón general para cualquier otro enriquecimiento.
- `$(campo)` inserta el valor real en el titular de la alerta — el analista ve IP e ISP sin abrir el evento (UX de analista).

## Incidente de depuración (valioso para portfolio)

Al probar, el enriquecimiento no generaba alerta pese a que todo parecía correcto. Depuración por capas:

1. **Aislar la consulta API:** ejecutar solo la llamada a AbuseIPDB con el Python de Wazuh → devolvió `200` + JSON correcto. La mitad "consultar" funcionaba.
2. **Verificar el socket:** existe (`srw-rw---- wazuh wazuh`), ruta correcta.
3. **Causa raíz del primer intento fallido:** al probar el script con `sudo`, corría como root y el evento enviado al socket no se convertía en alerta porque **faltaban decoder y regla** que reconocieran el JSON enriquecido. El script "funcionaba" (sin error) pero su salida caía en saco roto.
4. **Segundo hallazgo (decoder):** al añadir un decoder custom con `<prematch>`, Wazuh usaba igualmente su **JSON_Decoder genérico** (`name: 'json'`), que gana a los custom para logs JSON válidos. Las reglas con `<decoded_as>abuseipdb</decoded_as>` no casaban porque el decodificador no se llamaba "abuseipdb".
5. **Solución elegante:** en vez de pelear con el decoder, trabajar *con* el JSON_Decoder genérico — cambiar las reglas de `<decoded_as>` a `<field name="integration">abuseipdb</field>`. El JSON genérico ya extrae ese campo, así que la regla casa. Menos código, más robusto.

Lección: cuando una herramienta ya hace parte del trabajo (parsear JSON), engancharse a su salida es mejor que duplicar la función con un decoder propio. Y validar decoders/reglas con `wazuh-logtest` pegando el evento a mano prueba la lógica sin depender de la API ni del socket.

## Verificación end-to-end

Prueba real (no simulada): ejecutar el script a mano con una IP conocida, esperar el procesado, y buscar la alerta:

```bash
echo '{"data":{"srcip":"186.96.145.241"}}' | sudo tee /tmp/test_alert.json
sudo /var/ossec/framework/python/bin/python3 /var/ossec/integrations/custom-abuseipdb.py /tmp/test_alert.json <API_KEY> x
sudo tail -30 /var/ossec/logs/alerts/alerts.json | grep -o '"description":"AbuseIPDB[^"]*"'
```

Resultado: `"description":"AbuseIPDB: IP con reputacion maxima de abuso (186.96.145.241) - TOTAL PLAY TELECOMUNICACIONES SA DE CV"` — pipeline completo confirmado con datos reales.

## Dato de threat intel observado

La IP top (186.96.145.241): score 100/100, **de 3.409 reportes a 12.986 en el transcurso de una sesión** (262 fuentes distintas), ISP residencial mexicano (Total Play), "Fixed Line ISP". Interpretación: equipo doméstico comprometido de un usuario que no lo sabe, actuando como bot de una campaña masiva activa ahora mismo. La IP es a la vez víctima (el dueño) y arma (el bot).

## Estado y pendientes

- [x] Script, integración y reglas en producción; integratord + analysisd running
- [x] Verificado end-to-end con datos reales
- [ ] Limpiar `/tmp/test_alert.json`
- [ ] Snapshot Hetzner tras esta ampliación
- [ ] (Opcional) Visualización "IPs por reputación de abuso" en el dashboard
- [ ] Nota: con tráfico distribuido actual, pocos disparos automáticos (nivel ≥10 escaso); se activará más con el honeypot o ante atacantes concentrados



## Bibliografía

- Wazuh — External API integration: https://documentation.wazuh.com/current/user-manual/manager/manual-integration.html
- Wazuh — Standard message format (tipos de cola del socket): https://documentation.wazuh.com/current/development/message-format.html
- AbuseIPDB — CHECK endpoint: https://docs.abuseipdb.com/#check-endpoint
