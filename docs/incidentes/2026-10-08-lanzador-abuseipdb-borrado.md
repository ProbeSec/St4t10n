# Incidente — La actualización de Wazuh borró el lanzador de la integración AbuseIPDB

**Fecha:** 2026-10-08 · **Sistema:** St4t10n · **Impacto:** alertas sin enriquecimiento de reputación durante ~40 minutos · **Detección:** revisión del log del manager tras la actualización 4.14.6 → 4.14.8

## Síntoma

Tras actualizar el manager, `ossec.log` mostró (hora en UTC):

```
2026/10/08 13:25:56 wazuh-integratord: ERROR: Unable to enable integration for: 'custom-abuseipdb'. File not found inside 'integrations'.
```

La hora coincidía exactamente con el arranque del manager nuevo: el error lo causó la actualización.

## Diagnóstico

```bash
sudo ls -la /var/ossec/integrations/
sudo find / -xdev -name 'custom-abuseipdb*'
```

- El script `custom-abuseipdb.py` **seguía existiendo**.
- Las integraciones oficiales tienen **dos ficheros**: el código (`slack.py`) y un **lanzador** sin extensión (`slack`, 1343 bytes) que ejecuta el `.py` con el mismo nombre usando el Python de Wazuh.
- `ossec.conf` referencia `custom-abuseipdb` (sin extensión). **El lanzador había desaparecido** con la actualización.

Antes de copiar un lanzador oficial se verificó que son genéricos:

```bash
sudo md5sum /var/ossec/integrations/slack /var/ossec/integrations/virustotal /var/ossec/integrations/pagerduty
# d75e1e510f5da12c43d51c84afc9c58d en los tres
```

## Solución

```bash
sudo cp /var/ossec/integrations/slack /var/ossec/integrations/custom-abuseipdb
sudo chown root:wazuh /var/ossec/integrations/custom-abuseipdb
sudo chmod 750 /var/ossec/integrations/custom-abuseipdb
sudo systemctl restart wazuh-manager
```

Resultado: `wazuh-integratord: INFO: Enabling integration for: 'custom-abuseipdb'`. Verificado el 2026-10-28 por resultados: alertas 100010/100011 generándose de nuevo.

## Causa raíz

Los ficheros personalizados vivían en `/var/ossec/integrations/`, un directorio **gestionado por el paquete**. Es el mismo patrón que el heap en `jvm.options` y que el `disable_scan_manager` de la Fase 5.2: un ajuste propio en un sitio que controla el fabricante.

## Acciones preventivas

- Tras cada actualización de Wazuh: `sudo grep -i integratord /var/ossec/logs/ossec.log | tail` como paso fijo de verificación.
- Copia del script y del lanzador fuera del directorio gestionado (`/root/`).
- Documentado en el procedimiento de actualización de la [Fase 5.3](../fase-5.3-mantenimiento-actualizacion.md).

**Lo que aprendí.** La actualización borró el lanzador porque vivía en un directorio que gestiona el paquete. Lo que personalice dentro de `/var/ossec` (integraciones, reglas y configuración) debe tener copia fuera, y después de cada actualización hay que comprobar el log. El hold controla cuándo actualizo, pero no sustituye a la copia ni a la verificación.

![Alerta 100010: IP atacante enriquecida con AbuseIPDB (puntuación 100 sobre 100).](../img/03-alerta-abuseipdb.png)

*Alerta 100010: IP atacante enriquecida con AbuseIPDB (puntuación 100 sobre 100).*

## Bibliografía

- Wazuh. *Integration with external APIs (custom integrations)*. https://documentation.wazuh.com/current/user-manual/manager/integration-with-external-apis.html
- Wazuh. *Upgrading the Wazuh central components*. https://documentation.wazuh.com/current/upgrade-guide/upgrading-central-components.html
