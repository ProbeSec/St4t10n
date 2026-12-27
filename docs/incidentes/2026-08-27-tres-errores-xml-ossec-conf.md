# Incidente — Tres formas de romper el arranque de Wazuh editando ossec.conf

**Fecha:** 2026-08-27 · **Sistema:** St4t10n · **Impacto:** manager caído entre ediciones (sin afectación de datos) · **Interés:** colección didáctica de errores de parseo XML

En una sola sesión (GeoIP + active response) aparecieron los tres modos típicos en que una edición de `ossec.conf` impide arrancar el manager. Los tres comparten causa raíz: **el parser XML de Wazuh es literal y no perdona; prefiere no arrancar a interpretar mal.**

## Error 1 — Etiqueta deprecada

Añadir `<geoip_db_path>` en `<global>` para activar geolocalización. Resultado:

```
ERROR: (1226): Error reading XML file 'etc/ossec.conf' (line 0)
```

**Causa:** la configuración de GeoIP en `ossec.conf` (`geoip_db_path` + `use_geoip`) está **deprecada desde la v2.0** y solo funciona compilando desde fuente con `LIBGEOIP_ENABLED`. En Wazuh moderno el geoenriquecimiento lo hace el **indexer** (pipeline de ingesta), no el manager — y en all-in-one viene activado de serie (el campo `GeoLocation` ya estaba en las alertas sin configurar nada). Lección: verificar la documentación de la versión actual, no seguir recetas de foros antiguos.

## Error 2 — Uso antes de definición

Colocar `<active-response>` (que usa el comando `firewall-drop`) por encima, en el fichero, de donde se define `<command><name>firewall-drop</name>`. Resultado:

```
ERROR: (1303): Invalid command 'firewall-drop' in the active response.
```

**Causa:** Wazuh parsea de arriba abajo; el comando debe **definirse antes de usarse**. Mismo principio que "función usada antes de declararse". Solución: mover el `<active-response>` por debajo de la definición del `<command>` (en el sitio de la plantilla comentada que el ossec.conf trae de ejemplo).

## Error 3 — Etiqueta de cierre que no coincide

Al reescribir el bloque, la apertura quedó `<active-response>` y el cierre `</active_response>` (guion bajo vs guion normal). Resultado:

```
ERROR: (1226): Error reading XML file 'etc/ossec.conf' (line 0)
```

**Causa:** en XML la etiqueta de cierre debe ser **idéntica carácter a carácter** a la de apertura. `-` ≠ `_`, así que para el parser quedaba un `<active-response>` abierto sin cerrar → documento mal formado. El "line 0" es Wazuh diciendo "el XML no cuadra en conjunto", no la línea literal.

## Lecciones transversales

- **XML vs HTML:** ambos son lenguajes de marcado, pero XML es estricto donde HTML es indulgente. Un navegador adivina; el parser XML rechaza. Wazuh lo eligió a propósito — mejor no arrancar que interpretar mal la config de seguridad.
- **Validar antes de reiniciar, siempre:** `sudo /var/ossec/bin/wazuh-logtest -v` carga la config y reporta errores de sintaxis *sin* tumbar el servicio. Reiniciar a ciegas es lo que convierte un typo en downtime. (Nota: logtest es interactivo — no encadenar con `&&`, se bloquea esperando input.)
- **Un bloque comentado (`<!-- -->`) arranca sin error pero no hace nada:** el peor fallo, el silencioso. "Que arranque" no prueba "que funcione" — hay que verificar el efecto, no solo el estado del servicio.
- **Diagnóstico:** `sudo tail /var/ossec/logs/ossec.log` da el error real con su código; `grep -n` sobre el fichero localiza etiquetas descompensadas por número de línea. Leer el error (y su timestamp, para no confundir intentos) antes de tocar nada.
