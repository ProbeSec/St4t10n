# Fase 5.3 — Mantenimiento: actualización de Wazuh y gestión de parches

**Periodo:** 2026-10-08 → 2026-12-16 · **Sistema:** St4t10n (Hetzner CX33, Ubuntu 24.04) · **Estado:** completada

Esta fase recoge el trabajo de **operación continua** del homelab: actualizar el SIEM sin romperlo, mantener el sistema operativo parcheado y corregir un fallo de proceso que se repitió tres veces (parches instalados pero no aplicados). No añade funcionalidades nuevas; demuestra que el lab se puede **mantener** como un sistema de producción.

---

## 1. Actualización de Wazuh 4.14.6 → 4.14.8 (2026-10-08)

### 1.1 Preparación

| Paso | Detalle | Por qué |
|---|---|---|
| Leer la guía oficial | Procedimiento de *central components* de la versión destino (4.14.8) | El orden de actualización importa: indexer → manager → Filebeat → dashboard |
| Exportar objetos guardados | Dashboard Management → Saved objects → Export all (191 KB `.ndjson`) | El dashboard propio de la Fase 4 se pierde si la actualización falla |
| Snapshot de Hetzner | Tomado **en caliente** (servidor encendido) | Punto de retorno. En caliente es *crash-consistent*: el indexer se recuperaría como tras un corte de luz |
| Comprobar versiones | `apt-cache policy wazuh-indexer wazuh-manager wazuh-dashboard` → instalada 4.14.6, candidata 4.14.8 | Saber exactamente qué se va a instalar |
| Paquetes congelados | `apt-mark showhold` → los tres con *hold* | Se quitan **uno a uno**, solo el del componente que se actualiza en cada paso |

Quito el hold solo al componente que estoy actualizando. Así los demás no pueden cambiar por accidente, respeto el orden de la guía (indexer, manager, dashboard) y, si algo falla, sé en qué paso ha sido.

### 1.2 Indexer

```bash
sudo apt-mark unhold wazuh-indexer
sudo cp /etc/wazuh-indexer/jvm.options /etc/wazuh-indexer/jvm.options.old
sudo systemctl stop filebeat wazuh-dashboard          # nadie escribe ni lee mientras se cambia el motor
sudo /usr/share/wazuh-indexer/bin/indexer-security-init.sh --options "-backup /etc/wazuh-indexer/opensearch-security -icl -nhnv"
curl -k -u admin -X PUT "https://127.0.0.1:9200/_cluster/settings" -H 'Content-Type: application/json' \
  -d '{"persistent":{"cluster.routing.allocation.enable":"primaries"}}'
curl -k -u admin -X POST "https://127.0.0.1:9200/_flush"
sudo systemctl stop wazuh-manager wazuh-indexer
sudo apt-get install wazuh-indexer=4.14.8-1           # versión fijada: se instala exactamente la comprobada
```

**Hallazgo — el ajuste de memoria (heap) estaba en el fichero del fabricante.** En la Fase 2 el heap de Java se fijó a 2 GB editando `/etc/wazuh-indexer/jvm.options`. La guía indica aceptar la versión nueva de ese fichero, lo que habría borrado el ajuste. En esta actualización `dpkg` no preguntó (el fabricante no había cambiado el fichero entre 4.14.6 y 4.14.8; no apareció ningún `.dpkg-dist`), pero eso fue suerte, no diseño. Se movió el ajuste a un fichero propio que las actualizaciones no tocan:

```bash
# /etc/wazuh-indexer/jvm.options.d/heap.options   (wazuh-indexer:wazuh-indexer, 660)
-Xms2g
-Xmx2g
```

Verificación **del efecto, no del fichero**: `curl -k -u admin "https://127.0.0.1:9200/_cat/nodes?v&h=name,version,heap.max"` → `heap.max 2gb`.

Tras arrancar, el indexer respondió `OpenSearch Security not initialized` hasta restaurar la configuración de seguridad desde el backup (`indexer-security-init.sh` → `Done with success`). OpenSearch pasó de **2.19.5 a 2.19.6**. Después se reactivó la asignación de shards (`"enable":"all"`).

**Estado del clúster: `yellow` con 31 shards sin asignar.** Investigado con `_cat/shards`: todos eran **réplicas** (`r`) de índices internos `.opendistro-ism-*`, motivo `CLUSTER_RECOVERED`. Un clúster de un solo nodo no puede alojar réplicas (una réplica nunca se guarda en el mismo nodo que su original). `yellow` = todos los primarios activos, datos completos.

> Lección: **no se tomó línea base** de `_cluster/health` antes de actualizar, así que no se pudo saber si los 31 eran previos. Desde entonces está en la lista de comprobaciones previas.

### 1.3 Manager

```bash
sudo apt-mark unhold wazuh-manager
sudo apt-get install wazuh-manager=4.14.8-1
sudo systemctl daemon-reload && sudo systemctl start wazuh-manager
sudo /var/ossec/bin/wazuh-control info      # WAZUH_VERSION="v4.14.8"
sudo grep disable_scan_manager /var/ossec/etc/local_internal_options.conf   # =0, sobrevivió
```

El ajuste de la Fase 5.2 (`disable_scan_manager=0`) sobrevivió porque estaba en `local_internal_options.conf`, no en el fichero del fabricante. Ninguno de los pasos condicionales de la guía aplicaba al venir de 4.14.6 (listas CDB ≤4.12, bloque de vulnerabilidades ≤4.7, mapping 4.8/4.9, `data.user` ≥4.14.1).

**Regresión detectada en el log del manager:** la integración de AbuseIPDB dejó de funcionar. Ver incidente [2026-10-08 — Lanzador de AbuseIPDB borrado por la actualización](incidentes/2026-10-08-lanzador-abuseipdb-borrado.md).

### 1.4 Filebeat y dashboard

```bash
curl -s https://packages.wazuh.com/4.x/filebeat/wazuh-filebeat-0.5.tar.gz | sudo tar -xvz -C /usr/share/filebeat/module
sudo curl -so /etc/filebeat/wazuh-template.json https://raw.githubusercontent.com/wazuh/wazuh/v4.14.8/extensions/elasticsearch/7.x/wazuh-template.json
sudo filebeat setup --pipelines
sudo filebeat setup --index-management -E output.logstash.enabled=false
sudo filebeat test output                    # talk to server... OK
```

Filebeat ya estaba en su última versión (7.10.2-2). El dashboard se actualizó a 4.14.8 conservando `opensearch_dashboards.yml` (no hubo pregunta de `dpkg`) y el dashboard propio de la Fase 4 apareció intacto.

### 1.5 Cierre y verificación

```bash
sudo apt-mark hold wazuh-manager wazuh-indexer wazuh-dashboard
dpkg -l | grep -E "wazuh|filebeat"          # tres componentes en 4.14.8, hold (hi)
sudo systemctl is-active wazuh-manager wazuh-indexer wazuh-dashboard filebeat
sudo /var/ossec/bin/agent_control -l
```

La verificación final detectó que **el paso del dashboard se había saltado** (seguía en 4.14.6 e `inactive`). Se completó y se volvió a verificar. Sin la verificación final, el SIEM habría quedado sin interfaz.

### 1.6 Fallos de ejecución durante la actualización

| Fallo | Cómo se detectó | Lección |
|---|---|---|
| Un `curl` devolvió `Unauthorized` (contraseña mal escrita) y se siguió adelante | Revisión de la salida | Leer cada salida buscando errores **antes** de continuar |
| Comandos ejecutados sin revisar su salida | `apt` respondió "already the newest version" al repetirlos | Comprobar el estado real (`wazuh-control info`) en vez de suponerlo |
| Paso del dashboard omitido | Verificación final (`dpkg -l`) | La verificación final existe para esto |

---

## 2. Mantenimiento del 2026-10-28

| Comprobación | Resultado | Acción |
|---|---|---|
| Servicios, memoria, disco | 4/4 `active`, 4,2 GB disponibles, 49 GB libres | — |
| `ossec.log` sin errores | El log **rota cada medianoche**: un `grep` vacío solo cubre el día actual | Comprobar las integraciones por sus **resultados**, no por el log |
| AbuseIPDB | 2 alertas (100010/100011) en 7 días tras el arreglo, 0 la semana previa | Funciona |
| Kernel | Ejecutando 6.8.0-146 con la 147 instalada; `/var/run/reboot-required` presente | Reinicio → 147 |
| Agente V0y4g3r | `Disconnected` | Causa: Tailscale apagado en el equipo (limitación conocida: sin Tailscale el endpoint no se monitoriza) |
| Agente V0y4g3r 4.14.6 | Actualización remota desde el manager | `agent_upgrade -a 002` → `Upgrade was successful` (WPK, ~5 min) |

La actualización remota por WPK evita tocar el endpoint y, en el caso de P10n33r (Fedora), evita reactivar el repositorio de Wazuh que se desactivó en la Fase 5.2.

---

## 3. Mantenimiento del 2026-12-16 y corrección del proceso de parches

### 3.1 Estado encontrado

- **49 días** sin reiniciar, ejecutando el kernel 6.8.0-147 con **149, 151 y 155** instalados, además de `libc6` y `dbus` pendientes de reinicio.
- 41 actualizaciones de `noble-updates` y Tailscale pendientes (unattended-upgrades solo instala el repositorio de seguridad).
- Wazuh 4.14.11 disponible; los *holds* impidieron que se instalara sin control.

### 3.2 Actualización

Snapshot previo → `sudo apt update && sudo apt upgrade` (Wazuh retenido) → reinicio → `uname -r` = `6.8.0-155-generic`, servicios `active`, `/var/run/reboot-required` ausente, *holds* intactos.

### 3.3 Corrección de raíz: reinicio automático

Era la **tercera vez** que un kernel quedaba instalado sin aplicar: un fallo de proceso, no un despiste. unattended-upgrades hace dos cosas y por defecto solo la primera: **instalar** (activo) y **reiniciar** (desactivado).

Opciones evaluadas: (A) reinicio automático, (B) alerta en Wazuh cuando exista `/var/run/reboot-required`, (C) Livepatch de Ubuntu Pro. Se descartó el reinicio semanal: apenas reduce el número de reinicios (solo ocurren cuando hay algo pendiente) y alarga hasta 7 días la exposición.

**Decisión: (A) diario, solo si hace falta, a las 04:30 UTC** (05:30 hora peninsular en invierno).

```
# /etc/apt/apt.conf.d/50unattended-upgrades
Unattended-Upgrade::Automatic-Reboot "true";
Unattended-Upgrade::Automatic-Reboot-WithUsers "true";
Unattended-Upgrade::Automatic-Reboot-Time "04:30";
```

Verificación con `apt-config dump | grep -i "Automatic-Reboot"`. El primer intento dejó las líneas con `//` delante (comentadas): no habría dado ningún error y no habría hecho nada. `apt-config dump` lo habría detectado; leer el fichero no.

**Riesgo residual aceptado:** si un reinicio automático falla de madrugada, Wazuh no puede avisar de su propia caída. Probabilidad baja, mitigada por el snapshot y por el acceso frecuente al lab. En un entorno empresarial requeriría un monitor externo.

Durante el reinicio se paran el SIEM, el honeypot y mi aplicación de candidaturas, así que los ataques de esos minutos no quedan registrados. Lo asumo porque a esa hora no uso la app ni reviso alertas, y los bots atacan de forma continua y repetitiva. El riesgo mayor es que algún servicio no vuelva a arrancar.

Comprobado el 26 de diciembre: tras el reinicio de las 04:30 UTC, los servicios volvieron sin intervención.

### 3.4 Política de snapshots

La cuenta acumulaba cinco snapshots de fases antiguas. Ninguno se restauraría nunca (restaurar uno de la Fase 1 perdería todo lo posterior). Política adoptada:

- **Uno fijo:** `St4t10n-Hardening`, estado limpio de referencia (0,85 GB).
- **Uno rotativo:** se crea antes de cada cambio grande y sustituye al anterior **después** de comprobar que el nuevo está `Available`.

### 3.5 Wazuh 4.14.11: evaluado y aplazado

Revisadas las notas de 4.14.9, 4.14.10 y 4.14.11. La 4.14.10 corrige fallos de seguridad en la RBAC de la API y en la integración Maltiverse (exposición baja en este lab: un único administrador, sin Maltiverse, API no expuesta). Hay correcciones útiles del escáner de vulnerabilidades. Decisión: actualizar **antes de publicar** la documentación, con el procedimiento de la sección 1.

---

## 4. Lecciones de la fase

1. **Instalado no es aplicado.** Kernel en disco ≠ kernel en ejecución (`uname -r` frente a `/var/run/reboot-required`); regla guardada ≠ regla cargada; parámetro escrito ≠ parámetro leído.
2. **Los ajustes propios van fuera de los ficheros del fabricante.** `local_internal_options.conf`, `jvm.options.d/`, `sshd_config.d/`: el patrón se repite en todo el sistema.
3. **Verificar el efecto, no la configuración.** `heap.max` en la API, `apt-config dump`, `wazuh-control info`.
4. **Un `grep` vacío no prueba nada si el log rota.** Las integraciones se verifican por sus resultados.
5. **Tomar línea base antes de cambiar.** Sin ella, no se puede saber si una anomalía es nueva.

## 5. Pendiente

- [ ] Actualizar el agente de P10n33r (`agent_upgrade -a 001`).
- [ ] Wazuh 4.14.11 (aplazado).
- [x] Imagen de Cowrie fijada por digest (27-12-2026).

---

## Bibliografía

- Wazuh. *Upgrading the Wazuh central components* (4.14). https://documentation.wazuh.com/current/upgrade-guide/upgrading-central-components.html
- Wazuh. *Upgrading the Wazuh agent*. https://documentation.wazuh.com/current/upgrade-guide/wazuh-agent/index.html
- Wazuh. *Release notes 4.14.9, 4.14.10 y 4.14.11*. https://documentation.wazuh.com/current/release-notes/index.html
- OpenSearch. *Cluster health API*. https://docs.opensearch.org/latest/api-reference/cluster-api/cluster-health/
- Debian Wiki. *UnattendedUpgrades*. https://wiki.debian.org/UnattendedUpgrades
- Ubuntu Server documentation. *Automatic updates*. https://documentation.ubuntu.com/server/how-to/software/automatic-updates/
