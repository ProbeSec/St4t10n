# Fase 5.2 — Gestión de vulnerabilidades

**Fecha:** 2026-10-07 · **Sistemas:** St4t10n (manager, agente 000), P10n33r (001), V0y4g3r (002)

**Objetivo:** usar el módulo de detección de vulnerabilidades de Wazuh para recorrer el ciclo completo de gestión de vulnerabilidades — **detectar → priorizar → remediar → verificar** — sobre la flota real.

> Diferencia con lo construido hasta ahora: la detección de *amenazas* (Fases 3-4) responde a "me están atacando"; la detección de *vulnerabilidades* responde a "tengo puertas débiles por las que podrían atacarme". Una es reactiva, la otra preventiva.

---

## 1. Estado de partida del módulo

El módulo **ya venía activado de serie** en Wazuh 4.14 (no hubo que "montarlo"):

```xml
<vulnerability-detection>
  <enabled>yes</enabled>
  <index-status>yes</index-status>
  <feed-update-interval>60m</feed-update-interval>
</vulnerability-detection>
```

Funcionamiento: cruza el **inventario de software** que recoge `syscollector` en cada agente con una base de datos de **CVEs** que descarga y actualiza cada hora. No observa actividad: compara listas ("versión instalada" vs "versiones con fallos conocidos").

### Coste en recursos

| Recurso | Medida | Lectura |
|---|---|---|
| Disco — base de CVEs (`/var/ossec/queue/vd`) | **13 GB** | Más de la mitad de los 23 GB usados en todo el servidor |
| Disco total (`df -h /`) | 23 GB de 75 GB (33 %) | Holgado; el honeypot futuro cabe sin problema |
| RAM | ya en uso de swap (825 MB) | El recurso limitante real del CX33, no el disco |

**Nota de retención:** la política ISM de 90 días (Fase 2) solo cubre `wazuh-alerts-*`. Los índices de vulnerabilidades **no deben** llevar retención por antigüedad: son datos de **estado** (qué vulnerabilidades hay ahora), no de **eventos**. Borrarlos por edad eliminaría el estado actual. Regla general: retención por antigüedad para eventos, no para estado.

---

## 2. Lectura inicial del dashboard (antes)

| Severidad | Critical | High | Medium | Low | Pending |
|---|---|---|---|---|---|
| Total flota | 31 | 98 | 104 | 19 | 9 |

| Agente | Vulnerabilidades |
|---|---|
| P10n33r (Fedora) | 236 |
| V0y4g3r (Windows 11) | 25 |
| St4t10n (Ubuntu) | **no aparece** |

Por qué Fedora "tiene 10 veces más" que Windows — **no porque sea peor**:
- En Linux el inventario ve **cada paquete y librería** por separado (`libsoup3`, `libssh`, `curl`...); en Windows ve sobre todo aplicaciones instaladas, no cada DLL. Se miden cosas distintas.
- P10n33r llevaba **74 días apagado**: sin actualizaciones y con los datos **congelados** en la última conexión.

---

## 3. Hallazgo 1 — Kernel instalado pero no aplicado

Hipótesis inicial: "el servidor tiene 0 vulnerabilidades porque se parchea solo con unattended-upgrades". Se contrastó con dos fuentes independientes de Wazuh:

```
$ apt list --upgradable      → ~39 paquetes pendientes (incluido el kernel)
$ uname -r                   → 6.8.0-134-generic
```

| Kernel | Versión |
|---|---|
| En ejecución | 134 |
| Instalado | 142 |
| Disponible | 146 |

**Causas:**
1. **unattended-upgrades solo instala del canal `noble-security`** por defecto. Los pendientes venían de `noble-updates` (correcciones generales) o de **repositorios de terceros** (`stable` de Wazuh, Tailscale), que nunca toca. Wazuh y Tailscale se parchean a mano o no se parchean.
2. **Un kernel nuevo solo se activa al reiniciar.** unattended-upgrades instaló el 142, pero el servidor no se reiniciaba desde hacía meses (el 134 ya corría en julio). El parche estaba en disco, no en uso.

> Lección: **instalado ≠ aplicado.** El servidor expuesto a internet llevaba meses con un kernel sin parchear aplicado mientras se asumía que "se actualizaba solo".

### Remediación (orden y porqué)

1. **Snapshot**
2. **Congelar Wazuh** — imprescindible antes del `apt upgrade`, que actualizaría el SIEM (4.14.6 → 4.14.8) fuera de un procedimiento controlado:
   ```bash
   sudo apt-mark hold wazuh-manager wazuh-indexer wazuh-dashboard
   ```
3. **Actualizar el resto** — verificado en la salida que Wazuh aparecía como `kept back`:
   ```bash
   sudo apt update && sudo apt upgrade     # 36 actualizados + kernel 146 nuevo
   ```
   Durante el upgrade, `keyboard-configuration` pidió distribución de teclado → **Spanish**: no afecta a SSH, pero sí a la consola web de Hetzner, que es la vía de rescate ante un lockout (símbolos mal mapeados = no poder ni loguearse).
4. **Reiniciar y verificar**:
   ```
   uname -r                                   → 6.8.0-146-generic ✅
   wazuh-control status                       → manager running ✅
   systemctl is-active wazuh-indexer wazuh-dashboard → active active ✅
   tailscale status                           → v0y4g3r "direct ...:41641" ✅
   ```
   Nota: `wazuh-control status` **solo cubre el manager**; indexer y dashboard son servicios aparte.

Observación tras el reinicio: el log mostró `IndexerConnector initialization failed ... retrying` seguido un minuto después de `initialized successfully`. Es una **carrera de arranque** (el manager arranca antes que el indexer, que es Java y tarda más). Un WARNING seguido de éxito no es un problema; uno que se repite sin éxito, sí.

---

## 4. Hallazgo 2 — El servidor era un punto ciego del escáner

La máquina más expuesta de la flota (la única abierta a internet) no aparecía en el módulo.

### Investigación por capas

| Capa | Pregunta | Comprobación | Resultado |
|---|---|---|---|
| 1 | ¿Wazuh conoce al servidor? | `agent_control -l` | ✅ ID 000, Active/Local |
| 2 | ¿Recoge su inventario? | `<wodle name="syscollector">` | ✅ activo, `packages yes` |
| 3 | ¿El inventario llega al indexer? | `curl` a la API del indexer | ❌ 000 → **0** paquetes |
| — | **Grupo de control** | misma consulta para 002 | 177 → la consulta es fiable |

Consulta directa al indexer (sin pasar por el dashboard):

```bash
curl -k -u admin "https://127.0.0.1:9200/wazuh-states-inventory-packages-*/_count?q=agent.id:000"
```

(Contraseña sin escribirla en la línea → no queda en el historial de bash.)

### Causa raíz

Búsqueda con términos precisos → **issue de GitHub wazuh/wazuh#37989**: mismo caso exacto (4.14.6, all-in-one, Ubuntu 24.04, agente 000 ausente de los índices de inventario). En el hilo, el mantenedor sugiere `vulnerability-detection.disable_scan_manager=1`, y al usuario no le funciona.

Comprobación del valor por defecto:

```
$ sudo grep -i disable_scan_manager /var/ossec/etc/internal_options.conf
vulnerability-detection.disable_scan_manager=1
```

Leído literalmente: **"desactivar el escaneo del manager: sí"**, y es el valor de fábrica. El `=1` sugerido en el issue no cambia nada. Para activarlo: **`=0`**.

### Corrección

En el fichero de personalizaciones (no en `internal_options.conf`, que se sobrescribe en cada actualización — misma filosofía que `local_rules.xml`):

```bash
echo "vulnerability-detection.disable_scan_manager=0" | sudo tee -a /var/ossec/etc/local_internal_options.conf
sudo systemctl restart wazuh-manager
```

### Verificación

Causa en el log:
```
vulnerability-scanner: INFO: Policy changed. Performing re-scan over the manager.
```

Efecto en el indexer:

| Consulta (agente 000) | Antes | Después |
|---|---|---|
| `wazuh-states-vulnerabilities-*` | 0 | **3.817** |
| `wazuh-states-inventory-packages-*` | 0 | **0** |

Conclusión: el `=0` **activa el escaneo de vulnerabilidades del manager**, pero **no** la indexación de su inventario. Son mecanismos separados; el problema original del issue sigue abierto. Este dato no figura en el hilo de GitHub.

---

## 5. Remediación de P10n33r

```bash
sudo dnf upgrade --refresh     # se lanzó SIN --exclude=wazuh-agent
```

### Incidente: agente más nuevo que el manager

`rpm -q wazuh-agent` → **4.14.8-1**, con el manager congelado en 4.14.6. Wazuh no soporta agentes de versión superior al manager.

Corrección y prevención:
```bash
sudo dnf downgrade wazuh-agent-4.14.6-1
sudo sed -i "s/^enabled=1/enabled=0/" /etc/yum.repos.d/wazuh.repo   # equivalente a apt-mark hold
sudo systemctl restart wazuh-agent
```

Verificado: agente 4.14.6-1, 001 `Active` en el manager, kernel en ejecución = último instalado.

> Lección: en la flota hay **dos gestores de paquetes** (apt y dnf) y los dos necesitan su propio mecanismo de congelado. Al actualizar Wazuh a 4.14.8, reactivar el repo a propósito.

### Resultado (después)

| P10n33r | Antes | Después |
|---|---|---|
| Vulnerabilidades | **236** | **7** |

Ciclo cerrado: detectar → remediar → **verificar que baja**.

---

## 6. Priorización

Desglose de las vulnerabilidades del servidor con una agregación directa al indexer:

```bash
curl -k -u admin -H 'Content-Type: application/json' \
  "https://127.0.0.1:9200/wazuh-states-vulnerabilities-*/_search?size=0" \
  -d '{"query":{"term":{"agent.id":"000"}},"aggs":{"severidad":{"terms":{"field":"vulnerability.severity"}},"paquetes":{"terms":{"field":"package.name","size":5}}}}'
```

| Severidad | Sin puntuar (`-`) | High | Medium | Critical | Low |
|---|---|---|---|---|---|
| Servidor (000) | 1.614 | 1.371 | 541 | 242 | 49 |

**Las 3.817 son de un único paquete: `linux-image-6.8.0-146-generic`**, el último kernel disponible, recién instalado. Las 1.614 sin puntuar son CVEs de 2026 aún sin nota CVSS.

### Falsos positivos por backporting

Ubuntu mantiene la versión base del kernel (`6.8.0`) y **mete los parches dentro**, subiendo solo el número final (`-146`). El escáner compara "Linux 6.8" con todos los CVEs que afectan a esa rama sin saber que muchos ya están corregidos en la versión de Ubuntu. En el escaneo de vulnerabilidades **sí existen falsos positivos**: no de comportamiento, sino de comparación de versiones.

### Criterios y tabla de triaje

Criterios: **severidad (CVSS)**, **exposición** de la máquina, **explotación real** (catálogo KEV de CISA) y **disponibilidad de parche**.

| Prioridad | Cuándo | Plazo |
|---|---|---|
| P1 | Critical/High + expuesta + en KEV + hay parche | 24-72 h |
| P2 | Critical/High con parche, máquina interna | Esta semana |
| P3 | Medium, sin explotación conocida | Ciclo mensual |
| P4 | Low, sin parche o falso positivo | Aceptar, documentar, vigilar |

### Resultado

| Hallazgo | Máquina | Prioridad | Acción |
|---|---|---|---|
| Kernel `linux-image-146` (3.817) | St4t10n | P4 | Ya en la última versión; aceptar y verificar una muestra en el rastreador de Ubuntu |
| Oracle VirtualBox 7.2.12 | V0y4g3r | P2 | Actualizar |
| Wazuh Agent 4.14.6 | V0y4g3r | P2/P3 | Incluido en la actualización planificada a 4.14.8 |
| Steam | V0y4g3r | P3 | Se actualiza al abrirlo |

> Lección: **un número grande no es un problema grande.** 3.817 era un paquete al día y mayoritariamente ruido; las prioridades reales estaban en otra máquina.

---

## 7. Lecciones técnicas transversales

- **Expansión del asterisco antes de `sudo`.** En `sudo du -sh /var/ossec/queue/*`, el `*` lo expande la shell del usuario (sin permisos) *antes* de que actúe `sudo`. Alternativas: `sudo du -h --max-depth=1 /var/ossec/queue` o `sudo sh -c '...'`.
- **No silenciar errores mientras se diagnostica.** El `2>/dev/null` ocultó el error que explicaba la salida vacía.
- **`du` vs `df`:** tamaño de una carpeta vs espacio libre del disco.
- **Dos tuberías de datos en Wazuh:** eventos (decoder → regla → `wazuh-alerts-*`) e inventario/estado (sin reglas → `wazuh-states-*`).
- **DQL y ceros a la izquierda:** `agent.id:000` se interpreta como el número 0; hay que usar `agent.id:"000"`.
- **Grupo de control:** antes de concluir a partir de un 0, comprobar que el instrumento devuelve datos donde sabemos que los hay.
- **Evaluar respuestas de buscadores/IA contra la evidencia propia.** Dos respuestas genéricas resolvían otro problema (una por la ambigüedad de "paquetes": software vs eventos). La búsqueda con términos exactos encontró el issue.
- **`<logall>yes</logall>`** guarda todos los logs en bruto; con el volumen de ataques SSH llenaría el disco rápido. Solo temporal y para diagnosticar.

---

## Pendientes

- [ ] Confirmar si se hizo snapshot antes del `apt upgrade`
- [ ] Capturas antes/después saneadas (P10n33r 236 → 7; dashboard con el servidor incluido)
- [ ] Comentario en el issue wazuh/wazuh#37989 con la evidencia del `=0`
- [ ] Cruzar las Critical con el catálogo KEV de CISA
- [ ] Verificar una muestra de CVEs del kernel en el rastreador de seguridad de Ubuntu
- [ ] Actualizar VirtualBox en V0y4g3r
- [ ] Actualización planificada de Wazuh a 4.14.8 (snapshot, orden de componentes, reactivar repo de P10n33r, reevaluar `apt-mark hold`)
- [ ] Repetir la consulta de inventario de paquetes del 000 (sigue en 0)
- [ ] Rutina de mantenimiento: revisar `apt list --upgradable` y si `uname -r` coincide con el kernel instalado



---

## Bibliografía

- Wazuh — Vulnerability detection (documentación oficial): https://documentation.wazuh.com/current/user-manual/capabilities/vulnerability-detection/index.html
- Wazuh — Internal configuration (`internal_options.conf` / `local_internal_options.conf`): https://documentation.wazuh.com/current/user-manual/reference/internal-options.html
- GitHub — wazuh/wazuh issue #37989, "Agent 000 (local manager) is missing from all wazuh-states-inventory-* indices": https://github.com/wazuh/wazuh/issues/37989
- Wazuh mailing list — hilo sobre detección de vulnerabilidades en paquetes deb (4.14.7): https://groups.google.com/g/wazuh/c/x4zXS4VPcyY
- Debian Wiki — UnattendedUpgrades: https://wiki.debian.org/UnattendedUpgrades
- Ubuntu — Security CVE tracker: https://ubuntu.com/security/cves
- CISA — Known Exploited Vulnerabilities Catalog: https://www.cisa.gov/known-exploited-vulnerabilities-catalog
- NIST — National Vulnerability Database: https://nvd.nist.gov/
- FIRST — Common Vulnerability Scoring System (CVSS): https://www.first.org/cvss/
