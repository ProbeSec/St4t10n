# Fase 2 — SIEM: Wazuh single-node con tuning para 8 GB

**Objetivo:** desplegar el stack completo de Wazuh 4.14.6 (all-in-one) en el CX33, con la memoria dimensionada deliberadamente para que cuatro componentes convivan en 8 GB, y política de retención de datos desde el día 1.

## 1. Anatomía del stack

"Wazuh" en single-node son cuatro piezas cooperando:

| Componente | Función | Consumo aprox. |
|---|---|---|
| Wazuh manager | Recibe eventos de los agentes, aplica reglas de detección, decide qué es alerta | ~1 GB |
| Wazuh indexer | Fork de OpenSearch (2.19, a su vez fork de Elasticsearch): almacena las alertas y las hace buscables | 2 GB heap + caché |
| Wazuh dashboard | Interfaz web (HTTPS 443) sobre el indexer | ~0,8 GB |
| Filebeat | Transporta las alertas del manager al indexer | ~0,2 GB |

## 2. Modelo de memoria y sizing del heap

El indexer es la pieza crítica de RAM por dos motivos:

1. **Índice invertido:** un motor de búsqueda no busca *en* los datos; construye estructuras tipo índice analítico de libro que viven en memoria. Buscar en millones de eventos en milisegundos es posible porque el producto mismo reside en RAM.
2. **JVM con heap fijo:** el indexer corre sobre una JVM, que reserva su heap completo al arrancar (`-XX:+AlwaysPreTouch` incluso lo toca página a página) y vive dentro de él. Si no se fija, se autodimensiona sin saber que hay tres inquilinos más en la máquina.

**Regla contraintuitiva:** más heap no es mejor. Los ficheros de índice en disco se leen a través de la caché de páginas del SO — memoria *fuera* del heap — y Lucene está diseñado para apoyarse en ella. Heap máximo recomendado: la mitad de la RAM disponible para el indexer.

Presupuesto para el CX33 (8 GB): SO ~0,7 + manager ~1 + dashboard ~0,8 + Filebeat ~0,2 → quedan ~5 GB para indexer y caché → **heap 2 GB** (`-Xms2g -Xmx2g`, iguales para evitar redimensiones de la JVM = pausas de ingesta).



## 3. Instalación

```bash
curl -sO https://packages.wazuh.com/4.14/wazuh-install.sh
less wazuh-install.sh          # inspección antes de ejecutar como root
sudo bash ./wazuh-install.sh -a
```

Patrón descargar → inspeccionar → ejecutar, en lugar de `curl | sh`. La inspección resultó decisiva: permitió detectar el bug de sizing documentado en el [incidente de la fase](incidentes/2026-07-16-bug-heap-instalador-wazuh.md).

El instalador genera certificados TLS autofirmados para la comunicación entre componentes y credenciales en `wazuh-install-files.tar` (**material sensible: fuera del repo**, contraseñas al gestor).

## 4. Bug del instalador: heap mal calculado

El instalador 4.14.6 pretende aplicar "heap = RAM/2" pero divide una variable inexistente (`ram_mb` en lugar de `ram_gb`); en bash una variable sin definir vale 0 en aritmética, salta el fallback y **todo el mundo recibe 1024m de heap** independientemente de su hardware. Verificado en este sistema y corregido a los 2 GB del presupuesto:

```bash
sudo sed -i 's/^-Xms1024m/-Xms2g/; s/^-Xmx1024m/-Xmx2g/' /etc/wazuh-indexer/jvm.options
sudo systemctl restart wazuh-indexer
```

Análisis completo: [incidente 2026-07-16](incidentes/2026-07-16-bug-heap-instalador-wazuh.md).

## 5. Verificación

Estado final validado en tres niveles:

- **Memoria** (`free -h`): 3,4 GB en procesos, 4,3 GB en buff/cache (caché de páginas trabajando para Lucene — no es memoria "gastada"), 4,2 GB available. El reparto coincide con el presupuesto.
- **Puertos** (`ss -tlnp`): 9200 solo en 127.0.0.1 (el indexer no habla con nadie de fuera); 1514/1515/443 escuchan en 0.0.0.0 — **la única barrera entre el dashboard e internet es la regla de ufw ligada a `tailscale0`** (Fase 1). Defensa en profundidad en acto: el servicio no sabe de red segura, el firewall la impone.
- **Servicios** (`systemctl status`): manager, indexer y dashboard active/running.

Acceso al dashboard verificado desde la flota vía IP de tailnet. Primer resultado operativo inmediato: **321 alertas en 24 h sin ningún agente desplegado** — el manager se automonitoriza (agente interno 000) y los ataques SSH reales del sensor ya aparecen como alertas clasificadas en Threat Hunting.

## 6. Certificado autofirmado: por qué el aviso del navegador es aceptable aquí

La pregunta clave de TLS no es "¿va cifrado?" sino "¿con quién estoy cifrando?". El aviso señala identidad no verificable por una CA — riesgo de impostor en el camino.

En este escenario ese riesgo no tiene dónde materializarse: (1) la identidad del certificado se verificó por canal alternativo — se presenció su generación en la propia máquina durante la instalación; (2) la conexión mi casa↔Núremberg viaja íntegramente dentro del túnel WireGuard de Tailscale, cifrada y autenticada extremo a extremo antes de que TLS intervenga: un man-in-the-middle tendría que estar dentro de la tailnet, lo que ya implicaría un nodo comprometido (otro modelo de amenaza). En una web pública, sin túnel propio y con decenas de saltos intermedios, el aval de la CA es la única defensa contra el impostor — por eso allí el mismo aviso es alarma.

Mejora opcional pendiente: importar `root-ca.pem` en los navegadores de la flota (versión casera de una CA interna corporativa) para no normalizar el clic en "aceptar riesgo".

## 7. Retención de índices (política ISM)

Wazuh crea un índice de alertas por día y no borra ninguno por defecto; un disco lleno en un indexer bloquea el cluster en solo-lectura. Política ISM aplicada — máquina de estados: los índices nacen en `hot` y a los 90 días transicionan a `delete`:

```json
{
  "policy": {
    "description": "Retencion 90 dias para alertas Wazuh",
    "default_state": "hot",
    "states": [
      {"name": "hot", "actions": [], "transitions": [
        {"state_name": "delete", "conditions": {"min_index_age": "90d"}}]},
      {"name": "delete", "actions": [{"delete": {}}], "transitions": []}
    ],
    "ism_template": {"index_patterns": ["wazuh-alerts-*"], "priority": 1}
  }
}
```

El `ism_template` la aplica automáticamente a índices nuevos; a los preexistentes se les adjuntó manualmente (Index Management → Indices → Apply policy).

## Cierre de fase

- [x] Stack operativo con heap 2 GB verificado en línea de comandos de la JVM
- [x] Dashboard accesible solo vía tailnet
- [x] Política de retención 90d activa
- [x] Snapshot Hetzner: `st4t10n-fase2-wazuh`


