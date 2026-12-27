# Fase 3 — Despliegue de agentes: la flota entra en el SOC

**Objetivo:** enrolar los tres endpoints en el manager de St4t10n — el propio servidor (agente interno 000), P10n33r (Fedora) y V0y4g3r (Windows 11 + Sysmon) — con todo el tráfico de agentes viajando por la tailnet.

## 1. Decisión previa: la dirección del manager

Tres candidatas para `WAZUH_MANAGER`: IP pública, IP de tailnet, hostname MagicDNS.

- **IP pública: descartada por el propio diseño.** ufw solo acepta 1514/1515 por la interfaz `tailscale0`; con la pública el agente ni conecta. El firewall de la Fase 1 imponiendo la arquitectura.
- **Elegida: hostname MagicDNS** (`st4t10n.tailXXXX.ts.net`) frente a la IP de tailnet: apunta al *nodo*, no a una dirección — sobrevive a cambios futuros de IP y solo resuelve dentro de la tailnet.

## 2. El protocolo de enrolamiento en vivo

El despliegue ejercitó por primera vez el flujo diseñado en la matriz de accesos de la Fase 1:

1. **Puerto 1515 (enrolamiento, una vez):** el agente se presenta, el manager le asigna identidad (ID de agente) y claves compartidas.
2. **Puerto 1514 (conversación continua):** eventos cifrados con AES, para siempre.

La separación se hizo visible en un estado intermedio real: V0y4g3r apareció en el dashboard con **ID asignado pero "never connected"** — enrolamiento completado (1515 ✔), conversación aún no establecida (1514 ✘). Ese estado descartaba de golpe la red como culpable (ambos puertos comparten camino) y apuntaba al agente local. El log del agente reveló que era una falsa alarma: la conexión se estableció segundos después y el dashboard mostraba una foto vieja. Lección de triaje: **antes de investigar, refresca la fuente** — pero el razonamiento de descarte por capas sigue siendo el correcto.

## 3. P10n33r (Fedora)

Alta del repo oficial con verificación GPG (mismo patrón del [incidente del keyring](incidentes/2026-07-16-keyring-gpg-vacio.md), versión dnf) e instalación con la variable de enrolamiento:

```bash
sudo rpm --import https://packages.wazuh.com/key/GPG-KEY-WAZUH
# + alta de /etc/yum.repos.d/wazuh.repo (gpgcheck=1)
sudo WAZUH_MANAGER="st4t10n.tailXXXX.ts.net" dnf install wazuh-agent -y
sudo systemctl daemon-reload && sudo systemctl enable --now wazuh-agent
```

Resultado: agente 001, activo, reportando por su IP de tailnet (verificable en la columna IP del dashboard: 100.x — la telemetría viaja por el túnel, como se diseñó).

Nota: Fedora no figura en la lista oficial de SOs soportados del agente; el paquete yum funciona sin incidencias.

### Efecto colateral instructivo: bootstrapping de claves SSH

Al probar el SSH de administración por tailnet desde P10n33r: `Permission denied (publickey)`. Causa evidente a posteriori: el `authorized_keys` de St4t10n solo conocía la clave de la máquina de administración original; P10n33r llamaba sin llave. Con password auth desactivado desde el hardening, la única vía de alta es **usar el canal ya establecido**: añadir la pública de P10n33r al `authorized_keys` desde una sesión existente (con `>>`, no `>` — una sola redirección machacaría el fichero y dejaría fuera las demás claves: autobloqueo clásico). La seguridad del hardening obligando a hacer las altas por el canal seguro: feature, no bug.

El mismo intento dejó otra lección: el prompt TOFU (*trust on first use*) de SSH — "authenticity can't be established, fingerprint SHA256:..." — es **el mismo problema de identidad del certificado autofirmado de la Fase 2 con otro disfraz**. Se aceptó y se verificó a posteriori contra `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub` en el servidor. Tres versiones del mismo problema en un solo proyecto: CA/certificado (dashboard), TOFU (SSH), enrolamiento 1515 (agentes) — distintas soluciones al "¿con quién estoy hablando realmente?".



## 4. V0y4g3r (Windows 11 + Sysmon)

Agente desplegado con el asistente del dashboard (MSI + `WAZUH_MANAGER` + servicio `WazuhSvc`). Agente 002, activo.

### Primer triaje real

En el primer arranque, el propio log del agente sirvió de ejercicio de análisis:

```
WARNING: The file 'C:\ProgramData\Windhawk\Engine\Mods\32\dark-menus_*.dll' is not signed or its signature is invalid.
```

Razonamiento aplicado: ¿qué se detectó? (DLL sin firmar inyectándose) → ¿qué software lo explica? (Windhawk: personalización de Windows que funciona inyectando mods de la comunidad como DLLs, sin firma) → ¿lo instalé yo? (sí). Veredicto: **verdadero positivo, benigno** — la detección es técnicamente correcta (el mismo patrón que usaría malware), el contexto la resuelve. Este razonamiento en tres pasos es el núcleo del triaje de nivel 1 en un SOC.

### Sysmon: telemetría forense

El registro de eventos de Windows por defecto es pobre para detección. Sysmon (Sysinternals) añade la telemetría sobre la que están escritas la mayoría de detecciones de MITRE ATT&CK en Windows: creación de procesos con línea de comandos completa y hashes, conexiones de red por proceso, inyecciones, cargas de drivers.

Instalado con la configuración curada estándar de la comunidad (SwiftOnSecurity `sysmonconfig-export.xml` — Sysmon sin config es una manguera de ruido):

```powershell
C:\Sysmon\Sysmon64.exe -accepteula -i C:\Sysmon\sysmonconfig.xml
```

El agente Wazuh no lee el canal de Sysmon por defecto; se añadió a su `ossec.conf` junto al resto de canales de eventos:

```xml
<localfile>
  <location>Microsoft-Windows-Sysmon/Operational</location>
  <log_format>eventchannel</log_format>
</localfile>
```

Verificación end-to-end: grupos de alerta `sysmon_eid1_detections` (creación de proceso), `sysmon_eid11` (creación de fichero) y `sysmon_eid8` (CreateRemoteThread) apareciendo en el dashboard — incluyendo alertas "Powershell process created" generadas por la propia sesión de instalación. **El SIEM observó cómo se instalaba su propia fuente de telemetría.**

## 5. Estado final y notas operativas

| ID | Agente | SO | Particularidad |
|----|--------|-----|----------------|
| 000 | St4t10n | Ubuntu 24.04 | Manager automonitorizado + sensor SSH público |
| 001 | P10n33r | Fedora | Laptop: conexión intermitente esperada |
| 002 | V0y4g3r | Windows 11 | Sysmon con config SwiftOnSecurity |

- Los endpoints apagados no generan telemetría ni cola pendiente (el buffer del agente cubre cortes de red, no apagados). Comportamiento correcto para máquinas personales.
- Las alertas "agent disconnected" de P10n33r/V0y4g3r serán ruido cotidiano en este entorno; en uno corporativo serían señal de investigación (¿apagado legítimo o atacante cegando al SOC?). **La misma señal es alerta o ruido según el contexto** — candidata número uno para el tuning de la Fase 4.


