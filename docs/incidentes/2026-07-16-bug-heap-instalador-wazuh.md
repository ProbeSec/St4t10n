# Incidente — Bug de sizing de heap en el instalador de Wazuh 4.14.6

**Fecha:** 2026-07-16 · **Sistema:** St4t10n · **Impacto:** ninguno en servicio (detectado antes de operar) · **Interés:** análisis de causa raíz en software de terceros

## Contexto

El plan de la Fase 2 incluía auditar el heap del indexer tras la instalación, con la predicción de que el instalador aplicaría su regla "heap = RAM/2" → ~4 GB en una máquina de 8 GB (excesivo para un all-in-one). La auditoría arrojó otra cosa:

```bash
$ grep -E '^-Xm[sx]' /etc/wazuh-indexer/jvm.options
-Xms1024m
-Xmx1024m
```

Ni los 4 GB de la regla ni un valor coherente con el hardware.

## Diagnóstico

Por un error de tecleo afortunado (`curl -s0` en lugar de `-sO`: la opción `-0` es válida — fuerza HTTP/1.0 — así que curl no falló y volcó el script entero a stdout), el código del instalador quedó a la vista. En `indexer_configure()`:

```bash
ram_gb=$(free -m | awk 'FNR == 2 {print $2}')   # lee la RAM en ram_gb
ram="$(( ram_mb / 2 ))"                          # divide ram_mb, que NO existe

if [ "${ram}" -eq "0" ]; then
    ram=1024;                                     # fallback pensado para otro caso
fi
```

**Causa raíz:** discrepancia de nombre de variable (`ram_gb` vs `ram_mb`). En aritmética de bash, una variable sin definir vale **0 silenciosamente** — no hay error. 0/2 = 0, se activa el fallback, y toda instalación de Wazuh 4.14.6 recibe 1024m de heap independientemente del hardware.

## Resolución

El valor correcto para este despliegue ya estaba calculado (2 GB, ver [fase 2 §2](../fase-2-siem-wazuh.md)):

```bash
sudo sed -i 's/^-Xms1024m/-Xms2g/; s/^-Xmx1024m/-Xmx2g/' /etc/wazuh-indexer/jvm.options
sudo systemctl restart wazuh-indexer
```

Verificado en la línea de comandos del proceso JVM (`-Xms2g -Xmx2g`).

## Lecciones

- El software oficial también contiene bugs triviales; "lo instaló el instalador oficial" no sustituye a la verificación del resultado.
- Las variables sin definir en bash fallan **en silencio** — mismo patrón que el pipeline `A | B` donde B corre aunque A falle (ver [incidente del keyring](2026-07-16-keyring-gpg-vacio.md)). En bash, la ausencia de error no es evidencia de corrección.
- Predicción → medición → discrepancia → causa raíz: la predicción previa (4 GB) fue lo que convirtió un número "raro" en un hallazgo. Sin hipótesis previa, 1024m habría parecido normal.


