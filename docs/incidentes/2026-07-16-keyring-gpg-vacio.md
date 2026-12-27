# Incidente — Keyring GPG vacío + URL 404 en la instalación de Tailscale

**Fecha:** 2026-07-16 · **Sistema:** St4t10n · **Impacto:** instalación bloqueada ~20 min · **Severidad:** baja (sin afectación de servicio)

## Síntomas

1. `apt update` falla con `NO_PUBKEY 458CA832957F5868` y `The repository ... is not signed`.
2. Reintento del comando de descarga de la clave: `curl: (22) The requested URL returned error: 404`.

## Diagnóstico

**Causa raíz 1 — pegado con bracketed paste corrupto.** Al pegar un bloque multilínea, los caracteres de control del pegado (`^[[200~`) se colaron en el comando: el shell intentó ejecutar `^[[200~curl`, inexistente. Detalle clave: en un pipeline `A | B`, **B se ejecuta aunque A falle** — `sudo tee` corrió con stdin vacío y creó un keyring de 0 bytes. El error de apt no era un fallo de apt: era apt **haciendo su trabajo**, negándose a instalar desde una fuente cuya firma no puede verificar (el mecanismo `signed-by` apuntaba a una clave vacía).

Verificación:

```bash
ls -l /usr/share/keyrings/tailscale-archive-keyring.gpg   # 0 bytes
file /usr/share/keyrings/tailscale-archive-keyring.gpg    # "empty", no "OpenPGP public key"
```

**Causa raíz 2 — URL incorrecta en la instrucción original.** El comando de referencia usaba `noble.noarch.gpg`; el fichero real del servidor de paquetes es `noble.noarmor.gpg` (*no armor* = clave en binario GPG, frente al formato ASCII-armored de los `.asc`; nada que ver con arquitecturas). Se descartó typo propio reproduciendo el error con el comando limpio, lo que desplazó la sospecha a la fuente de la instrucción, verificada después contra `pkgs.tailscale.com`.

## Resolución

```bash
curl -fsSL https://pkgs.tailscale.com/stable/ubuntu/noble.noarmor.gpg | sudo tee /usr/share/keyrings/tailscale-archive-keyring.gpg >/dev/null
file /usr/share/keyrings/tailscale-archive-keyring.gpg    # OpenPGP public key ✔
sudo apt update && sudo apt install tailscale
```

## Lecciones

- `curl | sudo tee` deja ficheros vacíos en fallos silenciosos: **verificar el artefacto** (`file`, tamaño) antes del siguiente paso, no asumir por el exit status aparente.
- Una explicación que suena coherente no valida el dato: la instrucción original venía acompañada de una justificación convincente de "noarch"… y era inventada. Contrastar contra la fuente oficial.
- Metodología que funcionó: **reproducir → aislar variables → cuestionar la instrucción original**. Primero se descartó el pegado (causa 1), luego el typo propio, y solo entonces se auditó la URL de referencia.
- El error `NO_PUBKEY` es una *feature* de seguridad de la cadena de suministro de apt, no un obstáculo a silenciar con `--allow-unauthenticated`.
