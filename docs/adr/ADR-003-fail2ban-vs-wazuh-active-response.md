# ADR-003 — Coordinación fail2ban / Wazuh active response

**Estado:** aceptada · **Fecha:** 2026-08-27 · **Fase:** 4

## Contexto

Desde la Fase 0, fail2ban banea IPs por fuerza bruta SSH. La Fase 4 introduce Wazuh active response, capaz también de banear IPs. Dos sistemas con capacidad de bloqueo sobre el mismo vector (SSH) plantean la pregunta de cómo se relacionan.

## Opciones consideradas

**A) Duplicar.** Ambos vigilan el SSH y ambos banean. Descartada: no suma protección, suma superficie de fallo — dos sistemas escribiendo reglas de firewall, dos configuraciones que mantener, dos sitios donde diagnosticar. Redundancia sin propósito.

**B) Sustituir.** Quitar fail2ban, Wazuh hace todo. Descartada para este lab: se pierde la respuesta local inmediata de fail2ban (Wazuh tiene algo más de latencia: evento → agente → manager → regla → respuesta).

**C) Coordinar por dominios (elegida).** Cada herramienta donde es fuerte:
- **fail2ban** → respuesta táctica inmediata y local al brute-force SSH básico. Es rápido y local, pero ciego al contexto: solo ve el log de sshd de esta máquina.
- **Wazuh active response** → respuestas que requieren la visión del SIEM: correlaciones de largo plazo (regla 100001), eventos multi-endpoint, telemetría de Sysmon. Granular y con visión global.

## Decisión

Arquitectura C. El active response de Wazuh se ata **exclusivamente a la regla 100001** (atacante persistente de largo plazo), un patrón que fail2ban no puede distinguir porque no correla ráfagas a lo largo de una hora. fail2ban conserva el brute-force inmediato. Sin solapamiento en el mismo nivel.

## Consecuencias

- (+) Sin doble baneo ni doble gestión del firewall sobre el mismo evento.
- (+) Cada herramienta aporta lo que la otra no puede: fail2ban la inmediatez, Wazuh el contexto.
- (−) Dos sistemas que mantener (asumido: cumplen funciones distintas).
- (−) Requiere tener clara la frontera: si en el futuro se añaden más reglas de active response, revisar que no pisen el dominio de fail2ban.
- La IP pública doméstica es dinámica y no se whitelistea; la red de rescate ante auto-lockout es Tailscale (Fase 1).
