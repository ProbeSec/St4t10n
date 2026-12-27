# ADR-002 — SSH público mantenido como sensor de ataques

> **Nota (27-12-2026):** documento histórico. Desde diciembre de 2026 el puerto 22 lo ocupa Cowrie y el SSH real solo es accesible por la tailnet ([ADR-005](ADR-005-cowrie-sustituye-sensor-sshd.md)).

**Estado:** aceptada · **Fecha:** 2026-07-16 · **Fase:** 1

## Contexto

Un VPS en Hetzner recibe ataques SSH automatizados desde el primer minuto (~190 intentos fallidos y 14 IPs baneadas en las primeras horas). Con Tailscale operativo, el puerto 22 público podría cerrarse por completo y administrar solo por tailnet — la opción de máxima reducción de superficie. Pero ese tráfico hostil es exactamente la materia prima que un SIEM de aprendizaje necesita: datos de ataque reales, no simulados.

## Análisis de riesgo residual

Con autenticación exclusivamente por clave ed25519 (contraseñas y root login desactivados), los vectores restantes contra el 22 público:

| Vector | Mitigación activa |
|--------|-------------------|
| Vulnerabilidad pre-auth en `sshd` (precedente real: regreSSHion, CVE-2024-6387) | unattended-upgrades: parcheo de seguridad automático |
| Ruido / log flooding / DoS de bajo nivel | fail2ban (ban automático por reintentos) |
| Deriva de configuración con el tiempo | Configuración documentada en este repo; revisión al cierre de cada fase |



## Decisión

El puerto 22 permanece abierto a internet, reclasificado: deja de ser riesgo residual de administración y pasa a ser **sensor deliberado** — fuente primaria de telemetría para las fases 2 y 4 (ingesta en Wazuh, ingeniería de detección, mapeo MITRE ATT&CK). Riesgo aceptado formalmente con las mitigaciones de la tabla.

## Consecuencias

- (+) Telemetría de ataque genuina y continua sin coste adicional.
- (+) La administración tiene ruta redundante (22 público con clave + 22 por tailnet).
- (−) El riesgo pre-auth nunca es cero: depende de la ventana entre disclosure y parche automático.
- Revisión: si el proyecto pasa a alojar datos sensibles reales, esta decisión se reevalúa (posible evolución: cerrar el 22 real y sustituir el sensor por un honeypot dedicado en fase 5).
