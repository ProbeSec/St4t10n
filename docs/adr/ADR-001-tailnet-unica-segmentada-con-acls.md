# ADR-001 — Tailnet única segmentada con ACLs

**Estado:** aceptada · **Fecha:** 2026-07-16 · **Fase:** 1

## Contexto

La tailnet preexistente se usaba para gaming con 5 usuarios externos invitados (6+ máquinas Windows no administradas por mí), con la ACL por defecto de Tailscale: todos-con-todos. El homelab introduce un activo sensible (St4t10n: SIEM, dashboard, puertos de agente) que no debe ser alcanzable por máquinas que no controlo.

## Opciones consideradas

**A) Tailnet separada para el lab.** Descartada por una limitación técnica: un dispositivo solo puede estar conectado a una tailnet a la vez (el cambio de perfil es un interruptor, no simultaneidad). V0y4g3r y P10n33r no podrían jugar por la tailnet de gaming y enviar telemetría Wazuh al mismo tiempo.

**B) Tailnet única con ACLs y tags (elegida).** Requiere escribir política, pero es el ejercicio real de mínimo privilegio: nodos etiquetados, grupos de usuarios, deny implícito.

**C) Incorporar las máquinas de los usuarios externos al SIEM ("protegerlos").** Descartada por diseño, no por pereza:

- Técnicamente, un agente Wazuh no protege desde fuera: recolecta logs del endpoint (procesos, sesiones, software, actividad). "Protegerlos" = tener visibilidad total de equipos ajenos.
- Éticamente/legalmente, eso es monitorización de terceros: exige consentimiento explícito y documentado, alcance definido, y me convertiría en custodio de sus datos.
- Para el objetivo (aprender blue team) no aporta nada que no den ya tres máquinas propias heterogéneas (Linux server, Linux desktop, Windows).

Queda como posible fase avanzada futura, con consentimiento firmado y alcance definido — el ejercicio de "onboarding de un tercero" tiene valor, pero el consentimiento sería el protagonista.

## Decisión

Tailnet única. St4t10n entra como nodo etiquetado (`tag:lab-server`), alcanzable solo desde V0y4g3r y P10n33r en los puertos de la matriz de accesos. El gaming se preserva con una única regla simétrica de grupo (puerto de Barony). Los usuarios externos quedan sin ruta hacia el lab, y el lab sin ruta hacia ellos.

## Consecuencias

- (+) Segmentación verificable: St4t10n ni siquiera ve en su netmap a los nodos externos.
- (+) El gaming no se toca; una sola regla lo cubre hostee quien hostee.
- (−) Mantenimiento de política: juegos nuevos o cambios de puerto requieren editar la ACL. Asumido: es el mismo trade-off de cualquier red con mínimo privilegio.
- (−) La política vive en la consola de Tailscale: copia versionada en este repo tras cada cambio.
