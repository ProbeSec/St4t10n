# ADR-004 — La regla 100001 no dispara: modelo de amenaza vs tráfico real

**Estado:** aceptada · **Fecha:** 2026-08-27 · **Fase:** 4 (revisión)

## Contexto

Tras unas 6 semanas de datos en el sensor SSH, la regla custom **100001** (atacante persistente) marca **0 disparos**. Investigación en Discover: la regla base **5712** (brute force, 8 fallos de la misma IP en 120s) **tampoco ha saltado nunca**. La 100001 depende de la 5712 (`if_matched_sid`), así que si la 5712 no dispara, la 100001 no puede.

## Análisis

La 5712 exige **concentración**: 8 fallos de una *misma* IP en 2 minutos. El tráfico real observado es lo contrario — **distribuido**: miles de intentos repartidos entre cientos de IPs, cada una con pocos intentos, a goteo durante semanas. Lo que sí se concentra son los **usuarios** (`admin` ~3.955, `androsmeda` ~3.066, `ubuntu` ~2.424), asediados desde IPs dispersas.

Dos causas del patrón distribuido:

1. **fail2ban (Fase 0) previene las ráfagas.** Banea IPs tras pocos fallos, cortándolas *antes* de que acumulen 8 intentos en 120s. Una capa de defensa (fail2ban) hace que otra (regla 5712) parezca silenciosa — defensa en profundidad funcionando, no un fallo.
2. **Bots "low and slow".** Muchos bots modernos atacan lento y distribuido a propósito, para evadir umbrales y baneos: pocos intentos por IP, rotación de origen.

**Conclusión:** el modelo de amenaza que se asumió al escribir la 5712/100001 (atacante concentrado y agresivo) no coincide con el que este entorno realmente sufre (campaña distribuida contra cuentas comunes). El desajuste es el hallazgo, no un error de la regla.

## Opciones consideradas

**A) Bajar el umbral de la 5712/100001.** Capturaría ráfagas más pequeñas, pero probablemente seguiría sin cazar el patrón distribuido. Más falsos positivos a cambio de poco.

**B) Regla nueva "usuario asediado"** (X fallos contra el mismo `srcuser` desde IPs distintas). Encaja con el tráfico real, pero sería **informativa, no accionable**: ante 5.000 intentos contra `admin` desde 800 IPs distribuidas no hay acción posible (no se banean 800 IPs cambiantes, la cuenta ni se usa — login por clave). Una alerta sin acción asociada es ruido para el analista.

**C) No tocar la 100001, documentar el hallazgo (elegida).**

## Decisión

Conservar la 100001 intacta. Razones:

- Es **correcta y accionable**: cuando llegue un atacante concentrado, dispara y active response banea la IP. Es una red para un patrón que hoy no se sufre pero podría llegar.
- No se cambia una detección accionable que funciona por una informativa que solo añadiría ruido. La primera pregunta de toda detección es "¿qué haré cuando salte?", no "¿puedo detectar esto?".
- El valor está en el **razonamiento documentado**, no en forzar un disparo.

## Consecuencias

- (+) La 100001 permanece como salvaguarda válida para un cambio futuro en el patrón de ataque.
- (+) Hallazgo de ingeniería de detección completo para portfolio: observación → detección de desajuste modelo/realidad → decisión razonada de no actuar.
- (−) El dashboard no mostrará disparos de 100001 mientras el tráfico siga distribuido (esperado y explicado, no un fallo).
- Revisión futura: si el perfil de ataque cambia a concentrado, o si se decide una regla informativa separada para análisis (opción B, explícitamente marcada como no-accionable), reevaluar.

**Por qué no tocarla.** Mantuve la regla 100001 aunque entonces no había saltado. Detecta un patrón concreto, un atacante insistente desde una misma IP, y tiene una respuesta asociada: banearlo. Mi tráfico real era distribuido entre cientos de IPs, y una alerta sobre eso no habría permitido hacer nada, solo añadir ruido. Antes de crear o cambiar una detección, la pregunta es qué haré cuando salte.

## Actualización (27-12-2026)

El 7 de noviembre la regla 100001 saltó, con una ráfaga contra `admin` desde una sola IP, y el *active response* la bloqueó. Ver el caso en la [Fase 4](../fase-4-ingenieria-deteccion.md).
