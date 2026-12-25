# Prompt 36 — Plan de la fase 3 (reglas propias)

Objetivo: desglosar la fase 3 en prompts pequeños y que el usuario lo apruebe **antes** de crearlos.
Sin código.

Lee solo:
- `PROGRESS.md`: "Estado actual".
- `PLANS.md`: R18–R22, R27 y R28, "Reglas en WFP (fase 3)", "Seguridad y salida limpia (fase 3)",
  "Decisiones abiertas" (D4 y D5), "Decisiones tomadas" (D6, D12, D14, D19, D26 y D29), "Fases"
  (3 y 4) y "Riesgos".
- `SKILLS.md`: "WFP: arbitraje y API" (hasta "Desbloquear" incluido).
- `prompts/especificacion.md`: "Seguridad" y "Fases propuestas".
- Para saber qué hay ya, sin leer archivos enteros: `graphify outline` de
  `crates/rewall-sys/src/wfp/`, `crates/rewall-ipc/src/` y `crates/rewall-service/src/`.

Haz:
1. Desglosar la fase 3 en prompts que quepan con holgura en una sesión, en este orden:
   - **Test de arbitraje** en sesión dinámica, con el proveedor y la subcapa de los tests (los tres
     casos de "Desbloquear"). Cierra D4.
   - **Proveedor y subcapa propios, `rewall remove-all` y el comando de emergencia** (D12), y D5
     con una prueba con reinicio. **Antes de crear nada persistente.** El comando de emergencia se
     documenta en `CLAUDE.md` y `SKILLS.md`.
   - Reglas en la sesión dinámica del servicio (si el servicio muere, desaparecen).
   - Reglas persistentes y reconciliación al arrancar; lista blanca y negra, lo imprescindible
     (R22), temporales (R20), por servicio y por paquete (R21).
   - Cómo se piden: pipe (cambios), ventana, avisos y CLI. Desde un aviso no se deja pasar tráfico
     (D29): "Permitir" abre la ventana y se confirma allí.
   - Aceptación, auditoría completa (`security-audit`, *unit review*) y cierre.
2. Escribir los criterios de aceptación (CA14 en adelante): las reglas sobreviven a un reinicio,
   `remove-all` y el comando de emergencia no dejan nada, lo imprescindible pasa, los avisos llevan
   a permitir o bloquear y los tests no dejan restos.
3. Preguntar al usuario lo que sea suyo, con una recomendación en cada caso. Como mínimo:
   - ¿Una regla vale para todo el PC o por usuario, y quién puede crearla en un PC compartido
     (D19, R30, R41)?
   - ¿Con qué modo viene ReWALL: lista negra (todo pasa) o lista blanca?
4. Recordarle lo que tiene pendiente de revisar y la fase 3 toca: los `(assumed)` de
   `THREAT-MODEL.md`. La escritura en WFP es superficie nueva y va al modelo de amenazas.
5. Enseñarle el desglose y **esperar su aprobación**. Después: crear los prompts (37 en
   adelante) en `prompts/`, ponerlos en el índice por delante de los 90 a 92, y anotar en
   `PLANS.md` las decisiones y los criterios.

Pruebas solo en Windows 11 (D33). Los textos que vea el usuario, en español e inglés (D9).

Terminado cuando:
- El usuario aprobó el desglose, los prompts están creados e indexados y `PLANS.md` tiene las
  decisiones y los criterios de la fase 3.

Al acabar: regla 4 de "Prompts por partes" (`CLAUDE.md`). Siguiente: el primer prompt de la fase 3.
