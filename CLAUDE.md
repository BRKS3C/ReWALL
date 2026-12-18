# CLAUDE.md — ReWALL

Instrucciones para Claude Code en este repositorio. Claude Code carga este archivo
automáticamente al empezar cada sesión, también después de un `/clear`.

**ReWALL** es un cortafuegos de aplicaciones para Windows 10 y 11 escrito completamente en
Rust. Su función propia es explicar por qué un programa no tiene internet (aunque lo bloquee
una regla ajena) y ofrecer darle acceso. La especificación de partida está en
`prompts/especificacion.md`.

> Este archivo es provisional. El prompt 01 lo amplía con el resto de reglas del proyecto;
> las secciones "Memoria", "Documentos", "Al empezar…", "Al terminar…" y "Prompts por
> partes" deben conservarse.

## Memoria del proyecto (se carga sola)

@MEMORY.md

## Documentos del proyecto

| Archivo | Para qué sirve | Cuándo se actualiza |
| --- | --- | --- |
| `CLAUDE.md` | Reglas y convenciones del proyecto (este archivo) | Cuando cambia una regla o convención |
| `MEMORY.md` | Memoria duradera: cómo quiere trabajar el usuario, qué ha decidido o rechazado y datos fijos. Se importa en este archivo | Cuando el usuario expresa una preferencia o toma una decisión que hay que recordar |
| `PROGRESS.md` | Diario: qué se hizo, en qué estado quedó y cuál es el siguiente paso | **Al final de cada sesión o prompt** |
| `PLANS.md` | Requisitos, especificaciones, arquitectura, fases y decisiones | Cuando se decide algo o cambia el alcance |
| `SKILLS.md` | Recetario: comandos, técnicas y lecciones aprendidas y **comprobadas** | Cuando se aprende cómo hacer algo |
| `prompts/README.md` | Índice de los prompts por partes y su estado | Al crear un prompt o al terminarlo |

`SKILLS.md` es documentación del proyecto. No tiene relación con las "skills" de Claude Code.

## Al terminar cada sesión o prompt

1. Actualizar `PROGRESS.md`: "Estado actual" y una entrada nueva arriba del historial.
2. Recetas nuevas, a `SKILLS.md`; cambios de plan, a `PLANS.md`; preferencias o decisiones
   duraderas del usuario, a `MEMORY.md`.
3. Hacer commit y push a GitHub. Nada debe quedarse solo en local.

## Al empezar cada sesión (leyendo lo mínimo)

1. Si el usuario pasa un prompt de `prompts/`, leer **solo** lo que ese prompt indique.
2. Si no, leer la sección "Estado actual" de `PROGRESS.md` (no el historial entero) y, de
   `PLANS.md` y `SKILLS.md`, solo las secciones que hagan falta para la tarea.
3. Ejecutar `git status` y `git pull` para confirmar que la copia local coincide con GitHub.

## Prompts por partes (ahorro de tokens)

El usuario trabaja así para que las sesiones duren más: pasa un prompt, Claude lo termina, el
usuario hace `/clear` y pasa el siguiente. Por eso:

1. **Cuando Claude escriba prompts para sesiones futuras, los divide en varios prompts
   pequeños**, uno por tarea. Se guardan en `prompts/NN-nombre.md` y se listan con su estado
   en `prompts/README.md`. Una tarea grande se parte en varias, y cada prompt debe caber con
   holgura en una sesión.
2. **Cada prompt es autocontenido**: funciona justo después de un `/clear`, sin nada de la
   conversación anterior. Lo que tenga que pasar de un prompt a otro se guarda en archivos
   (`PROGRESS.md`, `PLANS.md`, `SKILLS.md`), nunca en la memoria de la sesión.
3. **Cada prompt dice qué leer, y solo eso** (secciones concretas, no documentos enteros, y
   graphify si el código es grande), qué hacer y cuándo está terminado, con criterios
   comprobables.
4. **Al terminar un prompt**: marcarlo como hecho en `prompts/README.md`, actualizar
   `PROGRESS.md` (y `MEMORY.md` si hubo alguna preferencia o decisión duradera), hacer commit
   y push, y decir al usuario: *"Prompt NN terminado. Haz
   `/clear` y pásame `prompts/<siguiente>.md`."*
5. Plantilla:
   ```
   # Prompt NN — <título>
   Objetivo: …
   Lee solo: …
   Haz: 1. … 2. …
   Terminado cuando: …
   Al acabar: regla 4 de "Prompts por partes" (CLAUDE.md). Siguiente: prompts/…
   ```
