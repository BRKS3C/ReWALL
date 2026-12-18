# CLAUDE.md — ReWALL

Instrucciones para Claude Code en este repositorio. Claude Code carga este archivo
automáticamente al empezar cada sesión, también después de un `/clear`.

**ReWALL** es un cortafuegos de aplicaciones para Windows 10 y 11 escrito completamente en
Rust. Su función propia es explicar por qué un programa no tiene internet (aunque lo bloquee
una regla ajena) y ofrecer darle acceso. La especificación de partida está en
`prompts/especificacion.md`.

> Este archivo es provisional. El prompt 01 lo amplía con el resto de reglas del proyecto;
> la sección "Prompts por partes" debe conservarse.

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
   `PROGRESS.md`, hacer commit y push, y decir al usuario: *"Prompt NN terminado. Haz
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
