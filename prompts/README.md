# prompts/ — Prompts por partes

Cada prompt es una tarea que cabe en una sesión y funciona justo después de un `/clear`. Las
reglas están en `CLAUDE.md`, en "Prompts por partes".

**Cómo usarlos**: abre Claude Code en esta carpeta y escribe *"Haz prompts/NN-nombre.md"*
con el primero de la tabla. Van en orden: cada uno cuenta con lo que dejaron los anteriores. Cuando Claude diga que ha terminado, haz `/clear` y pásale el
siguiente.

**Solo hay prompts vivos**: cuando uno termina o queda obsoleto, Claude lo borra sin dejar
rastro (del PC, de GitHub y del historial de git) y quita su fila (regla 6 de "Prompts por partes" en `CLAUDE.md`). Lo que se hizo queda
en `PROGRESS.md`.

| # | Prompt | Estado |
| --- | --- | --- |
| 10c | [Terminar la copia del ejecutor de administrador](10c-respaldo-ejecutor-admin.md) | pendiente; va primero, antes que el 10b |
| 10 | [Identidad del programa: rutas NT, versión y firma](10-identidad-programa.md) | hecho en la rama `feat/program-identity`, sin fusionar; lo que falta está en el 10b |
| 10b | [Abrir rutas sin seguir enlaces y cerrar el prompt 10](10b-rutas-sin-enlaces.md) | pendiente |
| 11 | [Leer el estado de WFP en vivo y primeros tests de administrador](11-wfp-en-vivo.md) | pendiente |
| 12 | [Eventos de red: registro, suscripción y recogida](12-eventos-de-red.md) | pendiente |
| 13 | [CLI `rewall`: `why` y `status`](13-cli-rewall.md) | pendiente |
| 14 | [Aceptación y cierre de la fase 1](14-aceptacion-fase1.md) | pendiente |

`especificacion.md` **no es un prompt**: es la especificación de partida que leen los
prompts, cada uno solo en las secciones que necesita.
