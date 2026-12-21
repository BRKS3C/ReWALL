# prompts/ — Prompts por partes

Cada prompt es una tarea que cabe en una sesión y funciona justo después de un `/clear`. Las
reglas están en `CLAUDE.md`, en "Prompts por partes".

**Siguiente**: [`14c1-diag-topes-de-recursos.md`](14c1-diag-topes-de-recursos.md).

**Cómo usarlos**: abre Claude Code en esta carpeta y escribe *"Haz prompts/NN-nombre.md"*
con el de la línea **Siguiente**, que es siempre el primero de la tabla. Van en orden: cada
uno cuenta con lo que dejaron los anteriores. Cuando Claude diga que ha terminado, haz
`/clear` y pásale el siguiente.

**Solo hay prompts pendientes**: en cuanto uno termina, queda obsoleto o se sustituye, Claude
lo borra sin dejar rastro (del PC, de GitHub y del historial de git) y quita su fila, sin
esperar a nada: tampoco a que se fusione su rama ni a que acabe el prompt que lo continúa
(regla 6 de "Prompts por partes" en `CLAUDE.md`). Lo que se hizo queda en `PROGRESS.md`.

| # | Prompt | Estado |
| --- | --- | --- |
| 14c1 | [Diagnóstico: topes de memoria y de trabajo (auditoría)](14c1-diag-topes-de-recursos.md) | pendiente |
| 14c2 | [Diagnóstico: dueños y comparación de rutas (auditoría)](14c2-diag-correccion.md) | pendiente |
| 14c3 | [Lector de netsh y textos de la CLI (auditoría)](14c3-netsh-y-cli.md) | pendiente |
| 14c4 | [`rewall-sys`: abrir archivos de forma segura (auditoría)](14c4-sys-archivos.md) | pendiente |
| 14c5 | [`rewall-sys`: verificación de la firma digital (auditoría)](14c5-sys-firma.md) | pendiente |
| 14d | [Fusionar la aceptación y cerrar la fase 1](14d-cierre-fase1.md) | pendiente |

`especificacion.md` **no es un prompt**: es la especificación de partida que leen los
prompts, cada uno solo en las secciones que necesita.
