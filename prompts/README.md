# prompts/ — Prompts por partes

Cada prompt es una tarea que cabe en una sesión y funciona justo después de un `/clear`. Las
reglas están en `CLAUDE.md`, en "Prompts por partes".

**Siguiente**: [`17b-logo.md`](17b-logo.md).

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
| 17b | [Logo de ReWALL](17b-logo.md) | pendiente |
| 17c | [Estilo de la ventana y fondos, en el prototipo de Slint](17c-estilo-y-fondos.md) | pendiente |
| 18 | [Textos en español e inglés (1/2): idioma y motor de diagnóstico](18-textos-diagnostico.md) | pendiente |
| 19 | [Textos en español e inglés (2/2): `status`, CLI y errores](19-textos-cli.md) | pendiente |
| 20 | [Diagnóstico: regla que no casa por las letras y bloques repetidos](20-diag-mayusculas-y-grupos.md) | pendiente |
| 21 | [`rewall-ipc`: protocolo del named pipe](21-ipc-protocolo.md) | pendiente |
| 22 | [Named pipe en `rewall-sys`: servidor, cliente y verificación](22-pipe-sys.md) | pendiente |
| 23 | [Named pipe: tests de administrador, revisión y fusión](23-pipe-tests-y-fusion.md) | pendiente |
| 24 | [`rewall-service`: arrancar, parar, instalar y quitar](24-servicio-base.md) | pendiente |
| 25 | [Servicio: recibir los descartes y explicarlos](25-servicio-descartes.md) | pendiente |
| 26 | [Servicio: historial propio](26-servicio-historial.md) | pendiente |
| 27 | [Servicio: cuándo avisar](27-servicio-politica-avisos.md) | pendiente |
| 28 | [Servicio: atender el named pipe](28-servicio-pipe.md) | pendiente |
| 29 | [`rewall log`, tests del servicio con el pipe y fusión](29-cli-log-y-fusion.md) | pendiente |
| 30 | [`rewall-ui`: icono de bandeja](30-bandeja.md) | pendiente |
| 31 | [Avisos *toast*](31-avisos-toast.md) | pendiente |
| 32 | [Ventana mínima: "Por qué" y lista de bloqueos](32-ventana-por-que.md) | pendiente |
| 32b | [Fondos y ajustes de apariencia](32b-fondos.md) | pendiente |
| 33 | [Aceptación de la fase 2 (con Windows 10 en máquina virtual)](33-aceptacion-fase2.md) | pendiente |
| 34 | [Auditoría completa de la fase 2](34-auditoria-fase2.md) | pendiente |
| 35 | [Cierre de la fase 2](35-cierre-fase2.md) | pendiente |
| 90 | [Botón de actualizar (1/3): diseño y decisiones (D22)](90-actualizar-diseno.md) | pendiente, fase 5 |
| 91 | [Botón de actualizar (2/3): buscar, descargar y verificar](91-actualizar-comprobar.md) | pendiente, fase 5 |
| 92 | [Botón de actualizar (3/3): instalar y botón en la ventana](92-actualizar-instalar.md) | pendiente, fase 5 |

Los prompts **90 a 92 son de la fase 5** y no tocan todavía: antes van los de las fases 3 y 4, que se
crean al planificar cada una (con números del 36 en adelante) y se ponen por delante de ellos.

`especificacion.md` **no es un prompt**: es la especificación de partida que leen los
prompts, cada uno solo en las secciones que necesita.
