# prompts/ — Prompts por partes

Cada prompt es una tarea que cabe en una sesión y funciona justo después de un `/clear`. Las
reglas están en `CLAUDE.md`, en "Prompts por partes".

**Siguiente**: [`34d-arreglos-admin-dll.md`](34d-arreglos-admin-dll.md).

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
| 34d | [Arreglos: scripts de administrador y carga de DLL (incluye el alto)](34d-arreglos-admin-dll.md) | pendiente |
| 34e | [Arreglos: identidad del programa bloqueado y vigilancia del servicio](34e-arreglos-identidad-vigilancia.md) | pendiente |
| 34f | [Arreglos: servicio: clientes del pipe, instalación y disco](34f-arreglos-servicio-pipe.md) | pendiente |
| 34g | [Arreglos: `rewall-sys`: archivos, firma y registro](34g-arreglos-sys-archivos.md) | pendiente |
| 34h | [Arreglos: `rewall-sys`: WFP, named pipe y procesos](34h-arreglos-sys-wfp-pipe.md) | pendiente |
| 34i | [Arreglos: `rewall` y lo que escribe en la consola](34i-arreglos-cli-consola.md) | pendiente |
| 34j | [Arreglos: la ventana y el dueño de un filtro](34j-arreglos-ventana-dueno.md) | pendiente |
| 34k | [Arreglos: límites de memoria, tiempo y pila al leer y explicar](34k-arreglos-limites.md) | pendiente |
| 35 | [Cierre de la fase 2](35-cierre-fase2.md) | pendiente |
| 90 | [Botón de actualizar (1/3): diseño y decisiones (D22)](90-actualizar-diseno.md) | pendiente, fase 5 |
| 91 | [Botón de actualizar (2/3): buscar, descargar y verificar](91-actualizar-comprobar.md) | pendiente, fase 5 |
| 92 | [Botón de actualizar (3/3): instalar y botón en la ventana](92-actualizar-instalar.md) | pendiente, fase 5 |

Los prompts **90 a 92 son de la fase 5** y no tocan todavía: antes van los de las fases 3 y 4, que se
crean al planificar cada una (con números del 36 en adelante) y se ponen por delante de ellos.

`especificacion.md` **no es un prompt**: es la especificación de partida que leen los
prompts, cada uno solo en las secciones que necesita.
