# Prompt 92 — Botón de actualizar (3/3): instalar y botón en la ventana

**Es de la fase 5** y va después del prompt 91.

Objetivo: pulsar "Actualizar" y acabar con la versión nueva funcionando, sin perder nada (R45).

Lee solo:
- `PLANS.md`: R28, R30, R37, R42, R45, la fila D22 y el diseño que dejó el prompt 90.
- `PROGRESS.md`: las entradas de los prompts 90 y 91.
- `SKILLS.md`: el instalador, "Tests de administrador de Rust" y "Slint: ventana, Mica y compilación".
- Código, con graphify: `rewall-update`, el servicio, las órdenes de `rewall-ipc` y la ventana.

Haz (rama `feat/actualizar`):
1. Tests primero: la orden de actualizar solo se acepta de la interfaz (R30) y con un instalador que
   el **servicio** ha verificado sobre su propia copia; un cambio del archivo entre la comprobación y
   la ejecución no cuela; un fallo a medias deja la versión anterior funcionando.
2. En la ventana: versión instalada, botón "Actualizar", novedades (como texto, nunca como enlace ni
   HTML que se ejecute), progreso, y el resultado en una frase. El ajuste de la búsqueda automática,
   como se decidió en D22. En los dos idiomas.
3. El servicio instala, se reinicia y la bandeja vuelve a abrirse. Reglas, historial y ajustes se
   conservan. Mientras tanto no se abre ni se cierra más tráfico del que ya había.
4. De punta a punta, con dos versiones de prueba y tests de administrador: de la vieja a la nueva, sin
   red, con la descarga cortada y desinstalando después. Sin restos (`show state` antes y después).
5. Escribir en `SKILLS.md` cómo publicar una versión, paso a paso, para el usuario.
6. Cierre de la rama: regla de oro y "Revisión de seguridad de cada cambio" (`CLAUDE.md`), con los
   tests de administrador y su informe, y fusión.

Terminado cuando:
- Una versión publicada en GitHub se instala con un clic y conserva reglas, historial y ajustes.
- El usuario lo ha probado y la rama está fusionada y borrada.

Al acabar: regla 4 de "Prompts por partes" (`CLAUDE.md`). Siguiente: el que diga
`prompts/README.md`.
