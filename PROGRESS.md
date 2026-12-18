# PROGRESS.md — Registro de progreso

Diario del proyecto entre sesiones. La entrada más reciente va **arriba** del historial. Cada
entrada indica qué se hizo, el estado de los tests y el siguiente paso.

## Estado actual

- **Fase**: 0. Preparación.
- **Último hito**: prompt 01 terminado. `CLAUDE.md` completo (qué es ReWALL, regla de oro,
  seguridad con los GUID fijos, convenciones y entorno), carpeta `tests/` con su política y
  `.gitignore` y `.gitattributes`. Todavía no hay código.
- **Siguiente paso**: `prompts/02-investigacion-wfp.md`.

## Historial

### 2026-12-18 — Regla: borrar los prompts que ya no sirven

**Hecho**
- Petición del usuario: un prompt terminado u obsoleto se borra del PC y de GitHub, siempre,
  en ReWALL y en ProDOCS. Queda en la regla 6 de "Prompts por partes" (`CLAUDE.md`), en
  `MEMORY.md` y en `prompts/README.md`, aquí y en ProDOCS.
- Borrado `prompts/01-base-del-proyecto.md` (terminado), también del historial de git: se
  reescribió `main` con `git filter-branch`, se subió con `--force-with-lease` y se limpiaron
  los objetos viejos del PC. **Cambiaron los SHA de todos los commits.** Lo que hizo el prompt
  está en la entrada "Prompt 01" de este historial.
- El usuario pidió después que no quede rastro de lo innecesario: la regla 6 incluye ahora
  reescribir el historial, y la receta está en `SKILLS.md` ("Git y GitHub").
- GitHub aún sirve los commits huérfanos a quien conozca su SHA, hasta su limpieza interna.
- La carpeta de ProDOCS ya es `..\ProDOCS`: corregido en `MEMORY.md` y en
  `prompts/especificacion.md`.

**Tests**: no aplica (solo documentación).

**Siguiente paso**: ver "Estado actual".

### 2026-12-18 — Prompt 01: base del proyecto

**Hecho**
- `CLAUDE.md` ampliado con el mismo esquema que ProDOCS: resumen de la especificación, regla
  de oro, principios de seguridad, convenciones, herramientas, estructura y entorno. Se
  conservan las secciones de memoria, documentos, inicio y fin de sesión y prompts por partes.
- **GUID fijos generados** y documentados en `CLAUDE.md` ("Seguridad"): proveedor y subcapa
  de ReWALL, y proveedor y subcapa propios de los tests, para que un test nunca toque una
  instalación real.
- Regla nueva en la regla de oro: los cambios solo de documentación pueden ir directos a
  `main`.
- `tests/` con `integration/`, `admin/`, `fixtures/` (con `README.md` para anotar el origen),
  `golden/` y `reports/_PLANTILLA.md`. `tests/README.md` explica cómo se separan los tests de
  administrador (*feature* `admin-tests`, `require_admin()` que falla si no hay elevación) y
  cómo se ejecutan, y que los que crean filtros usan sesiones WFP dinámicas con filtros
  acotados.
- `.gitignore` (Rust, secretos, volcados de `netsh wfp` en la raíz, `graphify-out/`) y
  `.gitattributes` (LF; fixtures con `-text`; `.bat`/`.cmd` con CRLF).

**Pendiente de comprobar**: la receta para lanzar los tests de administrador desde Claude Code
(`Start-Process -Verb RunAs`, en `tests/README.md`). Se comprobará con los primeros tests y
entonces pasará a `SKILLS.md`.

**Tests**: no aplica (todavía no hay código).

**Siguiente paso**: ver "Estado actual".

### 2026-12-18 — Creación del proyecto (desde una sesión de ProDOCS)

**Hecho**
- Especificación de partida en `prompts/especificacion.md`, escrita a partir de lo que pidió
  el usuario y del incidente de red de ese mismo día (amwall y simplewall).
- Repositorio privado `BRKS3C/ReWALL`.
- Prompts por partes 01–03 y documentos base.
- `SKILLS.md` arranca con la receta, ya comprobada, del diagnóstico manual de aquel
  incidente.

**Tests**: no aplica (todavía no hay código).

**Siguiente paso**: ver "Estado actual".
