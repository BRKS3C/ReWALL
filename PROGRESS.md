# PROGRESS.md — Registro de progreso

Diario del proyecto entre sesiones. La entrada más reciente va **arriba** del historial. Cada
entrada indica qué se hizo, el estado de los tests y el siguiente paso.

## Estado actual

- **Fase**: 1. Diagnóstico de solo lectura.
- **Último hito**: prompt 04a terminado. Hay workspace de Cargo con `rewall-model` completo
  (36 tests), los demás crates vacíos, el binario `rewall` (imprime la versión) y
  `scripts/check.ps1`, que pasa en verde. `cargo audit` está limpio (0 avisos en los 19
  paquetes de `Cargo.lock`) y la revisión de seguridad de `rewall-model`, sin hallazgos. El
  plan está en `PLANS.md`; quedan los prompts 05–14.
- **Siguiente paso**: `prompts/05-fixture-amwall.md`.

## Historial

### 2026-12-19 — Prompt 04a: primera revisión con `cargo audit`

**Hecho**
- `cargo audit` (cargo-audit 0.23.0, base de RustSec con 1662 avisos, primera descarga en
  este PC): 0 vulnerabilidades y 0 avisos en los 19 paquetes de `Cargo.lock` (`serde`,
  `serde_json`, `thiserror` y sus dependencias, más los 6 crates propios). `windows` aún no
  está en el lock porque nadie la usa: se auditará cuando entre.
- Revisión de seguridad de `crates/rewall-model`, a mano con la lista de `CLAUDE.md` (la rama
  ya estaba fusionada, así que `/security-review` no tenía diff): sin `unsafe`, sin E/S y sin
  pánicos fuera de los tests. Comprobado con una prueba desechable de texto aleatorio en debug
  (unos 1,5 millones de llamadas a `Guid::from_str`, `Key::parse`, serde de `WfpSnapshot` y
  demás, y textos de 10 MB): 0 pánicos.
- Dos observaciones para más adelante, en el informe: `ConditionValue::Range` es recursivo
  (serde_json corta a 128 niveles; si el named pipe usa otro formato, comprobar su límite) y
  `GuidParseError` guarda el texto entero (recortarlo al registrarlo).
- Filas "`cargo audit`" y "Revisión de seguridad del cambio" en
  `tests/reports/2026-12-18-feat-workspace-model.md`, marcadas como hechas después de fusionar.
- Receta "Revisar las dependencias con `cargo audit`" en `SKILLS.md`, "Rust", con los códigos
  de salida comprobados también con dependencias vulnerables en un proyecto desechable.
- Prompt 04a borrado (regla 6).

**Tests**: sin cambios de código; solo documentación, directa a `main`.

**Siguiente paso**: ver "Estado actual".

### 2026-12-18 — Revisión de seguridad de cada cambio e interfaz moderna

**Hecho**
- Petición del usuario: tras cada cambio, si hace falta, pruebas de vulnerabilidades. Sección
  "Revisión de seguridad de cada cambio" en `CLAUDE.md` (cuándo, `cargo audit`, revisión del
  diff con `/security-review`), paso en la regla de oro, R40 en `PLANS.md` y filas nuevas en
  la plantilla de informes.
- Petición del usuario: la interfaz lo más moderna posible. R39 en `PLANS.md`, aspecto en
  "Bandeja y ventana" y D1 (el prototipo elige también por aspecto).
- Las dos preferencias, en `MEMORY.md`.

**Tests**: sin código; solo documentación. `cargo audit` quedó pendiente para el prompt 04a
(hecho el 2026-12-19).

**Siguiente paso**: ver "Estado actual".

### 2026-12-18 — Prompt 04: workspace de Cargo, `rewall-model` y `scripts/check.ps1`

**Hecho**
- Workspace (edición 2024, `resolver = "3"`, perfil `release` con `lto`, `codegen-units = 1`
  y `strip`) con `crates/*` y `tests` (`rewall-tests`, test `integration`). Lints de cargo
  compartidos (`[workspace.lints]`).
- Crates `rewall-netsh`, `rewall-diag`, `rewall-sys` (sin `forbid(unsafe_code)`) y
  `rewall-cli` (binario `rewall`), vacíos y documentados.
- `rewall-model`: `Guid`; `Key` (GUID o nombre desconocido; los nombres de `fwpmu.h` se
  convierten en su GUID); `wellknown` con los 318 GUID de `fwpmu.h`, generado por
  `scripts/gen-wellknown.py`; tabla de las 28 capas ALE y de transporte (`layer`); `Flags`
  con nombres desconocidos; `ActionType`, `FilterAction` y `ActionStrength`
  (`Filter::action_strength`); `Condition`, `MatchType` y `ConditionValue`; `Provider`,
  `SubLayer`, `LayerInfo`, `Filter` y `RequestedWeight`; `NetEvent` con `UtcTime`
  (`FILETIME`); `WfpSnapshot` con índices y `effective_provider`; *trait* `SystemProbe`
  (archivo, servicio y entradas de desinstalación, con `ProbeError`).
- **Cambio respecto al prompt**: las claves son `Key`, no `Guid`, porque el prompt 06 pide
  guardar como "desconocidos" los nombres que no estén en las tablas (decisión en `PLANS.md`).
- Recetas nuevas en `SKILLS.md` ("Rust"): `check.ps1`, lints del workspace y la tabla de GUID.
- Rama `feat/workspace-model` fusionada en `main` y borrada; prompt 04 borrado (regla 6).

**Tests**: 37 pasan (36 unitarios y 1 de integración); fmt y clippy limpios. Informe en
`tests/reports/2026-12-18-feat-workspace-model.md`.

**Para el prompt 06**: `netsh` escribe nombres de `fwpmu.h` en las claves (se leen con
`Key::parse`) y de flags (con `Flags::from_names`); en el estado real aparece
`FWPM_FILTER_FLAG_HAS_FILTER_ORIGIN`, que el SDK 26100 no trae.

**Siguiente paso**: ver "Estado actual".

### 2026-12-18 — Regla: subir a GitHub cada cambio

**Hecho**
- Petición del usuario: cada cambio se sube a GitHub en cuanto se hace (commit y push, también
  en las ramas de trabajo), aquí y en ProDOCS. Sección nueva en `CLAUDE.md` ("Todo se sube a
  GitHub, cada cambio") y línea en `MEMORY.md`. Lo mismo en ProDOCS.

**Tests**: sin código; solo documentación.

**Siguiente paso**: ver "Estado actual".

### 2026-12-18 — Prompt 03: plan del proyecto y prompts de la fase 1

**Hecho**
- `PLANS.md` completo y aprobado por el usuario:
  - Requisitos R01–R38 con prioridad y fase.
  - Especificación del diagnóstico: pasos, simulador de arbitraje con lógica de tres valores,
    casos A–H, salida de ejemplo y criterios CA1–CA6.
  - Arquitectura: `rewall-model`, `rewall-netsh`, `rewall-diag`, `rewall-sys`, `rewall-cli` y
    `rewall-tests` en la fase 1; servicio, pipe y bandeja después.
  - Decisiones aprobadas: D6 (permitir blando, "forzar" duro), D11 (sin UAC para tocar filtros
    ajenos, con confirmación y copia) y D12 (comando de emergencia en tres niveles). D4
    (subcapa `0xFFFF`) y D5 (`serviceName`) aprobadas, pendientes de comprobar en la fase 3.
    D8: uso personal hasta la fase 5.
  - Cambios de fase respecto a la especificación: análisis estático, `--watch`, `--state` y
    `rewall status` en la fase 1.
- Prompts 04–14 de la fase 1 creados y en `prompts/README.md`.
- Prompt 03 borrado de `main` y también de la rama `proto/wfp-read`, que lo arrastraba en su
  historial (lección añadida a la receta de `SKILLS.md`).

**Tests**: sin código; solo documentación.

**Siguiente paso**: ver "Estado actual".

### 2026-12-18 — Administrador sin UAC y cerrar el navegador del MCP

**Hecho**
- Petición del usuario: no tener que aceptar avisos de UAC, aquí y en ProDOCS. Instalada la
  tarea programada `\Claude\AdminRunner` (`C:\ProgramData\ClaudeAdmin`), con un último aviso
  de UAC. Ejecuta sin aviso los scripts de `%LOCALAPPDATA%\ClaudeAdmin\jobs\` y `tests\admin\`,
  rechaza los demás y lo registra todo. Receta en `SKILLS.md`; `CLAUDE.md`, `MEMORY.md` y
  `tests/README.md` actualizados.
- Petición del usuario: cerrar el navegador del MCP en cuanto no haga falta. Receta en
  `SKILLS.md`, regla en `CLAUDE.md` y `MEMORY.md`. Lo mismo en ProDOCS.

**Tests**: tarea comprobada (script permitido, script rechazado, ejecutor protegido y
`wfp-read` a través de ella). Sin cambios de código en el repositorio.

**Siguiente paso**: ver "Estado actual".

### 2026-12-18 — Prompt 02: investigación de WFP y prueba de concepto de solo lectura

**Hecho**
- Documentación de Microsoft leída con Helium; las versiones mínimas de `FwpmNetEventEnum5` y
  `FwpmNetEventSubscribe4` (Windows 10 1809) salen de `fwpmu.h` del SDK. Todo en `SKILLS.md`,
  "WFP: arbitraje y API", con enlaces.
- Prueba de concepto `prototypes/wfp-read` (Rust, crate `windows` 0.101) en la rama
  `proto/wfp-read`, subida pero **sin fusionar**: el plan decidirá si sirve de base. Se
  ejecutó dos veces como administrador; la salida se quedó fuera del repositorio porque lleva
  rutas e IP reales.
- Copia de amwall analizada: evento + filtro + subcapa (peso `0xFFFE`) + proveedor (sin
  `serviceName`) bastan para explicar el caso. Además, `netsh wfp show filters` ocultaba 6 de
  sus 472 filtros (`verbose=off` por defecto).
- Hallazgos para el plan:
  - Un permitir duro en una subcapa de más peso gana a un bloqueo de filtro; contra un bloqueo
    en una subcapa de más peso solo cabe borrarlo. Falta comprobarlo con un test de
    administrador (casos en `SKILLS.md`).
  - El registro de eventos guarda unos 120 y se vacía al reiniciar: el servicio tiene que
    suscribirse. La suscripción funciona (44 descartes en 3 minutos).
  - Sin administrador no se puede leer WFP: hace falta el servicio.
  - Casi todos los descartes de este PC son ruido de entrada del Firewall de Windows.
- **El Firewall de Windows está activado** en los tres perfiles, aunque `CLAUDE.md` y
  `MEMORY.md` decían que estaba desactivado: corregidos. No se ha tocado su estado.
- Prompt 02 borrado, también del historial de git.

**Tests**: prototipo con `cargo fmt --check`, `cargo clippy -D warnings` y `cargo test` (11
tests) en verde. No se fusiona con `main`, así que no hay informe en `tests/reports/`.

**Siguiente paso**: ver "Estado actual".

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
