# SKILLS.md — Recetario del proyecto

Cómo se hacen las cosas en ReWALL: comandos, técnicas, crates elegidas y lecciones aprendidas.
Solo entra lo que se ha **comprobado**. Lo que está sin probar se marca con ⚠️.

Plantilla para cada receta nueva:

```
### <Título: qué se consigue>
- **Cuándo**: situación en la que se usa
- **Cómo**: comandos o pasos
- **Ojo**: trampas conocidas
- **Comprobado**: fecha y contexto
```

---

## WFP: diagnóstico manual de un programa sin red

Es lo que ReWALL debe automatizar.

### Averiguar qué filtro bloquea un programa
- **Síntoma**: error 10013 (`WSAEACCES`, "acceso a un socket no permitido"). Unos programas
  tienen red y otros no.
- **Cómo** (PowerShell como administrador):
  ```powershell
  netsh wfp show netevents file=netevents.xml   # descartes recientes: filterId y appId de cada uno
  netsh wfp show filters   file=filters.xml     # filtros: clave, nombre, proveedor, subcapa, acción, flags
  netsh wfp show state     file=state.xml       # proveedores, subcapas y TODAS las capas, también *_DISCARD
  ```
  Con el `filterId` del evento se busca el filtro en `filters.xml`, y con su `providerKey`, el
  proveedor en `state.xml`.
- **Ojo**:
  - Los XML de `netsh wfp` traen basura después del cierre de la raíz: hay que recortarlos
    antes de analizarlos.
  - Puede haber filtros **sin `providerKey`** pero dentro de la subcapa de un cortafuegos;
    hay que buscar también por `subLayerKey`.
  - Los filtros de las capas `*_DISCARD` **no salen** en `show filters`, solo en `show state`.
  - Un proveedor sin filtros puede seguir registrado. Las herramientas que comprueban "¿estoy
    instalado?" mirando solo el proveedor fallan cuando quedan filtros huérfanos.
- **Comprobado**: 2026-12-18. Caso amwall: el filtro `amwall default-catch-all` (bloqueo,
  `FWPM_FILTER_FLAG_PERSISTENT` y `CLEAR_ACTION_RIGHT`) descartaba las conexiones de
  `java.exe`. Proveedor `{c6d7462a-f26f-4f18-9f35-5ed442a6d98e}`, subcapa
  `{af715b16-1777-40d4-a7ca-3ed388fa5201}`.

### Borrar filtros persistentes de otro cortafuegos
- **Cómo**: abrir el motor con `FwpmEngineOpen0(NULL, RPC_C_AUTHN_WINNT=10, …)`, borrar cada
  filtro con `FwpmFilterDeleteByKey0` y después la subcapa (`FwpmSubLayerDeleteByKey0`) y el
  proveedor (`FwpmProviderDeleteByKey0`).
- **Ojo**:
  - Borrar la subcapa o el proveedor devuelve `0x8032000A` (`FWP_E_IN_USE`) mientras quede
    algún filtro suyo.
  - Hay que hacer copia antes (`show state` y `show filters`) y pedir confirmación al usuario.
- **Comprobado**: 2026-12-18. 472 filtros de amwall borrados, más su subcapa y su proveedor;
  la red de `java.exe` volvió al momento.

### simplewall: quitar sus filtros
- **Ojo**:
  - Al desinstalar simplewall, sus filtros **se quedan** en el sistema; lo dice su propia
    documentación.
  - `simplewall.exe -uninstall` quita los filtros, pero **siempre pide confirmación en una
    ventana**: no hay modo silencioso, a propósito.
  - Sale siempre con el código 575 (`ERROR_APP_INIT_FAILURE`), aunque haya funcionado.
  - Sus GUID: proveedor `{B0D553E2-C6A0-4A9A-AEB8-C7524838D62F}`, subcapa
    `{9FEE6F59-B951-4F9A-B52F-133DCF7A4279}`.
- **Comprobado**: 2026-12-18 (código fuente de simplewall y prueba real).

## WFP: arbitraje y API

*(Pendiente: prompt 02).*

## Entorno Windows: trampas

### PowerShell 5.1 y los scripts que no son ASCII
- **Ojo**: PowerShell 5.1 lee los `.ps1` sin BOM como ANSI. Un carácter como `▒` se
  convierte en una comilla y rompe el script. Los scripts se escriben **solo en ASCII**.
- **Comprobado**: 2026-12-18.

### PowerShell 5.1: `$ErrorActionPreference = 'Stop'` y el stderr de programas nativos
- **Ojo**: con `Stop`, si se redirige con `2>&1`, cualquier línea que un programa nativo
  escriba en stderr se vuelve un error fatal. Usar `Continue` y comprobar los resultados a
  mano.
- **Comprobado**: 2026-12-18.

### P/Invoke desde PowerShell: `$null` llega como `""`
- **Ojo**: si una API espera `NULL` en un parámetro de texto, se declara como `IntPtr` y se
  pasa `[IntPtr]::Zero`. Con `string` y `$null`, `FwpmEngineOpen0` devolvía `0x32`.
- **Comprobado**: 2026-12-18.

### Elevar permisos desde un shell sin administrador
- **Cómo**: `Start-Process powershell -Verb RunAs -Wait -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-File','<script>.ps1'`.
  El script escribe su propio log, porque la salida de la ventana elevada no vuelve.
- **Comprobado**: 2026-12-18.

### Git Bash convierte `/c` en `C:/`
- **Cómo**: los comandos con argumentos tipo `/c` se ejecutan desde PowerShell, o con
  `MSYS_NO_PATHCONV=1`.
- **Comprobado**: 2026-12-18.

### PowerShell 5.1 rompe las comillas dobles en los mensajes de `git commit`
- **Cuándo**: `git commit -m` con un mensaje que lleva `"`, aunque vaya en un here-string
  `@'…'@`. Git recibe el mensaje partido y lo toma como rutas (`pathspec did not match`).
- **Cómo**: escribir el mensaje en un archivo del scratchpad y usar `git commit -F <archivo>`,
  o hacer el commit desde Git Bash.
- **Comprobado**: 2026-12-18.

## Git y GitHub

### Borrar un prompt que ya no sirve sin dejar rastro en el historial
- **Cuándo**: al terminar un prompt o cuando queda obsoleto (regla 6 de "Prompts por partes"
  en `CLAUDE.md`). Solo para archivos innecesarios, nunca para archivos vivos.
- **Cómo** (Git Bash, en la raíz del repositorio, con `main` limpio y al día):
  ```bash
  P=prompts/NN-nombre.md
  S=<scratchpad de la sesión>
  git pull && OLD=$(git rev-parse origin/main)
  git bundle create "$S/backup.bundle" --all    # copia temporal por si algo sale mal
  git rm -q "$P"    # y quitar su fila de prompts/README.md y los enlaces a él
  git commit -F "$S/msg.txt"                    # docs(prompts): borrar prompt NN (...)
  PRE=$(git rev-parse main)
  FILTER_BRANCH_SQUELCH_WARNING=1 git filter-branch --index-filter \
    "git rm --cached --ignore-unmatch -q $P" --prune-empty -- main
  git log main --oneline -- "$P"     # debe salir vacío
  git diff "$PRE" main --stat        # debe salir vacío: los archivos actuales no cambian
  git push --force-with-lease=main:$OLD origin main
  rm -rf .git/refs/original
  git reflog expire --expire=now --all && git gc --prune=now --aggressive -q
  rm "$S/backup.bundle"              # cuando todo esté comprobado
  ```
- **Ojo**:
  - Reescribir solo `main` (`-- main`). Con `-- --all` también se reescribe `origin/main` y
    `--force-with-lease` falla.
  - Cambian los SHA de todos los commits: otra copia del repositorio hay que volver a
    clonarla.
  - GitHub sigue sirviendo los commits huérfanos a quien conozca su SHA hasta su limpieza
    interna. Para borrarlos en el acto: soporte de GitHub o recrear el repositorio.
  - `git filter-repo` no está instalado; `filter-branch` basta para repositorios pequeños.
- **Comprobado**: 2026-12-18 (prompt 01 de ReWALL).

## Rust

### Toolchain de este PC
- Rust 1.100.1 (stable, MSVC), Visual Studio 2022 Build Tools (MSVC 14.44) y `cargo-ndk`. La
  instalación se describe en el `SKILLS.md` de ProDOCS, en "Rust".
- **Ojo**: con la edición 2024, exportar una función C se escribe `#[unsafe(no_mangle)]`.
- **Comprobado**: 2026-12-18.
