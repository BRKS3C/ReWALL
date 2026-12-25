# CLAUDE.md — ReWALL

Instrucciones para Claude Code en este repositorio. Claude Code carga este archivo
automáticamente al empezar cada sesión, también después de un `/clear`.

## Qué es este proyecto

**ReWALL** es un cortafuegos de aplicaciones para **Windows 10 22H2 y Windows 11** (versión
actual), escrito **completamente en Rust** para que sea rápido y consuma poco. Como simplewall,
permite o bloquea internet a cada programa usando la **Windows Filtering Platform (WFP)**.

Su función propia, y su razón de ser, es responder a **"¿por qué este programa no tiene
internet?"**. Cuando un programa se queda sin red, ReWALL avisa y dice:

1. **Qué programa es**: nombre, ejecutable, ruta y editor o firma digital.
2. **Qué lo bloquea**, aunque no sea una regla de ReWALL: Firewall de Windows, filtros
   persistentes que dejó otro cortafuegos al desinstalarse (simplewall, amwall…), una VPN o un
   antivirus. Da el nombre del filtro, el de su proveedor y si ese proveedor sigue instalado.
3. **Ofrece darle acceso, y lo consigue de verdad**. Si una regla propia no basta para ganar a
   la ajena, ofrece desactivar o borrar la ajena, con confirmación y copia previa de WFP.

Arquitectura: un servicio de Windows que habla con WFP, una interfaz por usuario (bandeja, avisos
y ventana) que habla con él por named pipe y un motor de diagnóstico independiente y testeable.
Hechas la fase 1 (diagnóstico) y la 2 (servicio y avisos): ReWALL explica los bloqueos, pero
todavía no escribe filtros en WFP ni permite o bloquea nada (fases 3 y 4). La prueba de
aceptación es el incidente real del 2026-12-18 (ver `MEMORY.md`). La especificación completa está
en `prompts/especificacion.md`; los requisitos, fases y decisiones, en `PLANS.md`.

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
| `tests/README.md` | Política y estructura de los tests, incluidos los de administrador | Cuando cambia la forma de testear |
| `prompts/README.md` | Índice de los prompts pendientes y su estado | Al crear un prompt o al borrarlo |

`SKILLS.md` es documentación del proyecto. No tiene relación con las "skills" de Claude Code.

## Al empezar cada sesión (leyendo lo mínimo)

1. Si el usuario pasa un prompt de `prompts/`, leer **solo** lo que ese prompt indique.
2. Si no, leer la sección "Estado actual" de `PROGRESS.md` (no el historial entero) y, de
   `PLANS.md` y `SKILLS.md`, solo las secciones que hagan falta para la tarea.
3. Ejecutar `git status` y `git pull` para confirmar que la copia local coincide con GitHub.
4. Mirar `prompts/`: si queda alguno terminado, obsoleto o sustituido, borrarlo antes de
   seguir (regla 6 de "Prompts por partes").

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
4. **Al terminar un prompt**: borrarlo (regla 6), actualizar `PROGRESS.md` anotando qué
   prompt se hizo (y `MEMORY.md` si hubo alguna preferencia o decisión duradera), hacer commit
   y push, y decir al usuario: *"Prompt NN terminado. Haz
   `/clear` y pásame `prompts/<siguiente>.md`."* Antes de decirlo, comprobar que en
   `prompts/` solo quedan prompts pendientes, que la tabla de `prompts/README.md` los lista en
   el orden en que se hacen, que su línea **Siguiente** apunta al primero y que es ese mismo
   el que se le dice al usuario.
5. Plantilla:
   ```
   # Prompt NN — <título>
   Objetivo: …
   Lee solo: …
   Haz: 1. … 2. …
   Terminado cuando: …
   Al acabar: regla 4 de "Prompts por partes" (CLAUDE.md). Siguiente: prompts/…
   ```
6. **Un prompt que ya no sirve se borra sin dejar rastro (del PC, de GitHub y del historial
   de git), siempre y sin preguntar** (decisión del usuario, 2026-12-18; vale igual en ReWALL
   y en ProDOCS). Ya no sirve cuando está terminado o cuando un cambio de plan lo deja
   obsoleto o sustituido. **Se borra en ese momento, sin esperar a nada** (decisión del
   usuario, 2026-12-20: si se quedan prompts viejos, no sabe cuál toca en la siguiente
   sesión):
   - Un prompt hecho se borra aunque su rama aún no esté fusionada. Lo que falte va a un
     prompt nuevo (`NNb`, `NNc`…) que se baste solo, y el viejo se borra ya, no cuando
     termine el nuevo.
   - Si un prompt se parte en varios o se sustituye, el original se borra al crear los
     nuevos.
   - En `prompts/` solo quedan prompts pendientes, y `prompts/README.md` dice cuál es el
     siguiente.

   Cómo (receta en `SKILLS.md`, "Git y GitHub"):
   - Antes, lo que haya que conservar de él pasa a `PROGRESS.md`, `PLANS.md`, `SKILLS.md` o
     al prompt que lo continúa.
   - `git rm prompts/NN-nombre.md`, quitar su fila de `prompts/README.md`, corregir los
     enlaces que apuntaban a él y hacer commit
     `docs(prompts): borrar prompt NN (terminado|obsoleto)`.
   - Sacarlo del historial de `main` con `git filter-branch`, subirlo con
     `git push --force-with-lease` y limpiar los objetos viejos del PC con `git gc`.
   - **Solo para lo innecesario**: nunca se reescribe el historial para quitar archivos que
     siguen vivos ni sus versiones antiguas.
   - `prompts/especificacion.md` no es un prompt y no se borra.

## Al terminar cada sesión o prompt

1. Actualizar `PROGRESS.md`: "Estado actual" y una entrada nueva arriba del historial, con la
   fecha, lo que se hizo, el estado de los tests y el siguiente paso.
2. Recetas nuevas, a `SKILLS.md`; cambios de plan, a `PLANS.md`; preferencias o decisiones
   duraderas del usuario, a `MEMORY.md`.
3. Comprobar que todo está en GitHub (ver "Todo se sube a GitHub, cada cambio"). Nada debe
   quedarse solo en local.
4. Comprobar `prompts/`: ningún prompt terminado, obsoleto ni sustituido, y la línea
   **Siguiente** de `prompts/README.md` al día (reglas 4 y 6 de "Prompts por partes").

## Todo se sube a GitHub, cada cambio

Decisión del usuario (2026-12-18), aquí y en ProDOCS: **cada cambio se sube a GitHub en cuanto
se hace**, no solo al final de la sesión.

- Cada cambio con sentido propio se guarda en un commit al terminarlo (no se acumulan cambios
  sin commit) y ese commit se sube con `git push` en el momento.
- Vale para `main` y para las ramas de trabajo (`feat/…`, `fix/…`, `refactor/…`): la rama se
  publica con su primer commit (`git push -u origin <rama>`). Subir una rama no es fusionarla:
  la regla de oro sigue igual.
- Antes de dar algo por terminado, `git status -sb` debe mostrar la rama igual que `origin`,
  sin commits pendientes de subir ni cambios sin commit.
- Lo que no debe subirse sigue sin subirse: secretos y datos personales sin anonimizar (ver
  "Convenciones").

## Regla de oro: nada llega a `main` sin tests

`main` es la aplicación "oficial". Todo lo que entra ahí ha pasado sus tests.

1. Cada función nueva o modificación se desarrolla en su propia rama: `feat/<nombre>`,
   `fix/<nombre>` o `refactor/<nombre>`.
2. La función se entrega con sus tests: unitarios junto al código y, si combina módulos o toca
   WFP, tests en `tests/` (ver `tests/README.md`).
3. Antes de fusionar con `main` deben pasar todas estas comprobaciones:
   - `cargo fmt --all -- --check`
   - `cargo clippy --workspace --all-targets -- -D warnings`
   - `cargo test --workspace`
   - **tests de administrador**, si el cambio toca WFP, el servicio o el named pipe. Se
     ejecutan aparte, con la tarea de administrador (ver `tests/README.md`).
   - **revisión de seguridad**, si el cambio la pide (ver "Revisión de seguridad de cada
     cambio").
4. El resultado se registra en `tests/reports/` con la plantilla `tests/reports/_PLANTILLA.md`.
5. Si algo falla, no se fusiona. Nunca se borra, se ignora (`#[ignore]`) ni se debilita un
   test para que pase sin que el usuario lo apruebe explícitamente.
6. Para arreglar un bug, primero se escribe un test que lo reproduzca y después el arreglo.
7. Los cambios **solo de documentación** (sin código ni configuración de compilación) pueden
   ir directos a `main`, porque no hay nada que testear.
8. **Se adapta el programa a los tests, no los tests al programa** (ver abajo).

### Las pruebas, solo en Windows 11

Decisión del usuario (2026-12-24): **ReWALL ya no se prueba en Windows 10**. Todos los tests,
pruebas y aceptaciones se hacen solo en Windows 11 (este PC). No se preparan máquinas virtuales
de Windows 10 ni se piden comprobaciones allí, aunque un prompt, un requisito o un documento
antiguo las mencionen.

### Se adapta el programa a los tests, no los tests al programa

Decisión del usuario (2026-12-19), aquí y en ProDOCS: para que los tests y las pruebas de
seguridad sean **efectivos y reales**, el programa se adapta a ellos, y nunca al revés.

- Un test describe lo que el programa **debe** hacer, sacado de la especificación
  (`prompts/especificacion.md`, `PLANS.md`, los principios de "Seguridad" y el caso real del
  2026-12-18), y no de lo que el código hace en ese momento. Se escribe antes que el código o
  sin mirarlo para decidir qué esperar.
- Si un test o una prueba de seguridad falla, **se arregla el programa**. No se cambia lo que
  el test espera, no se rebaja su exigencia (comparaciones más laxas, casos quitados, límites
  más altos, tolerancias nuevas) y no se reescribe para que coincida con la salida actual.
- Lo mismo con los datos de prueba: los fixtures reales (como el del caso amwall) y los
  golden no se retocan para que el programa los entienda o los acierte. Es el programa el que
  tiene que leer bien el dato real y dar la salida correcta.
- Si Claude cree que el que está mal es el test (porque espera algo que no es lo correcto), lo
  explica al usuario con el motivo y solo lo cambia con su aprobación explícita (punto 5). El
  cambio y su motivo se anotan en el informe de `tests/reports/`.

## Seguridad: no dejar sin red, no dejar basura, no abrir agujeros

Un cortafuegos que falla puede dejar el PC sin red o abierto. Estos principios no se relajan
sin la aprobación explícita del usuario.

- **Identidad propia y fija**. Todo objeto WFP de ReWALL cuelga de este proveedor y esta
  subcapa. No se cambian nunca: de ellos depende poder borrarlo todo.

  | Objeto | GUID |
  | --- | --- |
  | Proveedor de ReWALL | `f8e9033f-19be-4a90-8429-34183a59d599` |
  | Subcapa de ReWALL | `352516a2-27b9-4e09-9d28-1d51f897830e` |
  | Proveedor de los tests | `3d4d005d-b15a-424e-adae-662b52d73c33` |
  | Subcapa de los tests | `eb208613-0b6b-4415-b97c-e7deb022a719` |

  Los tests usan sus propios GUID para que nunca puedan tocar una instalación real de ReWALL.
  El peso de la subcapa se decide en el plan, tras la investigación de WFP.
- **Salida limpia**. Desinstalar ReWALL, o ejecutar `rewall remove-all`, borra todo lo suyo
  (filtros, subcapa y proveedor) sin más preguntas: justo lo contrario de lo que hicieron
  simplewall y amwall. Habrá también un **comando de emergencia** que funcione aunque ReWALL no
  arranque; se define en el plan y se documenta aquí y en `SKILLS.md`.
- **Lo ajeno no se toca sin permiso**. Nunca se borra ni se desactiva un filtro de otro
  proveedor sin una confirmación explícita del usuario y sin guardar antes `netsh wfp show
  state` y `netsh wfp show filters` en una carpeta con fecha. Esto vale para ReWALL y también
  para Claude mientras desarrolla.
- **Lo imprescindible siempre pasa**: loopback, DHCP y el DNS del sistema se permiten siempre,
  salvo que el usuario diga lo contrario.
- **Solo el usuario desbloquea**. Las peticiones de "permitir" solo se aceptan desde la
  interfaz del usuario: named pipe con ACL y verificación del proceso cliente. Ningún programa
  puede pedirle al servicio que lo desbloquee.
- **Los tests no dejan restos**. Los que crean filtros usan **sesiones WFP dinámicas**
  (`FWPM_SESSION_FLAG_DYNAMIC`): si el test o el programa se caen, Windows borra esos objetos.
  Sus filtros se limitan a un ejecutable de prueba o a direcciones de documentación
  (`192.0.2.0/24`), nunca a todo el tráfico. Detalles en `tests/README.md`.
- **Privacidad**: nada sale del PC. Sin telemetría, sin cuenta y sin conexiones propias de
  ReWALL salvo que el usuario las pida.

### Revisión de seguridad de cada cambio

Decisión del usuario (2026-12-18): **cada vez que se cambia el proyecto, si el cambio lo pide,
se buscan vulnerabilidades** antes de darlo por bueno. Claude decide si hace falta con esta
guía, y el resultado va al informe de `tests/reports/` (filas "Dependencias" y "Revisión de
seguridad" de la plantilla).

**Todas las búsquedas de vulnerabilidades y auditorías se hacen con la skill
`security-audit`** de Cloudflare (decisión del usuario, 2026-12-20; aquí y en ProDOCS). Está
instalada en `~\.claude\skills\security-audit` y sustituye a `/security-review` y a
`cargo audit`. Receta en `SKILLS.md`, "Revisión de seguridad con la skill `security-audit`".

- **No hace falta** en cambios solo de documentación ni en los que no tocan código,
  dependencias ni scripts.
- **Dependencias**, siempre que cambie `Cargo.lock` (dependencia nueva, actualizada o
  quitada): `deps/scan-deps.cjs --advisories --yes` de la skill. Consulta OSV, que incluye
  los avisos de RustSec. El usuario aprobó (2026-12-20), de forma permanente, que envíe a
  `api.osv.dev` los nombres y versiones de los crates públicos sin preguntar; los crates del
  workspace nunca se envían.
- **Revisión del cambio**: el modo *diff review* de la skill sobre el diff de la rama (pedir
  *"security review of this branch against main"*). Claude construye el paquete con
  `build-packet.cjs`, hace él mismo la revisión de solo lectura que pide el paquete y pasa
  `gate.cjs`. Toca si el cambio afecta a alguno de estos puntos, que el revisor mira además
  de lo que diga el paquete:
  - `unsafe` o `rewall-sys`: `// SAFETY:` correcto, tamaños y punteros de la API comprobados,
    memoria y handles liberados con `Drop`.
  - Datos que llegan de fuera: XML de netsh, eventos de WFP, mensajes del named pipe,
    registro, rutas y nombres de archivo. Que un dato malformado o enorme no provoque un
    pánico, un consumo sin límite ni una ruta o un comando construidos con él.
  - El servicio, el named pipe y su ACL, la verificación del proceso cliente o cualquier cosa
    que decida quién puede permitir tráfico.
  - Escribir o borrar objetos de WFP, sobre todo ajenos.
  - Scripts que se ejecutan como administrador (`\Claude\AdminRunner`, `tests\admin\`).
  - Secretos o datos personales que pudieran acabar en el repositorio.
- **Auditoría completa** (modo *unit review*): al cerrar cada fase y antes de publicar una
  versión, o cuando el usuario la pida. Lanza decenas de agentes: antes se enseña al usuario
  lo que calcula `advise.cjs` (agentes, tiempo y coste) y se espera su aprobación.
- **Modelo de amenazas**: `THREAT-MODEL.md` en la raíz, que la skill lee en cada revisión. Lo
  escribe el usuario o un borrador que él revisa; los cambios en él los revisa el usuario.
- **Lo que sale de la skill se queda en el PC**: paquetes, respuestas e informes van a
  `%LOCALAPPDATA%\security-audit\ReWALL\<fecha>-<rama>\`, nunca al repositorio (pueden
  describir fallos sin arreglar). Al informe de `tests/reports/` va el resumen.
- **Si se encuentra algo**, es un bug: test que lo reproduzca, arreglo y nueva revisión. No se
  fusiona hasta que esté resuelto, salvo que el usuario lo acepte de forma explícita. Cuenta
  todo hallazgo de la skill, bloquee el `gate` o no (el `gate` solo bloquea desde `high`).
- **El arreglo va en el programa**, nunca en la prueba: no se suaviza el test que reproduce
  el fallo, ni se quita un punto de esta lista, ni se rebaja un hallazgo para darlo por
  resuelto (ver "Se adapta el programa a los tests, no los tests al programa").

## Convenciones

- **Idioma**: documentación, mensajes de commit y comentarios en español. Los identificadores
  de código (funciones, tipos, crates) van en inglés.
- **Textos que ve el usuario, en español e inglés** (decisión del usuario, 2026-12-19; R42 y
  D9 en `PLANS.md`): salen en el idioma de Windows. No se escriben fijos en el código, sino
  separados para traducirlos, con los dos idiomas juntos y el idioma como parámetro (`Lang`),
  nunca global. Receta en `SKILLS.md`, "Textos en español e inglés".
- **Commits**: `tipo(ámbito): descripción`, con tipo `feat`, `fix`, `test`, `docs`,
  `refactor`, `chore` o `ci`. Ejemplo: `feat(diag): explicar filtros de proveedores ausentes`.
- **`unsafe`**: las llamadas a la API de Windows se encierran en un módulo o crate envoltorio,
  y el resto del código es Rust seguro. Cada bloque `unsafe` lleva un comentario `// SAFETY:`
  que explica por qué es correcto. Los handles y la memoria de WFP se liberan con `Drop`
  (`FwpmEngineClose0`, `FwpmFreeMemory0`), nunca a mano.
- **Sin pánicos en el servicio**: fuera de los tests no se usa `unwrap()` ni `expect()` en
  código que pueda fallar en producción; los errores se propagan con contexto. Lo comprueba clippy
  en todo el workspace (`unwrap_used` y `expect_used`; `clippy.toml` los permite en los tests).
- **Scripts de PowerShell**: solo caracteres ASCII (PowerShell 5.1 lee los `.ps1` sin BOM
  como ANSI).
- **Datos personales**: el estado real de WFP contiene rutas de usuario, SID y el nombre del
  equipo. Nunca se sube sin anonimizar. Los fixtures se anonimizan y su origen se anota en
  `tests/fixtures/README.md`.
- **Secretos**: nunca se suben certificados de firma (`*.pfx`, `*.p12`), claves, `.env` ni
  credenciales. `.gitignore` ya los excluye.
- **Licencias**: si se porta código o lógica sustancial de un proyecto de terceros (por
  ejemplo, de simplewall), se conserva su aviso de copyright en `THIRD_PARTY_NOTICES.md`.

## Herramientas de Claude en este proyecto

- **graphify**: **para ahorrar tokens** (decisión del usuario, 2026-12-19). El grafo es
  **solo de código** (`.graphifyignore` deja fuera `*.md` y `*.txt`), y los hooks de git lo
  mantienen al día sin gastar tokens. Antes de leer código para buscar algo, consultarlo con
  `graphify def|callers|callees|outline <nombre>` (devuelven `archivo:línea`) o
  `graphify query "…"`, y leer solo esas líneas. Los documentos se leen por secciones, como
  diga el prompt. **Nunca `/graphify --update` ni documentos en el grafo**: cuesta cientos de
  miles de tokens. Si faltan `graphify-out/` o los hooks, receta en `SKILLS.md` ("graphify").
  `graphify-out/` no se sube.
- **Navegador**: usar el MCP **`helium`** (navegador Helium), no Chrome, para cualquier tarea
  web: documentación de Microsoft, pruebas o capturas. **En cuanto deje de hacer falta, se
  cierra** (preferencia del usuario): el MCP no tiene herramienta para cerrarlo, así que se
  termina su proceso, solo el del perfil `.cache\chrome-devtools-mcp`. Receta en `SKILLS.md`.
- **Administrador sin UAC**: lo que necesite administrador se lanza con la tarea
  `\Claude\AdminRunner`, nunca con `Start-Process -Verb RunAs` (ver "Entorno").
- **Seguridad**: toda búsqueda de vulnerabilidades o auditoría, con la skill
  **`security-audit`** (ver "Revisión de seguridad de cada cambio"), no con `/security-review`
  ni `cargo audit`.

## Estructura del repositorio

```
ReWALL/
├── CLAUDE.md  MEMORY.md  PROGRESS.md  PLANS.md  SKILLS.md
├── THREAT-MODEL.md        Modelo de amenazas que lee la skill security-audit en cada revisión
├── THIRD_PARTY_NOTICES.md Avisos de las licencias de terceros
├── .gitignore  .gitattributes  .graphifyignore  clippy.toml
├── .cargo/config.toml     La biblioteca de C va dentro de los .exe (D32)
├── Cargo.toml  Cargo.lock Workspace de Cargo (edición 2024); Cargo.lock sí se sube
├── crates/                Un crate por pieza (ver PLANS.md, "Arquitectura" → "Piezas")
│   ├── rewall-model/      Tipos puros de WFP y el trait SystemProbe
│   ├── rewall-netsh/      Lector del XML de netsh wfp show state
│   ├── rewall-diag/       Motor de diagnóstico y simulador de arbitraje
│   ├── rewall-ipc/        Protocolo del named pipe: mensajes, topes y versión
│   ├── rewall-sys/        El único crate con unsafe: API de Windows
│   ├── rewall-service/    Servicio de Windows, y su instalación para el desarrollo
│   ├── rewall-cli/        Binario rewall
│   └── rewall-ui/         Binario rewall-ui: icono de bandeja, avisos y ventana
├── assets/logo/           Logo e iconos (SVG y .ico); los .ico los genera scripts/logo
├── scripts/               check.ps1 (comprobaciones de la regla de oro), generadores (logo/) y
│                          claude-admin/ (copia del ejecutor de administrador)
├── prompts/               Especificación y prompts por partes (ver prompts/README.md)
└── tests/                 Crate rewall-tests y material de pruebas (ver tests/README.md)
    ├── integration/       Tests de integración sin permisos especiales
    ├── admin/             Tests que necesitan administrador (WFP real, servicio)
    ├── fixtures/          Estados de WFP y eventos de ejemplo, anonimizados
    ├── golden/            Salidas esperadas para comparar
    ├── support/           Código que comparten los tests de varios crates
    └── reports/           Informe de cada ejecución de tests antes de fusionar
```

Las comprobaciones de la regla de oro se pasan juntas con
`powershell -NoProfile -ExecutionPolicy Bypass -File scripts\check.ps1` (para en el primer
fallo y devuelve su código de salida).

## Entorno

- **Equipo**: Windows 11 Pro, Ryzen 5 5600 y 32 GB de RAM.
- **Windows 10**: no se prueba (ver "Las pruebas, solo en Windows 11"). No hay VirtualBox ni
  máquina virtual.
- **Herramientas**: Rust 1.100.1 (stable, MSVC), Visual Studio 2022 Build Tools (MSVC 14.44),
  git y gh (cuenta `BRKS3C`). Shells: PowerShell 5.1 y Git Bash.
- **Trampas conocidas** (detalle en el `SKILLS.md` de ProDOCS):
  - PowerShell 5.1 lee los `.ps1` sin BOM como ANSI: scripts solo en ASCII.
  - En P/Invoke, PowerShell convierte `$null` en `""`: hay que pasar `IntPtr`.
  - Git Bash convierte `/c` en `C:/`: usar PowerShell o `MSYS_NO_PATHCONV=1`.
  - Los XML de `netsh wfp` traen basura al final y hay que recortarlos.
  - `netsh wfp show filters` y `show state` escriben `filters.xml` y `wfpstate.xml` en la
    carpeta actual: no ejecutarlos en la raíz del repositorio (`.gitignore` los excluye por si
    acaso).
  - `netsh wfp show filters` oculta filtros por defecto (`verbose=off`); `show state` los
    trae todos.
- **Cortafuegos**: simplewall y los restos de amwall ya se eliminaron. El usuario no quiso
  activar el Firewall de Windows, pero el 2026-12-18 (prompt 02) estaba **activado** en los
  tres perfiles y sus filtros descartaban tráfico de entrada. Su estado no se toca sin que el
  usuario lo pida.
- **Fixture real**: `%LOCALAPPDATA%\wfp-backup-2026-12-18` guarda el estado de WFP de antes de
  la limpieza (`filters.xml` y `state.xml`, con amwall instalado). Se copia a
  `tests/fixtures/` solo lo necesario y anonimizado.
- **Administrador**: Claude Code no se ejecuta elevado, y el usuario **no quiere tener que
  aceptar avisos de UAC**. Lo que necesite administrador se escribe como script `.ps1` en
  `%LOCALAPPDATA%\ClaudeAdmin\jobs\` o en `tests\admin\` y se lanza, sin aviso, con
  `C:\ProgramData\ClaudeAdmin\Invoke-Admin.ps1 -Script <ruta>`, que usa la tarea programada
  `\Claude\AdminRunner` (instalada el 2026-12-18). Receta en `SKILLS.md`, "Ejecutar como
  administrador sin aviso de UAC".
- **GitHub**: repositorio **privado** `BRKS3C/ReWALL`, rama `main`, remoto `origin`.
