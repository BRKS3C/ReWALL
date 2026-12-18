# Prompt inicial — ReWALL

Pega el bloque de abajo en una sesión nueva de Claude Code abierta en
`C:\Users\zJuanlx\Desktop\A\VM\ReWALL`. También basta con escribir: *"Lee PROMPT_INICIAL.md y
haz lo que pide"*.

---

Vamos a crear **ReWALL**, un cortafuegos de aplicaciones para **Windows 10 y Windows 11 en sus
últimas versiones** (Windows 10 22H2 y la versión actual de Windows 11), escrito
**completamente en Rust** para que sea rápido, consuma pocos recursos y sea eficaz. Funciona
como simplewall: permite o bloquea internet a cada programa usando la Windows Filtering
Platform (WFP). Además tiene una función propia, que es la razón de ser del proyecto.

## La función diferencial: "¿por qué este programa no tiene internet?"

Cuando abro un programa que necesita internet y no tiene conexión, ReWALL me avisa y me dice:

1. **Qué programa es**: nombre legible, ejecutable, ruta y editor o firma digital.
2. **Qué lo está bloqueando y con qué está relacionado**, aunque yo no lo haya bloqueado con
   ReWALL. Por ejemplo, el navegador Helium no tiene internet y yo nunca lo bloqueé: ReWALL
   debe decirme si la causa es una regla del Firewall de Windows, un filtro persistente que
   dejó otro cortafuegos al desinstalarse (simplewall, amwall…), una VPN o un antivirus. Debe
   indicar el nombre del filtro, el de su proveedor (su "dueño") y si ese dueño sigue
   instalado.
3. **Me pregunta si quiero darle acceso a internet aunque ya esté bloqueado, y lo consigue de
   verdad.** Las opciones serían algo como "Permitir siempre", "Permitir hasta reiniciar",
   "Mantener bloqueado" y "Ver por qué". Si una regla propia de ReWALL no basta para ganar a
   la regla ajena (por cómo arbitra WFP entre subcapas), me ofrece desactivar o borrar esa
   regla ajena, explicándome qué es, con mi confirmación y guardando antes una copia del
   estado de WFP.

### Caso real que debe resolver solo (ocurrió en este PC el 2026-12-18)

**Síntoma.** Java, rustup y el instalador de Visual Studio no tenían red (error 10013,
`WSAEACCES`, "acceso a un socket no permitido"). En cambio, `curl`, `node` y `winget` sí
tenían.

**Causa.** 472 filtros persistentes de **amwall**, un cortafuegos ya desinstalado:
- Un bloqueo general, `amwall default-catch-all`, marcado con
  `FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT`.
- Una lista blanca de filtros "Allow <programa>.exe".

Además, simplewall estaba instalado (también es de lista blanca), y su `-uninstall` exige
confirmar en una ventana, así que en modo silencioso no hace nada.

**Diagnóstico manual.**
- `netsh wfp show netevents` da, para cada conexión descartada, el `filterId` y el `appId`.
- Se cruza con `netsh wfp show filters` y `netsh wfp show state`.
- Hubo filtros **sin `providerKey`** pero dentro de la subcapa de amwall.
- Hubo filtros en las capas `*_DISCARD`, que solo aparecen en `show state`.

**Arreglo manual.** Borrar por clave con `FwpmFilterDeleteByKey0` y después la subcapa y el
proveedor.

**Lo que se pide.** ReWALL debe detectar y explicar este caso él solo, en segundos y en
lenguaje claro. Por ejemplo: *"Java no tiene internet porque lo bloquea el filtro 'amwall
default-catch-all' del programa amwall, que ya no está instalado. ¿Quieres permitir Java o
eliminar las reglas que dejó amwall?"*

## Requisitos

- **Todo el código propio en Rust.** Para WFP, el servicio y las notificaciones se usan los
  crates `windows` o `windows-sys`. **Sin driver de kernel**: solo la API de usuario de WFP,
  así no hace falta firmar drivers.
- **Compatibilidad con Windows 10 22H2 y Windows 11 actual.** Comprobar qué versiones de las
  funciones de WFP existen en cada uno (por ejemplo `FwpmNetEventSubscribeN` y
  `FwpmNetEventEnumN`) y usar las compatibles. Verificar que la recogida de eventos de red
  está activa (`FWPM_ENGINE_OPTION_COLLECT_NET_EVENTS` y sus palabras clave) y activarla si
  hace falta.
- **Bajo consumo**, con un objetivo orientativo de menos de 20 MB de RAM y una CPU
  prácticamente a cero en reposo. Hay que medirlo y anotarlo.
- **Funciones como las de simplewall**:
  - Modo lista blanca y modo lista negra.
  - Reglas por programa, por servicio de Windows y por app de la Microsoft Store (paquetes).
  - Reglas temporales.
  - Registro de conexiones bloqueadas.
  - Aviso ante la primera conexión bloqueada de cada programa.
  - Icono en la bandeja del sistema.
- **Avisos que no saturen**: se agrupan y se limitan, para que un servicio que reintenta sin
  parar no inunde la pantalla.

## Seguridad: un cortafuegos no puede dejarme sin red, ni dejar basura, ni abrir agujeros

- Todos los objetos WFP de ReWALL dependen de un **proveedor y una subcapa propios con GUID
  fijos**, documentados en `CLAUDE.md`.
- **Desinstalar ReWALL**, o ejecutar `rewall remove-all`, borra todo lo suyo sin más
  preguntas. Es justo lo contrario de lo que pasó con simplewall y amwall. Además, hay un
  comando de emergencia documentado.
- **Nunca** se borran ni se desactivan filtros ajenos sin una confirmación explícita y sin una
  copia previa de `netsh wfp show state` y `show filters` en una carpeta con fecha.
- El loopback y lo imprescindible (DHCP, DNS del sistema) se permiten siempre, salvo que yo
  diga lo contrario.
- Las peticiones de "permitir" **solo se aceptan desde la interfaz del usuario**: named pipe
  con ACL y verificación del proceso cliente. Ningún programa puede pedirle al servicio que lo
  desbloquee.
- Los tests que crean filtros usan **sesiones WFP dinámicas** (`FWPM_SESSION_FLAG_DYNAMIC`):
  si el test o el programa se caen, Windows borra solo esos filtros.

## Arquitectura propuesta (a validar en el plan)

- **Servicio de Windows en Rust**: tiene los permisos para gestionar WFP y suscribirse a los
  eventos de red.
- **App de bandeja y ventana por usuario**, también en Rust, que habla con el servicio por
  named pipe.
- **Motor de diagnóstico** independiente y testeable.
  - Entra un evento de descarte: `filterId`, `appId` y capa.
  - Sale la explicación: filtro, proveedor, subcapa, peso, si es un bloqueo "duro",
    programa dueño y si sigue instalado. También las acciones posibles.
- **Rutas NT** (`\device\harddiskvolumeN\…`) traducidas a rutas normales (`C:\…`).
- **Framework de interfaz**: elegirlo con un prototipo pequeño que mida RAM y tiempo de
  arranque. Las opciones son Win32 nativo con el crate `windows`, egui y Slint.
- **Antes de programar "permitir aunque esté bloqueado"**, documentar en `SKILLS.md` cómo
  arbitra WFP: pesos de las subcapas, permitir y bloquear "blandos" y "duros"
  (`FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT`), vetos, y qué puede hacer ReWALL en cada caso.

## Organización del proyecto

Sigue la misma organización que mi proyecto ProDOCS, que está en `..\OmnitextPRO` (o en
`..\ProDOCS` si ya renombré la carpeta). Puedes leer sus documentos como referencia.

- Crea `CLAUDE.md`, `PROGRESS.md`, `PLANS.md` y `SKILLS.md`. Todo en español; los
  identificadores de código, en inglés.
- Crea la carpeta `tests/` con `integration/`, `fixtures/`, `golden/` y `reports/`, esta
  última con una plantilla de informe.
- **Regla de oro**: cada función se desarrolla en su propia rama (`feat/…`, `fix/…`) con sus
  tests.
  - Solo pasa a `main` con `cargo fmt --check`, `cargo clippy -D warnings` y `cargo test` en
    verde, y con su informe en `tests/reports/`.
  - Los tests que necesitan permisos de administrador se separan del resto y se documenta
    cómo ejecutarlos.
- **Al terminar cada sesión**: actualizar `PROGRESS.md` y hacer commit y push.
- **El repositorio privado ya existe**: `https://github.com/BRKS3C/ReWALL`, rama `main`, con el
  remoto `origin` configurado. Este archivo ya está subido.
- **Herramientas**: `/graphify` para ahorrar tokens cuando el código crezca, y el MCP del
  navegador **Helium** (no Chrome) para cualquier consulta web.

## Entorno ya preparado en este PC (verificado el 2026-12-18)

- **Equipo**: Windows 11 Pro, Ryzen 5 5600 y 32 GB de RAM.
- **Herramientas**: Rust 1.100.1 (stable, MSVC), Visual Studio 2022 Build Tools (MSVC
  14.44), git y gh (cuenta `BRKS3C`).
- **Trampas ya conocidas** (detalle en el `SKILLS.md` de ProDOCS):
  - PowerShell 5.1 lee los `.ps1` sin BOM como ANSI: los scripts deben ser solo ASCII.
  - En P/Invoke, PowerShell convierte `$null` en `""`: hay que usar `IntPtr`.
  - Git Bash convierte `/c` en `C:/`: usar PowerShell o `MSYS_NO_PATHCONV=1`.
  - Los XML de `netsh wfp` traen basura al final y hay que recortarlos.
- **Ahora mismo no hay ningún cortafuegos activo** en este PC: el Firewall de Windows está
  desactivado y simplewall y los restos de amwall se eliminaron.
- **Fixtures reales**: en `%LOCALAPPDATA%\wfp-backup-2026-12-18` hay una copia del estado de
  WFP de antes de la limpieza (`filters.xml` y `state.xml`, con amwall todavía instalado). Es
  el mejor fixture para los tests del motor de diagnóstico. Copia a `tests/fixtures/` solo lo
  necesario, **anonimiza las rutas de usuario** y anota su origen.

## Qué quiero en esta primera sesión

1. Crear la documentación y la estructura, y subirlas a GitHub.
2. Escribir en `PLANS.md` los requisitos, la arquitectura, las decisiones abiertas y las
   fases. Propuesta de fases:
   1. **Diagnóstico de solo lectura**: `rewall why <programa>` y `rewall why --last`
      explican por qué un programa no tiene red, sin tocar nada. Es útil desde el primer día y
      no tiene riesgo.
   2. **Servicio y avisos** de bloqueo.
   3. **Reglas propias** (permitir y bloquear), primero en sesión dinámica y después
      persistentes.
   4. **"Permitir aunque esté bloqueado"** frente a reglas ajenas.
   5. **Interfaz completa e instalador**, con un desinstalador que lo deje todo limpio.
3. Enseñarme el plan antes de empezar a programar la fase 1.
