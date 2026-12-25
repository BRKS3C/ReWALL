# Threat model: ReWALL
<!-- threat-model-format: 1 -->

Revisado por el usuario el 2026-12-20 (prompt 10b2): confirmó `Wanted`, `Validation` y los
invariantes I23–I27, y añadió N1 a `Not wanted`. El 2026-12-22 (prompt 14c7) dio por buenos los
añadidos de los prompts 10c a 13 (I21, I28–I38, las entradas de S4 y las notas de S2) y aprobó los
de los prompts 14c1 a 14c6 (I39–I43 y los cambios de I1, I5, I13, I23, I24, I26, I28, I33, I34,
I37 e I38), y también la superficie S7, N2 y los cambios de System, W1, S2 e I46 (prompt 23).
El 2026-12-23 (prompt 29b) aprobó lo que añade el servicio: System, P2, A9, A10, las superficies S8 a
S11 (I59–I77), los cambios de I9, I10, I28, I47, G1 y S7, y la ampliación de N2.
Lo del prompt 30 (S12, I78–I84 y los añadidos de S9 y G1) y lo del 31 (S13, I85–I94, el nuevo I79, los
añadidos de S9 y la ampliación de N2) llevan `(assumed)`: falta que lo revise.
El 2026-12-24 (prompt 34) aprobó tres correcciones: las rutas de S14, el arranque del servicio en S11
(`(assumed)`) y los textos de «System» y P4, que aún daban la interfaz por no escrita.
Lo del prompt 34f (I107 y los cambios de I63 e I90) lleva `(assumed)`: falta que lo revise.
Lo del prompt 34g (los cambios de I23 e I42 e I108) lleva `(assumed)`: falta que lo revise.
Lo del prompt 34h (los cambios de I56 e I96) lleva `(assumed)`: falta que lo revise.
Lo del prompt 34i (los añadidos de I34, I35 e I37) lleva `(assumed)`: falta que lo revise.
Lo del prompt 34j (la ruta nueva de S14 y el cambio de I100) lleva `(assumed)`: falta que lo revise.
Lo del prompt 34k (I109 a I111) lleva `(assumed)`: falta que lo revise.
Primera versión: borrador del prompt 10a (I23–I27, del prompt 10b). Los cambios
de este archivo los revisa el usuario (`CLAUDE.md`, "Revisión de seguridad de cada cambio").

## System
ReWALL es un cortafuegos de aplicaciones para Windows 10 22H2 y 11, en Rust, sobre la Windows
Filtering Platform (WFP). Explica por qué un programa no tiene red aunque lo bloquee otro
producto y ofrece el arreglo. Se publicará como `.exe` para cualquier PC y usuario (R41 en
`PLANS.md`). Hoy tiene las fases 1 y 2, sin reglas propias todavía: la CLI `rewall` (en una consola de
administrador, o sin ella con `--state <copia de netsh>`), el lector de `netsh wfp show state`,
el motor de diagnóstico (Rust puro) y `rewall-sys`, el único crate con `unsafe`, que consulta
Windows: rutas, archivos, servicios, registro e identidad del programa (versión y firma).
De la fase 2 ya está el servicio `ReWALL` (LocalSystem, un solo privilegio): recibe los descartes,
explica cada bloqueo, guarda el historial y atiende el named pipe `\\.\pipe\ReWALL` (`rewall-ipc`, S6;
`rewall_sys::pipe`, S7). Le preguntan `rewall status`, `why` y `log`, sin administrador.
`rewall-ui.exe`, por usuario, pone el icono de bandeja (S12), enseña los avisos de Windows (S13) y abre la
ventana «Por qué», con sus ajustes de apariencia (S14). Desde los avisos y la ventana solo se silencia y se
deja de silenciar.

Piezas previstas, todavía sin código (no son superficies): las reglas propias (fase 3), borrar o
desactivar filtros ajenos con confirmación y copia previa (fase 4, D11) y el botón de actualizar (fase 5,
D22).

No se publica: `tests/` (crate `rewall-tests`, fixtures y golden), `scripts/`, `prompts/` y
`crates/*/examples/`. `scripts/claude-admin/` no es parte de ReWALL:
es la copia del ejecutor de trabajos de administrador del PC de desarrollo (tarea programada
`\Claude\AdminRunner`, elevada y sin UAC). Por diseño, cualquier programa del usuario puede
dejar un script en sus carpetas permitidas y lanzarlo elevado (`scripts/claude-admin/README.md`,
"Riesgo").

## Principals
- P1 Otra cuenta local sin administrador. Controls: archivos, carpetas y enlaces (junctions;
  enlaces simbólicos con el Modo de desarrollador) donde los usuarios pueden escribir
  (`C:\ProgramData`, unidades extraíbles, sus carpetas); las rutas y nombres de sus programas,
  que llegan como `appId` a WFP y a los eventos; el contenido de sus `.exe` (recursos de versión,
  firma). Trusted for: nada.
- P2 Programas que se ejecutan con la cuenta del usuario (malware; D11 en `PLANS.md`).
  Controls: todo lo de P1, más el perfil y el `HKCU` del usuario, las copias de `show state` que
  se pasen con `--state`, los trabajos de `%LOCALAPPDATA%\ClaudeAdmin` y, en la fase 2, la
  ventana de ReWALL. Puede preguntar al servicio como cualquier programa de su sesión. Trusted for:
  nada; nunca para conseguir que ReWALL permita tráfico.
- P3 Quien escribe filtros, proveedores, subcapas y eventos de WFP: otros cortafuegos, VPN,
  antivirus, el Firewall de Windows y los restos de productos desinstalados. Controls: nombres,
  descripciones, claves, pesos, flags, `serviceName`, condiciones (rutas `ALE_APP_ID`, también
  `\device\mup\…`) y los campos de los eventos; llegan por la API de WFP o en el XML de
  `netsh wfp show state`. Crear objetos persistentes exige administrador, pero sus datos no son
  de ReWALL y se tratan como no confiables. Trusted for: nada; sus objetos no se tocan sin
  confirmación del usuario y copia previa.
- P4 El usuario de la interfaz: la sesión interactiva activa. Controls: las órdenes de la bandeja, la
  ventana y los avisos. Trusted for: silenciar, y en las fases 3 y 4 (aún sin código) permitir tráfico a
  un programa y confirmar cambios sobre filtros ajenos, siempre con copia previa (D11).
- P5 El administrador. Controls: todo el equipo; en la fase 1 ejecuta la CLI; en el PC de
  desarrollo instala y lanza el ejecutor de administrador. Trusted for: todo.

## Assets
- A1 La conectividad del PC: que ReWALL no lo deje sin red (loopback, DHCP y el DNS del sistema
  pasan siempre) ni abierto.
- A2 La decisión de permitir: solo el usuario desbloquea. Un programa que la consiga se salta el
  cortafuegos.
- A3 Los objetos de WFP ajenos: borrar o desactivar uno sin permiso rompe una VPN (su *kill
  switch*), un antivirus o el Firewall de Windows.
- A4 Las credenciales de la cuenta que ejecuta ReWALL (un administrador en la fase 1; la cuenta
  del equipo desde la fase 2): abrir una ruta de red las entrega por NTLM a otro servidor
  (retransmisión).
- A5 La verdad del diagnóstico: una identidad de programa (nombre, editor, firma) o un "no
  instalado" falsos llevan al usuario a dar paso a quien no es o a borrar lo que sigue en uso.
- A6 La salida limpia: el proveedor y la subcapa de ReWALL tienen GUID fijos, y de ellos depende
  poder borrarlo todo.
- A7 El administrador sin UAC del PC de desarrollo: quien controle la tarea
  `\Claude\AdminRunner` o sus archivos ejecuta código elevado.
- A8 La privacidad: el estado de WFP tiene rutas de usuario, SID y el nombre del equipo, y nada
  sale del PC.
- A9 El historial de cada usuario, con las rutas de sus programas.
- A10 Que el servicio siga vigilando y atendiendo.

## Wanted
- W1 Un programa (P2) o una cuenta sin administrador (P1) consigue que ReWALL lo desbloquee, o
  que ofrezca un permiso o un borrado a partir de datos que solo él controla. Where: S2, S3, S6, S7.
  Why: "solo el usuario desbloquea".
- W2 Se borra, se desactiva o se ofrece borrar un filtro ajeno sin confirmación ni copia previa,
  o el dueño sale "no instalado" sin haberlo comprobado todo. Where: S3. Why: lo ajeno no se toca
  sin permiso.
- W3 Un dato de netsh o de WFP, o el `appId` de un programa, hace que ReWALL abra una ruta de red
  o siga un enlace hasta ella. Where: S2, S3. Why: retransmisión NTLM con la cuenta de ReWALL
  (A4).
- W4 La identidad de un programa (nombre, editor, firma, versión) sale de otro archivo que el
  que dice la ruta, o se falsifica con un ejecutable, un enlace o un cambio de archivo que
  controla P1 o P2. Where: S2. Why: el usuario decide con ella (A5).
- W5 Un dato malformado o enorme de netsh, de WFP, del registro o de un archivo provoca un
  pánico, un consumo sin límite (memoria, consultas) o una ruta o un comando construidos con él.
  Where: S1, S2, S3. Why: el servicio no debe caerse ni colgarse (A1).
- W6 Un error de memoria o de handles en el `unsafe` de `rewall-sys`: tamaños y punteros de la
  API sin comprobar, búferes sin alinear, handles o memoria sin liberar con `Drop`. Where: S2.
  Why: es el único código sin las garantías de Rust.
- W7 ReWALL o sus tests dejan restos (filtros que no son dinámicos o que no cuelgan de su
  proveedor y su subcapa, archivos, carpetas) o dejan el PC sin red. Where: S2, S5. Why: "no
  dejar sin red, no dejar basura" (A1, A6).
- W8 Una cuenta sin administrador (P1) consigue ejecutar código como administrador o cambiar el
  ejecutor instalado a través de `install.ps1`, `runner.ps1` o un test de `tests/admin/`. Where:
  S5. Why: A7.

## Not wanted
- N1 Un programa que se ejecuta con la cuenta del usuario (P2) consigue administrador sin aviso de
  UAC a través del ejecutor de administrador: escribe un trabajo en `%LOCALAPPDATA%\ClaudeAdmin`
  o un script en una carpeta de `allowed-roots.txt` y lanza la tarea `\Claude\AdminRunner`.
  Reason: riesgo aceptado; es una herramienta del PC de desarrollo que no se publica con ReWALL.
  W8 (una cuenta sin administrador, P1) sigue contando. Source: decisión del usuario del
  2026-12-20 (prompt 10b2); `scripts/claude-admin/README.md`, "Riesgo".
- N2 Un programa que se ejecuta con la cuenta del usuario (P2) maneja la ventana de ReWALL, se mete
  en su proceso, la cierra, ocupa las conexiones de ese usuario o reutiliza el número de un proceso
  suyo, o gasta los puntos de su usuario y deja a la interfaz con «ocupado». Reason: Windows no
  separa los programas de una misma cuenta. Siguen contando que lo consiga
  otra cuenta (P1) o la red, y que un programa pida el cambio al pipe sin pasar por la interfaz (W1).
  Source: D11 en `PLANS.md`.
  Con los avisos (prompt 31) (assumed): también llama a su activador COM o borra sus avisos, así que puede
  silenciar un programa sin abrir ninguna ventana. Silenciar no deja pasar tráfico y el bloqueo sigue en el
  historial.

## Validation
- V1 Un hallazgo nombra el principal (P1–P5) que controla la entrada, la entrada concreta (bytes
  del XML, campo del filtro o del evento, ruta del `appId`, archivo, valor del registro) y el
  camino en el código hasta la operación dañina: la llamada a la API de Windows, la acción que se
  ofrece o el pánico.
- V2 Un hallazgo de rutas de red da la ruta exacta, la llamada que la abriría y qué control de
  unidad local se salta, y si necesita el Modo de desarrollador o un enlace que pueda crear un
  usuario sin administrador.
- V3 Un pánico o un consumo sin límite cuenta aunque el dato lo escriba un producto con
  administrador (P3): sus datos no son de ReWALL. Uno que solo provoca el propio administrador
  (P5) a propósito no cuenta.
- V4 Un hallazgo de `unsafe` muestra el tamaño, el puntero o el handle que no se comprueba y la
  entrada que lo hace fallar.
- V5 Cómo comprobarlo: un test que reproduzca el fallo va primero (regla de oro, punto 6), y
  después `powershell -NoProfile -ExecutionPolicy Bypass -File scripts\check.ps1` (fmt, clippy
  con `-D warnings` y `cargo test --workspace`). El lector y el motor se prueban con el fixture
  anonimizado del caso amwall (`tests/fixtures/`) y los golden (`tests/golden/`). Los tests de
  administrador se lanzan con `C:\ProgramData\ClaudeAdmin\Invoke-Admin.ps1 -Script
  tests\admin\<test>.ps1` y usan los GUID de los tests, nunca los de ReWALL.

## Surfaces
### S1 Lector del XML de `netsh wfp show state` y tipos del modelo
- paths: `crates/rewall-netsh/src/**`, `crates/rewall-model/src/**`
- reached by: P3, P2, P5
- input: los bytes de una copia de `show state` (UTF-8 con o sin BOM, basura tras la raíz): GUID,
  nombres, descripciones, números, flags, condiciones y sus valores.
- invariants:
  - I1 Un archivo de más de `MAX_STATE_BYTES` (256 MiB) no se lee: se mira su tamaño y se lee
    como mucho un byte más, por si crece. Enforced: `crates/rewall-netsh/src/lib.rs`
    `read_state_file`, `check_size`. La copia de la CLI la limita además
    `crates/rewall-sys/src/files.rs` `read_local_file` (tope de bytes antes de leer).
  - I2 El XML se analiza sin DTD. Enforced: `crates/rewall-netsh/src/reader.rs` `read_document`
    (`allow_dtd: false`).
  - I3 La basura tras la raíz se recorta sobre los bytes, antes de exigir UTF-8. Enforced:
    `crates/rewall-netsh/src/trim.rs` `document_range`.
  - I4 Lo que el modelo no conoce se guarda como desconocido (`Key::Unknown`, `Flags::unknown`,
    `ConditionValue::Unknown`) y nunca hace fallar la lectura. Enforced:
    `crates/rewall-netsh/src/value.rs` `read_value`, `crates/rewall-netsh/src/reader.rs`
    `read_flags`.
  - I5 Los textos de fuera se recortan en los mensajes de error, también los nombres que traen los
    errores de `roxmltree`. Enforced: `crates/rewall-netsh/src/error.rs` `shorten`,
    `XmlError`.
  - I39 Antes de analizar el XML se rechaza el texto con más de `MAX_NODES` (2²⁴) nodos, con
    `xmlns`, con una etiqueta de más de `MAX_ATTRIBUTES` (16) atributos o con más de
    `MAX_EQUALS_SIGNS` (2²⁰) signos `=`; el `nodes_limit` de `roxmltree` queda como segunda
    barrera. Enforced: `crates/rewall-netsh/src/scan.rs` `check`,
    `crates/rewall-netsh/src/reader.rs` `read_document`.
  - I109 (assumed) Además se rechazan más de `MAX_DEPTH` (64) niveles de elementos, más de
    `MAX_CDATA_SECTIONS` (16) tramos CDATA y, salvo la `subLayerKey`, una clave de más de
    `MAX_KEY_BYTES` (256) bytes. Enforced: `crates/rewall-netsh/src/scan.rs` `scan`,
    `crates/rewall-netsh/src/reader.rs` `read_key`.
  - I110 (assumed) Toda foto (netsh o API en vivo) recorta los nombres a `MAX_NAME_CHARS` (512)
    caracteres y las descripciones a `MAX_DESCRIPTION_CHARS` (1024). Enforced:
    `crates/rewall-model/src/snapshot.rs` `cut_names`.
- sinks: la memoria del árbol de `roxmltree` y el `WfpSnapshot` que consume el motor (S3).

### S2 Consultas al sistema: `rewall-sys` y `LiveProbe`
- paths: `crates/rewall-sys/src/**` (el named pipe tiene su superficie, S7)
- reached by: P3, P1, P2, P5
- input: rutas NT de filtros y eventos (`\device\harddiskvolumeN\…`, `\device\mup\…`), rutas
  `X:\…`, nombres de servicio, claves y valores del registro y el contenido de los ejecutables.
- invariants:
  - I6 Solo se consultan rutas `X:\…` de una letra de unidad que no es de red, comprobada con
    `GetDriveTypeW` sin abrir nada; UNC, `\\?\`, `\\.\`, relativas o de red dan `ProbeError` sin
    consultarse. Enforced: `crates/rewall-sys/src/files.rs` `drive_root`, `file_exists`.
  - I7 Una ruta `\device\mup\…` se traduce solo como texto, sin consultar nada; una ruta NT de
    más de 32 767 caracteres no se traduce, y el dispositivo de un volumen solo casa con `\`
    detrás. Enforced: `crates/rewall-sys/src/paths.rs` `nt_to_dos_path`, `DeviceMap::to_dos`.
  - I8 Ningún texto con un carácter nulo dentro llega a la API de Windows. Enforced:
    `crates/rewall-sys/src/lib.rs` `wide`.
  - I9 Un nombre de servicio se valida (como mucho 256 caracteres, sin `/` ni `\`) antes de
    consultarlo o de abrir su clave. Enforced: `crates/rewall-sys/src/services.rs` `service_state`,
    `wide_name`; `crates/rewall-sys/src/service/parameters.rs` `open`.
  - I10 El registro se lee solo con `KEY_READ` y con límites: `MAX_SUBKEYS` entradas por vista,
    valores de `MAX_VALUE_BYTES` y textos de `MAX_TEXT_CHARS`. Enforced:
    `crates/rewall-sys/src/registry.rs` `uninstall_entries`, `RegKey::subkeys`, `RegKey::string`.
    La única escritura es un número que el servicio apunta en la clave `Parameters` de su propio
    servicio. Enforced: `crates/rewall-sys/src/service/parameters.rs` `set_parameter`.
  - I11 Los handles de Windows se liberan con `Drop`. Enforced:
    `crates/rewall-sys/src/services.rs` `ScHandle`, `crates/rewall-sys/src/registry.rs` `RegKey`,
    `crates/rewall-sys/src/files.rs` `OwnedHandle`.
  - I23 Cada ruta se abre elemento a elemento, relativo al handle del anterior, con
    `FILE_OPEN_REPARSE_POINT` y `FILE_OPEN_NO_RECALL`; un punto de reanálisis o un elemento que
    no está entero en el disco no se sigue. Se abre con `FILE_COMPLETE_IF_OPLOCKED` (un oplock
    que se rompería da "no se sabe", sin esperar a su dueño); ninguna carpeta del camino puede
    distinguir mayúsculas (`FileCaseSensitiveInfo`); y el último elemento, si se lee su
    contenido, se abre sin `FILE_SHARE_WRITE` (con un escritor, "no se sabe"). Enforced:
    `crates/rewall-sys/src/files.rs` `LocalPath::open_no_follow`, `open_in`, `reparse_policy`,
    `open_child`, `check_case_insensitive`, `share_for`.
    Las aperturas relativas llevan además `OBJ_DONT_REPARSE`: una carpeta convertida en enlace
    después de comprobarla da "es un enlace" (assumed). Enforced:
    `crates/rewall-sys/src/files.rs` `child`, `open_status`.
  - I24 Nada vuelve a abrir una ruta por su nombre: existencia, mayúsculas reales, ruta NT,
    versión y firma se leen del handle. Como nadie puede escribir el archivo mientras se lee
    (I23), la firma y la versión salen del mismo contenido. La firma solo se verifica si el
    handle es un PE (`crates/rewall-sys/src/pe.rs` `is_image`): el SIP de MSI lee la firma
    abriendo el nombre. Enforced: `crates/rewall-sys/src/files.rs` `real_case`,
    `crates/rewall-sys/src/appid.rs` `dos_to_nt_path`, `crates/rewall-sys/src/signature.rs`
    `verify_file`.
  - I25 El recurso de versión se lee con un lector propio en Rust seguro y con límites.
    Enforced: `crates/rewall-sys/src/pe.rs` `version_resource`,
    `crates/rewall-sys/src/version.rs` `parse_version`.
  - I26 Un `.mui` solo se usa si él y el programa tienen firma válida del mismo firmante y la
    misma suma MUI. "El mismo firmante" es el mismo DN del certificado que firma y la misma clave
    de la raíz (`crates/rewall-sys/src/signature.rs` `SignerId`). Enforced:
    `crates/rewall-sys/src/identity.rs` `trusted_translation`.
  - I27 Los textos de un archivo (versión, firmante) se limpian antes de mostrarlos. Enforced:
    `crates/rewall-sys/src/lib.rs` `clean_text`.
  - I28 La lectura de WFP en vivo no cambia nada: sesión normal (no dinámica) y transacción de
    solo lectura; el motor, los handles de enumeración, la transacción y la memoria de WFP se
    liberan con `Drop`. Enforced: `crates/rewall-sys/src/wfp/mod.rs` `Engine::open`,
    `Engine::snapshot`, `EnumHandle`, `ReadTransaction`, `FwpMemory`. Lo que se publica solo
    cambia una cosa, la recogida de eventos de red (`crates/rewall-sys/src/wfp/events.rs`
    `set_event_collection`, I76). La otra
    excepción es `wfp::test_support` (feature `test-support`, que solo activa `admin-tests` de
    `rewall-tests` y no se publica): una sesión
    dinámica con el proveedor y la subcapa de los tests y un único bloqueo fijo de TCP a
    `192.0.2.1:9`, que puede limitarse además a un programa (`TestBlockSession::open_for_app`).
    Enforced: `crates/rewall-sys/src/wfp/test_support.rs` `TestBlockSession`.
  - I29 Lo que se copia de WFP (objetos, condiciones, textos y blobs) se cobra de un presupuesto
    de `MAX_SNAPSHOT_BYTES` (256 MiB) por lectura antes de copiarlo; si se agota, la lectura
    falla con `WfpError::TooLarge`. Enforced: `crates/rewall-sys/src/wfp/convert.rs` `Budget`,
    `crates/rewall-sys/src/wfp/mod.rs` `Engine::enumerate`.
  - I30 El descriptor de seguridad de una condición se valida contra el tamaño de su blob
    (`RtlValidRelativeSecurityDescriptor`) antes de convertirlo a SDDL. Enforced:
    `crates/rewall-sys/src/wfp/convert.rs` `security_descriptor_text`.
  - I31 La suscripción a los eventos de red (`FwpmNetEventSubscribe4`) recibe en un hilo de WFP
    datos que controlan P1 y P3 (el `appId`, los SID y las direcciones). Su *callback* nunca
    espera ni deja salir un pánico por la frontera de FFI; cada evento copia como mucho
    `MAX_EVENT_BYTES` (256 KiB) y la cola está acotada en eventos (`DEFAULT_CHANNEL_CAPACITY`)
    y en bytes (`MAX_QUEUED_BYTES`, 16 MiB); lo que no cabe se cuenta como perdido. El
    contexto vive hasta que `FwpmNetEventUnsubscribe0` vuelve con éxito. Enforced:
    `crates/rewall-sys/src/wfp/events.rs` `on_net_event`, `deliver`, `Context::reserve`,
    `NetEventSubscription`.
  - I32 De la cabecera de un evento solo se leen los campos que marcan sus flags, y una
    dirección exige también `IP_VERSION_SET` y una versión v4 o v6. Enforced:
    `crates/rewall-sys/src/wfp/convert.rs` `net_event`.
  - I42 Una firma solo es válida si cada cadena del firmante acaba en un certificado de
    `LocalMachine\Root`; una raíz que solo admite el usuario no vale. Enforced:
    `crates/rewall-sys/src/signature.rs` `verify`, `Roots::contains_root_of`.
    Lo mismo se exige a las cadenas de las contrafirmas; ninguna puede tener un certificado
    fuera de plazo, digan lo que digan los ajustes de WinTrust del usuario; y el almacén de
    raíces se vuelve a leer antes de decir que falta una (assumed). Enforced:
    `crates/rewall-sys/src/signature.rs` `TrustState::chain_contexts`, `verify`.
  - I108 En la colmena de un usuario, una clave se borra con `NtDeleteKey` sobre el handle
    abierto sin seguir enlaces: nunca su destino (assumed). Enforced:
    `crates/rewall-sys/src/registry.rs` `RegKey::delete`,
    `crates/rewall-sys/src/ui_setup.rs` `open_without_links`.
- sinks: toda apertura de un archivo (`CreateFileW`, `NtCreateFile`), la lectura de su versión
  y su firma (`ReadFile`, `WinVerifyTrust`), `QueryDosDeviceW`, `OpenServiceW` y `RegGetValueW`;
  la API de WFP, solo para leer (`Fwpm…Enum0`, `FwpmFilterGetById0`, `FwpmEngineGetOption0`,
  `FwpmNetEventEnum5` y `FwpmNetEventSubscribe4`), y la conversión de SID y descriptores a
  texto. Los nombres que da la API pueden traer caracteres de control (ESC) que
  una copia XML de netsh no trae: se limpian antes de mostrarlos (I34, prompt 13).
- additions (prompt 13): `registry::app_paths` lee `App Paths\<ejecutable>` con un nombre de
  archivo simple validado, `KEY_QUERY_VALUE` y los límites de `RegKey` (I10); `console::CtrlC`
  instala un manejador estático que solo enciende un atómico; `send_ctrl_break` solo existe con
  `test-support`.
- additions (prompt 18) (assumed): `lang::ui_lang` lee los idiomas preferidos de la interfaz de
  Windows (`GetUserPreferredUILanguages`; P2 los controla por `HKCU`) con un tope de `MAX_LIST`
  caracteres, y solo mira si el primero es español: decide el idioma de los textos y nada más.

### S3 Motor de diagnóstico
- paths: `crates/rewall-diag/src/**`
- reached by: P3, P1, P2, P5
- input: el `WfpSnapshot` completo, el evento de descarte (`appId`, capa, `filterId`) y las
  respuestas de `SystemProbe`.
- invariants:
  - I12 Solo pregunta al sistema a través de `SystemProbe`, sin `unsafe`. Enforced:
    `crates/rewall-diag/src/lib.rs` `#![forbid(unsafe_code)]`,
    `crates/rewall-model/src/probe.rs` `SystemProbe`.
  - I13 Cualquier prueba de que el dueño está gana, y lo que no se pudo comprobar (su servicio,
    un programa de sus filtros o los que deja sin mirar el tope `MAX_OWN_PROGRAMS`,
    `MoreProgramsUnchecked`) impide el "no instalado"; la pista de la tabla de proveedores
    conocidos no basta sola. Enforced: `crates/rewall-diag/src/owner.rs` `decide`.
  - I14 Borrar (`DeleteProviderObjects`, `DeleteFilter`) solo se ofrece en el caso D: dueño "no
    instalado" o "probablemente no instalado", que no sea ReWALL ni el Firewall de Windows.
    Enforced: `crates/rewall-diag/src/explain.rs` `decide_case`, `actions`.
  - I15 Un permiso duro (`HardPermit`) solo se ofrece si la subcapa de ReWALL ganaría el
    arbitraje y hay un `appId`. Enforced: `crates/rewall-diag/src/explain.rs` `actions`.
  - I16 El motor no ejecuta acciones: las describe y cada una dice en qué fase podrá hacerla
    ReWALL. Enforced: `crates/rewall-diag/src/diagnosis.rs` `Action::phase`.
  - I17 Las consultas por proveedor tienen límite: `MAX_OWN_PROGRAMS` programas y
    `MAX_UNINSTALL_MATCHES` entradas citadas. Enforced: `crates/rewall-diag/src/owner.rs`
    `own_programs`, `check_uninstall`.
  - I33 La tabla de descartes agrupados tiene un tope de grupos (`MAX_GROUPS`) y otro de bytes
    (`DropGroups::MAX_BYTES`, 16 MiB) y la alimenta el tráfico de red, también el de otros
    equipos: el ruido se agrupa sin destino (un escaneo de puertos es un solo grupo) y, con la
    tabla llena, sale el grupo visto hace más tiempo, primero el ruido; el ruido nunca echa a un
    grupo que importa. Ante la duda, un descarte con programa importa. Los que importan de filtros
    que ya no existen (caso G) comparten grupo por programa, destino, capa y dirección; cada grupo
    recuerda como mucho `DropGroups::MAX_GONE_FILTERS` (64) `filterId`, que cuentan en el tope de
    bytes, y un filtro solo se da por desaparecido con una foto posterior al descarte (assumed).
    Enforced: `crates/rewall-diag/src/noise.rs` `classify_event`, `DropKey::of`, `DropKey::of_gone`,
    `DropGroups::add_classified`, `DropGroups::victim`; `crates/rewall-cli/src/why.rs` `last`,
    `watch`.
  - I38 `rewall status` lee las respuestas del sistema con `CachedProbe` (como mucho `MAX_ENTRIES`
    por mapa y `MAX_CACHED_BYTES`, 16 MiB, entre todos; lo que no cabe se cuenta y se dice) y
    comprueba como mucho `MAX_CHECKED_OWNERS` (256) dueños, los de más filtros primero; los demás
    usan una sonda que no consulta nada y nunca salen "no instalado". El trabajo es lineal en el
    tamaño de la foto. Enforced: `crates/rewall-diag/src/cache.rs` `CachedProbe`, `Unchecked`;
    `crates/rewall-diag/src/status.rs` `status_report`.
  - I111 (assumed) Lo que se copia al explicar y al listar está acotado: como mucho 32 grupos de
    excepciones por datos desconocidos (más uno por veredicto), las subcapas repetidas se quedan con
    la primera, solo `MAX_CHECKED_OWNERS` subcapas copian las pruebas de su dueño y las rutas de una
    prueba se recortan a 1024 caracteres. Enforced: `crates/rewall-diag/src/simulate.rs`
    `exceptions`, `short_key`; `crates/rewall-diag/src/status.rs` `status_report`;
    `crates/rewall-diag/src/owner.rs` `check_program`.
  - I40 El `ALE_APP_ID` de un filtro se compara byte a byte con la ruta de la consulta como la
    escribe el kernel, nunca con la minúscula Unicode; "depende" queda solo para letras plegables
    fuera del latín, el griego y el cirílico (D14). Un permiso que no casa solo por las mayúsculas
    se dice sin cambiar el veredicto, y solo con letras de esos alfabetos (assumed). Enforced:
    `crates/rewall-diag/src/appid.rs` `app_id_matches`, `windows_fold`, `letter_case_mismatch`.
- sinks: las acciones que se ofrecen al usuario (borrar lo ajeno, permiso duro), el texto del
  diagnóstico (`render.rs`) y el informe de `rewall status` (`status.rs`).

### S4 CLI `rewall`
- paths: `crates/rewall-cli/src/**`, `.cargo/config.toml`
- reached by: P5 (consola de administrador); con `--state`, cualquier usuario (prompt 13)
- input: los argumentos de la línea de órdenes; la copia de `--state` (P2); el `PATH` y
  "App Paths" de `HKCU` (P2) y de `HKLM`; los objetos de WFP (P3) y los descartes recientes o en
  el momento (P1, P3), que sirven también para encontrar el programa por su nombre.
- invariants:
  - I103 (assumed) `rewall.exe`, que se ejecuta elevado, solo carga DLL de System32, las importadas y las
    que se carguen después. Enforced: `.cargo/config.toml` (`/DEPENDENTLOADFLAG:0x800`),
    `crates/rewall-cli/src/main.rs` `main`, `crates/rewall-sys/src/dll.rs` `restrict_dll_search`.
  - I18 Sin `unsafe`. Enforced: `crates/rewall-cli/src/main.rs` y
    `crates/rewall-cli/src/lib.rs` `#![forbid(unsafe_code)]`.
  - I34 Todo texto de fuera que se escribe en la consola pasa por `rewall_diag::display_text`
    (controles, U+2028 y U+2029 a espacios, sin cambios de dirección) y todo JSON por
    `json_for_terminal`. Enforced: `crates/rewall-diag/src/text.rs`; `render.rs` `wrap` y el
    titular; `status.rs` `cell`, `paragraph`; `crates/rewall-cli/src/lib.rs` `Io::fail`;
    `crates/rewall-cli/src/why.rs` `paragraph`, `ambiguous_text` (limpia cada ruta antes de la
    plantilla).
    Una orden sugerida solo se ofrece para copiar si no lleva nada que la consola interprete
    ni que `display_text` cambie en una ruta (assumed). Enforced: `crates/rewall-cli/src/why.rs` `quote`.
  - I35 Las rutas del `PATH`, de "App Paths", de la copia o de los eventos solo se comprueban
    con `LiveProbe::file_exists`, `dos_to_nt_path` y `nt_to_dos_path` (solo unidades locales,
    I6, I24): ninguna ruta de red se abre. Enforced: `crates/rewall-cli/src/resolve.rs`
    `resolve`, `ProgramFilter::new`.
    Una entrada del `PATH` o de "App Paths" que no se puede comprobar no se toma por
    inexistente: se avisa (assumed). Enforced: `crates/rewall-cli/src/resolve.rs`
    `resolve_with_history`.
  - I36 Encontrar un programa por su nombre recoge como mucho `MAX_CANDIDATES` (32) de las
    reglas y los descartes, y uno elegido solo de ahí (datos de P1 o P3) lleva un aviso para
    que el usuario compruebe la ruta. Enforced: `crates/rewall-cli/src/resolve.rs` `resolve`;
    `crates/rewall-cli/src/why.rs` `program`.
  - I37 `why --watch` y `--last` explican con una `CachedProbe` (renovada cada 60 s en
    `--watch`): un grupo nuevo no vuelve a recorrer el registro. La caché guarda como mucho
    `MAX_CACHED_BYTES` (16 MiB); lo que no cabe se pregunta sin guardarlo, se cuenta y se dice.
    Enforced: `crates/rewall-cli/src/why.rs` `watch`, `last`; `crates/rewall-diag/src/cache.rs`
    `CachedProbe`.
    `--watch` explica como mucho 3 bloqueos por programa y 30 en total (en texto) por minuto, y
    antes de explicar uno de un filtro posterior a la foto la relee; esperan como mucho 256, 16 por
    programa (assumed). Enforced: `crates/rewall-cli/src/why.rs` `ExplainLimit`, `watch`.
  - I41 La copia de `--state` solo se lee con `rewall_sys::read_local_file` (I6, I23), nunca con
    `File::open` ni con `read_state_file`, que queda para rutas de confianza. Enforced:
    `crates/rewall-cli/src/lib.rs` `read_copy`.
- sinks: el archivo de `--state` (S1), las consultas en vivo (S2) y la consola.
- additions (prompt 19) (assumed): los textos salen en el idioma que da `LiveSystem` (`ui_lang`, S2;
  P2 lo controla por `HKCU`). Solo cambia la redacción: ni los códigos de salida, ni las acciones que
  se ofrecen, ni ninguna comprobación dependen de él.

### S5 Ejecutor de administrador y tests de administrador (no se publican)
- paths: `scripts/claude-admin/**`, `tests/admin/**`
- reached by: P1, P2, P5
- input: `%LOCALAPPDATA%\ClaudeAdmin\request.txt` (id y ruta del script), el script,
  `allowed-roots.txt` y lo que haya en `C:\ProgramData\ClaudeAdmin` antes de instalar.
- invariants:
  - I19 El id de un trabajo solo admite `[A-Za-z0-9_-]{1,64}` antes de usarse en una ruta.
    Enforced: `scripts/claude-admin/runner.ps1` (comprobación de `$id`).
  - I20 Solo se ejecuta un `.ps1` que no es un enlace y cuya ruta completa está dentro de una
    carpeta de `allowed-roots.txt`. Enforced: `scripts/claude-admin/runner.ps1` (`$isFile`,
    `$inRoot`).
  - I21 La instalación se niega si ya hay algo con el nombre de la carpeta (carpeta, archivo o
    enlace, aunque esté roto). La crea en una sola operación atómica y ya sin herencia (dueño
    Administradores; control total solo SYSTEM y Administradores; Usuarios sin escritura), sin
    ningún momento en que herede permisos, y lo comprueba al final. Enforced:
    `scripts/claude-admin/install.ps1` (`ClaudeAdminAtomicDir.Create` con `$DirSddl` en el
    paso 1, `Get-AclProblems`).
  - I22 Los tests de administrador nunca tocan `C:\ProgramData\ClaudeAdmin` ni la tarea real:
    instalan en una carpeta de `%TEMP%` (`-InstallDir`, `-NoTask`) y borran lo que crean.
    Enforced: `tests/admin/claude-admin-install.ps1` `Invoke-Install`.
  - I43 Los certificados de prueba solo firman archivos dentro de su carpeta de `%TEMP%`, sin
    enlaces, y sus claves se borran antes de confiar en las raíces de prueba. Enforced:
    `tests/admin/certificados-de-prueba.ps1` `Assert-TestDir`, `Assert-TestFile`, acción `Crear`.
  - I104 (assumed) No se autoriza una carpeta de scripts en la que (o en una de arriba) pueda escribir
    otra cuenta, ni crearla, ni heredar escritura lo que se cree dentro. Enforced:
    `scripts/claude-admin/install.ps1` `Get-RootProblem`.
  - I105 (assumed) Un trabajo que no se puede anotar en `audit.log` no se ejecuta, y solo SYSTEM y
    Administradores abren `audit.log`. Enforced: `scripts/claude-admin/runner.ps1` `Write-Audit`,
    `scripts/claude-admin/install.ps1`.
  - I106 (assumed) Los tests de administrador no lanzan cargo si otra cuenta puede escribir o crear la
    configuración de cargo o de rustup de la carpeta del repositorio o de una de arriba. Enforced:
    `tests/admin/comprobar-carpetas-cargo.ps1`, `tests/admin/run-admin-tests.ps1`.
- sinks: `powershell.exe -File` elevado, `icacls` y la escritura en `C:\ProgramData`.

### S6 Protocolo del named pipe (prompt 21) (assumed)
- paths: `crates/rewall-ipc/src/**`
- reached by: P1, P2, P4 (cualquier proceso de la sesión manda peticiones al servicio); P3 y P1, a
  través de los nombres y las rutas que van en las respuestas
- input: los bytes que llegan por el pipe: el saludo, las peticiones (una ruta de programa, un
  destino, el `id` de un bloqueo) y, en el cliente, las respuestas y los avisos.
- invariants:
  - I44 La longitud anunciada se compara con el tope de ese mensaje (`MAX_HELLO_BYTES`,
    `MAX_REQUEST_BYTES`, `MAX_RESPONSE_BYTES`) antes de leer el cuerpo, y la memoria crece con lo que
    llega (assumed). Enforced: `crates/rewall-ipc/src/frame.rs` `read_frame`.
  - I45 Los textos, las listas y los niveles del JSON tienen tope, y se comprueban antes de crear
    ningún dato y antes de mandar un mensaje (assumed). Enforced: `crates/rewall-ipc/src/json.rs`
    `check_limits`, `decode`, `encode`.
  - I46 De un cambio que llega por el pipe no se puede ver qué pide sin un `VerifiedClient`, que fuera
    de los tests solo implementa `VerifiedUi` (I52) (R30, W1). Enforced:
    `crates/rewall-ipc/src/change.rs` `UnverifiedChange::authorize`,
    `crates/rewall-sys/src/pipe/verify.rs` `VerifiedUi`.
  - I47 La ruta que manda un cliente es solo texto: el servicio la compara y nunca la abre, tampoco a
    través de un `SystemProbe` (W3). Enforced: `crates/rewall-ipc/src/program.rs` `ProgramPath` (sin
    `AsRef<Path>`), `crates/rewall-service/src/server/limits.rs` `Timed::nt_to_dos_path`.
  - I48 Una entrada del historial demasiado grande no esconde a las demás: pasan a otra página, y la que
    no cabe ni sola se cuenta (assumed). Enforced: `crates/rewall-ipc/src/response.rs`
    `HistoryPage::fill`.
  - I49 Un error del protocolo no repite lo que ha mandado el otro lado (assumed). Enforced:
    `crates/rewall-ipc/src/error.rs` `IpcError`, `crates/rewall-ipc/src/json.rs` `malformed`.
- sinks: los datos que recibe el servicio y los que enseña el cliente, sin limpiar
  (`rewall_diag::display_text`).

### S7 El named pipe `\\.\pipe\ReWALL`: servidor, cliente y verificación (prompts 22 y 23)
- paths: `crates/rewall-sys/src/pipe/**`, `crates/rewall-sys/src/token.rs`,
  `crates/rewall-sys/src/sid.rs`, `crates/rewall-sys/src/services.rs`
- reached by: P1, P2, P4 (cualquier proceso de una sesión interactiva se conecta y consulta); P1 y P2
  también pueden crear antes un pipe con ese nombre, para engañar al cliente
- input: cuándo conecta, lee, escribe o se corta el cliente, y cuántas veces; su ejecutable y la ruta
  por la que lo lanza; en el cliente, quién ha creado el pipe. El proceso, el usuario y la sesión los
  dice Windows, no el cliente.
- invariants:
  - I50 La ACL no hereda nada: la red, denegada; SYSTEM y Administradores, control total; usuarios
    interactivos, leer y escribir sin `FILE_CREATE_PIPE_INSTANCE`. Además, las conexiones remotas se
    rechazan. Enforced: `crates/rewall-sys/src/pipe/security.rs` `sddl`, `CLIENT_ACCESS`;
    `crates/rewall-sys/src/pipe/server.rs` `create_instance` (`PIPE_REJECT_REMOTE_CLIENTS`).
  - I51 El nombre no se comparte: la primera instancia exige que esté libre, y todas se crean a la vez
    y se reutilizan, así que no queda libre mientras vive el servidor. Enforced:
    `crates/rewall-sys/src/pipe/server.rs` `create_instance` (`FILE_FLAG_FIRST_PIPE_INSTANCE`),
    `PipeServer::with_limits`, `Shared::release`.
  - I52 Solo consigue un `VerifiedUi` un cliente en una sesión activa (nunca la 0), cuyo ejecutable es
    el mismo archivo y está en el mismo sitio que el `rewall-ui.exe` de la carpeta del servicio,
    firmado como él (o los dos sin firmar) y aún en marcha. Ante la duda, no. No vale una copia ni un
    enlace duro; lanzada por una *junction* sí, porque es la interfaz instalada. Se comprueba en cada
    cambio. Enforced: `crates/rewall-sys/src/pipe/verify.rs` `Peer::verify_ui`, `location`,
    `same_signature`, `is_active_session`.
  - I53 De cada cliente se sabe el proceso, el programa, el usuario y la sesión antes de atenderlo; si
    algo no se sabe o la sesión no coincide con la del pipe, se desconecta. El proceso queda abierto
    mientras dure la conexión, para que su número no pase a otro. Enforced:
    `crates/rewall-sys/src/pipe/peer.rs` `Peer::of_client`; `crates/rewall-sys/src/pipe/server.rs`
    `PipeServer::accept`.
  - I54 Un cliente que calla, gotea, no lee o inunda no bloquea a los demás ni la parada: hay
    `MAX_CLIENTS` conexiones (32) y `MAX_CLIENTS_PER_USER` por usuario (8), el tiempo límite es del
    mensaje entero y la parada corta cualquier espera. Enforced:
    `crates/rewall-sys/src/pipe/server.rs` `Shared::enter`, `Connection::within`, `Stopper`;
    `crates/rewall-sys/src/pipe/stream.rs` `Stream::run`, `PipeIo`. Que cada mensaje use
    `MESSAGE_LIMIT` y su propio hilo le toca al servicio (prompt 28).
  - I55 El cliente no lee ni escribe nada hasta comprobar que el dueño del pipe es SYSTEM o
    Administradores **y** que su servidor es el proceso del servicio `ReWALL`; y el servidor solo puede
    consultar quién es el cliente, no actuar en su nombre. Enforced:
    `crates/rewall-sys/src/pipe/client.rs` `PipeClient::connect`, `open` (`SECURITY_IDENTIFICATION`);
    `crates/rewall-sys/src/pipe/endpoint.rs` `Endpoint::check_server`;
    `crates/rewall-sys/src/pipe/security.rs` `is_trusted_owner`.
  - I56 (assumed) Nadie impide los cambios abriendo `rewall-ui.exe` en exclusiva: la instalación la tiene abierta
    desde que la escribe hasta que arranca el servicio, y el servicio la mantiene abierta mientras
    funciona. Si no puede abrirla, sigue intentándolo y `status` lo dice. Enforced:
    `crates/rewall-sys/src/pipe/verify.rs` `Installation` (`held`, `keep_trying`);
    `crates/rewall-service/src/setup/mod.rs` `write_new`; `crates/rewall-service/src/lib.rs` `serve`.
  - I57 La memoria y el `OVERLAPPED` de una operación viven hasta que Windows la suelta, también si se
    cancela, y los handles se liberan con `Drop`. Enforced: `crates/rewall-sys/src/pipe/stream.rs`
    `Stream::run`, `Stream::collect`, `Drop for Stream`.
  - I58 Los pipes de los tests se llaman `ReWALL-test…`, y lo que afloja la comprobación (otro servidor,
    otra carpeta, otros topes) solo existe con `test-support`, que no se publica. Enforced:
    `crates/rewall-sys/src/pipe/endpoint.rs` `Endpoint::for_tests`, `TestServer`;
    `crates/rewall-sys/src/pipe/verify.rs` `Installation::for_tests`.
- sinks: `VerifiedUi`, que autoriza un cambio; los bytes que pasan a `rewall-ipc` (S6), y `CreateNamedPipeW`,
  `CreateFileW` sobre el pipe, `OpenProcess`, `OpenProcessToken`, `QueryServiceStatusEx` y
  `WTSQuerySessionInformationW`.
- sin probar: el rechazo real de una conexión por la red (I50; en el PC de desarrollo SMB está
  deshabilitado; prompt 33).

### S8 El servicio atendiendo el pipe (prompts 28 y 29)
- paths: `crates/rewall-service/src/server/**`
- reached by: P1, P2, P4
- input: las peticiones de cualquier proceso de una sesión interactiva (estado, historial, explicar,
  suscribirse y cambios), cuántas, a qué ritmo y la ruta del programa que mandan.
- invariants:
  - I59 Quién pregunta lo dice Windows y se contrasta con el token de la conexión antes de atender
    nada. Enforced: `crates/rewall-sys/src/pipe/server.rs` `Connection::authenticate`;
    `crates/rewall-service/src/server/mod.rs` `Server::serve`.
  - I60 Solo la interfaz cambia algo (I52). Enforced: `crates/rewall-service/src/server/mod.rs`
    `Server::change`; `crates/rewall-service/src/server/live.rs` `Piped::authorize`.
  - I61 La ruta que manda un cliente no se abre (cumple I47). Enforced:
    `crates/rewall-service/src/server/limits.rs` `Timed`.
  - I62 Quien no es administrador no recibe rutas de programas ajenos. Enforced:
    `crates/rewall-service/src/server/privacy.rs` `entry`, `status`, `diagnosis`.
  - I63 Lo que cuesta preguntar tiene tope: 40 puntos por usuario y 4 por segundo, un trabajo caro a
    la vez, repartido entre usuarios (assumed), 5 s de plazo y 16 avisos pendientes por dueño. Enforced:
    `crates/rewall-service/src/server/limits.rs` `Budget`, `Slot`;
    `crates/rewall-service/src/server/mod.rs` `WORK_LIMIT`; `crates/rewall-service/src/server/hub.rs`
    `MAX_PENDING`.
- sinks: las respuestas y los avisos que salen por el pipe, las consultas al sistema (S2) y el cambio
  de `silenciar`.

### S9 Instalación del servicio (prompt 24)
- paths: `crates/rewall-service/src/setup/**`, `crates/rewall-sys/src/service/**`
- reached by: P5, P1
- input: los programas de al lado de `rewall.exe`, lo que ya haya con el nombre del servicio o de su
  carpeta y los programas de la carpeta que un usuario tenga en marcha al quitarlo.
- invariants:
  - I64 El servicio tiene un solo privilegio y SID propio, y su ruta va entre comillas. Enforced:
    `crates/rewall-service/src/setup/mod.rs` `PRIVILEGES`;
    `crates/rewall-sys/src/service/manage.rs` `Service::configure`, `quoted`.
  - I65 `%ProgramFiles%` sale del registro, no del entorno. Enforced:
    `crates/rewall-service/src/setup/mod.rs` `Setup::of_this_pc`.
  - I66 Los programas se leen con I23 antes de crear nada. Enforced:
    `crates/rewall-service/src/setup/mod.rs` `build`.
  - I67 Solo se borra un servicio que ejecuta el programa de ReWALL y una carpeta que no es un enlace.
    Enforced: `crates/rewall-service/src/setup/mod.rs` `runs`, `has_folder`.
  - I68 Un usuario sin administrador no puede impedir que se quite el servicio. Enforced:
    `crates/rewall-service/src/setup/mod.rs` `uninstall`, `remove_folder`.
- límite: quien pueda cambiar los programas de al lado de `rewall.exe` ya puede cambiar `rewall.exe`.
- sinks: `CreateServiceW`, la copia a `%ProgramFiles%` y el borrado de archivos y del servicio.
- additions (prompt 30) (assumed): la interfaz arranca con la sesión por `HKLM\…\Run`, con la ruta entre
  comillas, y al quitarla solo se borra si es la nuestra; para cerrarla se usa `SeDebugPrivilege` y solo
  se toca un proceso cuyo ejecutable es el instalado. I81 e I82, abajo.
  - I81 (assumed) En la colmena de un usuario, que manda él, no se sigue un enlace del registro y se borra
    exactamente la clave que se ha mirado, sin nada de dentro. Enforced:
    `crates/rewall-sys/src/ui_setup.rs` `forget_tray_icon`, `crates/rewall-sys/src/registry.rs`
    `RegKey::open_without_following`, `RegKey::delete`.
  - I82 (assumed) Nada de lo que haga un usuario sin administrador en su colmena hace fallar la
    desinstalación. Enforced: `crates/rewall-sys/src/ui_setup.rs` `forget_tray_icon`.

### S10 Historial del servicio (prompt 26)
- paths: `crates/rewall-service/src/history/**`, `crates/rewall-sys/src/private_folder.rs`
- reached by: P1, P2, P3
- input: los descartes y sus explicaciones (datos de P1 y P3), y lo que haya en `%ProgramData%\ReWALL`
  antes de arrancar.
- invariants:
  - I69 La carpeta se crea con dueño y ACL de una vez, y si ya existe solo se usa con esos exactos y
    sin ser un enlace. Enforced: `crates/rewall-sys/src/private_folder.rs`
    `PrivateFolder::open_or_create`.
  - I70 Cada usuario ve lo suyo y lo del sistema. Enforced: `crates/rewall-service/src/history/mod.rs`
    `Viewer::sees`.
  - I71 Como mucho 10 MB en disco y 2 MiB en memoria, y si falta sitio sale lo del que más ocupa.
    Enforced: `crates/rewall-service/src/history/mod.rs` `MAX_BYTES`, `MAX_MEMORY`, `make_room`,
    `trim_memory`.
  - I107 (assumed) Al desinstalar, de una carpeta que solo podría ser de ReWALL se enumera y se borra por
    su handle, abierto una vez sin `FILE_SHARE_DELETE`: un enlace puesto después no se sigue. Enforced:
    `crates/rewall-sys/src/private_folder.rs` `HeldFolder`,
    `crates/rewall-service/src/history/storage.rs` `remove`.
- límite conocido: cualquiera puede crear la carpeta antes y dejarlo sin historial en disco (`status`
  lo dice).
- sinks: los archivos `history-<n>.jsonl` y las páginas del historial que salen por el pipe.

### S11 Vigilancia y avisos (prompts 25 y 27)
- paths: `crates/rewall-service/src/watch/**`, `crates/rewall-service/src/alerts/**`,
  `crates/rewall-service/src/desk/**`, `crates/rewall-service/src/collection.rs`,
  `crates/rewall-service/src/protected.rs`, `crates/rewall-service/src/lib.rs`,
  `crates/rewall-service/src/main.rs`
- additions (prompt 34) (assumed): `lib.rs` y `main.rs` arrancan el servicio y unen la vigilancia, el
  historial, los avisos y el pipe; `protected.rs` dice qué carpetas no puede escribir un usuario sin
  administrador, para que sus programas pasen primero al explicar y al avisar.
- reached by: P1, P3
- input: los descartes en vivo, sin tope de ritmo, y las rutas de programa que llevan.
- invariants:
  - I72 Solo mira programas con `LiveProbe` (I6, I23). Enforced:
    `crates/rewall-service/src/watch/live.rs` `LiveSystem`.
  - I73 Los grupos y la espera tienen tope, con turnos entre usuarios. Enforced:
    `crates/rewall-service/src/watch/mod.rs` `MAX_GROUPS`, `MAX_GROUP_BYTES`;
    `crates/rewall-service/src/watch/waiting.rs` `Waiting`.
  - I74 El trabajo de explicar tiene tope. Enforced: `crates/rewall-service/src/watch/effort.rs`
    `Effort`.
  - I75 Un filtro solo se da por desaparecido si WFP lo confirma (completa I33). Enforced:
    `crates/rewall-service/src/watch/state.rs` `State`.
  - I76 La única escritura en WFP es encender la recogida de eventos. Enforced:
    `crates/rewall-service/src/watch/mod.rs` `keep_collecting`.
  - I77 La recogida solo se enciende con la nota ya guardada, y al quitar ReWALL queda como estaba.
    Enforced: `crates/rewall-service/src/collection.rs` `note_was_off`, `restore`.
- sinks: `set_event_collection`, el historial (S10) y los avisos (S8).

### S12 La interfaz `rewall-ui.exe`: icono de bandeja y menú (prompt 30) (assumed)
- paths: `crates/rewall-ui/src/**`, `crates/rewall-ui/ui/**`, `crates/rewall-sys/src/ui/**`, `crates/rewall-ui/build.rs`
- reached by: P2 (mensajes de ventana y UI Automation desde la misma sesión), P1 y P2 (la carpeta desde
  la que se lanza, D26), y el servicio
- input: los avisos del servicio, los mensajes a sus ventanas, las preguntas de UI Automation y las DLL
  que haya donde se lanza.
- invariants:
  - I78 (assumed) Solo carga DLL de System32, las importadas y las que se carguen después, y lleva el
    manifiesto dentro. Enforced: `crates/rewall-ui/build.rs` (`/DEPENDENTLOADFLAG:0x800`,
    `/MANIFEST:EMBED`), `crates/rewall-sys/src/dll.rs` `restrict_dll_search`.
  - I79 (assumed) Al icono y a su menú solo llega cuántos bloqueos trae un aviso: ningún texto de fuera.
    Enforced: `crates/rewall-ui/src/state.rs` `blocks_in`, `crates/rewall-ui/src/view.rs` `view`. Los textos
    de fuera van a los avisos (S13).
  - I80 (assumed) Sin una conexión con el servicio que conteste, el icono y su texto lo dicen. Enforced:
    `crates/rewall-ui/src/state.rs` `State::status`, `crates/rewall-ui/src/link.rs` `check`.
  - I83 (assumed) El código de la interfaz no tiene `unsafe`: está en `rewall-sys`, tras la *feature*
    `ui`, que el servicio no activa. Enforced: `crates/rewall-ui/src/lib.rs` `#![deny(unsafe_code)]` y
    `#[forbid(unsafe_code)]` en cada módulo.
  - I84 (assumed) Una sola interfaz por sesión. Enforced: `crates/rewall-sys/src/ui/process.rs`
    `SingleInstance::acquire`.
- additions (prompt 32) (assumed): la ventana es otro proceso del mismo programa (`--window`), con una ventana
  oculta `ReWALL.Window` a la que cualquier programa de la sesión puede mandar un número de bloqueo. Desde ella
  se silencia y se deja de silenciar. I95 a I98, abajo.
  - I95 (assumed) A la ventana solo se le puede pedir un bloqueo por su número, validado: ni por la línea de
    órdenes ni por su ventana oculta. Enforced: `crates/rewall-ui/src/args.rs` `block_id`,
    `crates/rewall-sys/src/ui/window.rs` `proc`.
  - I96 (assumed) La bandeja lanza la interfaz instalada en `%ProgramFiles%\ReWALL`; sin instalación, el
    archivo que se está ejecutando, y solo si no tiene más nombres (enlaces duros). Un enlace que se cambie
    después no ejecuta otro programa. Enforced: `crates/rewall-sys/src/ui/process.rs` `window_program`,
    `crates/rewall-ui/src/app.rs` `open_window`.
  - I97 (assumed) Lo de fuera llega a la ventana sin caracteres de control ni de dirección. Enforced:
    `crates/rewall-diag/src/render.rs` `explanation`, `crates/rewall-ui/src/browse.rs` `line`.
  - I98 (assumed) Entre dos lecturas del historial pasa un rato, y un servicio ocupado no es uno caído.
    Enforced: `crates/rewall-ui/src/browse.rs` `pause`, `crates/rewall-ui/src/live.rs` `Pipe::history`.
- límite: un programa de la misma cuenta puede cerrarla, abrir su menú o elegir sus órdenes (N2). Hoy las
  órdenes no cambian nada; desde los avisos se silencia (S13) y las que añada el prompt 32 cuentan con ello (D11).
- sinks: `Shell_NotifyIconW`, el menú y, desde los prompts 31 y 32, los cambios que pida al servicio.

### S13 Los avisos de Windows y su activador COM (prompt 31) (assumed)
- paths: `crates/rewall-ui/src/toast.rs`, `crates/rewall-ui/src/app.rs`, `crates/rewall-ui/src/live.rs`,
  `crates/rewall-sys/src/ui/toast.rs`, `crates/rewall-sys/src/ui_setup.rs` (registro y borrado)
- reached by: P1 y P3 (los nombres de programas, filtros y dueños que acaban en un aviso), P2 (llama al
  activador, que es un servidor COM de su usuario, o se inventa lo que llega), P5 (instalar y quitar)
- input: los avisos del servicio y lo que Windows entrega al pulsar uno.
- invariants:
  - I85 (assumed) Lo de fuera va al XML como texto del DOM, limpio y cortado; el aviso no lleva imágenes,
    enlaces ni activación `protocol`. Enforced: `crates/rewall-sys/src/ui/toast.rs` `document`,
    `crates/rewall-ui/src/toast.rs` `clean`.
  - I86 (assumed) Cada línea empieza con palabras de ReWALL, así que un nombre no pasa por un recurso
    (`ms-resource:`). Enforced: `crates/rewall-ui/src/toast.rs` `block`, `cause`, `summary`.
  - I87 (assumed) El editor solo se cita con una firma válida. Enforced: `crates/rewall-ui/src/toast.rs`
    `foot`.
  - I88 (assumed) Por el activador solo se silencia: **nunca** se deja pasar tráfico. Los botones de
    permitir (fase 3) abrirán la ventana y se confirmarán allí. Enforced: `crates/rewall-ui/src/toast.rs`
    `activation`, `crates/rewall-ui/src/app.rs` `act`.
  - I89 (assumed) De un clic solo se lee `verbo=número`, con tope de longitud; el programa a silenciar lo
    dice el historial del servicio para ese número, nunca el clic. Enforced:
    `crates/rewall-sys/src/ui/toast.rs` `bounded`, `crates/rewall-ui/src/toast.rs` `activation`,
    `crates/rewall-ui/src/live.rs` `Pipe::mute`.
  - I90 (assumed) Los números de bloqueo no se reutilizan: un botón viejo no silencia otro programa.
    Enforced: `crates/rewall-service/src/history/mod.rs` `History::new_id`.
  - I91 (assumed) Instalar registra el activador en `HKLM` (solo administradores) con la ruta instalada
    entre comillas, y quitar solo borra el registro si arranca ese programa. Enforced:
    `crates/rewall-sys/src/ui_setup.rs` `register_toasts`, `unregister_toasts`.
  - I92 (assumed) Al borrar lo que Windows apuntó de los avisos en la colmena de un usuario no se sigue
    ningún enlace del registro. Enforced: `crates/rewall-sys/src/ui_setup.rs` `open_without_links`,
    `forget_toast_settings`.
  - I93 (assumed) La interfaz no arranca con integridad baja: un proceso aislado puede activar el CLSID y
    Windows la arrancaría así, sin poder hablar con el servicio y con la instancia única cogida. Enforced:
    `crates/rewall-sys/src/ui/process.rs` `has_medium_integrity`, `crates/rewall-ui/src/app.rs` `run`.
  - I94 (assumed) La interfaz solo añade a su proceso la consulta limitada y la espera para SYSTEM, sin las
    que el servicio no puede identificar (R30) a la que Windows arranca para un clic. Enforced:
    `crates/rewall-sys/src/ui/process.rs` `allow_service_to_identify`.
- límite: los avisos de otro usuario sin su interfaz abierta se quedan hasta que caducan (3 días) y sus
  botones ya no hacen nada. Windows decide si un aviso se ve: con "No molestar", va al centro.
- sinks: `ToastNotifier`, el cambio de silenciar por el pipe y el registro.

### S14 Los ajustes de apariencia de cada usuario (prompt 32b) (assumed)
- paths: `crates/rewall-ui/src/settings.rs`, `crates/rewall-ui/src/window/dressing.rs`,
  `crates/rewall-sys/src/ui_setup.rs`, `crates/rewall-sys/src/files.rs`,
  `crates/rewall-sys/src/profile_folder.rs`
- reached by: P2 (escribe en `%LOCALAPPDATA%\ReWALL` de su cuenta), P1 (crea enlaces o rutas en su perfil
  antes de que un administrador desinstale), P5
- input: el archivo `settings.json`, sus nombres de fondo y de tema, y lo que haya en el camino hasta él.
- invariants:
  - I99 (assumed) Solo valen nombres de una lista fija; nunca una ruta. Lo demás, enorme, malformado o de una
    versión posterior, se queda como de fábrica. Enforced: `crates/rewall-ui/src/settings.rs` `parse`,
    `MAX_BYTES`.
  - I100 (assumed) La ventana lee sin seguir enlaces ni tocar la red, y al guardar no escribe ni borra a
    través de ningún enlace, tampoco uno puesto mientras guarda: abre la carpeta, la mantiene abierta y lo
    hace todo relativo a su handle. Enforced: `crates/rewall-ui/src/settings.rs` `load`, `save`;
    `crates/rewall-sys/src/profile_folder.rs` `ProfileFolder`.
  - I101 (assumed) Al desinstalar, un administrador borra los ajustes de cada perfil **sin seguir enlaces**:
    cada archivo por su handle, y la carpeta solo si se queda vacía. Solo se miran los perfiles de `ProfileList`
    (`HKLM`) de cuentas de personas. Enforced: `crates/rewall-sys/src/files.rs` `remove_from_folder`,
    `crates/rewall-sys/src/registry.rs` `user_profiles`, `crates/rewall-sys/src/ui_setup.rs`
    `forget_user_settings`.
  - I102 (assumed) Un fondo que no se pueda dibujar deja el fondo liso, y el texto de la explicación va siempre
    sobre una tarjeta que se lee. Enforced: `crates/rewall-ui/src/backgrounds.rs` `scene`, `or_plain`;
    test de contraste en `crates/rewall-ui/src/palette.rs`.
- límite: si `AppData\Local` de un usuario es un enlace, sus ajustes se quedan al desinstalar.
- sinks: `%LOCALAPPDATA%\ReWALL\settings.json` y los atributos de DWM de la propia ventana.

## Global invariants
- G1 Solo `rewall-sys` tiene `unsafe`; los demás crates lo prohíben. Enforced:
  `#![forbid(unsafe_code)]` en `crates/rewall-model/src/lib.rs`, `crates/rewall-netsh/src/lib.rs`,
  `crates/rewall-diag/src/lib.rs`, `crates/rewall-ipc/src/lib.rs` (assumed),
  `crates/rewall-service/src/lib.rs`, `crates/rewall-service/src/main.rs`,
  `crates/rewall-cli/src/lib.rs` y `crates/rewall-cli/src/main.rs`; `rewall-ui` lo niega (I83)
  (assumed).
- G2 `SystemProbe` nunca toca la red, y "no se pudo comprobar" (`ProbeError`) no es lo mismo que
  "no existe". Enforced: `crates/rewall-model/src/probe.rs` `SystemProbe`,
  `crates/rewall-model/src/probe_error.rs` `ProbeError`;
  `crates/rewall-sys/src/files.rs` `file_exists`.
- G3 Los objetos de ReWALL y los de los tests tienen proveedor y subcapa con GUID fijos y
  distintos, y el diagnóstico los reconoce como propios. Enforced:
  `crates/rewall-model/src/identity.rs` `REWALL_PROVIDER`, `REWALL_SUBLAYER`, `TEST_PROVIDER`,
  `TEST_SUBLAYER`; `crates/rewall-diag/src/known.rs` (tabla de proveedores conocidos).
