# PLANS.md — Requisitos, hoja de ruta y decisiones

Plan del proyecto, escrito en el prompt 03 a partir de `prompts/especificacion.md` y de la
investigación de WFP del prompt 02 (`SKILLS.md`, secciones "WFP"). **Aprobado por el usuario
el 2026-12-18.** Lo marcado con ⚠️ está sin comprobar en este PC.

## Objetivo

**ReWALL**: un cortafuegos de aplicaciones para Windows 10 22H2 y Windows 11 actual, escrito
completamente en Rust, rápido y ligero. Su función propia: cuando un programa no tiene
internet, explica qué lo bloquea y de quién es esa regla, aunque no sea de ReWALL, y ofrece
darle acceso aunque ya esté bloqueado, y lo consigue de verdad.

## Requisitos

Prioridad: **Imprescindible** (sin esto no hay versión 1), **Importante** (entra en la
versión 1) y **Deseable** (después). La fase es la de "Fases", más abajo.

### Diagnóstico ("¿por qué este programa no tiene internet?")

| ID | Requisito | Prioridad | Fase |
| --- | --- | --- | --- |
| R01 | Explicar un descarte: programa, filtro, capa, subcapa con su peso, proveedor, tipo de bloqueo (duro, blando o callout) y una conclusión en lenguaje claro | Imprescindible | 1 |
| R02 | Explicar **sin evento** (análisis estático): simular el arbitraje de WFP para un programa y decir qué filtro ganaría y por qué | Imprescindible | 1 |
| R03 | Identificar el programa: nombre legible, ejecutable, ruta normal (no NT), editor y firma digital. **Hecho** (prompts 10 y 10b) | Imprescindible | 1 |
| R04 | Decir de quién es el filtro y **si su dueño sigue instalado**, con las pruebas y el grado de certeza | Imprescindible | 1 |
| R05 | No perderse los casos raros: filtros sin `providerKey` dentro de una subcapa ajena, filtros en capas `*_DISCARD`, callouts y filtros que ya no existen | Imprescindible | 1 |
| R06 | Proponer las acciones posibles según el caso de arbitraje (en la fase 1 solo se describen) | Imprescindible | 1 |
| R07 | Analizar también una copia de `netsh wfp show state` (fixtures y copias de seguridad), sin administrador | Importante | 1 |
| R08 | Separar el ruido (descartes de entrada sin `appId`, *port scan*, SSDP) de lo que importa | Importante | 1 |
| R09 | Comprobar que la recogida de eventos de WFP está activa y avisar si no | Importante | 1 |
| R10 | `rewall status`: listar cortafuegos y subcapas ajenos y avisar de proveedores huérfanos **antes** de que un programa falle | Importante | 1 |
| R11 | Explicar los descartes por capacidades de las apps de la Store (`CAPABILITY_DROP`) | Deseable | 1 |
| R12 | Diagnóstico en segundos: objetivo < 1 s con unos 600 filtros | Imprescindible | 1 |

### Servicio y avisos

| ID | Requisito | Prioridad | Fase |
| --- | --- | --- | --- |
| R13 | Servicio de Windows que recibe los descartes en tiempo real y guarda **su propio historial** (el de WFP es de 100–150 eventos y se vacía al reiniciar) | Imprescindible | 2 |
| R14 | Aviso ante la primera conexión bloqueada de cada programa, con la explicación y las opciones | Imprescindible | 2 |
| R15 | Avisos agrupados y limitados: un servicio que reintenta sin parar no inunda la pantalla | Imprescindible | 2 |
| R16 | Icono en la bandeja del sistema | Imprescindible | 2 |
| R17 | Registro de conexiones bloqueadas, consultable | Importante | 2 |

### Reglas propias

| ID | Requisito | Prioridad | Fase |
| --- | --- | --- | --- |
| R18 | Permitir y bloquear por programa | Imprescindible | 3 |
| R19 | Modo lista blanca y modo lista negra | Imprescindible | 3 |
| R20 | Reglas temporales: "hasta reiniciar" y por tiempo | Importante | 3 |
| R21 | Reglas por servicio de Windows y por app de la Store (paquete) | Importante | 3 |
| R22 | Lo imprescindible siempre pasa: loopback, DHCP y el DNS del sistema | Imprescindible | 3 |

### Permitir aunque esté bloqueado

| ID | Requisito | Prioridad | Fase |
| --- | --- | --- | --- |
| R23 | Permitir que gana de verdad: permitir duro si el bloqueo ajeno está en una subcapa de menos peso; si pesa más o lo mismo, ofrecer desactivar o borrar el filtro ajeno | Imprescindible | 4 |
| R24 | Desactivar un filtro ajeno (guardar su definición y borrarlo) y poder reactivarlo | Imprescindible | 4 |
| R25 | Firewall de Windows: cambiar su regla (`INetFwPolicy2`) o permitir duro | Importante | 4 |
| R26 | Tras actuar, comprobar que el programa ya conecta | Importante | 4 |

### Seguridad

| ID | Requisito | Prioridad | Fase |
| --- | --- | --- | --- |
| R27 | Todo objeto WFP de ReWALL cuelga del proveedor y la subcapa con GUID fijos (`CLAUDE.md`) | Imprescindible | 3 |
| R28 | `rewall remove-all` y la desinstalación lo borran todo; hay comando de emergencia | Imprescindible | 3 |
| R29 | Nunca se toca un filtro ajeno sin confirmación y sin copia previa (`show state` y `show filters` en una carpeta con fecha) | Imprescindible | 4 |
| R30 | Solo el usuario desbloquea: named pipe con ACL y verificación del proceso cliente | Imprescindible | 2 |
| R31 | Los tests no dejan restos: sesiones dinámicas, GUID de test, `192.0.2.0/24` | Imprescindible | todas |
| R32 | Privacidad: nada sale del PC | Imprescindible | todas |
| R40 | Revisión de seguridad de cada cambio que la pida, con la skill `security-audit` (desde el 2026-12-20): sus avisos de dependencias si cambia `Cargo.lock` y su revisión del diff si toca `unsafe`, datos de fuera, el servicio o el pipe, WFP o scripts de administrador (`CLAUDE.md`, "Revisión de seguridad de cada cambio"). Petición del usuario | Imprescindible | todas |

### No funcionales

| ID | Requisito | Prioridad | Fase |
| --- | --- | --- | --- |
| R33 | Windows 10 22H2 y Windows 11 actual | Imprescindible | todas |
| R34 | Todo el código propio en Rust, con el crate `windows`; sin driver de kernel | Imprescindible | todas |
| R35 | Menos de 20 MB de RAM y CPU casi a cero en reposo (servicio y bandeja), medidos y anotados | Importante | 2 |
| R36 | Sin pánicos en el servicio; `unsafe` encerrado en un crate y con `// SAFETY:` | Imprescindible | todas |
| R37 | Instalador y desinstalador que lo dejan todo limpio | Importante | 5 |
| R38 | Ejecutables firmados (con la publicación, D8, evita el aviso de SmartScreen) | Importante | 5 |
| R39 | **Interfaz lo más moderna posible**, que no quede fea (petición del usuario): aspecto de Windows 11 (Fluent), modo claro y oscuro según el sistema, esquinas redondeadas, fondo Mica donde exista, tipografía Segoe UI Variable, iconos actuales y animaciones suaves. En Windows 10 22H2, lo más parecido que se pueda, sin romperse. Cuenta para la bandeja, los avisos y la ventana | Imprescindible | 2 y 5 |
| R43 | **Identidad propia, de estilo hacker, futurista y oscuro** (petición del usuario, 2026-12-22): logo verde con un símbolo de emergencia en medio, que se usa en el programa, la bandeja y el instalador. **Elegido por el usuario** (D24): un escudo atravesado por un pulso que acaba en el cursor de una terminal, en `assets/logo/`. Verde de marca: `#1EDC7E` en oscuro y `#007A41` en claro | Imprescindible | 2 |
| R44 | **Fondos para elegir** en la ventana, creados con Slint (petición del usuario, 2026-12-22), además del de Windows. El texto se lee siempre (contraste de 4,5:1). **Quietos, sin animación** (decisión del usuario, 2026-12-22). **Elegidos** (D25): `muro`, de fábrica, `radar`, `rejilla`, `circuito`, `lluvia`, `terminal` y `sistema` (prompt 32b) | Importante | 2 |
| R45 | **Botón de actualizar** (petición del usuario, 2026-12-22): cuando se publica una versión en GitHub, el programa la descarga, comprueba que es auténtica y se actualiza solo, sin perder reglas, historial ni ajustes (D22, prompts 90 a 92) | Importante | 5 |
| R41 | **Para cualquiera, no solo para este PC** (decisión del usuario, 2026-12-19: se publicará): funciona igual en cualquier Windows 10 22H2 u 11, con cualquier letra de unidad, idioma de Windows, usuario o programas instalados. Nada del programa depende de este equipo; lo que solo se puede comprobar aquí va en tests con `este_pc_` en el nombre. Se distribuye como `.exe` para quien quiera usarlo | Imprescindible | todas |
| R42 | **En español e inglés** (decisión del usuario, 2026-12-19, D9): todo lo que ve el usuario (ventana, bandeja, avisos, diagnóstico y CLI) sale en el idioma de Windows, español o inglés. Los textos no se escriben fijos en el código: se separan para poder traducirlos | Imprescindible | 2 y siguientes |

## Especificación del diagnóstico

El motor de diagnóstico (`rewall-diag`) es Rust puro: no llama a Windows. Trabaja sobre una
**foto del estado de WFP** (proveedores, subcapas, filtros con sus condiciones y capas) que
llega de la API en vivo o de un XML de `netsh wfp show state`. Lo que necesita saber del
sistema (si existe un archivo o un servicio, la firma de un ejecutable, las entradas de
desinstalación) lo pide a través de un *trait* (`SystemProbe`), que en los tests es falso.

### Entradas

1. **Un evento de descarte** (`FWPM_NET_EVENT5`): tipo, `filterId`, `layerId`, `appId` (ruta
   NT), dirección, protocolo, direcciones y puertos, `userId`, `packageSid` y hora. Llega del
   registro de WFP (`--last`), de la suscripción (`--watch`) o de un test.
2. **Una consulta estática**: un programa (ruta, ejecutable o nombre) y, si se quiere, un
   destino (`--to ip:puerto`) y un protocolo. Por defecto: salida TCP a un destino de internet
   cualquiera, en v4 y en v6.
3. **La foto del estado de WFP**. Siempre de la API o de `show state`, nunca de `show filters`,
   que oculta filtros.

### Pasos para explicar un evento

1. **Capa**: `layerId` → clave y nombre (`ALE_AUTH_CONNECT_V4`…). Si es una `*_DISCARD`, se
   dice.
2. **Filtro**: `filterId` → nombre, acción, flags, peso efectivo y condiciones. En vivo se
   resuelve en el momento (`FwpmFilterGetById0`). Si ya no existe, se dice: era de una sesión
   dinámica ya cerrada o se borró.
3. **Subcapa**: `subLayerKey` → nombre, peso y su proveedor.
4. **Proveedor**: el `providerKey` del filtro o, **si no tiene**, el de su subcapa (caso
   amwall). Nombre, descripción, flags y `serviceName`.
5. **Tipo de bloqueo**: bloqueo de filtro (duro), callout (decide un driver, que puede vetar)
   o capacidades (Store).
6. **Categoría del dueño**: ReWALL, Firewall de Windows, otro componente de Windows,
   cortafuegos, VPN o antivirus conocido, o desconocido. Sale de una tabla de proveedores
   conocidos (GUID → nombre, categoría y pistas de instalación) y del nombre y la descripción.
7. **¿Sigue instalado?** Pruebas, de más a menos fiables:
   - `serviceName` → ¿existe el servicio?, ¿cómo arranca?, ¿está en marcha?
   - Rutas de programa en las condiciones `ALE_APP_ID` de sus filtros que parezcan suyas
     (`…\amwall\amwall.exe`) → ¿existen?
   - Entradas de desinstalación del registro (HKLM y HKCU, 32 y 64 bits) cuyo nombre o editor
     se parezca al del proveedor.
   - Pistas de la tabla de proveedores conocidos.

   Resultado: **instalado**, **no instalado**, **probablemente no instalado** o **no se
   sabe**, siempre con las pruebas que lo apoyan.
8. **Arbitraje**: se ordenan las subcapas de la capa por peso y se evalúa cada una con los
   datos del evento (ver "Simulador"). Sale qué subcapa decide, si el bloqueo es duro y si una
   regla de ReWALL podría ganarle (con la subcapa propuesta en D4).
9. **"Por qué otros programas sí"**: si en la misma subcapa hay permisos con más peso que el
   bloqueo para otros programas, se dice (en el caso amwall, la lista blanca "Allow
   <programa>.exe").
10. **Acciones posibles**, según el caso (tabla siguiente).

### Simulador de arbitraje (análisis estático)

- Para cada capa (`ALE_AUTH_CONNECT` v4 y v6 por defecto), toma los filtros activos (sin
  `FWPM_FILTER_FLAG_DISABLED`), los agrupa por subcapa y recorre las subcapas de más a menos
  peso, y dentro de cada una los filtros de más a menos peso, como WFP (`SKILLS.md`, "Cómo
  decide WFP").
- **Condiciones**: las del mismo campo se combinan con O y las de campos distintos con Y
  (documentación de `FWPM_FILTER0`). Se evalúan con **lógica de tres valores**: *sí*, *no* o
  *depende* (por ejemplo, del destino si no se da `--to`). Campos de la fase 1: `ALE_APP_ID`,
  direcciones y puertos remotos y locales, protocolo, `ALE_PACKAGE_ID` y las flags de
  loopback. Los demás (`ALE_USER_ID` con descriptor de seguridad, interfaz…) dan *depende*.
  El `ALE_APP_ID` se compara byte a byte con la ruta como la escribe el kernel, igual que WFP
  (`Ñ` → `ñ`); solo da *depende* con letras que no se sabe cómo escribe (prompt 14c6, D14).
- **Resultado** por capa: permitido, bloqueado o depende, con el filtro y la subcapa que
  deciden y el derecho de acción (duro o blando) al salir de cada subcapa.

Cómo se decide en `rewall-diag` (prompt 08; detalle en `crates/rewall-diag/src/simulate.rs`):

- **Caso general y excepciones**. El veredicto de cada capa es el de una conexión a la que no
  se refiere ningún filtro dudoso (los que dan *depende*, como un permiso para el puerto 5357
  sin `--to`). Cada filtro dudoso se prueba aplicándolo: si cambia el veredicto, se lista como
  excepción, agrupada por motivo (destino, usuario o servicio, callout…). Así `curl.exe` sale
  permitido "salvo a 166 direcciones de `spy_…`" en vez de *depende*. *Depende* queda para lo
  que no se puede saber sin probar: un callout que decide o dos filtros del mismo peso que
  harían cosas distintas.
- **Callouts**: `CALLOUT_TERMINATING` decide ("decide el driver", que puede permitir o
  bloquear, blando o duro, y vetar un permiso duro); `CALLOUT_UNKNOWN` puede decidir o seguir,
  así que no decide el caso general y se prueba como excepción; `CALLOUT_INSPECTION`,
  `CONTINUE` y `NONE` no deciden.
- **Empate de peso entre filtros** (Microsoft no documenta el orden): si los empatados que
  coinciden harían lo mismo, decide el de menor `filterId`; si harían cosas distintas, la
  subcapa sale *depende*. Un callout empatado con un filtro normal no decide: queda como
  excepción. Es el caso del catch-all de amwall (90255) y su callout TCP templates (90253): el
  evento real citó el 90255.
- **Permiso tras permiso**: un permiso blando de una subcapa con menos peso no cambia qué filtro
  explica el paso (sigue «Allow curl.exe», no el permiso general del Firewall de Windows); uno
  duro sí, porque es el que impide que lo bloquee una subcapa de menos peso.
- Los filtros `BOOTTIME` no cuentan: si hay foto, BFE está en marcha y ya no se aplican ⚠️.
- `explain_program(&WfpSnapshot, &Query, &dyn SystemProbe)` simula `ALE_AUTH_CONNECT` (o
  `ALE_AUTH_RECV_ACCEPT` si la consulta es de entrada) en v4 y v6, o solo la versión del destino
  si se da. Bloqueado si alguna capa bloquea; si bloquea, el filtro se analiza igual que el de un
  evento (dueño, caso, acciones y paso 9).
- **Paso 9**: permisos de la misma capa y subcapa que el bloqueo, con más peso, cuya condición
  `ALE_APP_ID` es de otro programa (recuento, programas distintos y algunos nombres), y cuántos
  hay para el mismo programa que no sirven para esa conexión. En el caso amwall, 45 en
  `ALE_AUTH_CONNECT_V4` (43 «Allow <programa>.exe», «KMS service» y «Security policy»).
- **Rapidez (CA6)**: sobre el fixture, en release, `explain_program` tarda 0,67 ms con `java.exe`
  y 0,33 ms con `curl.exe` (mediana de 50), más 26 ms de leer el XML
  (`cargo run -p rewall-diag --release --example explain_time -- <state.xml>`).

### Casos y lo que ReWALL dice y ofrece

| Caso | Cómo se reconoce | Qué dice | Qué ofrece (fase 4) |
| --- | --- | --- | --- |
| A. Firewall de Windows | Subcapa `MPSSVC_*` o proveedor de `mpssvc` | Nombre de la regla del firewall | Permitir duro en ReWALL o cambiar la regla del firewall |
| B. Ajeno instalado, **por debajo** de ReWALL | Dueño instalado; subcapa de menos peso que la de ReWALL | Programa dueño y su filtro | Permitir duro en ReWALL, avisando de qué anula (por ejemplo, el *kill switch* de una VPN) |
| C. Ajeno instalado, **por encima o igual** | Dueño instalado; subcapa de peso mayor o igual | Que ninguna regla de ReWALL puede ganarle | Remitir al programa dueño (borrar sus filtros puede romperlo, y los volverá a crear) |
| D. Ajeno **huérfano** (caso amwall) | Dueño no instalado o probablemente no | Que es basura de un programa desinstalado | Desactivar o borrar ese filtro, o todo el proveedor, con confirmación y copia |
| E. Callout | Acción `FWP_ACTION_CALLOUT_*` | Qué driver decide; puede vetar incluso un permitir duro | Solo explicar |
| F. ReWALL | Proveedor de ReWALL | La regla propia | Cambiarla |
| G. Filtro desaparecido | `filterId` sin resolver | Era dinámico o se borró | Volver a probar |
| H. Capacidades (Store) | `CAPABILITY_DROP` | La app no declara acceso a la red | Nada |

Cómo se decide en `rewall-diag` (prompt 07):

- **Orden**: H (capacidades), G (filtro desaparecido), E (callout), F (ReWALL), A (Firewall de
  Windows), D (dueño no instalado o probablemente no) y, si no, B o C según el peso de la
  subcapa frente al de ReWALL. Si falta la subcapa en la foto, no se decide el caso.
- **F** se reconoce solo por el proveedor que responde del filtro (el suyo o el de su
  subcapa): un filtro con el proveedor de otro programa metido en la subcapa de ReWALL es
  ajeno.
- **A** se reconoce por las subcapas `MPSSVC_*` y la del proveedor IPsec del firewall, por los
  proveedores `MPSSVC_*` o por `serviceName` `mpssvc` (claves sacadas del fixture).
- **C** solo puede ser un **empate**: el peso de una subcapa es un `UINT16` y el de ReWALL es
  `0xFFFF` (D4), así que nadie pesa más. El empate se dice como tal.
- **Dueño, versión mínima** (el prompt 09 añade desinstalaciones y proveedores conocidos):
  instalado si su servicio existe o si su programa sigue en su sitio; **no instalado** si
  su servicio ya no existe, o si no declara servicio y ni su programa ni su carpeta existen
  (en ningún caso si quedó sin comprobar un programa de sus filtros);
  **probablemente no** si solo falta el programa; si no hay pruebas, **no se sabe**, y
  entonces no se ofrece borrar nada.
- En el caso D, si ReWALL pesa más que la subcapa, se ofrece también un permiso duro como
  alternativa a borrar.

### Salida

- Una estructura (`Diagnosis`): programa, veredicto, filtro y subcapa que deciden, proveedor,
  dueño con sus pruebas, caso, acciones y notas. Se pinta como texto, en español o inglés, o como JSON
  (`--json`), que usarán los tests y el servicio.
- Ejemplo del texto que se busca para el caso amwall:

  ```
  Java (java.exe) no tiene internet.

    Programa     Java(TM) Platform SE binary · Oracle America, Inc. (firmado)
                 C:\Program Files\Java\jdk-21\bin\java.exe
    Lo bloquea   el filtro «amwall default-catch-all», del programa amwall,
                 que NO está instalado (no tiene servicio y su carpeta ya no existe).
    Por qué gana bloqueo duro en la subcapa «amwall sublayer», de peso 0xFFFE,
                 por encima de todas las de Windows: ninguna regla de otro
                 cortafuegos con menos peso puede ganarle.
    Otros sí     amwall dejó 172 permisos «Allow <programa>.exe» (curl, node,
                 winget…); java.exe no está entre ellos.

    Qué se puede hacer
      1. Borrar las 472 reglas que dejó amwall, con copia previa (fase 4).
      2. Ver los detalles: rewall why java --details
  ```

- El texto que da hoy `render_text` para CA1 está en
  `tests/golden/wfp/2026-12-18-amwall/java-evento.txt`. Cambios frente al ejemplo, para que lo
  entienda quien no sabe qué es WFP: explica qué es una subcapa y un bloqueo duro, añade la
  conexión y una fila "ReWALL" (si una regla suya podría ganar) y deja dos espacios tras las
  etiquetas. "Otros sí" llegó con el paso 9 (prompt 08); la identidad del programa llega con
  el prompt 10 y "Ver los detalles", con la CLI (prompt 13).
- Sin evento (CA2 y CA3, prompt 08), el texto añade "Resultado" (veredicto por IPv4 e IPv6),
  "Lo permite" si tiene paso y "Excepciones" (filtros dudosos que cambiarían el veredicto).
  Golden: `java-estatico` y `curl-estatico`.

### Criterios de aceptación de la fase 1

- **CA1 — Caso amwall, con evento.** Con el fixture anonimizado del 2026-12-18 y un evento
  `CLASSIFY_DROP` de `java.exe` (`filterId` 90255, `ALE_AUTH_CONNECT_V4`), el diagnóstico
  nombra el filtro `amwall default-catch-all`, el proveedor amwall sin `serviceName`, la
  subcapa de peso `0xFFFE` (por encima de todas las de Windows), el bloqueo duro, el dueño
  "no instalado" (con un `SystemProbe` falso en el que su carpeta no existe), el caso D y la
  acción de borrar sus 472 filtros, su subcapa y su proveedor. Se compara con un *golden* en
  `tests/golden/`.
- **CA2 — Caso amwall, sin evento.** `why java.exe` sobre el mismo fixture llega a la misma
  conclusión por el simulador.
- **CA3 — Los que sí tenían red.** `why curl.exe` sobre el fixture dice que está permitido
  por un filtro "Allow curl.exe" de más peso que el catch-all.
- **CA4 — En vivo (administrador).** En este PC, `rewall why --last` explica los descartes
  reales del Firewall de Windows ("Query User", callouts "Port scan") como caso A o E, y el
  ruido sale aparte.
- **CA5 — De punta a punta (test de administrador).** En una sesión dinámica con el
  proveedor y la subcapa de los tests, un filtro de bloqueo para `192.0.2.1:9`; una conexión
  da 10013 y `rewall why --last` encuentra ese filtro y lo atribuye al proveedor de los tests.
- **CA6 — Rapidez.** Cada diagnóstico tarda menos de 1 s; el tiempo se mide y se anota.

### Criterios de aceptación de la fase 2

Salen de los requisitos de la fase y de las decisiones D18 a D20. Se comprueban en el prompt 33.

- **CA7 — Un solo aviso.** Un programa bloqueado por un filtro de los tests que reintenta sin
  parar produce un único aviso, que nombra el programa, el filtro y su proveedor, y una única
  entrada en el historial con las veces que ocurrió (R13–R15).
- **CA8 — Historial.** Sobrevive a reiniciar el servicio, respeta su límite (D21) y cada usuario
  ve solo lo suyo y lo del sistema (R17, D19).
- **CA9 — Solo la interfaz cambia algo.** Un proceso que no es el `rewall-ui.exe` instalado no
  consigue ningún cambio por el pipe, desde la red no se conecta nadie y un servidor falso no
  engaña al cliente (R30).
- **CA10 — Consumo.** El servicio y la bandeja cumplen R35, medidos en reposo y después de una
  ráfaga de descartes.
- **CA11 — Idioma.** Menú, avisos, ventana y CLI salen enteros en español o en inglés según el
  Windows del usuario (R42).
- **CA12 — Aspecto.** Bandeja, avisos y ventana, mirados en claro y oscuro en Windows 11 y en
  Windows 10 22H2 (R33, R39, D20).
- **CA13 — Salida limpia.** `rewall service uninstall` no deja servicio, procesos, carpetas,
  claves de registro ni avisos, y la recogida de eventos queda como estaba.

## Arquitectura

### Piezas

```
rewall-ui (bandeja, por usuario)  ──named pipe──►  rewall-service (LocalSystem)
rewall (CLI)  ──────────────────────────────────►        │
   │ fase 1: lee WFP él mismo (administrador)            │ lee y escribe WFP,
   │         o una copia de show state                   │ se suscribe a los eventos
   ▼                                                     ▼
rewall-diag (motor, Rust puro) ◄── rewall-model (tipos) ──► rewall-sys (unsafe: WFP, rutas,
rewall-netsh (XML de netsh) ──────────►                     firma, servicios, registro)
```

| Crate | Qué es | Fase |
| --- | --- | --- |
| `rewall-model` | Tipos puros: capas (tabla GUID → nombre), proveedores, subcapas, filtros, condiciones, acciones, flags, eventos y el *trait* `SystemProbe`. Sin Windows ni `unsafe` | 1 |
| `rewall-netsh` | Lee un XML de `netsh wfp show state` (recortando la basura del final) y lo convierte al modelo | 1 |
| `rewall-diag` | Motor de diagnóstico, simulador de arbitraje y tabla de proveedores conocidos. Pregunta al sistema solo a través de `SystemProbe` | 1 |
| `rewall-sys` | El único crate con `unsafe`: WFP (leer en la fase 1; escribir desde la 3), eventos, rutas NT, versión y firma de archivos, servicios y registro, y `LiveProbe` (el `SystemProbe` real). Handles y memoria con `Drop` | 1 |
| `rewall-cli` | Binario `rewall` | 1 |
| `rewall-ipc` | Protocolo del named pipe: mensajes, serialización y versión | 2 |
| `rewall-service` | Servicio de Windows | 2 |
| `rewall-ui` | Bandeja, avisos y, más adelante, la ventana | 2 |
| `rewall-tests` | La carpeta `tests/` como crate: `integration/` (siempre) y `admin/` (con la *feature* `admin-tests`), ver `tests/README.md` | 1 |

El código de la prueba de concepto `wfp-read` se portó a `rewall-sys`; su rama no se fusionó y
se borró al cerrar la fase 1 (`SKILLS.md`, "Prueba de concepto `wfp-read`").

### CLI (fase 1)

```
rewall why <programa> [--to ip[:puerto]] [--tcp|--udp] [--details] [--json]
rewall why --last [<programa>]       descartes del registro de WFP
rewall why --watch [<programa>]      se suscribe y explica cada descarte en el momento
rewall status                        proveedores, subcapas y huérfanos; recogida de eventos
rewall log [<programa>] [--json]     historial de bloqueos del servicio
--state <state.xml>                  analiza una copia de netsh en vez del sistema
rewall service install | uninstall   desarrollo (fase 2): instala o quita ReWALL
```

En la fase 1 la CLI lee WFP ella misma y necesita una consola de administrador (salvo con
`--state`). Desde la fase 2 (prompt 29), con el servicio en marcha, `status`, `why <programa>` y
`why --last` se lo preguntan por el pipe **sin administrador**, `why --last` usa su historial y `log` lo
lista; sin servicio, todo va como antes (`log` necesita el servicio). La salida dice de dónde vienen los
datos. El servicio no abre la ruta que se le manda: el nombre, la firma y la versión del programa los pone
`rewall` con los permisos de quien pregunta. La CLI no puede cambiar nada (R30).

Hecha en el prompt 13 (`crates/rewall-cli`): la lógica está en la biblioteca
(`rewall_cli::run(args, salida, errores, sistema)`, con el *trait* `System` para testearla con
un PC falso) y `main.rs` solo le pasa `LiveSystem`. Códigos de salida: 0 hecho (también si el
programa está bloqueado), 1 no se pudo leer WFP, la copia o el registro, 2 uso incorrecto,
3 hace falta administrador, 4 programa no encontrado y 5 programa ambiguo. `--details` añade
la sección "Detalles" (claves, identificadores, pesos, pruebas y lo que decide cada subcapa) y,
con `--last` y `--watch`, el ruido agrupado; sin él, el texto ofrece "Ver los detalles" como lo
último de "Qué se puede hacer". `--watch` explica entero como mucho 3 bloqueos por programa y minuto (30
entre todos, en texto); del resto dice cuántos son (prompt 34i). `status` sale de `rewall_diag::status_report`. Todo sale en español o
en inglés, según Windows (prompt 19): el idioma lo da `System::lang`.

### Servicio (fase 2)

- `rewall-service.exe`. Ser un servicio, y crearlo y borrarlo, está en `rewall_sys::service`; qué se instala y
  cómo, en `rewall_service::setup` (prompt 24).
  - Cuenta LocalSystem con **un solo privilegio**, `SeChangeNotifyPrivilege` (D7), y su propio SID
    (`S-1-5-80-…`). Arranca con Windows, después de `BFE`.
  - Si falla o se cae, Windows lo reinicia a los 5 s, a los 30 s y, desde la tercera vez, a los 5 min. Un
    día sin fallos y vuelve a empezar.
  - `rewall service install` y `uninstall` (desarrollo; el instalador es de la fase 5): copian
    `rewall-service.exe` y `rewall.exe` a `%ProgramFiles%\ReWALL`, crean el servicio y lo arrancan, y lo
    contrario. Instalar es todo o nada. Quitar solo toca un servicio que ejecuta el programa de ReWALL y
    una carpeta que no es un enlace. Un programa en marcha desde la carpeta no impide quitar el servicio:
    solo queda su archivo, se dice, y repetir la orden termina.
- **Vigila los descartes** (`rewall_service::watch`, prompt 25): los recibe, separa el ruido, los agrupa y
  explica cada grupo una vez. Lo que explica, y lo que se repite después, va al historial.
  - **La identidad es la del archivo que había al descartar** (`SystemProbe::file_stamp`, prompt 34e): si se
    creó, cambió o ya es otro, sale como desconocida, y lo que se repite desde otro archivo se explica aparte.
    Se lee en un hilo propio, sin dejar de recibir.
  - De un filtro que no está en lo leído de WFP, pregunta por él al llegar el descarte: solo dice que ya no
    existe si WFP lo confirma, y si existe lo guarda, por si desaparece antes de explicarlo.
  - El estado entero solo se lee antes de explicar algo, si tiene más de 60 s o le falta un filtro. En reposo
    no se lee, y el ruido no pregunta nada.
  - Topes: 1024 grupos y 4 MiB; 512 en espera y 2 MiB, por turnos entre usuarios y entre sus programas (en cada
    turno, primero los instalados); y
    un 10 % de un núcleo, con 2 s seguidos después de un rato en reposo. Lo que se pierde o no se puede
    explicar se cuenta (`Health`), y un bloqueo sin explicar tiene otra oportunidad si se repite.
  - Cada 30 s comprueba que WFP responde. Si no, vuelve a conectar a 1 s, 2 s, 4 s… hasta 1 min, y empieza
    de cero: BFE da otros números a los filtros. **Parar BFE para también ReWALL**, que depende de él, y
    Windows no lo arranca después: hay que arrancarlo o reiniciar el PC.
  - En reposo gasta 2,9 MB y un 0,04 % de un núcleo; después de una ráfaga, 4,6 MB (R35).
- **Guarda su propio historial** (`rewall_service::history`, prompt 26), limitado a 30 días o 10 MB (D21), en
  `%ProgramData%\ReWALL\`, con ACL solo para SYSTEM y Administradores.
  - Una entrada por usuario, programa y causa (D27), con las veces, la primera y la última. La explicación es la
    última. Otro archivo en la misma ruta, con otra identidad, es otra entrada. Sobrevive a reiniciar el servicio, y sigue sumando en la misma entrada.
  - Archivos `history-<n>.jsonl`, una línea JSON por bloqueo, cada uno de un solo usuario. Se escribe cada minuto
    y al parar: si se va la luz, se pierde como mucho el último minuto. Lo cortado o corrupto se salta y se cuenta.
  - Si no cabe algo, se va el archivo más antiguo **del usuario que más ocupa**: otra cuenta no puede echar el
    historial de los demás con programas inventados.
  - El número de un bloqueo es la hora (en unidades de 100 ns, sin retroceder): no dice cuántos de otros ha
    habido en medio.
  - Con el disco lleno sigue en memoria (2 MiB) y se escribe cuando hay sitio.
  - **La carpeta** se crea de una vez con su dueño y su ACL. Si ya existe y no es exactamente así, o es un enlace,
    no se usa ni se toca: el historial queda solo en memoria, y `status` lo dirá (`StatusReport::history`; se lo
    pregunta al servicio desde el prompt 29). Cualquier usuario puede provocarlo creándola antes que ReWALL.
  - `rewall service uninstall` la borra. Si un administrador le añadió permisos con el Explorador, borra solo los
    archivos del historial, y la carpeta si se queda vacía: podría ser la de otro programa con el nombre cambiado.
  - Con el historial lleno, el servicio ocupa 5,8 MB (R35).
- Comprueba que la recogida de eventos está activa y, si no, la activa. Antes lo anota en su clave del
  registro (`Parameters\EventCollectionWasOff`), y al quitar ReWALL queda apagada. Es lo único que
  escribe en WFP en esta fase: no cambia las palabras clave (afectan a todo el sistema).
- **Decide cuándo avisar** (`rewall_service::alerts`, prompt 27). `desk` junta historial y avisos.
  - Un aviso por entrada del historial (usuario, programa y causa, D27), la primera vez. Si sigue, la cuenta se pone
    al día, como mucho cada minuto, sin otro aviso.
  - Espera 2 s para juntar los que llegan a la vez: hasta 2, cada uno; más, un resumen que nombra 32 y cuenta el
    resto. Como mucho 3 avisos por minuto y usuario.
  - Los de entrada no avisan (D28). Silenciar es de cada usuario (256 programas y 128 KiB).
  - Lo avisado no se repite tras reiniciar. Lo silenciado, lo que no dio tiempo y lo que un resumen solo contó se
    recuerda (1024 y 256 KiB, repartidos entre usuarios) y sale si se repite. Va a `alerts.json`, junto al historial
    (menos de 4 MiB, fuera de los 10 MB de D21).
  - **Nadie esconde el de otro** inventando programas: al explicar y al nombrar van primero los instalados (Archivos
    de programa y los de `System32`), y de cada editor uno antes que el segundo de otro. **Límite que queda**: entre
    programas de una misma cuenta, uno sin firmar y fuera de esas carpetas puede quedarse sin explicar (se cuenta en
    `Health::unexplained`) o solo contado en el resumen mientras dure la inundación.
  - Entregarlos a la bandeja le toca al prompt 28. Un aviso del sistema o de programa desconocido queda
    pendiente para cada usuario que no lo haya recibido.
- Desde la fase 3, gestiona las reglas: la configuración de ReWALL es la fuente de verdad y,
  al arrancar, el servicio **reconcilia** WFP con ella (crea lo que falte y borra lo suyo que
  sobre).

### Named pipe (fase 2)

- `\\.\pipe\ReWALL`, creado por el servicio con `PIPE_REJECT_REMOTE_CLIENTS` y una ACL: SYSTEM
  y Administradores, control total; usuarios interactivos (`S-1-5-4`), lectura y escritura;
  nada para la red.
- **Verificación del cliente** para las órdenes que cambian algo: `GetNamedPipeClientProcessId`
  → la ruta del ejecutable debe ser la de `rewall-ui.exe` instalado en `%ProgramFiles%` (solo
  lo escriben los administradores) y, si hay firma, la firma de ReWALL; la sesión del cliente
  debe ser la activa. Las consultas de solo lectura se aceptan de cualquier usuario
  interactivo, y cada uno ve solo lo de sus programas y lo del sistema (D19).
- **Límite conocido**: un programa malicioso con la misma cuenta del usuario podría manejar la
  ventana de ReWALL. Se documenta (ver D11).
- Solo un trabajo caro (estado o explicar) a la vez, repartido entre usuarios: lo primero de cada uno va
  antes que lo segundo de cualquiera.
- Protocolo: JSON con prefijo de longitud y versión (D10), en `rewall-ipc`. Viajan datos, no
  frases: el idioma lo pone quien los enseña. El servicio nunca abre una ruta que le mande un
  cliente. Hecho en el prompt 21:
  - Los dos lados dicen su versión y, si no es la misma, el cliente pide actualizar. Después, cada
    petición tiene su respuesta, en orden; tras suscribirse, la conexión solo lleva avisos.
  - Un cambio llega como `UnverifiedChange` y no se puede leer sin un `VerifiedClient`. En esta fase
    solo se silencia y se deja de silenciar un programa.
  - Topes: saludo, 1 KiB; petición, 128 KiB; respuesta o aviso, 2 MiB; texto, 96 KiB; lista, 65 536
    elementos; 32 niveles, y 100 entradas por página. Cabe la ruta más larga de Windows.
- **El pipe**, en `rewall-sys` (`rewall_sys::pipe`). Hecho en el prompt 22:
  - El servidor crea a la vez todas sus instancias (32, y 8 por usuario) y las reutiliza: el nombre no
    queda libre mientras vive. Los usuarios interactivos tienen `0x12019b`, sin
    `FILE_CREATE_PIPE_INSTANCE`: no pueden crear instancias.
  - Cada mensaje tiene su tiempo límite, para el mensaje entero, y la parada corta cualquier espera.
  - `Peer::verify_ui` da el `VerifiedUi` que exigen los cambios: sesión activa, el mismo archivo y en el
    mismo sitio que el `rewall-ui.exe` instalado, firmado como el servicio (o los dos sin firmar) y en
    marcha. La carpeta de instalación es la del propio servicio.
  - El cliente comprueba el dueño del pipe (SYSTEM o Administradores) **y** que su servidor es el
    proceso del servicio. El número de proceso solo no basta, porque se reutiliza.
  - Probado con un servidor elevado y clientes sin administrador (prompt 23). El tope por usuario solo
    cuenta las conexiones ya aceptadas, así que un programa que conecta sin parar compite por los huecos:
    por eso el cliente insiste cuando queda uno. Y el servicio mantiene abierto `rewall-ui.exe`, para que
    nadie lo abra en exclusiva e impida comprobarlo. El rechazo de la red está sin probar en este PC, que
    tiene SMB deshabilitado: se probó en Windows 10, en el prompt 33.

### Bandeja y ventana (fase 2 y 5)

- Una parte residente mínima: icono de bandeja (`Shell_NotifyIconW`) y avisos *toast* (WinRT,
  con un AUMID registrado ⚠️). Arranca con la sesión del usuario.
- **La bandeja, hecha en el prompt 30** (`crates/rewall-ui` y `rewall_sys::ui`):
  - Estados: funcionando, con bloqueos nuevos (hasta que se cierra el menú; a partir de 99, «más de 99») y
    servicio parado, que no responde o de otra versión. Mientras no se sabe, tampoco parece que va bien.
  - Conexión: una suscrita a los avisos, que se rehace a 1, 2, 4… 30 s, y cada 30 s una pregunta barata en
    otra: un servicio colgado se dice en ese plazo.
  - El menú propio (D23) tiene estado, «Abrir ReWALL» y «Salir»; con ratón, teclado y UI Automation, y con
    contraste alto, los colores del usuario. El clic izquierdo y la tecla Intro abren la ventana.
  - `rewall service install` la copia y la deja en `HKLM\…\Run`; `uninstall` la cierra y borra su arranque
    y lo que Windows apuntó de su icono en los usuarios con sesión.
  - Medido: 11,4 MB (1,4 de *working set* privado) y 17,3 tras abrir el menú, sin crecer; 16 ms de CPU en 60 s.
- **Los avisos, hechos en el prompt 31** (`rewall_ui::toast` y `rewall_sys::ui`):
  - Sin empaquetar: AUMID `ReWALL` y su activador COM en `HKLM`, que escribe `rewall service install` y
    quita `uninstall` (con los avisos que queden). Un clic llega a la bandeja; si no está en marcha, Windows
    la arranca.
  - Qué dicen: programa, quién lo bloquea y, si se sabe, que su dueño ya no está (con su certeza), el
    filtro y, si no casa por las mayúsculas, que hay un permiso que Windows no aplica (D14). El editor, solo
    con firma válida. Más de una vez, el pie se pone al día sin volver a enseñarlo.
  - Un aviso por programa (misma etiqueta: el nuevo sustituye al anterior) y un solo resumen. "No molestar"
    lo aplica Windows: ningún aviso pide saltárselo.
  - Botones: "Ver por qué" (abre la ventana con ese bloqueo, igual que pulsar el aviso) y "Silenciar este
    programa". Un resumen abre la ventana sin elegir ninguno. Permitir y bloquear, en las fases 3 y 4.
- Los botones que dejen pasar tráfico **no actúan desde el aviso**: cualquier programa del usuario puede
  llamar al activador (N2). Abren la ventana y se confirman en ella (fases 3 y 4).
- En las fases 3 y 4, los avisos ofrecen además "Permitir siempre", "Permitir hasta reiniciar" y
  "Mantener bloqueado".
- La ventana, en **Slint** (D1), se abre bajo demanda como otro proceso del mismo
  `rewall-ui.exe`; al cerrarla, termina y devuelve su memoria. En la fase 2 es mínima y de solo lectura ("Por qué" y la lista de bloqueos, D18); la completa (reglas,
  registro) llega en la fase 5.
- **La ventana mínima, hecha en el prompt 32** (`rewall_ui::browse`, `ui/window.slint`, `rewall_sys::ui`):
  - Lista de bloqueos (el `id` más alto primero, como `rewall log`) con búsqueda, y del elegido la misma
    explicación que `rewall why --last` (las dos salen de `rewall_diag::explanation`). Silenciar y dejar de
    silenciar, en la fila elegida. Acciones de fases futuras, como texto.
  - `rewall-ui.exe --window [<número de bloqueo>]`: lo abren el aviso, el icono (clic o Intro) y "Abrir
    ReWALL". Una sola por sesión: la segunda le pide a la primera que enseñe el bloqueo.
  - En claro u oscuro según Windows, en caliente; contraste alto con los colores del usuario; sin OpenGL 2,
    Slint dibuja por CPU. "Acerca de" con `AboutSlint` en el botón del menú principal.
  - Medido (`release`, Windows 11, 100 %): unos 83 MB la ventana (29 dibujando por CPU) y 14,5 MB la bandeja.
- **Aspecto (R39)**: lo más moderno posible. Los avisos *toast* ya tienen el aspecto del
  sistema; el menú de la bandeja y la ventana deben seguir el estilo de Windows 11 (Fluent,
  modo claro y oscuro, Mica solo en Windows 11) y no parecer una aplicación Win32 antigua. A eso
  se suman el logo, el estilo oscuro propio y los fondos para elegir (R43, R44).
  Antes de dar por buena una pantalla, se mira en los dos modos, en Windows 11 (D33).

### Reglas en WFP (fase 3)

- Proveedor y subcapa de ReWALL con los GUID fijos de `CLAUDE.md`; peso de la subcapa en D4.
- **Permitir** es blando por defecto (no anula lo que bloqueen otros por debajo); **forzar**
  es un permitir duro (`CLEAR_ACTION_RIGHT`) que solo se crea cuando el diagnóstico lo pide y
  el usuario lo confirma (D6). **Bloquear** es duro.
- Lista blanca: un bloqueo general en la subcapa de ReWALL con menos peso que los permisos.
- Lo imprescindible (loopback, DHCP, DNS del sistema): permisos con el máximo peso dentro de la
  subcapa de ReWALL.
- "Hasta reiniciar" = filtro **estático** (ni persistente ni dinámico): Windows lo quita al
  reiniciar. "Durante X minutos": el servicio lo borra al vencer.
- Por servicio: condición con el SID del servicio ⚠️. Por app de la Store: `ALE_PACKAGE_ID`.
- Por programa: `ALE_APP_ID`, con la ruta **como la escribe el kernel** (D14), no como la dan
  `FwpmGetAppIdFromFileName0` ni `dos_to_nt_path`: con letras no ASCII (`Ñ`, `Ж`) esas reglas
  no casan nunca. Con test de administrador: la regla de un programa en una carpeta con `Ñ` lo
  permite de verdad. Falta decidir de dónde sale la forma del kernel para las letras fuera de
  los alfabetos comprobados (por ejemplo, del `appId` del propio descarte).

### Seguridad y salida limpia (fase 3)

- `rewall remove-all` borra filtros, subcapa y proveedor de ReWALL sin depender del servicio.
- **Comando de emergencia** (D12), que funciona aunque ReWALL no arranque.
- Copias antes de tocar nada ajeno: `%ProgramData%\ReWALL\backups\AAAA-MM-DD_HHMMSS\`, con
  `show state`, `show filters` y la definición completa de cada filtro tocado (para poder
  reactivarlo con la misma clave).

## Decisiones abiertas

Cada una con la recomendación actual (o lo ya aprobado) y cuándo se cierra. Las que el
usuario aprobó con el plan y solo falta comprobar dicen "Aprobada".

| # | Decisión | Recomendación | Se cierra |
| --- | --- | --- | --- |
| D2 | Instalador: MSI con WiX, Inno Setup o `rewall install` propio | MSI con WiX: instala el servicio de forma estándar y la desinstalación ejecuta `rewall remove-all` | Fase 5 |
| D3 | Firma de los ejecutables: certificado comercial, firma en la nube de Microsoft o sin firma (SmartScreen avisará) | Se publica (D8): conviene firmar, para que Windows no avise al descargarlo e instalarlo. Se elige cómo en la fase 5 | Fase 5 |
| D4 | Peso de la subcapa de ReWALL | **Aprobada**: `0xFFFF`, por encima de todo lo visto (Windows llega a `0xC000`; amwall usaba `0xFFFE`). Si otro usa también `0xFFFF`, el orden no está definido: el diagnóstico lo detectará y lo dirá | Fase 3, tras el test de arbitraje |
| D5 | `serviceName` del proveedor de ReWALL = su servicio | **Aprobada**: sí. Si el servicio se deshabilita o desaparece sin limpiar, BFE deja de aplicar sus filtros persistentes al arrancar ⚠️. Es la red de seguridad contra la basura, y además un comando de emergencia | Fase 3, con una prueba con reinicio |
| D22 | Cómo se actualiza ReWALL desde GitHub (R45): dónde se publica, cuándo se busca y quién guarda la clave de firma | Un botón "Actualizar" siempre, y una búsqueda automática **apagada de fábrica** que el usuario puede encender (R32). La ventana descarga; el servicio, que nunca se conecta, comprueba la firma y que la versión sea mayor sobre su propia copia, y la instala. De un repositorio privado no se puede descargar sin un token: hace falta uno público, o abrir este (D13) | Fase 5, prompt 90 |
| D13 | Licencia y si el repositorio pasa a ser público | Se publica el `.exe` (D8); el código, a decidir. Condiciona las actualizaciones (D22). Si se porta código de terceros (por ejemplo, de simplewall), su licencia condiciona la de ReWALL ⚠️ | Fase 5 |

## Decisiones tomadas

| Fecha | Decisión | Motivo |
| --- | --- | --- |
| 2026-12-18 | Todo el código propio en Rust y **sin driver de kernel** (solo la API de usuario de WFP) | Rendimiento, bajo consumo y no tener que firmar drivers |
| 2026-12-18 | Repositorio privado `BRKS3C/ReWALL`, trabajo en ramas y fusión a `main` solo con tests verdes | Misma forma de trabajar que ProDOCS |
| 2026-12-18 | Desinstalar ReWALL borra todos sus objetos de WFP; nunca se tocan filtros ajenos sin confirmación y sin copia | Lección del incidente con amwall y simplewall |
| 2026-12-18 | Crate `windows` (0.101 en el prototipo) para WFP, servicio y avisos; nada de crates envoltorio de terceros para esto | Lo pide la especificación; el prototipo ya funciona con él |
| 2026-12-18 | Solo `FwpmNetEventEnum5` y `FwpmNetEventSubscribe4`, sin alternativas para versiones viejas | Windows 10 22H2 y Windows 11 los tienen (desde 1809) |
| 2026-12-18 | El estado de WFP se lee de la API o de `show state`, nunca de `show filters` | `show filters` oculta filtros (faltaban 6 de amwall) |
| 2026-12-18 | No fiarse del registro de eventos de WFP: suscripción (`--watch` y el servicio) y análisis estático | Es circular, de 100–150 eventos, y se vacía al reiniciar |
| 2026-12-18 | El motor de diagnóstico es Rust puro sobre un modelo propio, alimentado por la API o por XML de netsh, y con las comprobaciones del sistema detrás de un *trait* | Testeable con el fixture amwall sin administrador |
| 2026-12-18 | La fase 1 es una CLI de solo lectura, sin servicio | Útil desde el primer día y sin riesgo |
| 2026-12-18 | "Desactivar" un filtro ajeno es guardar su definición completa y borrarlo | WFP no sabe desactivar filtros |
| 2026-12-18 | ReWALL no cambia las palabras clave de la recogida de eventos | Afectan a todo el sistema y lo que ReWALL necesita ya se registra por defecto |
| 2026-12-18 | **D6**: permitir es blando por defecto; "forzar" (permitir duro) solo cuando el diagnóstico lo pide y el usuario lo confirma | Que ReWALL no anule en silencio el *kill switch* de una VPN ni el Firewall de Windows |
| 2026-12-18 | **D11**: borrar o desactivar filtros ajenos se confirma en la ventana de ReWALL, sin UAC ni contraseña, siempre con copia previa. Se documenta el límite del malware con la misma cuenta | El servicio ya tiene los permisos; el usuario no quiere avisos de UAC |
| 2026-12-18 | **D12**: comando de emergencia en tres niveles: `rewall remove-all` (sin servicio); `rewall-rescue.ps1` (ASCII, en la instalación y en el repositorio), que borra por GUID con P/Invoke; y, si D5 se confirma, deshabilitar el servicio y reiniciar. Se implementa en la fase 3, antes del primer objeto persistente, y se documenta en `CLAUDE.md` y `SKILLS.md` | Salir limpio aunque ReWALL no arranque |
| 2026-12-18 | Crates del workspace: `rewall-model`, `rewall-netsh`, `rewall-diag`, `rewall-sys`, `rewall-cli` y `rewall-tests` en la fase 1 (ver "Arquitectura") | Separar lo puro (testeable sin administrador) de lo que llama a Windows |
| 2026-12-18 | **R39**: la interfaz tiene que verse lo más moderna posible (estilo Windows 11) | Petición del usuario: que no quede fea |
| 2026-12-18 | **R40**: revisión de seguridad de cada cambio que la pida (`cargo audit` y revisión del diff), anotada en el informe de tests | Petición del usuario: que todo esté en orden |
| 2026-12-18 | En el modelo, las claves de capas, subcapas, proveedores, campos y callouts son `Key`: un `Guid` o, si la fuente solo dio un nombre que no está en la tabla de `fwpmu.h`, ese nombre (`Key::Unknown`). Los nombres de la tabla se convierten en su GUID, así que la API y netsh dan la misma clave. Lo mismo con flags (`Flags::unknown`), acciones, comparaciones y valores (`Unknown`) | `netsh` escribe nombres en vez de GUID; leer un estado nunca debe fallar por un valor nuevo (en Windows 11 26300 ya aparece la flag `HAS_FILTER_ORIGIN`, que el SDK 26100 no trae) |
| 2026-12-19 | Los GUID fijos de ReWALL y de los tests, y el peso `0xFFFF` de su subcapa, viven en `rewall_model::identity`, con un test que los compara con `CLAUDE.md` | Los necesitan el diagnóstico, `rewall-sys` y el servicio; un solo sitio evita copias que diverjan |
| 2026-12-19 | `SystemProbe` gana `nt_to_dos_path` y **nunca toca la red**: con una ruta que no es de una unidad local responde que no lo sabe | El dueño se comprueba con rutas sacadas de filtros ajenos; abrir una ruta UNC desde el servicio entregaría la autenticación del equipo a otro servidor |
| 2026-12-19 | Simulador: el veredicto de cada capa es el del **caso general** y los filtros dudosos que lo cambiarían van como **excepciones**; *depende* solo si decide un callout o empatan filtros que harían cosas distintas. Un callout empatado con un filtro normal no decide (ver "Simulador de arbitraje") | Con *depende* en cuanto hay un filtro dudoso antes, `curl.exe` (CA3) saldría *depende* por los `spy_<ip>` de amwall y `java.exe` (CA2) por el callout TCP templates, que empata con el catch-all; el evento real del 2026-12-18 citó el catch-all |
| 2026-12-19 | `Diagnosis` es serializable y lleva los pasos 1–8 y 10 por separado (capa, filtro, subcapa, proveedor, fuerza, arbitraje, dueño con pruebas, caso, acciones y notas); se pinta con `render_text` y `render_json`. **Desde el prompt 18 son datos sin frases en ningún idioma**: notas (`Note`), motivos (`ProbeReason`, `SignatureReason`) y nombres que pone ReWALL (`OwnerName`), que redacta quien los enseña, en su `Lang`. Hay dos JSON: el de `serde`, con esos datos, que va por el pipe y se vuelve a leer, y el de `render_json` (`DiagnosisJson`), con los textos, para `--json`. Reglas de los casos en "Casos y lo que ReWALL dice y ofrece" | Lo usan los tests (golden), la CLI y el servicio por el pipe |
| 2026-12-19 | **D8**: ReWALL **se publicará**: un `.exe` para que lo use quien quiera, no solo el usuario. Requisito R41 | Decisión del usuario. Afecta a la firma (D3), el idioma (D9), la licencia y el repositorio (D13) |
| 2026-12-19 | **D9**: la interfaz y los textos de ReWALL, en **español e inglés**, según el idioma de Windows. Requisito R42 | Decisión del usuario, por publicarlo (D8) |
| 2026-12-20 | **R40** con la skill **`security-audit`** de Cloudflare: *diff review* de cada cambio, `scan-deps.cjs --advisories` (OSV) si cambia `Cargo.lock` y *unit review* (auditoría completa) al cerrar cada fase y antes de publicar, con `THREAT-MODEL.md` en la raíz. Sustituye a `/security-review` y `cargo audit` | Decisión del usuario: todas las búsquedas de vulnerabilidades y auditorías, con esa skill. Su revisión sacó un hallazgo medio en `install.ps1` que `/security-review` había dejado bajo su umbral |
| 2026-12-20 | Argumentos de la CLI con un **analizador hecho a mano**, sin `clap` ni `lexopt` | Medido con la misma gramática y el perfil `release` del workspace: a mano 129 KiB, `lexopt` 147 KiB, `clap` (derive) 578 KiB. La gramática es pequeña, los mensajes salen en español (los de `clap` están en inglés) y no añade dependencias que revisar (prompt 13) |
| 2026-12-20 | `rewall why <nombre>` busca el programa **como Windows**: primero el `PATH` (el primero que exista) y "App Paths"; solo si eso no da nada, las rutas `ALE_APP_ID` de las reglas y los descartes recientes. Varios en el mismo nivel: se listan y se pide la ruta (código 5). Los demás con el mismo nombre se citan en una nota, y uno elegido solo por las reglas o los descartes lleva un aviso para comprobar su ruta. En una copia, si sus reglas tienen el mismo programa en otro volumen, se usa la ruta de la copia | Con todos los niveles juntos, `rewall why curl` sería siempre ambiguo en un PC con Git; el `PATH` es lo que ejecuta la consola. Las reglas y los descartes los escriben otros (P1, P3 en `THREAT-MODEL.md`): de ahí el aviso (revisión de seguridad del prompt 13) |
| 2026-12-20 | La CLI escribe en **UTF-8** y deja la consola a la biblioteca estándar de Rust, que escribe en UTF-16 (`WriteConsoleW`) cuando la salida es una consola; no cambia el código de página. Los textos de fuera se limpian antes de imprimirlos (`rewall_diag::display_text`, `json_for_terminal`) | Comprobado en PowerShell 5.1 (página 850) y en Windows Terminal. Cambiar el código de página afectaría a la consola del usuario después de salir; al redirigir, PowerShell 5.1 necesita `[Console]::OutputEncoding = UTF8` (lo dice la ayuda) |
| 2026-12-20 | **R08**: importa un descarte con `appId` en `ALE_AUTH_CONNECT`, `ALE_AUTH_RECV_ACCEPT`, `ALE_RESOURCE_ASSIGNMENT` o `ALE_AUTH_LISTEN` (v4 y v6) o uno por capacidad con programa; es ruido, con su motivo, lo que no es un descarte, el *port scan*, el descubrimiento de la red local que entra (SSDP, mDNS, LLMNR, NetBIOS, WS-Discovery, multicast y broadcast), lo que no trae programa y lo que lo trae en otra capa; ante la duda, importa. Los repetidos se agrupan por programa, filtro y destino (el ruido, sin destino), y con la tabla llena sale el grupo visto hace más tiempo, primero el ruido (`rewall_diag::classify_event`, `DropGroups`) | Prompt 12 y su revisión de seguridad: en este PC el registro era casi todo *port scan* del Firewall de Windows, y un escaneo de puertos no puede esconder un descarte que importa |
| 2026-12-22 | El simulador compara el `ALE_APP_ID` con `rewall_diag::appid`: *sí* si casan sin mayúsculas ASCII y sin letras que Windows pueda plegar, *depende* si solo casan con ellas, *no* si no casan ni así. Nunca con la minúscula Unicode de Rust. Para saber si dos rutas son del mismo programa (`resolve`, `--watch`), `app_id_key` | Auditoría de la fase 1, `X-e45e7450ad`, y un test de administrador: el kernel no escribe el `appId` como `FwpmGetAppIdFromFileName0`, y plegar solo ASCII o con Unicode daría explicaciones falsas (D14) |
| 2026-12-22 | **D14**: WFP compara el `ALE_APP_ID` de un filtro con el `appId` del kernel **byte a byte**. El simulador pasa la ruta de la consulta a como la escribe el kernel y la compara tal cual (sustituye a la fila anterior): *no* para la regla con `Ñ`, *sí* para la que lleva `ñ`, y *depende* solo con letras plegables fuera del latín (Latin-1 y Extended-A), el griego y el cirílico. Los filtros de programa de ReWALL (fase 3) llevarán la ruta como la escribe el kernel | Comprobado en vivo (prompt 14c6) con filtros de programa en una sesión dinámica. El usuario aprobó cambiar los dos tests del 14c2 que esperaban *depende* |
| 2026-12-22 | **D15**: una firma cuya raíz solo admite la cuenta del usuario no es válida, y se acepta cómo se reprodujo el fallo: con un almacén de máquina vacío (test unitario), sin instalar un certificado en el almacén del usuario. El test de administrador con la raíz en el registro del usuario queda solo como vigilancia | Decisión del usuario (prompt 14c7; hallazgo `F-49de038701`). Windows exige pulsar «Sí» en un aviso para confiar en una raíz del usuario |
| 2026-12-22 | **D16**: solo se verifica la firma de un ejecutable (PE), y no se pasa además a `WinVerifyTrust` un nombre imposible de abrir | Decisión del usuario (prompt 14c7; `F-0b89bb2e65`, `X-ebf7ebaeff`). Dos tests con un oplock comprueban que con un PE Windows no abre el nombre |
| 2026-12-22 | **D17**: un `.mui` es del mismo firmante si coinciden el DN completo del certificado que firma y la clave de la raíz. No se exige la misma CA intermedia ni el mismo certificado | Decisión del usuario (prompt 14c7; `F-f76bfb6207`). DN y raíz coinciden en 363 de 363 pares de System32, y en 67 de 224 la CA intermedia es distinta: exigirla dejaría en inglés unos 3 de cada 10 programas de Windows |
| 2026-12-22 | **D7**: el servicio se ejecuta como LocalSystem, recortando con `RequiredPrivileges` los privilegios que no use. **La lista, comprobada en vivo (prompt 24): solo `SeChangeNotifyPrivilege`**, el que tienen todos los procesos. Con él y nada más, el servicio abre WFP, lee su estado entero (622 filtros), se suscribe y recibe un descarte provocado: WFP mira la cuenta, no los privilegios. Lo vigila `con_un_solo_privilegio_lee_wfp_y_recibe_los_descartes`. Si una pieza nueva necesita otro, se añade con su prueba | Aprobado por el usuario con el desglose de la fase 2 (prompt 15). WFP, desde la fase 3 también para escribir, funciona con esa cuenta sin configurar nada más |
| 2026-12-22 | **D10**: el pipe lleva mensajes JSON (`serde_json`) con prefijo de longitud y número de versión | Aprobado por el usuario (prompt 15). Se depura fácil y no añade dependencias |
| 2026-12-22 | **D18**: la fase 2 incluye una **ventana mínima de solo lectura**: "Por qué" y la lista de bloqueos. Las reglas y el resto de la ventana siguen en las fases 3 a 5 | Decisión del usuario (prompt 15): sin ella, "Ver por qué" no tendría qué abrir hasta la fase 5 |
| 2026-12-22 | **D19**: por el pipe, cada usuario ve **solo los bloqueos de sus programas y los del sistema**; el administrador elevado, todos. Vale para el historial, los avisos y el estado | Decisión del usuario (prompt 15): en un PC compartido, las rutas de los programas de otro son datos suyos (R32, R41) |
| 2026-12-22 | **D20** (sustituida por D33): la fase 2 se prueba también en **Windows 10 22H2, en una máquina virtual** (prompt 33) | Decisión del usuario (prompt 15): R33 y R39 lo piden y este PC es Windows 11 |
| 2026-12-22 | **D21**: el historial del servicio guarda 30 días o 10 MB, lo que llegue antes | Aprobado por el usuario con el desglose (prompt 15) |
| 2026-12-22 | **D1**: la ventana se hace con **Slint**. La bandeja y los avisos siguen en Win32 nativo, en el mismo `rewall-ui.exe`; la ventana es otro proceso, bajo demanda | Decisión del usuario (prompt 17): quiere un diseño muy moderno, con estilo y fondos propios (R43, R44). Medido, mediana de 7: arranque 209 ms (egui 174, Win32 52), RAM 83 MB (66, 29), `.exe` 11,8 MB (5,9 y 0,3), CPU en reposo 0. La bandeja en ese `.exe` ocupa 13 MB, y 17 tras abrir el menú (R35). Se usa con la licencia gratuita, que obliga a citar a Slint en "Acerca de" (prompt 32) |
| 2026-12-22 | **D23**: el menú de la bandeja es **propio, con acrílico** y aspecto de Windows 11, no el nativo | Recomendación del prompt 17, coherente con el diseño moderno que pide el usuario; él no se pronunció sobre el menú, así que se le confirma con las capturas del prompt 30. El nativo se ve más antiguo y su modo oscuro usa funciones sin documentar; a cambio, al propio hay que darle accesibilidad |
| 2026-12-23 | **D23**, hecha: el menú propio con acrílico. El usuario aprobó de antemano el prompt 30 (dijo «apruebo todo»), antes de ver las capturas | Petición del usuario |
| 2026-12-22 | **D24**: el logo es un **escudo atravesado por un pulso** que acaba en el cursor de una terminal (`assets/logo/`). Verde de marca: `#1EDC7E` en oscuro, con texto `#04140C`, y `#007A41` en claro, con texto blanco | Decisión del usuario, que mandó su lámina; sustituye a la sirena que había elegido Claude por encargo suyo. En la bandeja, el estado lo dicen un disco («!» o «×») y el escudo, que con el servicio parado sale hueco y con el pulso plano: cambia la silueta, no solo el color |
| 2026-12-22 | **D25**: la ventana lleva un **tema propio** (negro verdoso, tarjetas casi opacas con bordes finos en verde, datos técnicos en Cascadia Mono y, si no está, Consolas) y siete fondos: `muro` (**de fábrica**), `radar`, `rejilla`, `circuito`, `lluvia`, `terminal` y `sistema`. `sistema` es el de Windows, en claro u oscuro; los demás van siempre con el tema propio. El **acento es el verde de marca** en todos, no el de Windows. **Ningún fondo se mueve**: cada uno es una imagen quieta, la de las capturas del prototipo, y no hay ajuste de movimiento | Los eligió Claude por encargo del usuario; **que no sean animados es decisión del usuario** (2026-12-22), que cambia la primera versión, en la que se movían con la ventana a la vista. Contraste de 6,6:1 o más en el tema propio y 4,8:1 en el claro; quietos, no gastan CPU ni GPU. `muro` es de fábrica porque cuenta lo que hace ReWALL: paquetes que pasan y paquetes bloqueados. El acento de Windows (lila en este PC) desentona con el verde. Medidas y capturas, en `prototypes/ui/README.md` de `proto/ui` |
| 2026-12-22 | **D26**: la interfaz instalada vale para pedir cambios aunque se lance **a través de un enlace** (simbólico o *junction*). No valen una copia, un enlace duro ni un programa que se cambie después por un enlace | Aprobado por el usuario. El proceso es la interfaz instalada: Windows da su ruta de verdad y el servicio no tiene una forma fiable de distinguirlo. Que no cargue DLL de la carpeta del enlace lo hace la interfaz (prompt 30) |
| 2026-12-22 | **D27**: una entrada del historial es **un usuario, un programa y una causa** (el nombre del filtro, su proveedor, el caso y si entraba o salía). El destino no cuenta: se ve el de la última vez | Elección de Claude (prompt 26), para que la mire el usuario. Un programa sin red prueba con muchos destinos: con una entrada por destino llenaría la lista y echaría lo demás. A cambio, no queda la lista de todos los destinos |
| 2026-12-23 | **D28**: los bloqueos de **entrada** (conexiones que llegan y ponerse a escuchar) **no avisan**: van al historial. Avisan los de salida, los de abrir un puerto y los que no dicen el sentido | Delegada por el usuario (prompt 27: «haz lo que veas mejor para evitar malware»): cualquiera de la red puede provocar bloqueos de entrada, y un aviso invitaría a abrir el puerto. Medido en este PC (de madrugada): en 21 min, 0 avisos con entrantes o sin ellos, y 289 eventos de WFP, todos ruido |
| 2026-12-23 | **D29**: los avisos son de una aplicación sin empaquetar (AUMID `ReWALL` y activador COM en `HKLM`), y desde un aviso solo se puede silenciar: nunca dejar pasar tráfico. La interfaz no arranca con integridad baja y abre a SYSTEM la consulta de su propio proceso | Elección de Claude (prompt 31), sobre la documentación de Microsoft y probado: es la forma de que un clic llegue con la bandeja cerrada. Cualquier programa del usuario puede llamar al activador (N2), así que lo que deje pasar tráfico se confirma en la ventana. Sin lo de integridad y DACL, el clic no funcionaba y un proceso aislado podía dejar sin bandeja al usuario |
| 2026-12-23 | **D30**: con Windows en claro, la ventana usa la **variante clara del tema propio** (mismo dibujo, verde `#007A41`), no el aspecto de Windows | R39 pide claro y oscuro y D25 solo describía el oscuro. Elegido por Claude en el prompt 32 y **aprobado por el usuario** con las capturas |
| 2026-12-23 | **D31**: la página «Apariencia» elige fondo y tema. Tema **Como Windows** (de fábrica: el propio, claro u oscuro según Windows, D30), **Claro**, **Oscuro** y **Modo hacker** (fósforo verde sobre negro, todo en letra de máquina). Con el fondo «El de Windows» los colores son los de Windows 11 y, donde exista, **Mica**. Los ajustes van en `%LOCALAPPDATA%\ReWALL\settings.json` de cada usuario y desinstalar los quita de todos los perfiles. Las celdas de `muro` y el sol de `rejilla` son el escudo del logo (D24). Nombres visibles: «Liso», «Radar de puertos», «El de Windows» | Delegado por el usuario (prompt 32b: «decide lo que veas mejor»). Falta su visto bueno al aspecto |
| 2026-12-23 | **D32**: la biblioteca de C va **dentro** de los `.exe` (`crt-static`, `.cargo/config.toml`) | En un Windows recién instalado no arrancaban sin el redistribuible de Visual C++ (R41). Encontrado en la aceptación (prompt 33) |
| 2026-12-24 | **D33**: **no se prueba más en Windows 10**; todas las pruebas, solo en Windows 11. ReWALL se sigue haciendo para Windows 10 22H2 y 11 (R33), pero lo de Windows 10 queda sin verificar desde esta fecha | Decisión del usuario (2026-12-24). Se borraron VirtualBox, la máquina virtual y la ISO |

## Fases

Ajustadas a lo aprendido en el prompt 02. Cada fase termina con sus criterios cumplidos, sus
tests en verde y su informe en `tests/reports/`.

### Fase 1 — Diagnóstico de solo lectura

**Hecha el 2026-12-22** (prompt 14d): CA1–CA6 cumplidos, auditoría completa con sus 25
hallazgos arreglados e informe en `tests/reports/2026-12-20-feat-fase1-aceptacion.md`.

`rewall why` y `rewall status` explican por qué un programa no tiene red sin tocar nada.
- Cambios respecto a la especificación: además de `--last`, **análisis estático**
  (`why <programa>`) y **suscripción** (`--watch`), porque el registro de WFP es pequeño y se
  vacía al reiniciar; lectura de copias de `show state` (`--state`); filtrado del ruido.
- Hecha cuando se cumplen CA1–CA6.

### Fase 2 — Servicio y avisos

**Hecha el 2026-12-25** (prompt 35): CA7–CA13 cumplidos, auditoría completa con sus 46 hallazgos y su
primitiva arreglados e informes en `tests/reports/` (`2026-12-23-feat-fase2-aceptacion.md`,
`2026-12-24-auditoria-fase2.md`, los `fix-auditoria` del 24 y el 25 y `2026-12-25-cierre-fase2.md`).

- Primero, el prototipo de interfaz que decide D1 (RAM y arranque medidos).
- Antes de los textos de la bandeja y los avisos, separar los textos que ve el usuario para
  traducirlos (R42, D9). Hecho: los del diagnóstico y `status` están en `rewall-diag/src/texts/`
  (prompts 18 y 19), y los de la CLI, en `rewall-cli/src/texts/` (prompt 19).
- Servicio (sin escribir en WFP, salvo activar la recogida si está apagada), historial
  propio, named pipe con ACL y verificación del cliente, bandeja y avisos agrupados y
  limitados, y comandos de desarrollo para instalar y quitar el servicio.
- Ventana mínima de solo lectura: "Por qué" y la lista de bloqueos (D18).
- Desglose aprobado por el usuario el 2026-12-22: prompts 16 a 35, en `prompts/README.md`. El mismo
  día pidió el logo, el estilo y los fondos: hechos en los prompts 17b y 17c (D24, D25), y 32b.
- Hecha cuando un programa bloqueado produce un solo aviso con la explicación, y el servicio
  y la bandeja cumplen R35 (medido): CA7–CA13. **Aceptada en el prompt 33** (2026-12-23), en Windows 11 y
  Windows 10 (`tests/reports/2026-12-23-feat-fase2-aceptacion.md`).
- **Bloques repetidos** (visto en la aceptación de la fase 1; hecho en el prompt 20): los descartes
  de filtros que ya no existen (caso G) se juntan en uno por programa, destino, capa y dirección, que
  suma las veces y dice cuántos filtros eran (`DropGroup::gone_filters`, hasta 64; a partir de ahí,
  "más de 64"). Un filtro que sigue existiendo no se junta con otro. Un filtro solo cuenta como
  desaparecido si la foto de WFP es posterior al descarte: en una anterior puede faltar por ser nuevo.
- **Regla ajena que no casa por las letras de la ruta** (D14, prompt 14c6): si un programa está
  bloqueado y hay un permiso de otro cortafuegos cuya ruta solo se diferencia en mayúsculas
  (`Ñ`/`ñ`), el diagnóstico y el aviso lo dicen: la regla existe, pero Windows no la aplica
  porque compara la ruta letra a letra. Hecho en el diagnóstico (prompt 20): `Note::PermitLetterCase`,
  con la regla, su dueño y la letra. No cambia el veredicto. Se dice de los permisos de la misma capa
  que podrían valer para esa conexión, y solo con letras que está comprobado que el kernel pasa a
  minúsculas. El aviso también (prompt 31).

### Fase 3 — Reglas propias

1. Test de arbitraje en sesión dinámica (los tres casos de `SKILLS.md`, "Desbloquear") →
   cierra D4.
2. Proveedor y subcapa propios, `remove-all` y comando de emergencia (D12), antes de crear
   nada persistente.
3. Reglas en la sesión dinámica del servicio: si el servicio muere, desaparecen.
4. Reglas persistentes, reconciliación al arrancar y `serviceName` (D5); lista blanca y
   negra, lo imprescindible, temporales, por servicio y por paquete.
- Hecha cuando las reglas sobreviven a un reinicio, `remove-all` no deja nada y los avisos
  llevan a permitir o bloquear.
- **Lo aprendido en la fase 2 que la condiciona**:
  - Desde un aviso solo se puede silenciar (D29): cualquier programa del usuario puede imitar el clic.
    «Permitir» abre la ventana y se confirma allí.
  - Los cambios solo se aceptan del `rewall-ui.exe` instalado (R30, D26).
  - Las reglas van por la ruta que escribe el kernel (D14), tomada del propio descarte. La identidad de
    un bloqueo (firma, editor) puede ser la de otro archivo en casos raros
    (`tests/reports/2026-12-24-fix-auditoria-identidad-vigilancia.md`): sirve para explicar, no para
    decidir qué se permite.
  - Cada usuario ve solo lo suyo (D19): hay que decidir si una regla es de un usuario o de todo el PC.

### Fase 4 — Permitir aunque esté bloqueado

- Casos A–E de la tabla: forzar (permitir duro), desactivar y reactivar ajenos, borrar un
  proveedor huérfano, Firewall de Windows con `INetFwPolicy2`; copia y confirmación siempre.
- Comprobar después que el programa conecta.
- Al implementar el borrado de un proveedor huérfano, que la cuenta y la confirmación incluyan
  **todo** lo que cuelga de él: hoy `provider_objects` (`explain.rs`) cuenta solo los filtros
  con ese proveedor, no los de otros dueños que están dentro de sus subcapas. Hoy es solo un
  texto sin código que lo ejecute (auditoría del prompt 14b, hallazgo `F-9beba56650`, sin
  efecto de seguridad todavía).
- Hecha cuando un escenario como el de amwall, recreado con el proveedor de los tests, se
  resuelve desde el aviso.

### Fase 5 — Interfaz completa e instalador

- Ventana completa, instalador (D2), desinstalación limpia, firma (D3), acceso directo con
  AUMID y arranque de la bandeja con la sesión.
- Botón de actualizar (R45, D22): prompts 90 a 92, ya escritos. Van después del instalador y antes de
  publicar la primera versión, porque una versión sin actualizador ya no se puede actualizar sola.
- Hecha cuando instalar, usar y desinstalar deja el sistema como estaba (`show state` antes y
  después).

## Riesgos

- **"¿Sigue instalado?"** es heurístico cuando el proveedor no tiene servicio: siempre se
  muestran las pruebas y la certeza, nunca un sí o un no a secas.
- **La pista de la tabla nunca basta sola si el programa propio no se pudo comprobar**
  (2026-12-19, prompt 09b). La tabla de proveedores conocidos solo dice dónde se instala un
  producto por defecto (`Program Files\simplewall`). Si un programa de los filtros del
  proveedor quedó sin comprobar (volumen sin letra, ruta sin traducir), puede seguir instalado
  en otro sitio (portable, Scoop): su ausencia en la ubicación de la tabla no cuenta, y no se
  concluye "no instalado" ni se ofrece borrar sus filtros. La revisión de seguridad del prompt
  09 lo encontró: antes salía el caso D.
- **Empate de pesos** con otro producto en `0xFFFF`: orden sin documentar; se detecta y se
  avisa.
- **Callouts**: deciden drivers que ReWALL no ve por dentro; pueden vetar un permitir duro.
- **Rutas de red en los datos de WFP y en los eventos**: un filtro ajeno o el `appId` de un
  proceso pueden traer `\device\mup\…` (UNC). Si el servicio (LocalSystem) abriera esa ruta
  para comprobarla, se autenticaría ante ese servidor con la cuenta del equipo (retransmisión
  NTLM). Por eso `SystemProbe` nunca toca la red: con una ruta que no es de una unidad local
  responde que no lo sabe. `LiveProbe` (prompts 09 y 10) lo cumple con su test.
  - **Y una ruta local puede llevar a la red** por un enlace en una de sus carpetas (con el
    Modo de desarrollador, sin administrador). Desde el prompt 10b, `LiveProbe` abre cada ruta
    elemento a elemento sin seguir enlaces (`files.rs`, `LocalPath::open_no_follow`), lo lee
    todo de ese handle y no vuelve a abrirla por su nombre (ni con
    `FwpmGetAppIdFromFileName0`). Un enlace, un archivo de la nube o uno que no está entero en
    el disco dan "no se sabe".
  - **Pendiente**: el test con un enlace simbólico de verdad a `\\192.0.2.1\recurso\x.exe`
    (que responda en menos de 1 s) necesita el Modo de desarrollador o administrador, y este PC
    no lo tiene: va con los primeros tests de administrador (prompt 11). Hasta entonces se prueba
    con *junctions* a una carpeta local.
- **Textos traducidos de un programa** (`<idioma>\<archivo>.mui`): los pone cualquiera que pueda
  crear una carpeta junto al programa. Desde el prompt 10b solo se usan si el programa y el
  `.mui` tienen firma válida del mismo firmante y la misma suma MUI; si no, salen los textos del
  propio programa (en inglés en los de Windows). Los programas sin firma no salen traducidos.
  Desde el prompt 14c5, "el mismo firmante" es el mismo nombre completo (DN) del certificado que
  firma y la misma raíz, no solo el mismo nombre simple; no puede ser el mismo certificado ni la
  misma CA intermedia, porque Microsoft firma cada programa y su `.mui` con certificados
  distintos (a veces de la PCA 2011 y de la PCA 2026).
- **Firma digital** (prompt 14c5): solo se verifica la de un ejecutable (PE). Con otro contenido,
  Windows elige otro SIP, y el de MSI lee la firma abriendo el archivo por su nombre (que puede
  ser ya un enlace a la red): "no se sabe". Y una firma solo es válida si su raíz está en el
  almacén de la máquina (`LocalMachine\Root`): `WinVerifyTrust` también acepta las raíces que el
  usuario añade a `CurrentUser\Root` (tras un aviso de Windows que un programa de la cuenta
  puede pulsar).
- **Malware con la cuenta del usuario** podría manejar la interfaz (D11).
- **Identidad de un programa bloqueado** (prompt 34e): cambiar el archivo entre el descarte y su recepción
  (hasta un segundo), falsificando sus horas, aún da la del otro. **Sin probar** qué `appId` da WFP de un
  programa renombrado en marcha: si es la ruta original, poner otro en ella antes del descarte le daría su
  identidad.
