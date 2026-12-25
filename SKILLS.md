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
    hay que buscar también por `subLayerKey`. ⚠️ En el caso amwall no pasó: en las dos copias
    del 2026-12-18 (`show state` y `show filters`) todos sus filtros, y todos los demás, llevan
    `providerKey` (comprobado el 2026-12-19). ReWALL lo resuelve igual con
    `WfpSnapshot::effective_provider`.
  - `show filters` tiene `verbose=off` por defecto y **oculta** los filtros que cree que no
    afectan a la conectividad. En la copia del caso amwall faltaban 6 de sus 472 filtros: los
    `default-catch-all` de entrada (`ALE_AUTH_RECV_ACCEPT` v4 y v6) y 4 con callout, dos de
    ellos en capas `*_DISCARD`. `show state` los trae todos; `verbose=on` ⚠️ no comprobado.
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

Investigado en el prompt 02 (2026-12-18) con la documentación de Microsoft, la cabecera
`fwpmu.h` del Windows SDK 10.0.26100 y la prueba de concepto `wfp-read` (ver su sección). Lo
marcado con ⚠️ sale de la documentación o se deduce de ella, pero **no
se ha probado** en este PC.

**Fuentes** (Microsoft Learn, consultadas el 2026-12-18):
- Conceptos: [Filter Arbitration](https://learn.microsoft.com/en-us/windows/win32/fwp/filter-arbitration),
  [Filter Weight Assignment](https://learn.microsoft.com/en-us/windows/win32/fwp/filter-weight-assignment),
  [Filter Weight Identifiers](https://learn.microsoft.com/en-us/windows/win32/fwp/filter-weight-identifiers),
  [Object Management](https://learn.microsoft.com/en-us/windows/win32/fwp/object-management),
  [Access Control](https://learn.microsoft.com/en-us/windows/win32/fwp/access-control),
  [Logging](https://learn.microsoft.com/en-us/windows/win32/fwp/logging),
  [Filtering sublayer identifiers](https://learn.microsoft.com/en-us/windows/win32/fwp/management-filtering-sublayer-identifiers),
  [Filtering layer identifiers](https://learn.microsoft.com/en-us/windows/win32/fwp/management-filtering-layer-identifiers-),
  [Version-independent names](https://learn.microsoft.com/en-us/windows/win32/fwp/wfp-version-independent-names-and-targeting-specific-versions-of-windows).
- Estructuras: [FWPM_FILTER0](https://learn.microsoft.com/en-us/windows/win32/api/fwpmtypes/ns-fwpmtypes-fwpm_filter0),
  [FWPM_SUBLAYER0](https://learn.microsoft.com/en-us/windows/win32/api/fwpmtypes/ns-fwpmtypes-fwpm_sublayer0),
  [FWPM_PROVIDER0](https://learn.microsoft.com/en-us/windows/win32/api/fwpmtypes/ns-fwpmtypes-fwpm_provider0),
  [FWPM_SESSION0](https://learn.microsoft.com/en-us/windows/win32/api/fwpmtypes/ns-fwpmtypes-fwpm_session0),
  [FWPM_NET_EVENT5](https://learn.microsoft.com/en-us/windows/win32/api/fwpmtypes/ns-fwpmtypes-fwpm_net_event5),
  [FWPM_NET_EVENT_HEADER3](https://learn.microsoft.com/en-us/windows/win32/api/fwpmtypes/ns-fwpmtypes-fwpm_net_event_header3),
  [FWPM_NET_EVENT_CLASSIFY_DROP2](https://learn.microsoft.com/en-us/windows/win32/api/fwpmtypes/ns-fwpmtypes-fwpm_net_event_classify_drop2),
  [FWPM_NET_EVENT_ENUM_TEMPLATE0](https://learn.microsoft.com/en-us/windows/win32/api/fwpmtypes/ns-fwpmtypes-fwpm_net_event_enum_template0),
  [FWPM_NET_EVENT_TYPE](https://learn.microsoft.com/en-us/windows/win32/api/fwpmtypes/ne-fwpmtypes-fwpm_net_event_type),
  [FWPM_ENGINE_OPTION](https://learn.microsoft.com/en-us/windows/win32/api/fwpmtypes/ne-fwpmtypes-fwpm_engine_option).
- Funciones: [FwpmEngineOpen0](https://learn.microsoft.com/en-us/windows/win32/api/fwpmu/nf-fwpmu-fwpmengineopen0),
  [FwpmEngineSetOption0](https://learn.microsoft.com/en-us/windows/win32/api/fwpmu/nf-fwpmu-fwpmenginesetoption0),
  [FwpmNetEventCreateEnumHandle0](https://learn.microsoft.com/en-us/windows/win32/api/fwpmu/nf-fwpmu-fwpmneteventcreateenumhandle0),
  [FwpmNetEventEnum5](https://learn.microsoft.com/en-us/windows/win32/api/fwpmu/nf-fwpmu-fwpmneteventenum5),
  [FwpmNetEventSubscribe4](https://learn.microsoft.com/en-us/windows/win32/api/fwpmu/nf-fwpmu-fwpmneteventsubscribe4),
  [FwpmFilterGetById0](https://learn.microsoft.com/en-us/windows/win32/api/fwpmu/nf-fwpmu-fwpmfiltergetbyid0),
  [FwpmFilterDeleteByKey0](https://learn.microsoft.com/en-us/windows/win32/api/fwpmu/nf-fwpmu-fwpmfilterdeletebykey0),
  [FwpmGetAppIdFromFileName0](https://learn.microsoft.com/en-us/windows/win32/api/fwpmu/nf-fwpmu-fwpmgetappidfromfilename0),
  [QueryDosDeviceW](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-querydosdevicew).

### Cómo decide WFP: capas, subcapas y pesos
- **Capa**: un punto de la pila, con versión v4 y v6. Las que importan a ReWALL:
  `ALE_AUTH_CONNECT` (conexión saliente o primer paquete UDP saliente), `ALE_AUTH_RECV_ACCEPT`
  (entrante), `ALE_RESOURCE_ASSIGNMENT` (bind) y `ALE_AUTH_LISTEN`. Las `*_DISCARD` sirven para
  inspeccionar lo que ya se descartó. **No hay arbitraje entre capas**: permitir en una no
  impide que otra bloquee.
- **Subcapa**: cada capa se divide en subcapas con un peso `UINT16`
  (`FWPM_SUBLAYER0.weight`). Se recorren **de mayor a menor peso** y se evalúan **todas**,
  aunque una ya haya bloqueado.
- **Dentro de una subcapa**: de los filtros que coinciden, se recorren de mayor a menor peso
  hasta el primero que devuelve Permit o Block. La subcapa devuelve esa acción; los demás
  filtros de esa subcapa no se miran.
- **Peso de un filtro** (`UINT64`): con `FWP_EMPTY`, BFE lo calcula en [0, 2⁶⁰) según las
  condiciones; con `FWP_UINT8` 0–15, ese valor va a los 4 bits altos (el "rango") y los 60
  bajos son automáticos; con `FWP_UINT64`, se usa tal cual. El resultado está en
  `effectiveWeight`. Ejemplo: el catch-all de amwall pidió el rango 8, que da
  `0x8000000000000000`.
- **Filtros del mismo peso efectivo**: Microsoft no documenta en qué orden se consultan
  ("Filter Weight Assignment" solo avisa de que dos callouts con el mismo peso en una subcapa
  "pueden dar problemas"). Pasa de verdad: en el fixture, `amwall block-connection-tcp-templates`
  (90253, callout `FWPM_CALLOUT_TCP_TEMPLATES_CONNECT_LAYER_V4`) y `amwall default-catch-all`
  (90255) pesan los dos `0x8000000000000000`; el evento real de `java.exe` citó el 90255.
- **Qué acciones deciden** (`FWPM_ACTION0`): `PERMIT` y `BLOCK`, sí; `CALLOUT_TERMINATING`
  siempre devuelve permitir o bloquear; `CALLOUT_UNKNOWN` puede decidir o seguir;
  `CALLOUT_INSPECTION` nunca devuelve permitir ni bloquear; `CONTINUE` y `NONE` siguen.
- **Comprobado**: 2026-12-19 (prompt 08), en learn.microsoft.com ("Filter Arbitration" y
  "Filter Weight Assignment") y en el fixture.

### Permitir y bloquear, blandos y duros; vetos
La acción que sale de cada subcapa lleva el derecho `FWPS_RIGHT_ACTION_WRITE`, que dice si una
subcapa de **menos** peso puede cambiarla. `FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT` lo quita.

| Acción | ¿Puede cambiarla una subcapa de menos peso? | Nombre |
| --- | --- | --- |
| Permit con el derecho | Sí, puede bloquear | permitir blando |
| Permit sin el derecho (`CLEAR_ACTION_RIGHT`) | Solo con un **veto** de un callout | permitir duro |
| Block con el derecho | Sí, puede permitir | bloqueo blando |
| Block sin el derecho | No | bloqueo duro |

- **Por defecto**: el permit de un filtro es **blando**; el block de un filtro es **duro**,
  lleve o no `CLEAR_ACTION_RIGHT`; el permit y el block de un callout son blandos.
- **Veto**: un Block que devuelve un **callout** (un driver de kernel) cuando el derecho ya
  estaba quitado. Anula un permitir duro, y WFP genera un evento de auditoría y una
  notificación. Solo los callouts pueden vetar.
- Microsoft: para anular en silencio un permitir duro, un cortafuegos tiene que poner sus
  filtros en una subcapa de más prioridad.
- **Regla práctica** (deducida de la tabla ⚠️): manda la subcapa de más peso que dé una
  acción dura. Contra un bloqueo de filtro en una subcapa de más peso que la propia no hay
  filtro que valga. Un permitir duro en una subcapa de más peso gana a cualquier bloqueo de
  filtro que esté debajo, salvo veto de un callout. Si dos subcapas pesan lo mismo, el orden no
  está documentado.

### Evaluar condiciones: constantes que engañan
- **Cuándo**: al evaluar condiciones de filtros (simulador de `rewall-diag`) o al crearlas.
- **Qué** (`shared\fwptypes.h`, SDK 10.0.26100):
  - `FWPM_CONDITION_DIRECTION` usa `FWP_DIRECTION`: `OUTBOUND` = 0 e `INBOUND` = 1. No son los
    `0x3900`/`0x3901` del `msFwpDirection` de los eventos.
  - Flags de loopback de `FWPM_CONDITION_FLAGS`: `IS_LOOPBACK` = `0x1`,
    `IS_APPCONTAINER_LOOPBACK` = `0x400000` e `IS_NON_APPCONTAINER_LOOPBACK` = `0x800000`. Los
    `allow-loopback-*` de amwall miran `FLAGS_ANY_SET 0x400001`.
  - Un programa de escritorio tiene `ALE_PACKAGE_ID` = `S-1-0-0` (SID nulo): las reglas de
    Windows para apps de la Store dicen `ALE_PACKAGE_ID` distinto de `S-1-0-0`.
  - Una dirección IPv4 suelta es un `FWP_UINT32` en orden de host; un rango de "todas" es
    `0`–`0xFFFFFFFF` (lo usan las reglas "InternetClient" de Windows).
- **Ojo**: agrupar las condiciones por campo con una búsqueda lineal es cuadrático: con 50.000
  condiciones tardaba 13,6 s en debug. Con un índice por campo, 0,06 s.
- **Comprobado**: 2026-12-19 (prompt 08), en el SDK y en el fixture.

### Persistentes, de arranque, estáticos y dinámicos
- **Dinámico**: se crea en una sesión con `FWPM_SESSION_FLAG_DYNAMIC` y se borra al cerrarse
  la sesión o morir el proceso.
- **Estático** (por defecto): dura hasta que se borra, se para BFE o se apaga el equipo.
- **Persistente** (`FWPM_*_FLAG_PERSISTENT`): dura hasta que se borra; BFE lo vuelve a añadir
  cada vez que arranca. Es lo que dejaron amwall y simplewall.
- **De arranque** (`FWPM_FILTER_FLAG_BOOTTIME`, solo capas de kernel e incompatible con
  `PERSISTENT`): se aplica al arrancar TCP/IP, antes que BFE, y se retira cuando BFE termina de
  iniciar. amwall dejó 16.
- **Proveedor con servicio**: si `FWPM_PROVIDER0.serviceName` está puesto y ese servicio no
  arranca solo, BFE no aplica sus objetos persistentes al arrancar. Sus filtros salen con
  `FWPM_FILTER_FLAG_DISABLED` y el proveedor con `FWPM_PROVIDER_FLAG_DISABLED` (en este PC, el
  proveedor de `Policyagent`, de inicio manual). **Sin `serviceName` se aplican siempre**: es el
  caso de amwall. La página de `FWPM_FILTER0` dice lo contrario para "sin servicio", pero
  "Object Management" y el caso real dicen esto.
  - **Idea para el plan** ⚠️: dar al proveedor de ReWALL el `serviceName` de su servicio. Si
    el servicio se deshabilita o desaparece sin limpiar, BFE deja de aplicar sus filtros
    persistentes en el siguiente arranque. Es una red de seguridad contra la basura, pero
    también apaga la protección.
- Un objeto no se puede borrar mientras otro lo use (`FWP_E_IN_USE`, `0x8032000A`): primero
  los filtros y después la subcapa y el proveedor. Un objeto persistente no puede apuntar a
  uno estático o dinámico.
- WFP **no sabe "desactivar"** un filtro: solo se puede borrar. Para ReWALL, desactivar es
  guardar la definición completa del filtro y borrarlo, para poder volver a crearlo con la
  misma clave ⚠️.

### Desbloquear: qué puede hacer ReWALL
Primero hay que saber qué filtro descarta (evento de red), en qué subcapa está y cuánto pesa.

1. **El bloqueo está en una subcapa de menos peso que la de ReWALL** (por ejemplo, el
   Firewall de Windows, `MPSSVC_WF`, peso 2): basta un **permitir duro** (`FWP_ACTION_PERMIT`
   con `FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT`) en la subcapa de ReWALL, en la **misma capa**
   (v4 y v6) y con la condición `FWPM_CONDITION_ALE_APP_ID` (la ruta NT que da
   `FwpmGetAppIdFromFileName0`). Gana salvo veto de un callout ⚠️.
2. **El bloqueo está en una subcapa que pesa más o lo mismo**: ningún filtro de ReWALL puede
   ganarle.
   - Si su dueño sigue instalado (una VPN con *kill switch*, un antivirus): explicarlo y
     remitir a ese programa. Borrar sus filtros puede romperlo, y los volverá a crear.
   - Si es huérfano (proveedor sin servicio, servicio que no existe o programa desinstalado):
     ofrecer borrar ese filtro o todo el proveedor, con confirmación y copia previa
     (`FwpmFilterDeleteByKey0`, que pide acceso `DELETE` al filtro; en la práctica,
     administrador). Es lo que se hizo a mano con amwall.
3. **Lo bloquea un callout** (acción `FWP_ACTION_CALLOUT_*`): decide su driver, que puede vetar
   incluso un permitir duro. Solo se puede explicar. En este PC, los callouts "Port scan" del
   Firewall de Windows.
4. **Firewall de Windows**: sus filtros los crea y los vuelve a crear el servicio `mpssvc` a
   partir de sus reglas, así que borrarlos en WFP no dura. Sirve el permitir duro del caso 1,
   o cambiar la regla con la API del firewall (`INetFwPolicy2`) ⚠️.
5. **Peso de la subcapa de ReWALL**: lo decide el plan. En este PC, Microsoft usa como mucho
   `0xC000` (auditoría RPC); amwall usaba `0xFFFE` y el máximo es `0xFFFF`. Con `0xFFFF`,
   ReWALL quedaría por encima de todo lo visto, pero empataría con quien también lo use.
6. **Comprobarlo antes de programarlo** con un test de administrador en sesión dinámica, con
   el proveedor y la subcapa de los tests y el destino `192.0.2.1:9`. Un bloqueo da 10013
   (`WSAEACCES`) en el acto; si se permite, la conexión expira. Casos: bloqueo duro en una
   subcapa baja con permitir duro en una alta (debe conectar); al revés (debe dar 10013);
   permitir blando arriba con bloqueo abajo (debe dar 10013).

### Eventos de red
- **Funciones** (`fwpuclnt.dll`; en el crate `windows`, módulo
  `Win32::NetworkManagement::WindowsFilteringPlatform`):
  - Leer el registro: `FwpmNetEventCreateEnumHandle0`, después `FwpmNetEventEnum5` por páginas
    (el array se libera con `FwpmFreeMemory0`) y al final `FwpmNetEventDestroyEnumHandle0`.
    Devuelve una foto del momento en que se creó el handle.
  - En tiempo real: `FwpmNetEventSubscribe4`, con un callback `FWPM_NET_EVENT_CALLBACK4` que
    recibe un `FWPM_NET_EVENT5`, y `FwpmNetEventUnsubscribe0`. No funciona dentro de una
    transacción.
  - Versiones según `fwpmu.h` (SDK 10.0.26100): `Enum5` y `Subscribe4` exigen
    `NTDDI_WIN10_RS5` (1809, compilación 17763); `Enum4`/`Subscribe3`, RS4 (1803);
    `Enum3`/`Subscribe2`, 1507; `Enum2`/`Subscribe1`, Windows 8. **Windows 10 22H2 (19045) y
    Windows 11 tienen `Enum5` y `Subscribe4`**, así que no hacen falta alternativas. La web de
    Microsoft no da la versión mínima de estas dos: sale de la cabecera.
- **Qué trae un descarte**: `type == FWPM_NET_EVENT_TYPE_CLASSIFY_DROP` (3) y un
  `classifyDrop` (`FWPM_NET_EVENT_CLASSIFY_DROP2`) con:
  - `filterId` (`u64`): el `filterId` del filtro. `FwpmFilterGetById0` da su nombre,
    `providerKey`, `subLayerKey`, flags, acción y peso.
  - `layerId` (`u16`): `FwpmLayerGetById0` da la capa.
  - `msFwpDirection`: `0x3900` entrada, `0x3901` salida, `0x3902` reenvío. También trae
    `isLoopback`, los perfiles y `reauthReason`.
  - La cabecera (`FWPM_NET_EVENT_HEADER3`): `timeStamp` (FILETIME en UTC); `flags`, que dice
    qué campos son válidos (`IP_PROTOCOL_SET` 0x1, `LOCAL_ADDR_SET` 0x2, `REMOTE_ADDR_SET`
    0x4, `LOCAL_PORT_SET` 0x8, `REMOTE_PORT_SET` 0x10, `APP_ID_SET` 0x20, `USER_ID_SET` 0x40,
    `PACKAGE_ID_SET` 0x400); `ipVersion` e `ipProtocol`; las direcciones (IPv4 en un `u32` en
    orden de host, IPv6 en 16 bytes) y los puertos; `appId` (la ruta NT del programa en
    UTF-16LE, con un cero al final); `userId` (SID) y `packageSid` (apps de la Store).
- **Activar la recogida**: `FwpmEngineGetOption0` y `FwpmEngineSetOption0`, con valores
  `FWP_UINT32`.
  - `FWPM_ENGINE_COLLECT_NET_EVENTS`: 1 es activada, y es **lo que viene por defecto**. Con 0,
    `FwpmNetEventEnum*` devuelve `FWP_E_NET_EVENTS_DISABLED` (`0x80320013`).
  - `FWPM_ENGINE_NET_EVENT_MATCH_ANY_KEYWORDS`: 0 por defecto (de salida se registra todo; de
    entrada, solo unicast). Bits: `INBOUND_MCAST` 1 e `INBOUND_BCAST` 2; el SDK añade
    `CAPABILITY_DROP` 4, `CAPABILITY_ALLOW` 8, `CLASSIFY_ALLOW` 16 y `PORT_SCANNING_DROP` 32.
  - Persisten tras reiniciar y afectan a todo el sistema. `SetOption0` pide `FWPM_ACTRL_WRITE`
    y falla dentro de una sesión dinámica (`FWP_E_DYNAMIC_SESSION_IN_PROGRESS`) o de una
    transacción.
- **El registro es pequeño y se borra**: es circular, de 128 KB (de 100 a 150 eventos, según
  Microsoft), y se vacía al reiniciar. ReWALL tiene que **suscribirse** y no fiarse de él.
- **Permisos**: cualquiera puede abrir el motor (`FWPM_ACTRL_OPEN` para Everyone), pero leer
  opciones, enumerar o suscribirse exige ser administrador o uno de los servicios con permiso.
  La app de bandeja no puede leer WFP: lo hace el servicio.
- `filterId` es un identificador de ejecución (LUID), no la clave GUID del filtro: se resuelve
  en el momento ⚠️, porque BFE vuelve a crear los persistentes al arrancar. Si el filtro ya no
  existe (por ejemplo, era de una sesión dinámica ya cerrada), `FwpmFilterGetById0` devuelve
  `FWP_E_FILTER_NOT_FOUND` (`0x80320003`). El registro guarda el descarte aunque el filtro ya
  no exista: tras cerrar la sesión de los tests seguía ahí (prompt 12).
- **Cuánto tarda un evento** (prompt 12, tres medidas en este PC): por la suscripción llega
  **en algo más de 1 s** (1,015, 1,008 y 1,014 s desde que `connect` falla): WFP los entrega
  por lotes de un segundo. En el registro ya está unos 6 ms después, igual campo a campo. Un
  aviso de ReWALL no puede ser más rápido que eso.
- **Lo que trae un descarte real** (prompt 12, `ALE_AUTH_CONNECT_V4`, un `.exe` de escritorio):
  todas las flags de dirección, puerto, protocolo, `appId`, `userId` y `IP_VERSION_SET`; una
  dirección solo vale con `IP_VERSION_SET` (lo dice la documentación de
  `FWPM_NET_EVENT_HEADER3`). `packageSid` viene marcado y es `S-1-0-0` (el SID nulo) en un
  programa que no es de la Store. `msFwpDirection` es `0x3901` (salida) y los perfiles, 1.

### Rutas NT a rutas normales
- WFP identifica al programa por su ruta NT **en minúsculas**:
  `\device\harddiskvolume2\windows\system32\svchost.exe`. Para crear un filtro con
  `FWPM_CONDITION_ALE_APP_ID`, la ruta normal se convierte con `FwpmGetAppIdFromFileName0`
  (el resultado, UTF-16 terminado en cero, se libera con `FwpmFreeMemory0`):
  - **No necesita administrador** ni el servicio BFE: lo resuelve `fwpuclnt.dll` en el propio
    proceso.
  - **Abre el archivo por su ruta, siguiendo enlaces**: tiene que existir (si no, error 2) y
    una carpeta da acceso denegado (error 5).
  - **Solo pasa a minúsculas las letras ASCII**: `C:\…\Carpeta Ñandú\Programa.EXE` da
    `\device\harddiskvolume2\…\carpeta Ñandú\programa.exe`.
  - **El kernel no escribe igual el `appId`** (comprobado el 2026-12-22 en Windows 11, prompt
    14c2, test de administrador `el_app_id_del_kernel_pliega_las_letras_con_su_propia_tabla`):
    en sus eventos pasa a minúsculas también otras letras, con su propia tabla. Pliega
    `Ñ Ω Ж Ա Ⅷ Ⓐ Ａ` y deja tal cual el signo Kelvin (U+212A), el Ångström (U+212B), el Ohm
    (U+2126), `İ`, `ẞ`, `ǅ`, la georgiana Mtavruli (U+1C90) y las de fuera del plano básico
    (Deseret). Es decir, la misma carpeta con `Ñ` da `Ñ` en el filtro y `ñ` en el evento.
  - **WFP compara byte a byte** el *blob* del filtro con el `appId` del kernel (comprobado el
    2026-12-22 en Windows 11, prompt 14c6, test de administrador
    `wfp_compara_el_app_id_del_filtro_byte_a_byte`). Con el programa en una carpeta con `Ñ` o
    `Ж`, el filtro de `FwpmGetAppIdFromFileName0` **no casa nunca** y el que lleva `ñ` o `ж`,
    sí. Tampoco casa uno con mayúsculas ASCII, ni el signo Kelvin con la `k`. `FwpmFilterAdd0`
    guarda el *blob* tal cual, sin avisar. Probado con `FWP_MATCH_EQUAL`, no con prefijos.
  - **Para crear un filtro de programa**: la ruta como la escribe el kernel. El kernel pliega
    todas las mayúsculas de Latin-1, Latin Extended-A, griego y cirílico (164 letras, test
    `el_kernel_pliega_todo_el_latin_el_griego_y_el_cirilico`).
  - **Para comparar** (`rewall-diag`, `appid.rs`): **nunca** con la minúscula Unicode de Rust
    (`to_lowercase` convierte el signo Kelvin en `k`, que es otro programa). Para saber si dos
    rutas pueden ser del mismo programa, `app_id_key` (ASCII en minúsculas y, de las demás, solo
    las que pasan a otra letra no ASCII). Para saber si un filtro casa, `app_id_matches`: pasa
    la consulta a la forma del kernel y la compara tal cual; «depende» solo si queda una letra
    plegable fuera de esos alfabetos.
  - **Para probar un filtro de programa sin riesgo**: `TestBlockSession::open_for_app(ruta)`
    (feature `test-support`). Con `curl`, código 7 y descarte si casa; código 28 si no.
  - **ReWALL no la usa** (prompt 10b): `LiveProbe::dos_to_nt_path` (`appid.rs`) abre el
    archivo sin seguir enlaces y pide al handle `GetFinalPathNameByHandleW` con
    `VOLUME_NAME_NT`, con las letras ASCII en minúsculas. Da lo mismo (un test lo compara con
    `FwpmGetAppIdFromFileName0`) sin volver a abrir la ruta.
- **Al revés**: `GetLogicalDriveStringsW` da las letras de unidad y `QueryDosDeviceW("C:")`,
  su dispositivo (`\Device\HarddiskVolume2`). Se compara el prefijo sin distinguir mayúsculas
  y se exige que detrás venga `\`, para que `volume1` no case con `volume13`.
  `\device\mup\servidor\recurso` es `\\servidor\recurso` (solo como texto: no se abre).
  Implementado y con tests en `crates/rewall-sys/src/paths.rs` (2026-12-19, prompt 09b),
  portado de `prototypes/wfp-read/src/paths.rs` con dos arreglos: `\device\mup` también exige
  `\` detrás (el prototipo convertía `\device\mupx\a` en `\x\a`), y una ruta que no se
  reconoce da `None` en vez de devolverse tal cual.
- **Ojo**:
  - Desde LocalSystem (el servicio), `QueryDosDevice` solo ve el espacio de nombres global:
    las unidades de red de un usuario no salen ⚠️.
  - La ruta queda en minúsculas. Para mostrarla bien escrita (prompt 10, `files::real_case`):
    abrirla con `FILE_READ_ATTRIBUTES`, `FILE_FLAG_BACKUP_SEMANTICS` (para carpetas) y
    `FILE_FLAG_OPEN_REPARSE_POINT` (no seguir un enlace en el último elemento), pedir
    `GetFinalPathNameByHandleW(FILE_NAME_NORMALIZED | VOLUME_NAME_DOS)` (da `\\?\C:\…`), quitar
    el `\\?\` y aceptarla solo si es la misma ruta sin distinguir mayúsculas: con un enlace o
    un nombre corto (`PROGRA~1`) sería otra ruta. Solo en unidades locales; si no existe, se
    queda en minúsculas.
  - Puede no ser una ruta (`System`, del kernel) o venir vacía: en este PC, 9 de 30 descartes
    de entrada llegaron sin `appId`.

### Tabla de proveedores conocidos: añadir una entrada
- **Cuándo**: un proveedor o una subcapa de WFP sale en el diagnóstico sin nombre legible o
  con una clase equivocada: un antivirus, una VPN, otro cortafuegos o un componente de Windows
  nuevo.
- **Cómo**:
  1. Sacar su GUID, su nombre y su `serviceName` de `netsh wfp show state`, como administrador
     (tarea `\Claude\AdminRunner`) y **en una carpeta temporal fuera del repositorio**: escribe
     `wfpstate.xml` en la carpeta actual y trae rutas de usuario, SID y el nombre del equipo.
     Los de Microsoft salen de ahí. Si el GUID está en `fwpmu.h`, se usa su constante de
     `rewall_model::wellknown` en vez del número.
  2. Añadir a `KNOWN`, en `crates/rewall-diag/src/known.rs`, un `provider(…)` o un
     `sublayer(…)` con:
     - el GUID;
     - un nombre legible: una variante de `KnownName` (`known.rs`), con su texto en los dos
       idiomas en `texts/owner.rs`;
     - la clase (`WindowsFirewall`, `Windows`, `Firewall`, `Vpn` o `Antivirus`);
     - sus pistas (`InstallHints`): los servicios que instala, su programa dentro de
       `Program Files` o `Program Files (x86)` y cómo aparece en "Programas instalados".
     El proveedor y la subcapa de un mismo producto comparten las pistas en una `const`
     (como `SIMPLEWALL`).
  3. Añadir el GUID al test que le toque (`los_proveedores_y_subcapas_de_microsoft_de_este_pc_estan`
     o `simplewall_amwall_y_los_guid_de_claude_md`). `no_hay_claves_repetidas` vigila que no
     se repita.
  4. Anotar de dónde sale en la cabecera de `known.rs`.
- **Ojo**:
  - El GUID del proveedor "Microsoft Windows edge traversal socket option authorization
    provider" **cambia en cada arranque**: `18fd6e34…` en el fixture del 2026-12-18,
    `301856d8…` el 2026-12-19 y `0170acd2…` el 2026-12-20. **No se añaden más GUID**: desde el
    prompt 14 lo reconoce la tabla `VOLATILE` de `known.rs` por su nombre y su descripción
    exactos, y solo si no declara servicio, no es proveedor de ninguna subcapa y todos sus
    filtros están en la subcapa de edge traversal (`owner.rs`,
    `volatile_windows_provider`; `CategorySource::Description`). Otro proveedor de Microsoft
    sin GUID fijo se añade igual a `VOLATILE`, con su subcapa de Windows. Un GUID de Microsoft
    que no está en `fwpmu.h` puede no ser fijo.
  - El programa de las pistas es solo dónde se instala el producto **por defecto**. Si un
    programa de los filtros del proveedor no se pudo comprobar, que falte ahí no cuenta
    (`owner.rs`, prompt 09b): un simplewall portable o de Scoop no está en `Program Files`.
  - Lo de ReWALL y sus tests se reconoce solo por su proveedor: un filtro sin proveedor en la
    subcapa de ReWALL no se da por suyo.
- **Comprobado**: 2026-12-19 (prompt 09), con los 14 proveedores y las 20 subcapas de
  Microsoft de este PC, simplewall, amwall y los cuatro GUID de `CLAUDE.md`.

### `LiveProbe`: qué consulta al sistema y con qué límites
- **Cuándo**: para saber qué responde el `SystemProbe` real (`crates/rewall-sys`) y qué no
  puede responder. Ninguna consulta necesita administrador ni toca la red.
- **Cómo se abre una ruta** (`files.rs`, `LocalPath::open_no_follow`, desde el prompt 10b):
  1. `LocalPath::new` solo acepta `X:\…` de una letra que no sea de red (`GetDriveTypeW`, sin
     abrir nada), sin ceros y de menos de 260 caracteres. UNC, `\\?\`, `\\.\`, relativas,
     unidades de red y letras que no existen dan `ProbeError` sin consultarlas.
  2. La raíz `X:\` con `CreateFileW` (`FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT
     | FILE_FLAG_OPEN_NO_RECALL`) y después **cada elemento relativo al handle del anterior**:
     `NtCreateFile` con `RootDirectory`, `OBJ_CASE_INSENSITIVE`, `FILE_OPEN_REPARSE_POINT`,
     `FILE_OPEN_NO_RECALL`, `FILE_COMPLETE_IF_OPLOCKED` y `FILE_SYNCHRONOUS_IO_NONALERT`
     (features `Wdk_Foundation`, `Wdk_Storage_FileSystem` y `Win32_System_IO`). Las carpetas,
     solo con `FILE_READ_ATTRIBUTES` y compartidas del todo; el último elemento, si se lee su
     contenido (`FILE_READ_DATA`), **sin `FILE_SHARE_WRITE`** (`share_for`, prompt 14c4).
     Antes de buscar un nombre en una carpeta (la raíz incluida), se mira con
     `GetFileInformationByHandleEx(FileCaseSensitiveInfo)` que no distinga mayúsculas.
  3. A cada elemento, `GetFileInformationByHandleEx(FileAttributeTagInfo)`. Un punto de
     reanálisis no se sigue: enlace simbólico, *junction* o punto de montaje (bit `0x20000000`
     de la etiqueta) → `OpenError::Link`; archivo de la nube (`0x9000x01A`) o con
     `FILE_ATTRIBUTE_OFFLINE`, `RECALL_ON_OPEN` o `RECALL_ON_DATA_ACCESS` → `Offline`; cualquier
     otra etiqueta → `Reparse`. Todo eso es "no se sabe". `.`, `..` y `:` (flujos) → `BadName`.
     Y desde el prompt 14c4: un oplock que se rompería → `Oplock`; otro programa con el archivo
     abierto para escribir (`STATUS_SHARING_VIOLATION`) → `InUse`; una carpeta que distingue
     mayúsculas (`FILE_CS_FLAG_CASE_SENSITIVE_DIR`) → `CaseSensitive`.
  4. Todo se lee de ese handle: existencia (`file_exists`), mayúsculas reales
     (`GetFinalPathNameByHandleW` con `VOLUME_NAME_DOS`), ruta NT (`VOLUME_NAME_NT`, con las
     letras ASCII en minúsculas), versión y firma. **Nada vuelve a abrir la ruta.**
- **Qué responde**:
  - `service_state`: `OpenSCManagerW`, `OpenServiceW`, `QueryServiceConfigW` y
    `QueryServiceStatus`. Un nombre de más de 256 caracteres o con `/` o `\` da error, no "no
    existe".
  - `file_exists`: la ruta abierta como arriba, solo para leer sus atributos. No existe →
    `Ok(false)`; un enlace, acceso denegado o una unidad sin disco → `ProbeError`.
  - `uninstall_entries`: `...\CurrentVersion\Uninstall` de HKLM en 64 y 32 bits y de HKCU, con
    límites de entradas (4096 por vista), de tamaño de valor (64 KiB) y de texto (1024
    caracteres).
  - `known_folder`: `ProgramFilesDir` y `ProgramFilesDir (x86)` del registro.
  - `nt_to_dos_path`: `GetLogicalDriveStringsW` y `QueryDosDeviceW` (receta "Rutas NT a rutas
    normales"). La ruta NT solo se trata como texto; si sale una ruta local que existe y no
    pasa por enlaces, se abre para sus mayúsculas reales. Si no, se queda como la da WFP.
  - `program_identity` (prompt 10): recurso de versión y firma (receta "Identidad de un
    programa: versión y firma"). `Ok(None)` si no existe; una carpeta, un enlace o una ruta que
    no es local dan `ProbeError`.
  - `LiveProbe::dos_to_nt_path` (no es del *trait*): normal → NT desde el handle. No usa
    `FwpmGetAppIdFromFileName0`, que abre la ruta otra vez por su nombre siguiendo enlaces; un
    test comprueba que dan lo mismo.
- **Ojo**:
  - Desde un servicio (LocalSystem, fase 2), `HKCU` es el de LocalSystem: los programas
    instalados solo para el usuario de la sesión no salen. Tampoco salen sus unidades de red
    en `QueryDosDeviceW`.
  - **El modo de compartir solo cuenta si se pide acceso a los datos**: un handle con solo
    `FILE_READ_ATTRIBUTES` no impide que otro renombre o borre el archivo, aunque no comparta
    el borrado (comprobado con un test el 2026-12-20). Para fijar una ruta harían falta
    `FILE_TRAVERSE` en las carpetas y `FILE_READ_DATA` en el archivo; y aun así, abrir para
    `FILE_WRITE_ATTRIBUTES` (lo que pide `FSCTL_SET_REPARSE_POINT`) tampoco entra en la
    comprobación. Por eso no se fija la ruta: no se vuelve a abrir.
  - `FILE_OPEN_NO_RECALL` junto a `FILE_DIRECTORY_FILE` da `STATUS_INVALID_PARAMETER`: las
    carpetas se abren sin `FILE_DIRECTORY_FILE` y su tipo se mira en los atributos.
  - **Oplocks** (prompt 14c4): abrir con `FILE_READ_DATA` rompe el oplock RWH o *batch* de
    otro programa y, sin `FILE_COMPLETE_IF_OPLOCKED`, espera sin límite a que su dueño confirme
    la ruptura. Con la opción, `NtCreateFile` devuelve `STATUS_OPLOCK_BREAK_IN_PROGRESS`
    (`0x108`), que es un código de **éxito**, con el handle abierto: `status.is_ok()` no lo
    detecta, hay que compararlo y cerrar el handle. Las aperturas solo de atributos no rompen
    oplocks: `file_exists`, `real_case` y `dos_to_nt_path` no cambian.
  - **Sin `FILE_SHARE_WRITE`** (prompt 14c4) un programa en marcha se sigue leyendo (su
    sección de imagen no es de escritura); lo que se escribe en ese momento da "no se sabe".
    `FILE_SHARE_DELETE` se deja: renombrar o borrar no cambia lo que se lee del handle.
  - **Mayúsculas** (prompt 14c4): una cuenta sin administrador activa la distinción en sus
    carpetas (`fsutil file setCaseSensitiveInfo <carpeta> enable`), y en ellas
    `OBJ_CASE_INSENSITIVE` no vale: la ruta en minúsculas de `App.exe` abría `app.exe`, y
    `GetFinalPathNameByHandleW` puede dar las mayúsculas de otra entrada. FAT, exFAT y CDFS no
    saben responder a la consulta (`ERROR_INVALID_PARAMETER`, `ERROR_NOT_SUPPORTED` o
    `ERROR_INVALID_FUNCTION`): cuentan como que no las distinguen.
  - `FwpmGetAppIdFromFileName0` no abre carpetas (acceso denegado, error 5).
  - Los archivos comprimidos con WOF (`compact /exe`, CompactOS) son puntos de reanálisis, pero
    WOF los esconde: se ven y se leen como archivos normales (test con `compact`).
  - En Windows 11, `COM1.exe` ya no se abre como el puerto serie ni por ruta normal; con la
    apertura relativa tampoco en Windows 10 (test con un `COM1.exe` creado con `\\?\`).
  - El Modo de desarrollador no está activo en este PC: el test con enlaces simbólicos a
    `\\192.0.2.1\recurso` (de carpeta, en medio de la ruta, y de archivo, al final) está en
    los tests de administrador (`tests/admin/enlace_a_la_red.rs`, prompt 11): las tres
    consultas dicen "no se sabe" por el enlace en unos 150-270 µs, sin tocar la red. Los
    *junctions* (`mklink /J`) no piden privilegios y prueban lo mismo con una carpeta local.
- **Comprobado**: 2026-12-19 (prompts 09, 09b y 10) y 2026-12-20 (prompt 10b), con
  `tests/integration/live_probe.rs` sin administrador. En este PC, `C:` es
  `\Device\HarddiskVolume2`, y amwall sale "NO instalado" por su propio «Allow amwall.exe»: ni
  `C:\program files\amwall\amwall.exe` ni su carpeta.

### Probar que una consulta no se cuelga con un oplock ni lee un archivo a medio escribir
- **Cuándo**: un test de algo que abre archivos para leer su contenido (`rewall-sys` o la CLI).
- **Cómo**:
  - Oplock: `rewall_sys::test_support::Oplock::read_write_handle(&ruta)` pide un oplock RWH
    (`FSCTL_REQUEST_OPLOCK` sobre un handle asíncrono) y lo suelta al soltarlo.
    `query_with_oplock(oplock, move || consulta())` ejecuta la consulta en otro hilo, falla si
    tarda 10 s o más (y entonces suelta el oplock para que el hilo termine) y comprueba que la
    consulta llegó a romperlo (`Oplock::broken`): si no, el test no probaría nada.
  - Solo existe en los tests de `rewall-sys` y con la feature `test-support`, que activan
    `admin-tests` de `rewall-tests` y las dev-dependencies de `rewall-cli` (nunca el binario).
    Necesita la feature `Win32_System_Ioctl` del crate `windows`, que va en las
    dev-dependencies de `rewall-sys` y en `test-support`.
  - Escritor: `std::fs::OpenOptions::new().write(true).open(&ruta)` (la biblioteca estándar
    comparte lectura, escritura y borrado) y, mientras viva, la consulta debe decir "no se
    sabe".
  - Carpeta que distingue mayúsculas: `fsutil file setCaseSensitiveInfo <carpeta> enable`, sin
    administrador.
- **Ojo**:
  - La petición del oplock (entrada, salida y `OVERLAPPED`) la escribe Windows por su cuenta:
    va en memoria de `Box::into_raw` y solo se libera cuando el evento dice que la petición
    terminó (al cerrar el handle); si no termina en 5 s, se pierde a propósito.
  - **`fsutil ... enable` sale con 0 aunque no la active** si la carpeta no está vacía:
    activarla con la carpeta vacía y comprobar después que `App.exe` y `app.exe` son dos
    entradas. Las carpetas nuevas la heredan (`disable` en la subcarpeta, aún vacía, si no se
    quiere). `remove_dir_all` borra la carpeta sin problema.
  - **No buscar en un mensaje una palabra que puede estar en la ruta temporal**: un test que
    buscaba «enlace» pasaba antes del arreglo porque la carpeta se llamaba
    `ReWALL-admin-enlace-copia-…`. Buscar el motivo entero («ReWALL no sigue enlaces»).
  - Un enlace simbólico a `\\192.0.2.1\recurso` que sí se sigue puede fallar rápido (85 ms,
    error 31 del redirector, en este PC): el límite de 1 s de `enlace_a_la_red.rs` no basta, lo
    que decide es el motivo.
- **Comprobado**: 2026-12-22 (prompt 14c4): los tests de oplock se colgaban antes del arreglo
  y pasan en milisegundos después; los de escritores y mayúsculas daban una identidad o un
  archivo antes del arreglo.

### Identidad de un programa: versión y firma
- **Cuándo**: para decir qué programa es (R03): descripción, producto, editor, versión y
  firma digital. Código en `crates/rewall-sys/src/{identity,version,pe,signature}.rs`. Para
  verlo a mano: `cargo run -p rewall-sys --example identity -- C:\Windows\System32\cmd.exe`.
- **Cómo** (todo desde el handle abierto sin seguir enlaces; ver "`LiveProbe`"):
  - **Recurso de versión**, con un lector propio en Rust seguro (`pe.rs`): cabecera DOS
    (`e_lfanew` en `0x3C`), firma `PE\0\0`, cabecera opcional PE32 (`0x10B`: directorios en el
    byte 96) o PE32+ (`0x20B`: en el 112), el tercer directorio (recursos), la tabla de
    secciones (40 bytes cada una) para pasar de RVA a posición del archivo, y el árbol de
    recursos: tipo `RT_VERSION` (16), nombre 1, primer idioma, hoja (RVA y tamaño). Se lee con
    `ReadFile` y la posición en un `OVERLAPPED` (el handle es síncrono). Límites: `e_lfanew`
    hasta 1 MiB, 96 secciones, 4096 entradas por directorio, recurso de 1 MiB.
  - **`VS_VERSIONINFO`** (`version.rs`, `parse_version`): nodos con `wLength`, `wValueLength`,
    `wType`, clave UTF-16, relleno a 4, valor y relleno. La raíz `VS_VERSION_INFO` lleva la
    parte fija (`0xFEEF04BD`; la versión, en los bytes 8 a 15): es la versión real (10.0), no
    la que `GetFileVersionInfoW` da a los procesos sin manifiesto (6.2). Los textos, en
    `StringFileInfo\<idioma><página>`, en el orden de `VarFileInfo\Translation`, luego
    `040904B0`, `040904E4`, `04090000` y, al final, la primera tabla. Un texto llega hasta el
    final de su nodo (hay quien cuenta su longitud en bytes).
  - **Traducción** (`<idioma>\<archivo>.mui`, con el idioma de `GetUserDefaultUILanguage` y
    `LCIDToLocaleName`): se abre relativo a la carpeta del programa y **solo se usa si el
    programa y el `.mui` tienen firma válida del mismo firmante y la misma suma** en su
    configuración MUI (recurso de tipo con nombre `MUI`, número 1: firma `0xFECDFECD`, tipo en
    el byte 16 —`0x11` programa, `0x12` `.mui`— y la suma en los bytes 44 a 59). La suma sola
    no basta: cualquiera la lee del programa y la copia en un `.mui` falso.
  - **Solo un PE** (prompt 14c5): antes de `WinVerifyTrust`, `pe::is_image` (cabecera `MZ`,
    `PE\0\0` en `e_lfanew` y cabecera opcional PE32 o PE32+). Windows elige el SIP por el
    contenido del handle; el de PE lee la firma del handle, pero **el de MSI la lee abriendo el
    archivo por su nombre** (con el handle de `hosts` y el nombre de un `.msi` firmado da
    `TRUST_E_BAD_DIGEST`: la firma salió del nombre y el resumen, del handle), y un `.msi` con
    nombre `.exe` lo verifica igual. Con contenido PE, el SIP de PE gana aunque el nombre acabe
    en `.msi`, `.ps1`, `.cat` o `.appx`. Sin esta comprobación, una copia de `system.ini` con
    nombre `.exe` salía «firma válida de Microsoft Windows (catálogo)» y un `.cat`, «firmado por
    Microsoft Windows».
  - **Firma**: `WinVerifyTrust` con `WINTRUST_ACTION_GENERIC_VERIFY_V2`, `WTD_UI_NONE`, la
    ventana `INVALID_HANDLE_VALUE`, `WTD_REVOKE_NONE` y `WTD_REVOCATION_CHECK_NONE |
    WTD_CACHE_ONLY_URL_RETRIEVAL` (sin red), `WTD_STATEACTION_VERIFY` y después, siempre,
    `WTD_STATEACTION_CLOSE`. Con `hFile` (y `hMemberFile` en los catálogos), no abre la ruta:
    un test le da una ruta que no existe y el handle bueno. El firmante sale del estado:
    `WTHelperProvDataFromStateData`, `WTHelperGetProvSignerFromChain(0)`, el primer
    certificado de la cadena y `CertGetNameStringW(CERT_NAME_SIMPLE_DISPLAY_TYPE)`.
  - **Raíz del equipo** (prompt 14c5): `WinVerifyTrust` acepta cadenas que acaban en una raíz
    de `CurrentUser\Root`. Si sale bien, cada cadena simple de `CRYPT_PROVIDER_SGNR.pChainContext`
    (arrays de punteros: sin depender del tamaño de las estructuras) tiene que acabar en un
    certificado de `CertOpenStore(CERT_STORE_PROV_SYSTEM_W, LOCAL_MACHINE, "Root")`
    (`CertFindCertificateInStore` con `CERT_FIND_EXISTING`); si no, «no válida». Ese almacén
    trae también las raíces de terceros de `AuthRoot` (en este PC, las 26 de `AuthRoot` salen en
    `LocalMachine\Root`). Para probarlo sin tocar almacenes, `Roots::empty()` (en memoria) hace
    de máquina que no confía en nada.
  - **Mismo firmante** (`SignerId`, prompt 14c5): el DN completo (DER) del certificado que
    firma y la clave pública de la raíz. Ni la huella ni la clave del certificado ni la CA
    intermedia: en este PC, programa y `.mui` de Microsoft tienen certificados y claves
    distintos siempre, CA intermedia distinta en 67 de 224 pares (PCA 2011 y PCA 2026) y el
    mismo DN y la misma raíz en 363 de 363.
  - **¿Abre Windows el nombre?** Se le pasa como nombre un archivo con un oplock RWH
    (`test_support::Oplock`) y se mira si se rompe: detecta cualquier apertura para leer, en
    local y al instante. El tiempo no sirve: en este PC, abrir `\\192.0.2.1\recurso` falla en
    2 ms. No detecta una apertura solo de atributos.
  - **Códigos**: `TRUST_E_NOSIGNATURE`, `TRUST_E_SUBJECT_FORM_UNKNOWN` y
    `TRUST_E_PROVIDER_UNKNOWN` son "sin firma". Un `0x8007…` (error de Win32) es "no se pudo
    comprobar". Los demás son "firmado, pero no válido".
  - **Firma de catálogo** (si no hay firma incrustada):
    `CryptCATAdminAcquireContext2(DRIVER_ACTION_VERIFY, "SHA256")` (y, si no está, con SHA-1),
    `CryptCATAdminCalcHashFromFileHandle2` (desde el principio del archivo),
    `CryptCATAdminEnumCatalogFromHash` y `CryptCATCatalogInfoFromContext`. Después,
    `WinVerifyTrust` con `WTD_CHOICE_CATALOG`: la etiqueta del miembro es el resumen en
    hexadecimal y mayúsculas. Los contextos se liberan con `Drop` (primero el catálogo, luego
    el contexto).
  - Features de `windows`: `Win32_Security_WinTrust`, `Win32_Security_Cryptography`,
    `..._Catalog` y `..._Sip` (para los `WTHelper*`), `Win32_Globalization` (idioma) y las de
    la apertura sin enlaces.
- **Ojo**:
  - `cmd.exe` no lleva firma dentro: solo de catálogo ("Microsoft Windows"). `curl.exe` de
    Windows sí ("Microsoft 3rd Party Application Component"). Lo que compila cargo no tiene
    firma. Una copia de `cmd.exe` sigue teniendo firma de catálogo: el catálogo firma el
    resumen, no la ruta.
  - `SysWOW64` no tiene `.mui` en español: sus programas salen en inglés, como en Windows.
  - Los textos los pone quien compiló o firmó el archivo: se limpian con `clean_text`
    (`lib.rs`), que quita caracteres de control y de dirección del texto y corta a 256.
  - No se comprueba la firma de archivos de más de 512 MiB: hay que leerlos enteros.
  - Ninguna de estas consultas necesita administrador.
- **Comprobado**: 2026-12-19 (prompt 10) y 2026-12-20 (prompt 10b), en este PC (Windows 11),
  con `tests/integration/live_probe.rs`, los tests de `identity.rs` (`.mui` bueno, de otro
  programa y cambiado) y el ejemplo `identity`. 2026-12-22 (prompt 14c5): solo PE, raíz del
  equipo y `SignerId`, con los tests de `signature.rs` y `tests/admin/firma.rs`. Tiempos: ~19 ms `cmd.exe` (catálogo y `.mui`) y
  ~5 ms una firma incrustada.

### Qué habría bastado para explicar el caso amwall
Comprobado con la copia `%LOCALAPPDATA%\wfp-backup-2026-12-18` (`state.xml` y `filters.xml`).

1. **Un evento** `CLASSIFY_DROP` de `java.exe`, con su `filterId` (90255 en la copia), su
   capa (`ALE_AUTH_CONNECT_V4`) y su `appId`. La copia no guarda eventos y el registro se vacía
   al reiniciar: ReWALL tiene que estar escuchando cuando pasa.
2. **El filtro**, a partir del `filterId`: `amwall default-catch-all`, `FWP_ACTION_BLOCK`,
   flags `PERSISTENT|CLEAR_ACTION_RIGHT` y peso de rango 8 (`0x8000000000000000`).
3. **Su subcapa**: `amwall sublayer`, de peso **`0xFFFE`**, por encima de todas las de Windows
   (la más alta era `0xC000`). Con eso ya se sabe que ningún permitir en una subcapa de peso
   menor o igual podía ganarle.
4. **Su proveedor**: `amwall`, `PERSISTENT`, **sin `serviceName`**, y con la descripción "Rust
   port of simplewall — Windows Filtering Platform firewall". Sin servicio, Windows no puede
   decir si sigue instalado. Pistas: sus filtros "Allow amwall.exe" llevan la ruta del programa
   (`\device\harddiskvolume2\program files\amwall\amwall.exe`), que ya no existiría, y las
   entradas de desinstalación del registro ⚠️.
5. **Por qué `curl`, `node` y `winget` sí tenían red**: en la misma subcapa había 172 filtros
   "Allow <programa>.exe", todos de rango 9, más que el catch-all (rango 8). Para `java.exe` no
   había ninguno. (Los de rango 13 son los bloqueos anti-telemetría `spy_<ip>`; comprobado en
   el fixture `tests/fixtures/wfp/2026-12-18-amwall/state.xml` el 2026-12-19.)
6. **Totales**: 472 filtros de amwall, todos con `providerKey`: 245 en `ALE_AUTH_CONNECT_V4`,
   75 en la V6, 68 en cada `ALE_AUTH_RECV_ACCEPT` y 16 en otras capas (`IPFORWARD`,
   `*_ICMP_ERROR` e `INBOUND_TRANSPORT_*_DISCARD`). Hay también 16 de arranque (`BOOTTIME`),
   pero **no son esos 16**: 12 están en las otras capas y 4 en `ALE_AUTH_RECV_ACCEPT`
   (comprobado con `rewall-netsh` el 2026-12-19; el prompt 06 los confundía). `show filters`
   solo trajo 466 (ver "Averiguar qué filtro bloquea un programa").

**Conclusión**: evento (`filterId`, capa y `appId`), filtro, subcapa (con su peso) y proveedor
(con `serviceName` y descripción) bastan para el mensaje de la especificación. Saber si el
dueño sigue instalado necesita heurísticas cuando el proveedor no tiene servicio.

### Anonimizar un `netsh wfp show state` para un fixture
- **Cuándo**: antes de subir al repositorio cualquier estado real de WFP.
- **Cómo**: `tests/fixtures/tools/anonymize-wfp-state.ps1` y, después,
  `verify-amwall-fixture.ps1` (uso y detalles en `tests/fixtures/README.md`).
- **Ojo**:
  - Los datos personales salen en cuatro formas, y hay que tratarlas todas: texto normal
    (`<asString>` de `ALE_APP_ID`, `<sd>`); texto con un punto detrás de cada byte (el
    `asString` de los blobs que netsh no decodifica, como los nombres de reglas del Firewall
    en `providerContexts`: `u.s.e.r.s.\.<n.o.m.b.r.e>`); hexadecimal UTF-16LE en `<data>`; y,
    en teoría, SID binarios.
  - Además del usuario, el SID y el equipo, el estado trae el **prefijo IPv6 /64 del ISP** en
    los rangos de "subred local" de las reglas del Firewall (`FWP_BYTE_ARRAY16_TYPE`). Cambia
    con el tiempo, así que no se puede sacar del entorno: se detecta por regla.
  - `sessions` (usuario, SID y PID) y `aleConnectedEndpoints` (IP local e IPs remotas de las
    conexiones abiertas) no sirven para el diagnóstico: se quitan.
  - Ejecutarlo como el usuario de la copia, no como SYSTEM (el script lo comprueba).
- **Comprobado**: 2026-12-19, fixture `tests/fixtures/wfp/2026-12-18-amwall/state.xml`.

### Leer una copia de `netsh wfp show state`
- **Cuándo**: para analizar un estado de WFP sin administrador (R07), en los tests y en la CLI.
- **Cómo**: `rewall_netsh::parse_state(&bytes)` (o `read_state_file(ruta)`) da un
  `WfpSnapshot`. **La CLI no usa `read_state_file`** (prompt 14c4, hallazgo `X-e3ce282cb3`):
  `File::open` sigue enlaces, también hasta una ruta de red, y espera al dueño de un oplock.
  Lee los bytes con `rewall_sys::read_local_file(&ruta_absoluta, MAX_STATE_BYTES)` (las
  reglas de `LiveProbe`: unidad local, sin enlaces, sin escritores, sin esperar a un oplock y
  con tope) y se los pasa a `parse_state`; una ruta relativa se completa antes con
  `std::path::absolute`, que no abre nada. `read_state_file` queda para rutas de confianza
  (fixtures, ejemplos y tests). Para medir o probar una copia:
  `cargo run -p rewall-netsh --release --example read_state -- <state.xml> [veces]` (solo
  escribe recuentos y tiempos, así que vale para copias sin anonimizar).
- **Formato de netsh** (visto en el fixture del caso amwall):
  - Raíz `<wfpstate>` con `timeStamp`, `layers`, `providers`, `providerContexts`, `subLayers`
    y, en la copia completa, `sessions`, `aleConnectedEndpoints`… Las listas son
    `<x numItems="N"><item>…</item></x>`, o `<x/>` si están vacías.
  - Los filtros van **dentro de su capa**: `layers/item/{layer, callouts, filters}`. La capa
    lleva `layerKey`, `displayData` y `layerId` (el número que trae un evento: 48 es
    `ALE_AUTH_CONNECT_V4`).
  - Claves: el nombre de `fwpmu.h` si netsh lo conoce (`FWPM_SUBLAYER_MPSSVC_WF`) o el GUID
    entre llaves. Un `<providerKey/>` o `<serviceName/>` vacío significa "no tiene".
  - Flags como nombres (`<item>FWPM_FILTER_FLAG_PERSISTENT</item>`). Windows 11 26300 escribe
    `FWPM_FILTER_FLAG_HAS_FILTER_ORIGIN` (186 filtros), que el SDK 26100 llama `RESERVED0`:
    es el bit 0x1000 (comprobado con la API en el prompt 11), y el modelo acepta los dos
    nombres (`FlagTable::aliases`). Los bits que netsh no sabe nombrar salen en hexadecimal
    de 8 cifras (`00000020`, visto en callouts).
  - Nombres y descripciones tal cual, en una línea: se leen **sin recortar**, porque alguno
    lleva espacios a los lados y la API los da igual (en Windows 11, la capa «Nivel MAC nativo
    de salida rápido », con un espacio al final).
  - Pesos: `<weight>` con `<type>` (`FWP_EMPTY`, `FWP_UINT8` o `FWP_UINT64`) y el valor en
    un elemento con el nombre del tipo (`<uint8>8</uint8>`); `<effectiveWeight>` siempre
    `FWP_UINT64`, en decimal. El peso de una subcapa, en cambio, es un número suelto.
  - Acción: `<action><type>FWP_ACTION_BLOCK</type><filterType/></action>`. En las de callout,
    la clave del callout va en **`<filterType>`** (comparten unión en `FWPM_ACTION0`).
  - Valores de condición (`<conditionValue>`): `FWP_UINT32` de una dirección IPv4 sale como
    `192.168.1.0`; `FWP_BYTE_ARRAY16_TYPE`, como IPv6 (`ff02::1:3`); el *blob* trae
    `<data>` en hexadecimal y `<asString>`; `FWP_V4_ADDR_MASK` trae `addr` y `mask`;
    `FWP_V6_ADDR_MASK`, `addr` y `prefixLength`; los rangos, `valueLow` y `valueHigh` con su
    propio `<type>`; el SID va en `<sid>` y el descriptor, como SDDL, en `<sd>`.
- **Ojo**:
  - La basura tras la raíz es otro elemento, `<firewallState>…</firewallState>`. Se recorta
    sobre los bytes y por el **último** `</wfpstate>`, antes de validar el UTF-8.
  - `TextPos` de `roxmltree` (la línea de un nodo) recorre el texto desde el principio:
    calcularla solo al construir un error, nunca por cada filtro.
  - Rechazar DTD (`allow_dtd: false`, y el recorte también las rechaza) y archivos de más de
    256 MiB (`MAX_STATE_BYTES`).
  - **El tope en bytes no acota lo que cuesta `roxmltree`** (prompt 14c3): con elementos
    mínimos crea un nodo cada 2,5 bytes (una copia real, uno cada 16,3–16,5), compara cada
    atributo y cada `xmlns` con los anteriores de su etiqueta (cuadrático) y, antes de
    analizar, reserva un nodo por cada `<` y un atributo por cada `=` de **todo** el texto. Por
    eso `scan::check` recorre el texto antes, sin construir nada, con topes medidos sobre
    copias reales (nodos, `xmlns`, atributos por etiqueta, `=`). Los errores de `roxmltree`
    traen nombres enteros: pasarlos siempre por `xml_message`.
  - Medidas de una copia real (2026-12-22; fixture de amwall y Windows 11 26300, 2,3 MB, 622
    filtros): 139 000–178 000 nodos, como mucho un atributo por etiqueta (`numItems`), ningún
    `xmlns`, ningún `&` y 1452–2348 signos `=`. Para medir otra:
    `cargo run -p rewall-netsh --release --example read_state -- <state.xml>`, o un programa
    aparte en el *scratchpad* con `roxmltree` y `doc.descendants().count()`.
  - Para medir la memoria que se **reserva** (y se suelta antes de acabar, como hace
    `roxmltree` con `shrink_to_fit`), no sirve la memoria privada del final: mirar el pico,
    `PeakPagedMemorySize64` de `Get-Process` (el pico de memoria comprometida), con el proceso
    aún vivo.
  - Los `ConditionValue::Unknown` en una copia real indican un formato que el lector no
    entiende: el test de integración comprueba que el fixture no tiene ninguno.
  - **Una copia se puede falsificar** (por ejemplo, poner el GUID del proveedor de ReWALL en
    filtros ajenos). Sirve para diagnosticar, nunca para decidir qué es de ReWALL ni para
    borrar o desactivar nada: eso se decide releyendo la WFP real con la API (revisión de
    seguridad del prompt 06).
  - El modelo lleva rutas de usuario y SID (`Blob`, `Sid`, `Unknown.raw`): lo que se registre
    o se guarde a partir de él sigue la regla de anonimizar.
- **Rendimiento** (fixture de 2,9 MB, 1094 filtros, Ryzen 5 5600): release 25 ms (21 ms son
  de `roxmltree`), debug 215 ms.
- **Comprobado**: 2026-12-19 (prompt 06) con el fixture y con la copia original sin
  anonimizar (BOM, basura y secciones extra): mismos recuentos.

### Prueba de concepto `wfp-read`
- **Qué fue**: un programa de solo lectura de WFP en Rust, con el crate `windows` 0.101. Su
  código está portado a `rewall-sys`, y la rama `proto/wfp-read` se borró el 2026-12-22, al
  cerrar la fase 1 (último commit: `4658b11`). Se ejecutaba como administrador con la tarea `\Claude\AdminRunner` (ver "Claude: herramientas para
  trabajar mejor") y escribía su salida en un archivo fuera del repositorio, porque lleva rutas
  e IP reales.
- **Resultados en este PC** (Windows 11, 2026-12-18):
  - Sin administrador, `FwpmEngineOpen0` funciona, pero `FwpmEngineGetOption0` devuelve 5
    (acceso denegado).
  - Como administrador: 14 proveedores, 20 subcapas y 622 filtros leídos en 47 ms, y 81
    descartes del registro en 8 ms. El ejecutable de release ocupa 318 KB.
  - La recogida estaba activa, con las palabras clave en `0x23`
    (`INBOUND_MCAST|INBOUND_BCAST|PORT_SCANNING_DROP`), que **no es el valor por defecto**:
    algo lo cambió.
  - Los 81 descartes eran de entrada y los causaba el **Firewall de Windows** (subcapa
    `MPSSVC_WF`, peso 2): su filtro "Query User" (SSDP de `svchost.exe`) y los callouts "Port
    scan". El firewall está **activado** en los tres perfiles.
  - Suscripción: con `FwpmNetEventSubscribe4` llegaron 44 descartes en 3 minutos, con los
    mismos datos que los del registro. En la segunda ejecución el registro tenía 120 eventos
    de los últimos 14 minutos: cuadra con el tamaño que da Microsoft.
  - **Ruido**: casi todo eran descartes de entrada sin `appId`. Los callouts "Port scan"
    actúan en las capas `INBOUND_TRANSPORT_*_DISCARD` sobre paquetes que llegan de servidores
    (puerto 443) a puertos locales ya cerrados, y "Query User" sobre SSDP y NetBIOS. Para
    "¿por qué este programa no tiene internet?" interesan los descartes con `appId` en
    `ALE_AUTH_CONNECT` (salida) y `ALE_AUTH_RECV_ACCEPT` (entrada a un programa que escucha);
    el resto hay que filtrarlo o agruparlo para no saturar.
- **Ojo**:
  - En el crate `windows` 0.101, las funciones `Fwpm*` devuelven `u32` (0 es éxito). El
    `serverName` de `FwpmEngineOpen0` se pasa como `PCWSTR::null()`, y `RPC_C_AUTHN_WINNT` ya
    es `u32`.
  - Las uniones (`FWP_VALUE0`, las direcciones del evento y `FWPM_NET_EVENT5`) se leen según
    su campo `type` o `ipVersion`.
  - En la edición 2024 de Rust, dentro de una `unsafe fn` también hace falta un bloque
    `unsafe { }` para cada operación insegura.

### Leer WFP en vivo (`rewall_sys::wfp`)
- **Cuándo**: para sacar de la API el mismo `WfpSnapshot` que da `rewall-netsh` de una copia
  de `netsh wfp show state`, o un filtro por su `filterId`. Exige administrador.
- **Cómo**: `rewall_sys::wfp::snapshot()` (abre el motor y lo lee todo) o
  `Engine::open()?` y después `snapshot()`, `providers()`, `sublayers()`, `layers()`,
  `filters()` o `filter_by_id(id)` (`Ok(None)` con `FWP_E_FILTER_NOT_FOUND`).
  `wfp::is_elevated()` dice si el token del proceso está elevado. Para medir:
  `cargo build --release -p rewall-sys --example wfp_snapshot` y lanzar
  `target\release\examples\wfp_snapshot.exe 30` con la tarea de administrador (solo escribe
  recuentos y tiempos).
- **Cómo está hecho** (`crates/rewall-sys/src/wfp/`):
  - `FwpmEngineOpen0` con `PCWSTR::null()`, `RPC_C_AUTHN_WINNT` y sin sesión: normal, no
    dinámica, porque no crea nada. Sin administrador abrir funciona y enumerar da acceso
    denegado (5).
  - La foto se lee en una **transacción de solo lectura** (`FwpmTransactionBegin0` con
    `FWPM_TXN_READ_ONLY`, cerrada con `FwpmTransactionAbort0` en `Drop`): proveedores,
    subcapas, capas y filtros son coherentes entre sí.
  - Cada enumeración, con su `EnumApi` (`create`, `next`, `destroy`): las funciones `Enum0` y
    `DestroyEnumHandle0` del crate `windows` sirven tal cual como `unsafe fn`; `Create…` lleva
    una clausura (la plantilla es un `Option<*const …>`). Páginas de 256; cada array se
    libera con `FwpmFreeMemory0` (`FwpMemory`) al acabar su vuelta.
  - Las uniones (`FWP_VALUE0`, `FWP_CONDITION_VALUE0`) se leen por su `type`, con una macro
    para los miembros comunes. SID con `IsValidSid` y `ConvertSidToStringSidW`; descriptor
    de seguridad con `RtlValidRelativeSecurityDescriptor(sd, tamaño del blob, 0)` (feature
    `Wdk_System_SystemServices`) antes de `ConvertSecurityDescriptorToStringSecurityDescriptorW`
    con propietario, grupo, DACL y SACL: da el mismo SDDL que netsh. Las dos cadenas se
    liberan con `LocalFree` (`LocalString`).
  - **Presupuesto** (revisión de seguridad del prompt 11): cada objeto, condición, texto y
    blob se cobra de `MAX_SNAPSHOT_BYTES` (256 MiB por lectura, como `MAX_STATE_BYTES` de
    netsh) **antes** de copiarlo; si se agota, `WfpError::TooLarge`. Los datos los escriben
    otros productos (P3) y no pueden inflar sin tope la memoria.
- **Ojo**:
  - `Engine` no es `Send` (lleva un `HANDLE`). La suscripción (prompt 12) se queda con su
    propio motor; su *callback* no lo usa (ver "Eventos de red en vivo").
  - Los nombres que da la API pueden llevar caracteres de control (ESC), que un XML de netsh
    no puede traer: hay que limpiarlos antes de imprimirlos (prompt 13).
  - netsh y la API coinciden en todo (claves, `filterId`, nombres, pesos, flags, acción,
    capa, subcapa, proveedor y **todos los valores de las condiciones**) una vez que el modelo
    conoce `HAS_FILTER_ORIGIN` y netsh deja de recortar los nombres: test de administrador
    `snapshot_coincide_con_netsh_wfp_show_state`.
- **Rendimiento** (Ryzen 5 5600, release, 30 vueltas): 14 proveedores, 20 subcapas, 99 capas y
  622 filtros con sus condiciones en 46 ms de mediana (45,6-49,3 ms). El prototipo tardaba
  47 ms sin capas ni condiciones.
- **Comprobado**: 2026-12-20 (prompt 11), con los tests de administrador de `tests/admin/`.

### Eventos de red en vivo (`rewall_sys::wfp`) y descartes de prueba
- **Cuándo**: para saber si WFP recoge eventos (R09), leer su registro o recibir los descartes
  al momento, y para provocar un descarte en un test de administrador. Exige administrador.
- **Cómo**:
  - `Engine::open()?.event_collection_status()` → `EventCollectionStatus` (`is_collecting()`,
    `keyword_names()`); solo lee. `engine.net_events()` → `Vec<NetEvent>`; con la recogida
    apagada falla con `WfpError::is_net_events_disabled()`.
  - `engine.set_event_collection(true | false)` la enciende o la apaga, para todo el PC y también después de
    reiniciar. No toca las palabras clave. En un test, siempre con `Collection::keep()` (`tests/admin/servicio.rs`).
  - `wfp::subscribe()?` (o `engine.subscribe(capacidad)`) → `NetEventSubscription`. Los
    eventos se sacan con `recv_timeout(duración)` o `try_recv()` (el receptor es privado:
    así se devuelven sus bytes a la cola); `lost()` cuenta los que no cupieron. Soltarla
    cancela la suscripción.
  - Clasificar y agrupar: `rewall_diag::classify_event(&evento, &foto)` → `Relevant` o
    `Noise(motivo)`; `group_events(eventos, &foto)` o `DropGroups::add` para los repetidos
    (`relevant()`, `noise()`, `dropped()`). La foto hace falta para saber la capa del
    `layerId` y el filtro, y tiene que ser **posterior** a los eventos: los de filtros que no están
    en ella se juntan como de filtros que ya no existen (caso G). Primero se leen los eventos y
    después la foto. Con una suscripción, `add_classified(evento, clase, gone)`, y `gone` solo si
    la foto se leyó después de `evento.time`.
  - Descarte de prueba: `rewall_sys::wfp::test_support::TestBlockSession::open()?` (feature
    `test-support`, que activa `admin-tests` de `rewall-tests`) crea, en una sesión dinámica,
    el proveedor y la subcapa de los tests (peso `0xFFFE`) y un bloqueo duro de TCP a
    `192.0.2.1:9` en `ALE_AUTH_CONNECT_V4`; `filter_id()` da su `filterId`. Conectar ahí da
    `WSAEACCES` (10013) al momento. Soltarla lo borra todo. Ejemplo:
    `tests/admin/eventos_de_red.rs`.
- **Cómo está hecho** (`crates/rewall-sys/src/wfp/events.rs`):
  - El *callback* recibe como contexto un `Box<Context>` (canal `sync_channel` y contadores
    atómicos, sin cerrojos), convierte el evento con un presupuesto de `MAX_EVENT_BYTES`
    (256 KiB) y lo manda con `try_send`: nunca espera. `catch_unwind` evita que un pánico
    cruce la frontera de FFI (abortaría el proceso). La cola tiene tope de eventos (4096) y
    de bytes (`MAX_QUEUED_BYTES`, 16 MiB; revisión de seguridad del prompt 12).
  - `Drop` llama a `FwpmNetEventUnsubscribe0` y solo si devuelve éxito libera el contexto: la
    documentación dice que **espera a que acabe el *callback* en curso** y que después no hay
    más llamadas (por eso no se tiene ningún cerrojo al cancelar). Si falla, el contexto se
    deja sin liberar a propósito.
  - `TestBlockSession` abre el motor con un `FWPM_SESSION0` con `FWPM_SESSION_FLAG_DYNAMIC`
    (`Engine::open_with`, privado) y añade proveedor, subcapa y filtro sin flags de
    persistencia; la clave del filtro va a cero y la genera BFE. No admite parámetros.
- **Ojo**:
  - En un test, vaciar antes el canal (`while sub.try_recv().is_ok() {}`) y esperar el
    descarte con margen (el test usa 30 s; llega en ~1 s), filtrando por `filterId`: llegan
    también los descartes de entrada del Firewall de Windows.
  - Una *feature* puede activar la de una dependencia de desarrollo:
    `admin-tests = ["rewall-sys/test-support"]` en `tests/Cargo.toml` funciona con Cargo 1.100.
  - En este PC el registro es casi todo *port scan* del Firewall de Windows (124 de 126
    eventos); agrupado sin destino queda en 2 grupos.
  - `AtomicUsize::fetch_update` está obsoleto en Rust 1.100: se llama `try_update`.
- **Comprobado**: 2026-12-20 (prompt 12), con los tests de administrador de
  `tests/admin/eventos_de_red.rs`: tres ejecuciones, sin restos.

### Textos en español e inglés
- **Cuándo**: añadir o cambiar cualquier texto que vea el usuario (R42, D9).
- **Cómo**:
  - `rewall_model::Lang` (`Es`, `En`) se pasa como parámetro, nunca es global. Un texto fijo es
    `lang.pick("…", "…")` y uno con valores, `tr!(lang, "… {x} …", "… {x} …")`: primero en español.
    Sin una de las dos traducciones no compila. Los valores son variables (`{x}`), no expresiones.
  - Los del diagnóstico y `status` están juntos en `crates/rewall-diag/src/texts.rs` y `texts/`;
    `render.rs`, `status.rs` y `json.rs` solo eligen qué se dice y lo colocan. Los de la CLI (ayuda,
    errores de uso, `--last`, `--watch`), en `crates/rewall-cli/src/texts.rs` y `texts/`. Los motivos
    de un fallo, en `rewall-model` (`probe_error.rs`, y `wfp_reason.rs` los de leer WFP) y en
    `crates/rewall-netsh/src/error.rs`.
  - **Lo que viaja son datos**: una nota nueva es una variante de `Note`; un motivo, de
    `ProbeReason` o `WfpReason`, y un error de uso, de `UsageError`. El texto que da Windows se guarda
    como venga (`WindowsError`). Un error enseña al usuario `text(lang)`; su `Display` va en español y
    es para los tests y el desarrollo.
  - El idioma lo elige quien enseña el texto: `rewall_sys::ui_lang()` da el de la interfaz de
    Windows del usuario. El servicio no la llama: es LocalSystem. En la CLI lo da `System::lang`.
  - **Leerlo a mano en un idioma**, sin cambiar el de Windows:
    `cargo run -q -p rewall-cli --example rewall_lang -- en why --last`.
  - Un JSON para personas o scripts sale de `DiagnosisJson`; el del pipe, de `serde` con el propio
    `Diagnosis`. El primero no se puede leer como `Diagnosis`: los tests usan
    `tests/integration/cli_json.rs`.
- **Ojo**:
  - Los plurales, las listas ("a, b y c") y el orden de las palabras cambian con el idioma: la frase
    entera va en `texts/`, no a trozos desde fuera.
  - `flat_text` de los tests de `rewall-diag` comprueba de paso cada diagnóstico en inglés: que no
    quede español, que quepa en 76 columnas y que vaya y vuelva como datos.
  - El inglés lleva comillas “ ” y las del español son « ».
  - `tests/integration/textos.rs` lee los textos **del código fuente**, así que un texto nuevo pasa por
    él sin apuntarlo en ninguna lista. Falla si el inglés es igual que el español (excepciones con su
    motivo, en `SAME_IN_BOTH`), si le queda español, si los `{valores}` no son los mismos o si hay un
    texto en español fuera de una pareja en los archivos de `USER_FACING`. Un crate o un archivo nuevo
    que enseñe textos se añade ahí. Los dos textos se escriben en la propia llamada a `pick` o `tr!`,
    no en constantes.
  - Los tests no dependen del idioma del PC (R41): los del mismo proceso usan
    `LiveSystem::with_lang`, y los que lanzan `rewall.exe` esperan el de `rewall_sys::ui_lang()`.
- **Comprobado**: 2026-12-22 (prompts 18 y 19): 215 y 325 órdenes sobre la copia real, con el `rewall`
  de antes y el nuevo, sin un byte distinto en español.

### Protocolo del named pipe (`rewall-ipc`): usarlo y añadir un mensaje
- **Cuándo**: el servicio o un cliente hablan por el pipe, o hace falta un mensaje nuevo.
- **Cómo**:
  - Sobre cualquier `Read` y `Write`. Cliente: `client::handshake`, `send_query` o `send_change`, y
    `read_response`; tras `Subscribe`, `read_notice`. Servicio: `server::handshake`, `read_request`,
    `send_response` y `send_notice`.
  - Un mensaje nuevo es una variante de `QueryRequest`, `ChangeRequest` (y de `ChangeRequestDef`, o no
    compila), `Response`, `Notice` o `Refusal`, con su ida y vuelta en `tests/`. Cualquier cambio de
    formato, también en los tipos de `rewall-diag` o `rewall-model` que viajan, sube
    `PROTOCOL_VERSION` en cuanto haya una versión publicada.
  - Los topes de textos, listas y niveles valen solos para los campos nuevos (`json.rs`).
- **Ojo**:
  - Tras un error al **leer** se cierra la conexión. Al escribir, si no cabe no ha salido nada: se manda
    `Refusal::TooLarge` o un aviso más corto, no se calla.
  - `explain_program` pregunta a su `SystemProbe`: con la ruta de un cliente, el servicio no puede usar
    `LiveProbe`, que la abriría.
  - `VerifiedClient` solo lo implementa la verificación de `rewall-sys`, y vale para esa conexión.
  - JSON no tiene NaN ni infinitos y `serde_json` los escribe como `null`: un campo `f32` o `f64` que
    viaje necesita `#[serde(with = "float")]` (`rewall-model/src/condition.rs`).
- **Comprobado**: 2026-12-22 (prompt 21), con la explicación de cada filtro del fixture real.

### Named pipe (`rewall_sys::pipe`): servir, conectar y probarlo
- **Cuándo**: el servicio atiende a sus clientes, o un programa de ReWALL habla con él.
- **Cómo**:
  - **Servidor**: `PipeServer::new(&Endpoint::rewall())` y, en un hilo, `accept()` en bucle; cada
    `Connection` se atiende en su propio hilo. Se lee y se escribe con
    `connection.within(MESSAGE_LIMIT)`, que vale para las funciones de `rewall_ipc::server`.
    `connection.peer()` dice quién es. Desde otro hilo, `stopper().stop()` lo corta todo.
  - **Un cambio**: `let ui = connection.peer().verify_ui(&installation)?` y `change.authorize(&ui)`. Se
    comprueba en cada cambio y no se guarda. `Installation::of_this_program()` se crea una vez.
  - **Cliente**: `PipeClient::connect(&Endpoint::rewall(), límite)`, `within` para cada mensaje y
    `unlimited` solo para esperar avisos.
  - **Tests**: `Endpoint::for_tests("ReWALL-test-…", TestServer::…)`, con la *feature* `test-support`.
    `ThisUser(pid)`, sin administrador; `Elevated(pid)`, el pipe igual que el del servicio, y
    `Service(nombre)`, un servicio de verdad. Para un cliente con otro ejecutable, el test se copia a sí
    mismo (`Install` en `pipe/tests.rs`).
- **Ojo**:
  - Al soltar una `Connection`, lo que el cliente no haya leído se pierde: la última respuesta necesita
    `finish(límite)`. No se usa `FlushFileBuffers`, que espera sin límite.
  - El sitio que deja un cliente vuelve a estar libre cuando se llama a `accept()`: en un test de un
    solo hilo, conectar antes de llamarlo da `Busy`.
  - Windows no mira `FILE_CREATE_PIPE_INSTANCE` (`0x4`) cuando un **cliente** abre el pipe, ni con
    `GENERIC_WRITE`; solo al crear una instancia. Un test del permiso tiene que crearla.
  - Un proceso sin administrador no puede crear la segunda instancia con la ACL de verdad: en esos tests,
    `PipeServer::for_tests(…, 1, 1)`.
  - `ImpersonateNamedPipeClient` falla hasta que se ha leído algo del cliente.
  - El número de proceso del cliente no basta para saber quién es: tras el saludo, `connection.authenticate()`
    lo contrasta con el token de la conexión. Con un cliente anónimo, `OpenThreadToken` falla.
  - Cada servicio tiene su pipe, con su nombre: `Endpoint::of_service(nombre)`. El de prueba nunca usa
    `\\.\pipe\ReWALL`.
  - Conectar como usuario estándar desde un test elevado: `test_support::unelevated::impersonating`, con
    `OpenOptions` y `access_mode(0x0012_019B)` (`GENERIC_WRITE` pide crear instancias y se deniega).
  - Lanzado por una *junction*, la ruta de un proceso (`QueryFullProcessImageNameW`) es la de verdad; por
    un enlace duro, la del enlace.
- **Con el servidor elevado** (`tests/admin/named_pipe.rs`):
  - Un cliente sin administrador desde un test elevado: `test_support::unelevated::Unelevated::spawn`. El
    token sale de `CreateRestrictedToken(LUA_TOKEN)`, con integridad media y **otra ACL por defecto**: con la
    del administrador, el proceso muere al arrancar (`0xC0000142`), porque no puede abrir lo suyo.
  - Las órdenes van como un filtro más de `cargo test` (`cliente:<orden>:<pipe>:<proceso>`), que no casa con
    ningún test: sirve también donde no se pueden pasar variables de entorno.
  - Otro usuario, SYSTEM en la sesión 0: una tarea de `schtasks` (`AsSystem`), solo con un programa de
    `%ProgramFiles%`.
  - Por la red hacen falta los servicios `LanmanServer` y `LanmanWorkstation`. En este PC están
    deshabilitados, y el test lo dice con «NO PROBADO».
  - Para medir un tope en un test, contar en el hilo que acepta: contando en el de cada conexión sale de
    menos.
- **Comprobado**: 2026-12-22, en Windows 11: sin administrador (prompt 22) y con el servidor elevado (23).

### CLI `rewall`: estructura, tests y prueba a mano
- **Cuándo**: para cambiar `rewall why` o `rewall status`, o probarlos.
- **Cómo**:
  - La lógica está en la biblioteca: `rewall_cli::run(args, &mut out, &mut err, &sistema)`
    devuelve el código de salida (`rewall_cli::exit`). El sistema es el *trait* `System`
    (idioma, WFP, eventos, `PATH`, App Paths, rutas NT, instalar el servicio, Ctrl+C); `LiveSystem` es el de verdad.
  - Tests de integración: `tests/integration/cli.rs`, con un `FakeSystem` que reutiliza el PC
    falso de `diag_amwall` (`AfterUninstall`, `pub(crate)`) y el fixture con la ruta
    **relativa** `fixtures/wfp/2026-12-18-amwall/state.xml` (`cargo test` ejecuta en `tests/`):
    así la orden "Ver los detalles" del golden no lleva la ruta de este PC. Golden en
    `tests/golden/cli/`; se regeneran como los demás (`REWALL_UPDATE_GOLDEN=1`).
  - `--watch` falso: la suscripción da sus eventos y, al acabarse, "pulsa" Ctrl+C; su `Drop`
    marca que se canceló. De verdad: `tests/admin/cli.rs` (ver "Test de administrador de un
    proceso aparte con Ctrl+Break").
  - Prueba a mano sin administrador:
    `target\debug\rewall.exe why --state tests\fixtures\wfp\2026-12-18-amwall\state.xml java`
    y `... status --state ...`. En vivo, como administrador (tarea `\Claude\AdminRunner`).
  - Con el servicio en marcha, `status`, `why` y `log` preguntan por el pipe (`System::ask_service`; por
    defecto contesta "no está", y los falsos ponen `served`). Tests: `tests/integration/cli_servicio.rs` y,
    con el servicio de verdad y `rewall` sin elevar, `tests/admin/servicio_pipe.rs`: el propio ejecutable de
    tests se relanza sin administrador y llama a `rewall_cli::run` con `LiveSystem::asking(servicio)`.
  - Explicar muchas cosas seguidas (`status`, `--last`, `--watch`) se hace con
    `rewall_diag::CachedProbe`: sin ella, cada dueño recorre "Programas instalados" en el
    registro. `status` comprueba como mucho `MAX_CHECKED_OWNERS` dueños (256) y resolver un
    nombre recoge como mucho `MAX_CANDIDATES` programas (32): revisión de seguridad del
    prompt 13.
- **Ojo**:
  - `clap` sumaba ~450 KiB al binario y sus mensajes están en inglés: el analizador es a mano
    (`args.rs`). Binario `release` del prompt 13: 1 318 KiB.
  - Los textos de fuera (nombres de WFP, rutas) se imprimen siempre con
    `rewall_diag::display_text` (o pasan por `wrap` de `render.rs`, que la aplica), y el JSON
    con `json_for_terminal`.
  - En el PC del 2026-12-20, `status` en vivo saca el proveedor
    `{0170acd2-82c8-4e2d-8fa0-0f14dd2fc348}` «Microsoft Corporation» (sin servicio, 1 filtro)
    como de otro fabricante: no está en la tabla de proveedores conocidos.
- **Comprobado**: 2026-12-20 (prompt 13): 18 tests de integración, 4 de administrador (también
  `--watch` real con Ctrl+Break) y prueba a mano con `java.exe` real y el fixture.

### Medir el tiempo y la memoria de `rewall` (CA6)
- **Cuándo**: comprobar R35 o CA6 (cada diagnóstico, menos de 1 s) y vigilar la memoria.
- **Cómo**: compilar `cargo build --release -p rewall-cli` y lanzar, con la tarea
  `\Claude\AdminRunner`, un trabajo de `jobs\` que ejecute cada orden 7 veces con
  `System.Diagnostics.Process` (salida redirigida en UTF-8, leída con `ReadToEndAsync`), mida
  con `Stopwatch` del `Start()` al `WaitForExit()` y, con el proceso ya terminado, lea
  `PeakWorkingSetSize` y `PeakPagefileUsage` (privada) con `GetProcessMemoryInfo` (`Add-Type`)
  sobre `$p.Handle`, tomado justo después de `Start()`: el handle abierto mantiene el proceso
  consultable. Las salidas y la copia de `show state` van a
  `%LOCALAPPDATA%\ReWALL-aceptacion\<fecha>\`, nunca al repositorio.
- **Ojo**: `Process.PeakWorkingSet64` ya no se puede leer cuando el proceso ha salido; por eso
  `GetProcessMemoryInfo`, con el `PMC` pasado por `ref` y `cb` rellenado antes.
- **Comprobado**: 2026-12-20 (prompt 14), WFP de este PC (622 filtros) y 113 eventos. Mediana:
  `why <programa>` 86 ms, `why --last` 108 ms, `status` 64 ms en vivo; con `--state`, 35-64 ms
  (copia de este PC y fixture amwall). Pico de *working set*: 8-17 MiB en vivo, 22-27 MiB con
  `--state`. Binario `release`: 1 382 KiB. Detalle: `tests/reports/2026-12-20-feat-fase1-aceptacion.md`.

## Claude: herramientas para trabajar mejor

### Ejecutar como administrador sin aviso de UAC
- **Cuándo**: cualquier cosa que necesite administrador (WFP real, tests de `tests\admin\`,
  servicios, `netsh wfp show state`…). El usuario no quiere aceptar avisos de UAC: **no usar
  `Start-Process -Verb RunAs`**. Vale igual en ReWALL y en ProDOCS.
- **Cómo**: la tarea programada `\Claude\AdminRunner` (privilegios máximos, solo bajo demanda)
  ejecuta scripts sin aviso. Desde una consola normal:
  1. Escribir un script `.ps1` (solo ASCII) en `%LOCALAPPDATA%\ClaudeAdmin\jobs\` o en
     `tests\admin\` del repositorio. Lo que haya que conservar, que lo deje en archivos.
  2. Lanzarlo:
     ```powershell
     powershell -NoProfile -ExecutionPolicy Bypass -File C:\ProgramData\ClaudeAdmin\Invoke-Admin.ps1 -Script <ruta.ps1> -TimeoutSec 600
     ```
     Imprime la salida del script y devuelve su código de salida (126 si se rechaza, 124 si se
     agota el tiempo). Los resultados quedan en `%LOCALAPPDATA%\ClaudeAdmin\results\`.
  3. Al terminar, borrar el script de `jobs\`.
- **Ojo**:
  - Solo acepta `.ps1` de las carpetas de `C:\ProgramData\ClaudeAdmin\allowed-roots.txt`
    (`jobs\` y `tests\admin\` de ReWALL y ProDOCS); el resto se rechaza. Todo queda en
    `C:\ProgramData\ClaudeAdmin\audit.log`.
  - Esa carpeta solo la pueden modificar los administradores. Para cambiar el ejecutor, se hace
    con un trabajo de la propia tarea. Ahí están también `install.ps1` y un `README.md`.
  - El trabajo se ejecuta con el mismo usuario (mismo `%LOCALAPPDATA%` y PATH), elevado y sin
    ventana: no puede pedir nada por pantalla. Uno a la vez.
  - **Riesgo**: cualquier programa que se ejecute con este usuario podría escribir un script en
    esas carpetas y lanzar la tarea para conseguir administrador sin aviso.
  - Desinstalar (como administrador, por ejemplo con un último trabajo):
    `Unregister-ScheduledTask -TaskPath '\Claude\' -TaskName 'AdminRunner' -Confirm:$false` y
    borrar `C:\ProgramData\ClaudeAdmin`.
  - Desde el prompt 34d, el `install.ps1` de la copia se niega si otra cuenta puede escribir en una
    raíz de `-RepoRoots` o en una carpeta de arriba, deja `audit.log` solo para SYSTEM y
    Administradores (para leerlo, un trabajo de la tarea) y `runner.ps1` no ejecuta lo que no puede
    anotar. **Lo instalado en este PC aún no se ha actualizado.**
  - `run-admin-tests.ps1` comprueba antes (`comprobar-carpetas-cargo.ps1`) que nadie más pueda
    escribir la configuración de cargo de las carpetas de arriba, y por eso en este PC existe
    `C:\.cargo`, vacía y protegida: cualquier cuenta podía crearla. No borrarla.
  - Hay una copia de `install.ps1`, `runner.ps1`, `Invoke-Admin.ps1` y `README.md` en
    `scripts\claude-admin\`, para reinstalarlo en un PC nuevo (receta "Restaurar el proyecto
    en un PC nuevo"). Si se cambia el ejecutor de `C:\ProgramData\ClaudeAdmin`, hay que
    actualizar la copia, con su revisión de seguridad.
  - `Invoke-Admin.ps1` de la copia es idéntico byte a byte al instalado. **`install.ps1` no**: el de la copia está corregido (2026-12-20). El
    instalado reutilizaba la carpeta si ya existía, y en `C:\ProgramData` cualquier cuenta
    puede crearla antes y darse permisos que `icacls /grant:r` no quita. El instalado ya no
    se usa para nada; para reinstalar, siempre el de la copia.
  - El `install.ps1` corregido **se niega si `C:\ProgramData\ClaudeAdmin` ya existe** (o es
    un enlace): para reinstalar, desinstalar antes (los dos pasos de arriba). Comprueba con
    `Get-Acl` que solo hay SYSTEM y Administradores con control total y Usuarios sin
    escritura, y sale con 1 si algo falla.
  - **La carpeta se crea de forma atómica y con sus permisos desde el primer momento**
    (2026-12-20, prompt 10c): `CreateDirectoryW` por P/Invoke (`Add-Type`) con un
    `SECURITY_ATTRIBUTES` que ya lleva el descriptor protegido
    (`O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)`). Falla con 183 si ya
    hay algo con ese nombre, y no hay comprobación previa: ninguna cuenta puede colarse entre
    comprobar y crear ni abrirla mientras hereda los permisos de `C:\ProgramData`. No sirven
    `New-Item` ni `Directory.CreateDirectory`, ni siquiera con un `DirectorySecurity`: dan por
    buena una carpeta que ya existe.
  - Su test, `tests\admin\claude-admin-install.ps1`, instala en `%TEMP%` con
    `-InstallDir <carpeta> -NoTask` (no toca la instalación real ni la tarea) y se lanza con
    `Invoke-Admin.ps1 -Script tests\admin\claude-admin-install.ps1 -TimeoutSec 300`.
- **Comprobado**: 2026-12-18. Instalada con un único aviso de UAC. Un script de `jobs\` se
  ejecutó como administrador sin aviso; uno de fuera se rechazó; el ejecutor no se pudo
  modificar sin elevar, y `wfp-read` leyó WFP a través de la tarea. 2026-12-20: el
  `install.ps1` corregido pasa `tests\admin\claude-admin-install.ps1` (se niega con una
  carpeta que ya existe con `Todos:(OI)(CI)F` y con un junction; con una carpeta nueva
  instala con los permisos correctos). Antes del arreglo, ese test fallaba. 2026-12-20
  (prompt 10c): su caso D, un vigilante en paralelo (un *runspace*) que lee en bucle la ACL
  de la carpeta mientras `install.ps1` la crea, vio la carpeta heredando permisos en 3 de 3
  ejecuciones con `New-Item`; con `CreateDirectoryW`, en 3 de 3 solo vio el descriptor
  protegido (más de 3000 lecturas cada vez), y A, B y C siguen en verde.

### El servicio de Windows (`rewall_sys::service`, `rewall-service`): usarlo y probarlo
- **Cuándo**: cambiar lo que hace el servicio, su configuración o su instalación, o probarlo a mano.
- **Cómo**:
  - Lo que hace es una función `fn(&Host) -> Result<(), u32>`: avisa con `host.ready()` cuando ya funciona
    y vuelve cuando `host.wait_stop(tiempo)` da `true`. Un error es un fallo para Windows, que lo reinicia.
  - Un privilegio, una espera o un programa nuevo que instalar se añaden en las constantes de
    `crates/rewall-service/src/setup/mod.rs`.
  - A mano, como administrador (un trabajo de `jobs\`): `target\debug\rewall.exe service install` y
    `service uninstall`. Copia lo que haya al lado de `rewall.exe`: antes,
    `cargo build -p rewall-cli -p rewall-service`. **Quitarlo al acabar.**
  - Qué hizo Windows con él: `Get-WinEvent -FilterHashtable @{LogName='System';ProviderName='Service Control
    Manager'}` (7045, creado; 7031, se cayó y qué hará; 7024, terminó con un error).
- **Ojo**:
  - Un ejecutable de test puede hacer de servicio: `sc config <nombre> binPath= "\"<exe>\" --exact <test>
    --nocapture \"informe=<archivo>\""`. El prefijo de lo que se le pasa no puede ser el principio del nombre
    de un test. Y nunca se escribe una ruta relativa: la carpeta actual de un servicio es `System32`.
  - Un servicio no tiene consola: lo que cuente, a un archivo que el test lea entero (se escribe aparte y se
    renombra).
  - Un usuario que abre sin compartir (`FileShare.None`) un archivo **que no puede escribir** no bloquea a nadie:
    Windows 11 (26300) no le hace caso. Con uno suyo, sí. Un administrador, también. Falta verlo en Windows 10.
  - Un programa en marcha no se puede borrar, y cualquier usuario puede ejecutar los de `%ProgramFiles%`: nada
    que deba hacerse siempre puede depender de borrarlos.
- **Comprobado**: 2026-12-22 (prompt 24), con 18 tests de administrador y con las órdenes reales en este PC.

### Vigilar los descartes desde el servicio (`rewall_service::watch`): usarlo y probarlo
- **Cuándo**: cambiar qué hace el servicio con los descartes, cuándo lee WFP o sus topes, o recibir lo que
  explica (historial, avisos, pipe).
- **Cómo**:
  - `watch(&LiveSystem::new(host), &mut listener)` no vuelve hasta que Windows pide parar. Lo que hace falta
    saber llega a un `Listener`: `explained(&grupo, diagnóstico)`, una vez por grupo, que devuelve con qué número
    lo guarda; `repeated(número, hora)`, cada vez que se repite; `tick()`, a menudo; y `health(&estado)`, solo
    cuando cambia. Va en el mismo hilo y su tiempo cuenta en el tope de trabajo: que no espere.
  - Los topes y las esperas son constantes de `watch/mod.rs`, `state.rs`, `waiting.rs` y `effort.rs`.
  - Un caso nuevo, primero con el PC falso de `watch/tests.rs` (`Pc`): filtros que existen entre dos momentos,
    descartes con su hora de llegada, ratos en los que BFE no funciona y lo que tarda cada cosa. Su reloj solo
    avanza cuando algo espera o tarda: una hora se prueba en milisegundos.
  - **Qué archivo hay en una ruta**: `SystemProbe::file_stamp`. La identidad se lee en otro hilo
    (`System::identifier`; en el PC falso, `PcIdentifier`). Para probar cambios de archivo, `Pc::swaps`,
    `missing` y `slow`.
  - En vivo: `tests/admin/servicio_descartes.rs`. `Trial::run_instead` pone este ejecutable a hacer de servicio
    y `Collection::keep()` deja la recogida como estaba al soltarla.
  - Medir RAM y CPU: un trabajo de `jobs\` que instala la versión `release` y lee
    `Win32_PerfRawData_PerfProc_Process` (`WorkingSetPrivate`; `PercentProcessorTime`, en unidades de 100 ns).
    Esperar más de 60 s después de una ráfaga: es lo que tardan en soltarse las cachés.
- **Ojo**:
  - **La hora de un descarte no sirve para saber si su filtro ya no existe**: el reloj del PC puede cambiar. Se
    pregunta por el filtro (`filter_by_id`) después de recibir el descarte. Un `filterId` no se repite mientras BFE
    no se reinicia; si se reinicia, los de antes no valen.
  - Si BFE se cae, la suscripción se queda muda **sin avisar**: hay que preguntarle algo a WFP cada cierto tiempo.
  - NTFS actualiza la hora de cambio (`ChangeTime`) al renombrar, pero el dueño del archivo puede poner las
    horas que quiera: además se compara la huella entera, con el identificador del archivo.
  - Lo que hace quien recibe no se cobra a `Effort`: no descansa, y una inundación dejaría sin explicar nada.
  - La nota va **antes** de encender la recogida: si el servicio se corta entre medias, apagar lo que ya está
    apagado no cambia nada. Windows borra la clave `Parameters` con el servicio.
- **Comprobado**: 2026-12-22 (prompt 25). ⚠️ Volver a conectar cuando BFE se cae solo está probado con el PC
  falso: provocarlo de verdad dejaría el PC sin cortafuegos por un momento.

### El historial del servicio (`rewall_service::history`): usarlo y probarlo
- **Cuándo**: cambiar qué se guarda de un bloqueo, los límites o la carpeta, o consultarlo.
- **Cómo**:
  - `history_of("ReWALL")` lo abre, y `page(&quién, desde, límite)` da una página: `Viewer::User(sid)` ve lo suyo y
    lo del sistema; `Viewer::Administrator`, todo. **Quién es el administrador lo decide quien llama.**
  - Escribe solo: `tick()` a menudo y `close()` al parar. Los límites son constantes de `history/mod.rs`.
  - Un campo nuevo en lo que se guarda, también dentro de `Diagnosis`, lleva `#[serde(default)]`. Sin él, al
    actualizar ReWALL todo lo anterior saldría como corrupto.
  - Los tests van con un disco y un reloj falsos (`history/tests.rs`, `Pc`): disco lleno, archivos que no se dejan
    leer, el reloj hacia atrás. El de verdad, en `tests/admin/historial.rs`.
  - Mirarlo a mano, como administrador: `Get-Content C:\ProgramData\ReWALL\history-*.jsonl`. **No entrar con el
    Explorador**: al pulsar «Continuar» añade permisos a la carpeta y el servicio deja de usarla.
- **Ojo**:
  - Una carpeta en `%ProgramData%` se abre siempre con `rewall_sys::PrivateFolder`, que comprueba dueño, ACL y
    enlaces y la mantiene abierta. Para borrarla, `folder_owner`: que sea de SYSTEM o de Administradores no
    basta, porque muchos programas dejan que cualquiera modifique la suya, y también que le cambie el nombre.
  - Abrir una carpeta solo para leer sus atributos no impide que otro la borre: hay que pedir también
    `FILE_LIST_DIRECTORY`.
  - Dos procesos con el mismo historial abierto se estropearían los archivos: con el servicio en marcha, solo él.
  - Borrar en una carpeta donde manda otro: abrirla una vez (`rewall_sys::HeldFolder`) y enumerar y borrar por
    ese handle. Tenerla abierta sin `FILE_SHARE_DELETE` impide cambiarle el nombre, pero **no** vaciarla y ponerle
    un punto de montaje (solo pide `FILE_WRITE_ATTRIBUTES`, que no cuenta para compartir). Desde el handle ya
    abierto Windows no lo sigue (`STATUS_REPARSE_POINT_NOT_RESOLVED`; comprobado en 26300); `fs::read_dir` por la
    ruta, sí.
  - Antes de abrir con acceso a datos algo que puede ser de otro, mirar el dueño pidiendo solo atributos: si lo
    tiene abierto sin compartir, la otra apertura falla.
  - Un usuario sin administrador, en un test: `Unelevated` con `powershell -Command`. `cmd /c` no entiende las
    órdenes entre comillas que le llegan así. Y la misma lista de intentos, antes, en una carpeta suya: si allí
    no funcionan todos, no prueban nada.
- **Comprobado**: 2026-12-22 (prompt 26), con 8 tests de administrador en este PC.

### Los avisos del servicio (`rewall_service::alerts` y `desk`): usarlos y probarlos
- **Cuándo**: cambiar cuándo se avisa, entregar avisos o silenciar un programa.
- **Cómo**:
  - `Desk::new(historial, Alerts::open(carpeta), protegidas, reloj, entregar)` es lo que escucha `watch`. `entregar`
    recibe cada `Delivery` (a quién y qué); `desk.change` silencia y `desk.page` marca lo silenciado por quien pregunta.
  - `Alert::Update` es la misma notificación con más veces: no se enseña como una nueva.
  - Los de `Owner::System` van a todos: quien entrega filtra cada destinatario con `Alerts::is_muted`. Los de
    `Owner::Unknown`, solo a un administrador.
  - Los números son constantes de `alerts/mod.rs` y `alerts/state.rs`, con su motivo.
  - Tests con reloj y disco falsos (`alerts/tests.rs`, `Disk`); con la WFP real, `tests/admin/avisos.rs`.
- **Ojo**:
  - Todo lo que crece con datos de programas lleva tope de cuenta **y de bytes**, y los compartidos se vacían por el
    usuario que más ocupa.
  - Solo cuenta como avisado lo que se nombra.
- **Comprobado**: 2026-12-23 (prompt 27), con los tests de administrador en este PC.

### Tests de administrador de Rust (`tests/admin/`)
- **Cuándo**: lo que lee o escribe la WFP real, crea enlaces simbólicos o necesita
  administrador por otra razón. Política en `tests/README.md`, "Tests que necesitan
  administrador".
- **Cómo**:
  - Viven en `tests/admin/` (`main.rs` y un módulo por tema), test `admin` del crate
    `rewall-tests` con `required-features = ["admin-tests"]`: sin la feature no se compilan.
  - Cada test empieza por `require_admin()` (`tests/admin/main.rs`), que **falla** si el
    proceso no está elevado (`rewall_sys::wfp::is_elevated`). `TempDir` da una carpeta de
    `%TEMP%` que se borra al soltarla.
  - Compilarlos antes como usuario normal (así el trabajo elevado no compila nada):
    `cargo test -p rewall-tests --features admin-tests --no-run`.
  - Lanzarlos con la tarea:
    `powershell -NoProfile -ExecutionPolicy Bypass -File C:\ProgramData\ClaudeAdmin\Invoke-Admin.ps1 -Script tests\admin\run-admin-tests.ps1 -TimeoutSec 1800`.
    El script ejecuta `cargo test -p rewall-tests --features admin-tests -- --test-threads=1 --nocapture`
    (también los de integración, elevados) con la salida en `target\admin-tests.log` y busca
    después restos del proveedor y la subcapa de los tests en `netsh wfp show filters
    verbose=on` y `netsh wfp show state`, en una carpeta de `%TEMP%` que borra. Añade al log
    una línea `RESTOS: …` y sale con el código de cargo, con 1 si hay restos, o con 0.
  - Leer el resultado: `Get-Content target\admin-tests.log -Tail 40`. Los tests escriben con
    `println!` recuentos y tiempos (nunca nombres ni rutas, salvo en los mensajes de fallo).
  - `scripts/check.ps1` los compila y revisa con clippy (`--features admin-tests`), sin
    ejecutarlos.
- **Ojo**:
  - Los de coherencia con netsh comparan dos fotos de la API (antes y después de netsh) y
    solo toleran que cambien objetos dinámicos; uno persistente que cambie entre medias es un
    fallo.
  - Un fallo que tenga muchas diferencias se lee agrupado por tipo (cuántas y tres ejemplos).
- **Comprobado**: 2026-12-20 (prompt 11): 6 tests de administrador y los 42 de integración
  pasan elevados, en 0,5 s, con 0 restos.

### Test de administrador de un proceso aparte con Ctrl+Break
- **Cuándo**: probar que un programa de consola (como `rewall why --watch`) sale limpio con
  Ctrl+C sin matar al test, a `cargo` ni a PowerShell.
- **Cómo** (`tests/admin/cli.rs`):
  - Lanzarlo con `std::os::windows::process::CommandExt::creation_flags(0x200)`
    (`CREATE_NEW_PROCESS_GROUP`): su identificador es el de su grupo y comparte la consola.
  - Mandarle `rewall_sys::console::send_ctrl_break(child.id())` (feature `test-support`;
    `GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT, grupo)`). Ctrl+C no se puede mandar a un
    grupo, pero el manejador de ReWALL (`console::CtrlC`) atiende los dos.
  - Leer stdout y stderr en hilos y esperar líneas concretas ("Vigilando…", "Suscripción
    cancelada") con tope de tiempo; si algo no llega, `child.kill()` antes de fallar.
- **Ojo**:
  - Mandar `CTRL_C_EVENT` al grupo 0 lo recibe toda la consola: también `cargo` y el
    PowerShell del ejecutor de administrador.
  - En este PC los ejecutables de test no están en `target\debug\deps` sino en
    `target\debug\build\<crate>\<hash>\out`: para encontrar `rewall.exe`, buscarlo en las
    carpetas por encima de `current_exe()`. `run-admin-tests.ps1` lo compila antes.
- **Comprobado**: 2026-12-20 (prompt 13), dos ejecuciones con la tarea de administrador: sale
  con 0, explica el descarte provocado y 0 restos.

### Certificados de prueba para los tests de firma
- **Cuándo**: probar la verificación de firmas con firmantes y raíces propias
  (`tests/admin/firma.rs`). Necesita administrador (raíces en el almacén de la máquina).
- **Cómo** (`tests/admin/certificados-de-prueba.ps1`, que lanza el propio test elevado):
  - `New-SelfSignedCertificate` en `Cert:\CurrentUser\My`: raíces y CA con `-Type Custom`,
    `-KeyUsage CertSign, CRLSign, DigitalSignature` y `-TextExtension` con
    `2.5.29.19={critical}{text}ca=1&pathlength=N` **y** `2.5.29.37={text}1.3.6.1.5.5.7.3.3`;
    firmantes con `-Type CodeSigningCert -Signer <CA>`.
  - `Set-AuthenticodeSignature -HashAlgorithm SHA256 -IncludeChain NotRoot`, sin sello de
    tiempo (sin red). Después, `Remove-Item Cert:\CurrentUser\My\<huella> -DeleteKey` de todos:
    **sin claves antes de confiar** en las raíces.
  - Raíz de la máquina: `X509Store('Root','LocalMachine')` con `Add` (sin aviso, elevado).
    Raíz «del usuario»: el valor `Blob` en
    `HKCU\Software\Microsoft\SystemCertificates\Root\Certificates\<huella>` (propiedad 32,
    flags 1, longitud y el DER, como los escribe Windows).
  - Quitar: por huella (`raices.txt`) y cualquier resto con «ReWALL prueba»; `-Action
    Comprobar` cuenta los que quedan (lo usa `run-admin-tests.ps1`).
- **Ojo**:
  - Sin el EKU de firma de código en las CA, `New-SelfSignedCertificate` les pone el de
    servidor y cliente y Windows rechaza la cadena: `CERT_E_WRONG_USAGE` (`0x800B0110`).
  - PowerShell 5.1 da el estado de la firma **de catálogo** de una copia de un archivo de
    Windows (el resumen Authenticode no cambia al firmarla): no sirve para comprobar la firma
    nueva. El script comprueba que el archivo crece; el resultado, con ReWALL.
  - **Una raíz del usuario sin el aviso de Windows no vale**: `CurrentUser\Root` solo da por
    buenas las raíces de `ProtectedRoots`, que solo escribe CryptSvc (tras el aviso que pulsa el
    usuario). Escrita a mano en el registro no sale en `Cert:\CurrentUser\Root` ni la acepta
    `WinVerifyTrust`. Tampoco la de directiva del usuario (`certutil -user -grouppolicy
    -addstore Root`, que además falla con `0x80070002` si no existe la clave `Root`). Por eso
    el fallo de las raíces del usuario se reproduce con un almacén de máquina vacío, no con
    certificados.
  - **No borrar claves del registro que ya existían**: `HKCU\Software\Policies\Microsoft\
    SystemCertificates` existe en Windows con subclaves vacías (`CA`, `Disallowed`, `trust`,
    `TrustedPeople`, `TrustedPublisher`, cada una con `Certificates`, `CRLs` y `CTLs`). En
    una prueba a mano del 14c5 se borró entera y hubo que recrearla (con los permisos
    heredados). Quitar solo lo que se creó.
- **Comprobado**: 2026-12-22 (prompt 14c5): seis tests de administrador, sin restos.

### Revisión de seguridad con la skill `security-audit`
- **Cuándo**: toda búsqueda de vulnerabilidades o auditoría (`CLAUDE.md`, "Revisión de
  seguridad de cada cambio"). Aquí y en ProDOCS.
- **Qué es**: la skill de Cloudflare (`github.com/cloudflare/security-audit-skill`, licencia
  MIT), commit `ff8913c`, copiada (no enlazada) en `~\.claude\skills\security-audit`, con su
  `LICENSE` y `VERSION-INSTALADA.txt`. Son instrucciones en Markdown y scripts de Node sin
  dependencias (Node 18 o superior; aquí, v22). Tres modos: *diff review* (un cambio, un solo
  revisor, que es Claude), *unit review* (auditoría completa: un agente por unidad de unos 12
  archivos y pasadas posteriores) y la auditoría de seis fases (con sandbox; no se usa).
- **Cómo, revisión de un cambio** (Git Bash, en la raíz del repositorio, en la rama):
  ```bash
  S=~/.claude/skills/security-audit
  OUT="$LOCALAPPDATA/security-audit/ReWALL/$(date +%F)-<rama>"
  node "$S/diff-review/build-packet.cjs" --base main --head HEAD \
    --out "$OUT/review-packet.md" --meta "$OUT/review-meta.json"
  ```
  1. Salida 0: paquete listo (una línea dice cuántos archivos entran y si hay modelo de
     amenazas). 10: nada que revisar (solo documentación, tests o lockfiles). 2: error.
  2. Claude lee `review-packet.md` entero y hace de revisor como dice: solo leer archivos,
     sin ejecutar nada ni lanzar subagentes. Su respuesta JSON va a `$OUT/review-output.txt`.
  3. `node "$S/diff-review/gate.cjs" --input "$OUT/review-output.txt" --meta "$OUT/review-meta.json" --repo . --markdown "$OUT/review-comment.md" --json "$OUT/review-result.json"`.
     Salida 0: pasa; 1: bloquea (desde `high`); 2: la revisión no se hizo (nunca es "sin
     hallazgos"); 4: el paquete no tenía todo el cambio (es un fallo).
  4. Al informe de `tests/reports/`: el código del `gate` y cada hallazgo, bloquee o no.
  - Trabajo sin commit: `--head WORKTREE`.
  - Tras una auditoría completa, `build-packet.cjs` lleva además `--baseline
    "$LOCALAPPDATA/security-audit/ReWALL/2026-12-24-fase2/report/baseline.json"` (la de la
    fase 2; si hay otra más nueva, esa): el paquete trae los hallazgos ya conocidos de esos
    archivos, y el revisor mira si alguno sigue abierto.
  - El paquete **no lleva los tests** (`tests/admin/**`, tampoco `run-admin-tests.ps1`): si cambian, se leen
    aparte, porque se ejecutan como administrador, y se dice en el informe.
  - Rama grande: por defecto el paquete solo lleva 160 KB de diff y dice cuántas líneas deja
    fuera. Se rehace con `--max-diff-bytes 600000`.
  - Un arreglo también se revisa: en el prompt 14d, dos de los cuatro hallazgos los habían
    introducido arreglos de la auditoría. Se repite la revisión hasta que sale sin hallazgos.
- **Cómo, dependencias**: `node "$S/deps/scan-deps.cjs" --repo . --out "$OUT" --advisories --yes`,
  desde la raíz del repositorio y con el `Cargo.lock` ya en git (`git add`): si no, dice
  "0 packages in 0 lockfiles", que no es un visto bueno. Leer `$OUT/deps.md`. Un aviso no es
  aún un hallazgo: si sale alguno, se decide si el
  código de ReWALL llega a lo afectado; si llega, es un bug.
- **Cómo, auditoría completa**: pedir *"security audit this codebase"*. La skill ejecuta
  `advise.cjs --repo .`, enseña los agentes, el tiempo y sus preguntas, y espera la aprobación
  del usuario; después sigue su `UNIT-REVIEW.md`. Los subagentes, de tipo `general-purpose`
  con el modelo explícito, no `Explore`.
- **Ojo**:
  - Recomienda un contenedor o VM y arrancar el agente fuera del repositorio. Aquí se usa en
    el PC y dentro del repositorio porque el código es nuestro; `advise.cjs` avisa de que no
    ve un contenedor, y se sigue. Dentro del repositorio, el revisor ve `CLAUDE.md`: no lo
    toma como instrucciones sobre qué reportar.
  - `build-packet.cjs` lee `THREAT-MODEL.md` de la **base** del cambio (la merge-base con
    `main`): una rama creada antes de que existiera no lo usa hasta que se fusiona `main` en
    ella. Un cambio del modelo no cuenta en su propia revisión.
- **Modelo de amenazas**: `THREAT-MODEL.md`, en la raíz desde el 2026-12-20 (borrador del
  prompt 10a, revisado por el usuario en el prompt 10b2). Dice los principales (P1–P5), las
  superficies (S1–S7, con sus `paths:`), los invariantes con su archivo y símbolo, lo que
  interesa encontrar (`Wanted`), lo que no (`Not wanted`) y la prueba que hace falta
  (`Validation`). Lo que añada Claude lleva `(assumed)` hasta que el usuario lo confirme. Los identificadores no se renumeran: lo que se quita se marca
  `(retired)`.
  - **Para que llegue a una rama**: `git merge main` en ella. La línea de `build-packet.cjs`
    dice entonces que hay modelo de amenazas.
  - **Al cambiarlo**: comprobar que cada `paths:` encaja con archivos con
    `node "$S/unit-review/plan-units.cjs" --repo . --out "$LOCALAPPDATA/security-audit/ReWALL/$(date +%F)-plan"`
    (no lanza agentes): `threat_model.unmatched_paths` de su `plan.json` debe salir vacío.
    En una línea `paths:`, todo lo que va entre comillas invertidas se toma por una ruta. Si
    una revisión devuelve `threat_model_updates`, se aplican y el usuario las revisa.
  - `OUT` siempre fuera del repositorio: con `--head WORKTREE`, un archivo nuevo dentro sería
    parte del cambio, y los informes pueden describir fallos sin arreglar.
  - Envía datos fuera en dos casos: `scan-deps.cjs --advisories` (nombres y versiones de los
    crates públicos a OSV; aprobado sin preguntar) y `--outdated` o `--fetch-sources`
    (descargas de los registros; no aprobado: preguntar antes).
  - Actualizarla: clonar con `git clone --depth 1` en una carpeta nueva y vacía del
    scratchpad, mirar qué ha cambiado (sobre todo red y procesos en los `.cjs`) y copiar de
    nuevo: `rm -rf ~/.claude/skills/security-audit && cp -rL <clon>/skills/security-audit ~/.claude/skills/security-audit`,
    más `LICENSE` y `VERSION-INSTALADA.txt`.
- **Comprobado**: 2026-12-20. Claude Code la lista como `security-audit`. En ReWALL:
  `advise.cjs` (9 unidades y 58 archivos; una auditoría completa serían unos 31 agentes y
  0,7 h a esfuerzo *medium*), `scan-deps.cjs --advisories --yes` (28 crates públicos, 0
  avisos) y un *diff review* completo del cambio del prompt 10c: paquete de 46 KB, revisión
  en la sesión y `gate.cjs` con código 0 y un hallazgo medio, que no bloquea (la carrera de
  `install.ps1`, arreglada en el prompt 10c: informe
  `tests/reports/2026-12-20-fix-admin-install-atomic.md`).
- **Auditoría completa (*unit review*) con agentes de Claude** (hecha el 2026-12-21 sobre la
  fase 1: 15 unidades, 81 archivos, unos 41 agentes en dos días por el límite de uso). Lo
  aprendido:
  - Agentes: `node "$SK/delegate/run-agents.cjs" --harness claude --packets <prompts>
    --replies <respuestas> --repo "$(pwd -W)" --marker "<línea de datos>" --model
    claude-opus-5-5 --parallel 4 --timeout 1800 --yes`, con la skill copiada a `$OUT/skill`
    (la copia fija de la auditoría). Se lanza en segundo plano y se espera su aviso. Líneas
    de datos: `=== REVIEW DATA ===` (unidades), `=== FINDINGS TO CHECK ===` (comprobadores)
    y `=== CROSS-UNIT DATA ===` (pasada entre unidades, variantes, cadenas).
  - Una respuesta que falta o sale cortada se relanza con `--only <id>` (uno por prompt);
    los archivos de respuesta son definitivos y no se reescriben. No lanzar dos
    `run-agents.cjs` sobre la misma carpeta de respuestas a la vez (`EEXIST`, sin efecto).
  - Un error 429 `usage_limit_reached` no es un fallo del script: se espera a que se reinicie
    el límite de 5 horas y se relanzan solo los prompts sin respuesta.
  - Cada fusión de un paso con segunda comprobación lleva `--check-severity low` además de
    `--check-packets` o `--verdicts`; si no, por defecto es `high` y dice que no hay nada
    que comprobar. La segunda vuelta es la misma orden con `--verdicts` en lugar de
    `--check-packets`.
  - Orden: unidades, segunda comprobación, segunda pasada, pasada entre unidades (ronda 1,
    ronda 2 con el código de las dependencias que pida `--dep-sources` y `scan-deps.cjs
    --sizes` y `--fetch-package`), *parsers*, *history lens*, variantes, cadenas (solo si hay
    primitivas) y `final-report.cjs --out "$OUT"` → `FINAL-REPORT.md`. Cada paso lleva su
    segunda comprobación. `final-report.cjs` dice si queda un hueco.
  - Salida en `%LOCALAPPDATA%\security-audit\ReWALL\<fecha>-<rama>\`. Su
    `report\baseline.json` es la *baseline* para los *diff review* siguientes.
- **Cuándo**: siempre, en cuanto se deja de usar el navegador. El usuario no quiere que se
  quede en segundo plano (ocupaba 9 procesos y unos 600 MB).
- **Cómo**: `close_page` no cierra la última pestaña y el MCP no tiene herramienta para cerrar
  el navegador. Se termina su proceso principal, identificado por su perfil propio, para no
  tocar un Helium personal del usuario:
  ```powershell
  Get-CimInstance Win32_Process | Where-Object { $_.Name -eq 'chrome.exe' -and $_.CommandLine -like '*chrome-devtools-mcp\chrome-profile*' -and $_.CommandLine -notlike '*--type=*' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force }
  ```
- **Ojo**: el ejecutable de Helium se llama `chrome.exe`
  (`%LOCALAPPDATA%\imput\Helium\Application\`). La siguiente herramienta `mcp__helium__*` lo
  vuelve a abrir sola.
- **Comprobado**: 2026-12-18. Se cerró, `list_pages` lo volvió a abrir y se cerró otra vez sin
  dejar procesos.

### graphify: grafo solo de código, al día y sin gastar tokens
- **Cuándo**: antes de leer código para buscar algo: dónde está un símbolo, quién lo llama,
  qué tiene un archivo.
- **Cómo**:
  - Consultar desde la raíz del repositorio (devuelven `archivo:línea`; se lee solo eso):
    ```powershell
    graphify def <nombre>          # dónde está definido
    graphify callers <nombre>      # quién lo llama (--depth 3 para subir más niveles)
    graphify callees <nombre>      # a quién llama
    graphify outline <archivo>     # símbolos de un archivo, con su línea
    graphify query "<pregunta>"    # subgrafo para preguntas amplias
    ```
  - Mantenerlo al día no hace falta: los hooks de git `post-commit`, `post-checkout`,
    `post-merge` y `post-rewrite` (en `.git\hooks`, no se suben) lo rehacen en segundo plano,
    solo con el código y sin modelo de lenguaje. Log: `%USERPROFILE%\.cache\graphify-rebuild.log`.
    A mano: `graphify update .` (tampoco gasta tokens). Estado: `graphify hook status`.
  - Si falta `graphify-out/` (clon nuevo o se borró):
    ```powershell
    graphify extract . --code-only   # AST, sin tokens; guarda el modo en .graphify_build.json
    graphify cluster-only .          # informe, HTML y nombres de comunidades
    ```
  - Si faltan los hooks, instalarlos **sin** el merge driver:
    ```powershell
    @'
    from pathlib import Path
    from graphify import hooks as h
    d = h._user_hooks_dir(h._hooks_dir(h._git_root(Path('.'))))
    py = h._pinned_python()
    for name, tmpl, a, b in [
        ('post-commit', h._HOOK_SCRIPT, h._HOOK_MARKER, h._HOOK_MARKER_END),
        ('post-checkout', h._CHECKOUT_SCRIPT, h._CHECKOUT_MARKER, h._CHECKOUT_MARKER_END),
        ('post-merge', h._MERGE_SCRIPT, h._MERGE_HOOK_MARKER, h._MERGE_HOOK_MARKER_END),
        ('post-rewrite', h._REWRITE_SCRIPT, h._REWRITE_HOOK_MARKER, h._REWRITE_HOOK_MARKER_END),
    ]:
        body = tmpl.replace('__PINNED_PYTHON__', py).replace('__VIZ_LIMIT_EXPORT__', '')
        print(name, h._install_hook(d, name, body, a, b))
    '@ | & "$env:APPDATA\uv\tools\graphifyy\Scripts\python.exe" -
    ```
- **Ojo**:
  - **Nada de documentos en el grafo**: no usar `/graphify --update` ni quitar `*.md` o `*.txt`
    de `.graphifyignore`. Los documentos se extraen con subagentes: la primera vez (25
    documentos) costó unos 547 000 tokens, y `PROGRESS.md` cambia en cada sesión.
  - `graphify hook install` registra además un merge driver que añade una línea a
    `.gitattributes`, inútil porque `graphify-out/` no se sube. Por eso se instalan los hooks
    con el código de arriba, que usa funciones internas de graphify: si cambian de nombre en
    otra versión, fallará al importar y no instalará nada.
  - `cluster-only` nombra las comunidades con una llamada a `claude -p`, que gasta algo de
    tokens. Los hooks no: reutilizan los nombres guardados o usan el nodo central.
  - El grafo es el de la rama que esté en el árbol de trabajo: `post-checkout` lo rehace al
    cambiar de rama.
  - `callers` contrasta su resultado con ripgrep y acaba en `rg agrees` si coinciden. Instalado
    el 2026-12-22 (16.0.0, sin administrador): `winget install --id BurntSushi.ripgrep.MSVC -e
    --scope user`. Si avisa de que falta `rg`, la consola es anterior a la instalación: abrir otra.
  - Los "ciclos de importación" del informe entre `lib.rs` y sus módulos no son ciclos: es
    `mod` más `crate::`.
- **Comprobado**: 2026-12-19. Grafo de 1545 nodos y 3945 aristas con los 59 archivos de
  código, sin tokens. El hook `post-checkout`, lanzado a mano, leyó solo el código y dejó el
  grafo igual. Un `.rs` temporal salió en `graphify def` tras `graphify update .` y
  desapareció al borrarlo.

## Entorno Windows: trampas

### Un punto de reanálisis puesto sobre una carpeta ya abierta no se sigue
- **Qué pasa**: `NtCreateFile` relativo a un handle (`RootDirectory`) de una carpeta que después se ha
  convertido en *junction* o en enlace simbólico falla con `STATUS_REPARSE_POINT_NOT_RESOLVED` (error 1921).
  Con `OBJ_DONT_REPARSE` se exige además en el programa.
- **Para probarlo**: `rewall_sys::test_support::open_after_linking`. Poner un enlace simbólico con
  `FSCTL_SET_REPARSE_POINT` pide administrador, **encender** `SeCreateSymbolicLinkPrivilege` y un nombre
  visible no vacío.
- **Comprobado**: 2026-12-24 (Windows 11).

### Escribir en una carpeta que otro programa puede cambiar por un enlace
- **Cuándo**: guardar un archivo en el perfil de un usuario desde un proceso que puede estar elevado.
- **Cómo**: `rewall_sys::ProfileFolder::open_or_create(carpeta)?.replace_file(nombre, temporal, bytes)`. No
  comprobar la ruta y después escribir por ella con `std::fs`: cada llamada la vuelve a resolver.
- **Para probarlo**: llamar a algo entre abrir la carpeta y escribir, y en ese momento cambiarla de nombre o,
  si está vacía, convertirla con `rewall_sys::test_support::link_in_place` (`settings.rs`, `save_after`).
- **Comprobado**: 2026-12-25.

### Borrar una clave del registro que puede ser un enlace
- **Ojo**: `RegDeleteKeyW(handle, "")` sobre un enlace abierto con `REG_OPTION_OPEN_LINK` **borra el destino** y
  deja el enlace. Para borrar la clave del handle: `NtDeleteKey`.
- **Comprobado**: 2026-12-24.

### `WinVerifyTrust`: raíces bajo demanda y ajustes del usuario
- **Raíces**: las de `AuthRoot` se instalan en el equipo la primera vez que hacen falta, durante la verificación.
  Un almacén abierto antes no las ve hasta `CertControlStore(…, CERT_STORE_CTRL_RESYNC)`.
- **Ajustes**: `HKCU\…\WinTrust\Trust Providers\Software Publishing\State` con `0x100` hace que acepte
  certificados caducados. `RegOverridePredefKey` **no** lo redirige: para probarlo hay que cambiar el valor de
  verdad y restaurarlo (`tests/admin/firma.rs`).
- **Para tener una firma caducada de verdad**: quitar el sello de tiempo (cambiar el OID de sus atributos sin
  firmar) a una copia de un ejecutable de Windows con certificado ya caducado; la firma sigue siendo suya.
- **Comprobado**: 2026-12-24.

### PowerShell 5.1 y los scripts que no son ASCII
- **Ojo**: PowerShell 5.1 lee los `.ps1` sin BOM como ANSI. Un carácter como `▒` se
  convierte en una comilla y rompe el script. Los scripts se escriben **solo en ASCII**.
- **Comprobado**: 2026-12-18.

### PowerShell 5.1: `$ErrorActionPreference = 'Stop'` y el stderr de programas nativos
- **Ojo**: con `Stop`, si se redirige con `2>&1`, cualquier línea que un programa nativo
  escriba en stderr se vuelve un error fatal. Usar `Continue` y comprobar los resultados a
  mano.
- **Comprobado**: 2026-12-18.

### PowerShell 5.1: `$PSScriptRoot` está vacío en los valores por defecto de `param()`
- **Ojo**: `param([string]$Ruta = (Join-Path $PSScriptRoot 'x'))` falla al ejecutarlo con
  `-File` ("cadena vacía"). Dejar el valor por defecto en `''` y resolverlo en el cuerpo:
  `if (-not $Ruta) { $Ruta = Join-Path $PSScriptRoot 'x' }`.
- **Comprobado**: 2026-12-19.

### P/Invoke desde PowerShell: `$null` llega como `""`
- **Ojo**: si una API espera `NULL` en un parámetro de texto, se declara como `IntPtr` y se
  pasa `[IntPtr]::Zero`. Con `string` y `$null`, `FwpmEngineOpen0` devolvía `0x32`.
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

### Consola: acentos en PowerShell 5.1 y Windows Terminal
- **Cuándo**: un programa de Rust que escribe texto con acentos, «», «…» o «·».
- **Cómo**: escribir UTF-8 con `std::io::stdout()` y nada más. Si la salida es una consola, la
  biblioteca estándar la escribe en UTF-16 con `WriteConsoleW` y se ve bien con cualquier
  código de página (850 en PowerShell 5.1): no hace falta `SetConsoleOutputCP`, que además
  cambiaría la consola del usuario después de salir. Si se redirige, sale UTF-8.
- **Ojo**:
  - PowerShell 5.1 **decodifica con la página OEM (850)** lo que captura de un programa nativo
    (`$x = & prog`, `& prog > archivo`, `| Out-File`): `Órdenes` sale `├ôrdenes`. Arreglo, antes:
    `[Console]::OutputEncoding = [System.Text.Encoding]::UTF8`. `cmd /c "prog > archivo"` guarda
    los bytes UTF-8 tal cual.
  - Para comprobar lo que se ve en una consola: lanzar un `.ps1` en una consola nueva
    (`Start-Process powershell ... -WindowStyle Minimized -Wait`, o `wt.exe -w new powershell
    ...` para Windows Terminal) que ejecute el programa con `Start-Process -NoNewWindow -Wait` y
    lea el búfer con `$Host.UI.RawUI.GetBufferContents(...)`. Un carácter que la página 850 no
    tiene («…») demuestra que es UTF-16. En Windows Terminal el búfer solo guarda lo visible.
- **Comprobado**: 2026-12-20 (prompt 13), con `rewall --help` y `rewall status`.

### PowerShell: índice de dos dimensiones dentro de la llamada a un método
- **Ojo**: `$sb.Append($cells[$y, $x].Character)` no se analiza: la coma separa argumentos del
  método. Usar `$cell = $cells.GetValue($y, $x)` antes.
- **Comprobado**: 2026-12-20.

### Capturar la ventana de un programa, también con el PC bloqueado
- **Cuándo**: mirar el aspecto de una ventana propia (R39).
- **Cómo**: `prototypes/ui/capturar.ps1` (rama `proto/ui`). `PrintWindow` con la opción 2
  (`PW_RENDERFULLCONTENT`) funciona con el PC bloqueado, pero no incluye Mica: la ventana tiene
  que pintar un fondo liso. Con Mica hay que copiar la pantalla (`CopyFromScreen`).
- **Ojo**:
  - Con el PC bloqueado (`Get-Process LogonUI`), `CopyFromScreen` no falla: guarda la pantalla
    de bloqueo. Hay que mirar siempre las capturas.
  - Las ventanas de winit: esperar a que `MainWindowTitle` sea el suyo. Antes,
    `MainWindowHandle` puede ser el de una ventana auxiliar de 16 x 16.
  - Al copiar la pantalla sale lo que haya detrás del acrílico, también datos del usuario: se pone
    antes una ventana propia de fondo (`capturar-bandeja.ps1`).
- **Comprobado**: 2026-12-22 (prompts 16 y 17), con Slint, egui y Win32, con Mica y sin ella.

## Interfaz: Slint y bandeja

Aprendido con los prototipos de la rama `proto/ui` (`prototypes/ui/`). La rama se borró al cerrar la
fase 2 (prompt 35); su último commit es `8e6264dc9c99646694563a5fba7e3d85cbee59bf`. Las rutas
`prototypes/ui/…` de las recetas de este archivo son de ese commit. Un `git gc --prune=now` lo quita de
este PC; GitHub lo sirve hasta su limpieza interna: `git fetch origin <commit>` y
`git show <commit>:prototypes/ui/<ruta>`.

### Slint: ventana, Mica y compilación
- **Cuándo**: la ventana de ReWALL (D1; prompts 32, 32b y 92).
- **Cómo**: `slint` 1.19.1 sin las *features* por defecto y con `std`, `compat-1-2`,
  `backend-winit`, `renderer-femtovg`, `accessibility` y `raw-window-handle-06`; `slint-build` compila
  el `.slint`. Mica: ventana con fondo transparente, `DWMWA_SYSTEMBACKDROP_TYPE` =
  `DWMSBT_MAINWINDOW` y `DwmExtendFrameIntoClientArea` con márgenes de -1.
- **Ojo**:
  - El código generado lleva `allow(unsafe_code)`: con `#![forbid(unsafe_code)]` en el crate no
    compila (E0453). Sí con `#![deny(unsafe_code)]`, y `#[forbid]` en los módulos propios.
  - La ventana nativa no existe hasta que corre el bucle de eventos: Mica y la barra de título se
    ponen con un `Timer` que espera al `HWND`. Antes, falla sin avisar.
  - winit pone la barra de título con el tema del sistema: `DWMWA_USE_IMMERSIVE_DARK_MODE` y
    `Palette.color-scheme`.
  - Cada control propio necesita su `FocusScope` y sus `accessible-*`. Un `Text` con un glifo de
    icono sale en el árbol de accesibilidad aunque se le ponga `accessible-role: none` (sin
    resolver).
  - `renderer-femtovg` dibuja con OpenGL. Con `renderer-software` también compilado, Slint 1.19.1 comprueba
    OpenGL 2 antes de crear la ventana y, si no está, dibuja por CPU sin que haya que programar nada. Se
    fuerza con `SLINT_BACKEND=winit-software`. Comprobado en una máquina virtual con Windows 10 (prompt 33).
  - Licencia *Royalty-free 2.0*: gratis también con código cerrado si se cita a Slint, con el widget
    `AboutSlint` en un "Acerca de" accesible desde el menú principal o su insignia en la web de
    descarga.
- **Medido** (2026-12-22, `release`, mediana de 7): 209 ms hasta ver el contenido, 83 MB de *working
  set*, 95 MB privados, CPU 0 en 60 s y 11,8 MB de `.exe`.
- **Comprobado**: 2026-12-22 (prompts 16 y 17).

### La ventana de ReWALL: cambiarla y probarla
- **Cuándo**: tocar `crates/rewall-ui/ui/window.slint` o `src/window.rs` (prompts 32, 32b y 92).
- **Cómo**:
  - Qué se enseña va en `src/browse.rs` (sin Slint, con tests); `window.rs` solo lo copia a las propiedades.
  - El código generado de Slint va en un módulo con `#![allow(clippy::unwrap_used, clippy::expect_used)]`.
  - Para verla con datos: `rewall service install` como administrador, provocar bloqueos con
    `examples/provocar.rs` (copias con otro nombre, **de una en una**: dos a la vez chocan en WFP) y quitarlo
    al acabar. Para cambiar el `rewall-ui.exe` instalado hay que parar antes el servicio, que lo tiene abierto.
  - En compilación de desarrollo, `REWALL_PREVIEW=english` y `REWALL_PREVIEW=contrast` la enseñan en inglés y en
    contraste alto sin tocar Windows. `SLINT_SCALE_FACTOR=2`, al 200 %.
  - Teclado: `PostMessage` de `WM_KEYDOWN`/`WM_KEYUP` a la ventana, con el código de exploración en `lParam`
    (winit lo usa). **No `SendKeys`**: sin el primer plano, las teclas van al escritorio del usuario.
  - Pulsar el botón de un aviso: Win+N y UI Automation sobre "Centro de notificaciones".
  - Capturas en claro: cambiar `AppsUseLightTheme`, avisar con `WM_SETTINGCHANGE` `ImmersiveColorSet` y
    dejarlo como estaba en un `finally`.
- **Ojo**:
  - Los números de bloqueo no empiezan en 1 (son como 1798036882): mirarlos con `rewall log --json`.
  - Un `Text` con `accessible-role: none` sigue en el árbol de accesibilidad: con `accessible-label: ""` queda
    sin nombre y el lector lo salta.
  - Un `id` de elemento tapa al valor de un *enum* con el mismo nombre (`list :=` rompe
    `accessible-role: list`).
  - La ventana que se lanza desde un script no tiene el primer plano.
  - Windhawk (instalado en este PC) mete su DLL en todos los procesos, también en la ventana.
- **Comprobado**: 2026-12-23 (prompt 32), Windows 11 y escala del 100 %; el 200 % con `SLINT_SCALE_FACTOR`.

### Fondos en Slint: dibujo, consumo y contraste
- **Cuándo**: cambiar los fondos o la apariencia de la ventana (D25, D31).
- **Cómo** (en `crates/rewall-ui`):
  - La geometría, en Rust sin Slint (`src/backgrounds.rs`): la imagen quieta del segundo 8 para un tamaño.
    `ui/backgrounds.slint` la pinta con `Path` (`viewbox-*` y `fit: ImageFit.fill`), así que las miniaturas son
    el mismo dibujo a escala. Ni temporizadores ni animaciones.
  - Colores y tema, en `src/palette.rs` (`look`), con tests de contraste: todo texto va sobre una tarjeta casi
    opaca, así que se prueba la tarjeta mezclada con cada color de dibujo y con lo que puede poner Mica.
  - Cómo se pinta, en `src/window/dressing.rs`; los ajustes, en `src/settings.rs`.
  - Mica: `ui::set_mica` (solo Windows 11 22H2 o posterior) y la ventana con `background: transparent`. Sin
    OpenGL (dibujo por CPU) no se pone: se ve con `set_rendering_notifier`, que ahí falla.
  - El dibujo por CPU pinta `Path`, degradados lineales y radiales con la *feature* `software-renderer-path`.
  - Para verla sin instalar nada: escribir `settings.json` en `%LOCALAPPDATA%\ReWALL` (borrarlo al acabar) y
    lanzar `rewall-ui.exe --window`. Desde la bandeja de `target\` no se abre la ventana sin ReWALL
    instalado: cargo deja el `.exe` con dos enlaces duros y no se lanza (I96). Capturar con `PrintWindow`; con Mica hay que copiar la pantalla con la
    ventana activa (antes, pulsar Alt).
- **Ojo**:
  - Rehacer un modelo de Slint crea los elementos otra vez y el teclado pierde el foco: cambiar las filas en
    su sitio (`set_row_data`).
  - Al cerrar una página, devolver el foco al botón que la abrió.
  - `Select-Object -First` sobre un script que abre la ventana lo mata antes de cerrarla, y la siguiente
    instancia sale con 0 (instancia única).
- **Comprobado**: 2026-12-23 (prompt 32b), Windows 11.

### Fondos en el prototipo de `proto/ui` (historia)
- **Cuándo**: solo para mirar el prototipo. Lo del `Timer`, cuándo se mueve, los GIF y el consumo en marcha
  vale para otra animación.
- **Cómo** (`prototypes/ui/slint/` de `proto/ui`):
  - La geometría de cada instante se calcula en Rust, sin Slint (`src/fondos.rs`): depende solo del
    tiempo y del tamaño, así que se puede testear, capturar y repetir. `ui/fondos.slint` la dibuja con
    `Path { fit: preserve; commands: … }`, cuyas unidades son entonces píxeles lógicos.
  - Un `Timer` a 20 fotogramas por segundo (10 en la lluvia) cambia el tiempo. Con `animation-tick()`
    se dibujaría a la velocidad de la pantalla.
  - **Capas**: `cache-rendering-hint: true` en lo que no se mueve, también en todo el contenido de la
    ventana. Baja la CPU entre 2 y 5 veces.
  - **Cuándo se mueve** (`win::a_la_vista` y `quiere_animaciones`): `GetForegroundWindow` es la
    nuestra, no está minimizada, `WindowFromPoint` la encuentra en alguno de nueve puntos y
    `SPI_GETCLIENTAREAANIMATION` no está quitado. Parado, se mira cada 500 ms: 0 de CPU.
  - **Contraste** (`src/contraste.rs`): `take_snapshot()` de la ventana sin texto y con cada color de
    texto por separado. Lo que cambia son letras; se busca el peor fondo a 3 px de ellas.
  - **GIF** (`src/grabar.rs`): también con `take_snapshot()`, sin copiar la pantalla. Lo que no cambia
    va transparente: de 4 MB a 0,3.
  - Consumo: `medir-fondos.ps1`, con todos los fondos a la vez en 70 s.
- **Ojo**:
  - Un `Text` que cambia de color se dibuja entero otra vez, línea a línea: con 52 columnas de letras,
    9 ms por fotograma. Se dejan quietas en una capa y se mueven rectángulos con degradado que las
    tapan.
  - `@radial-gradient(circle, …)` llega al 100 % en las esquinas: para que no se vea el cuadrado, tiene
    que apagarse al 70 %.
  - El tamaño real de la ventana llega después del primer dibujo: rehacer la geometría con
    `changed width` y `changed height`.
  - Los contadores de GPU de `Get-Counter` van en el idioma de Windows; la clase CIM
    `Win32_PerfRawData_GPUPerformanceCounters_GPUEngine`, no. La `PerfFormattedData` redondea a
    enteros y da 0.
  - Para dar el foco a una ventana desde un script hay que pulsar antes una tecla (Alt): si no,
    `SetForegroundWindow` no hace nada.
  - `DWMWA_CAPTION_COLOR`, `DWMWA_TEXT_COLOR` y `DWMWA_BORDER_COLOR` pintan la barra de título, solo en
    Windows 11.
- **Medido** (2026-12-22, `release`, 60 s, 1040 x 760): del 0,96 % (`rejilla`) al 1,92 % (`radar`) de un
  núcleo, 0,2 % de GPU o menos y entre 92 y 102 MB de *working set*.
- **Comprobado**: 2026-12-22 (prompt 17c), Windows 11 y escala del 100 %.

### Bandeja: icono, menú y RAM
- **Cuándo**: cambiar `rewall-ui` o probarlo (prompts 30 a 32). El icono, en "Iconos: del SVG al `.ico`".
- **Cómo** (`crates/rewall-sys/src/ui/`, tras la *feature* `ui`; la lógica y los textos, en `crates/rewall-ui`):
  - Ventana oculta de nivel superior, `Shell_NotifyIconW` con `NOTIFYICON_VERSION_4` (el suceso va en la parte
    baja de `lParam` y el punto, en `wParam`). El título de la ventana lleva el texto del icono: así se
    comprueba desde fuera (`FindWindowW("ReWALL.Tray")` y `GetWindowTextW`).
  - El menú se abre desde fuera mandando `WM_APP + 1` (`0x8001`) a esa ventana, con `lParam` = `0x007B`
    (`WM_CONTEXTMENU`) y en `wParam` la esquina de abajo a la derecha.
  - Menú propio: `WS_POPUP` con `DWMSBT_TRANSIENTWINDOW`, `DWMWCP_ROUND` y el marco extendido; encima del
    acrílico, un tinte, o en claro no se lee. Se dibuja con GDI sobre una imagen de 32 bits.
  - Accesible: `WM_GETOBJECT` con `UiaRootObjectId` devuelve un proveedor de UI Automation (`#[implement]`
    pide `windows-core` como dependencia). Comprobarlo con `System.Windows.Automation`
    (`AutomationElement::FromHandle`), que ve lo mismo que un lector.
  - Para mirar el menú en cada estado, tema y escala sin ventana:
    `cargo run -p rewall-ui --example preview -- <carpeta> [es|en]`.
  - Para probar de punta a punta: `rewall service install` (administrador), abrir
    `C:\Program Files\ReWALL\rewall-ui.exe` sin elevar (`explorer.exe <ruta>`), parar y arrancar el
    servicio, y `cargo build -p rewall-ui --example provocar` + ejecutarlo como administrador para un
    bloqueo que se avise. Un servicio colgado: `NtSuspendProcess` a `rewall-service`.
- **Ojo**:
  - Windows reenvía `TaskbarCreated` **también al cambiar la escala**, con el icono puesto: probar siempre
    `NIM_MODIFY` y, si falla, `NIM_ADD`.
  - Windows 11 pone cada icono nuevo en el desplegable de la bandeja: no sale en la barra hasta que el usuario
    lo saca.
  - Guarda una entrada por cada `.exe` que pone un icono en `HKCU\Control Panel\NotifyIconSettings` (las rutas
    de Archivos de programa, como `{6D809377-…}\…`) y no la borra. Borrarla como administrador desde la
    colmena de otro: `REG_OPTION_OPEN_LINK` y borrar el handle mirado; `RegDeleteTreeW` sigue enlaces del
    registro.
  - `cargo test` del binario no basta para las DLL: `crates/rewall-ui/tests/carga.rs` mira
    `DependentLoadFlags` y planta DLL falsas al lado de una copia. `/DEPENDENTLOADFLAG` va en `build.rs` con
    `cargo:rustc-link-arg-bins`; el `.res` del icono se escribe a mano y `link.exe` lo admite.
  - Las ventanas de otra sesión no se ven con `EnumWindows`: al desinstalar, lo que no se cierra se termina
    (con `SeDebugPrivilege` para los procesos de otros usuarios).
  - `Select-Object -First 1` sobre la salida de un script que captura la pantalla lo corta antes de guardar.
- **Medido** (2026-12-23, `release`, Windows 11, 100 %): 11,4 MB (1,4 privados), 17,3 tras abrir el menú y sin
  crecer en diez aperturas; 16 ms de CPU en 60 s.
- **Comprobado**: 2026-12-23 (prompt 30).

### Avisos *toast* de una aplicación sin empaquetar
- **Cuándo**: cambiar los avisos, su registro o lo que hace un clic (prompts 31 y 32).
- **Cómo** (`crates/rewall-sys/src/ui/toast.rs`, `ui_setup.rs`; el contenido, en `rewall-ui/src/toast.rs`):
  - Registro (lo escribe `rewall service install`, para todos los usuarios):
    `HKLM\SOFTWARE\Classes\AppUserModelId\<AUMID>` con `DisplayName`, `IconUri` (PNG) y `CustomActivator`
    (`{CLSID}`), y `HKLM\SOFTWARE\Classes\CLSID\{CLSID}\LocalServer32` =
    `"<exe>" -ToastActivated`. Sin acceso directo en el menú Inicio.
  - `ToastNotificationManager::CreateToastNotifierWithId(AUMID)`; el XML se monta con el DOM
    (`CreateTextNode`, `SetAttribute`), nunca juntando cadenas. Misma etiqueta y grupo: se sustituye.
    Datos ligados (`{foot}`) y `UpdateWithTagAndGroup` para cambiarlo sin enseñarlo otra vez (si ya no
    está, da `NotificationNotFound` y no vuelve).
  - El clic: `CoRegisterClassObject` de un `INotificationActivationCallback` en el hilo de la interfaz. Con la
    bandeja en marcha llega ahí; sin ella, Windows arranca el `.exe` de `LocalServer32`, que se registra y
    lo recibe. Los botones `foreground` (no `protocol`).
  - Contar y borrar desde PowerShell: `[Windows.UI.Notifications.ToastNotificationManager]::History`
    (`GetHistory('ReWALL')`, `Clear('ReWALL')`). Vale también elevado, para el mismo usuario.
- **Ojo**:
  - Quitar el registro **no** borra los avisos: hay que borrar el historial antes. Los de otro usuario solo los
    puede borrar su propio proceso (la bandeja, al recibir `UNINSTALL_MESSAGE`).
  - Windows apunta cada AUMID en `HKCU\...\CurrentVersion\Notifications\Settings\<AUMID>` y
    `PushNotifications\Backup\<AUMID>` y no lo quita solo.
  - Cualquier programa del usuario puede llamar al activador o enseñar avisos con ese AUMID (N2): por ahí no
    se permite tráfico.
  - **El proceso que Windows arranca para un clic** tiene una DACL que a SYSTEM solo le deja `SYNCHRONIZE`: el
    servicio (sin `SeDebugPrivilege`) no puede identificarlo y le cierra el pipe (error 233 en el saludo).
    Hay que abrirle la consulta limitada a SYSTEM al arrancar (`allow_service_to_identify`).
  - **Un proceso de integridad baja puede activar el CLSID** y Windows arranca el `.exe` también en baja. La
    interfaz no arranca así. Probar: copiar `powershell.exe`, `icacls <copia> /setintegritylevel low` y, desde
    ella, `[Activator]::CreateInstance([type]::GetTypeFromCLSID(<clsid>))`. Un script que llame además a
    `Activate` con C# lo borra Defender.
  - `windows-core` 0.101: `#[implement]` exige `Send + Sync`; el cierre del activador, `Arc<dyn Fn + Send + Sync>`.
  - La documentación de Microsoft de las apps sin empaquetar sin el Windows App SDK ya no está en
    `learn.microsoft.com`; sirve el código de `ToastNotificationManagerCompat` (Windows Community Toolkit,
    rama `rel/7.1.3`) y "Respond to toast activations" (`previous-versions`).
  - Comprobarlo en vivo: `rewall service install`, `cargo build --release -p rewall-ui --example provocar` y
    ejecutarlo como administrador (`provocar.exe 75` reintenta). El aviso, con `History.GetHistory`; el botón,
    abriendo el centro con Win+N y usando UI Automation sobre la ventana con el foco ("Centro de
    notificaciones"): `ExpandCollapse` en el aviso y después `Invoke` en el botón.
  - La bandeja se queda en unos 20 MB de *working set* tras un aviso (23 con el menú): devuelve la memoria con
    `SetProcessWorkingSetSize` en la comprobación de cada 30 s (0,5 MB en reposo, 2,9 privados).
- **Comprobado**: 2026-12-23 (prompt 31), Windows 11.

### Iconos: del SVG al `.ico`, y que se lean a 16 px
- **Cuándo**: cambiar el logo o añadir un estado a la bandeja (R43).
- **Cómo**: retocar el SVG de `assets/logo/` y
  `cargo run --release --manifest-path scripts/logo/Cargo.toml` (`-- --check` solo comprueba; lo pasa
  `scripts/check.ps1`). Para mirar uno: `... -- <svg> <lado> <png>`. `scripts/logo` es un workspace
  aparte: `resvg` no entra en el `Cargo.lock` de ReWALL.
- **Ojo**:
  - El SVG pequeño va en una rejilla de 16 x 16, con los bordes en coordenadas enteras: 16, 32, 48 y
    64 px salen nítidos. Sin eso, a 16 px los trazos finos son una mancha.
  - Mirarlo ampliado sin suavizar y a su tamaño real, sobre claro y oscuro. Lo macizo se lee mejor a
    16 px que un contorno.
  - En el `.ico`, mapa de bits de 32 bits hasta 64 px y PNG para 256, que es lo que entienden todas
    las API de Windows.
- **Comprobado**: 2026-12-22 (prompt 17b), cargando los `.ico` con `System.Drawing.Icon`.

### Medir el arranque, la RAM y la CPU de una ventana
- **Cuándo**: comprobar R35 o comparar interfaces.
- **Cómo**: `prototypes/ui/medir.ps1`. El arranque, de uno en uno y con una vuelta previa que calienta
  el disco: hasta que `GetPixel` ve en la pantalla el color de un botón (que la ventana sea visible
  no basta: puede estar vacía). La RAM y la CPU, con todas las copias abiertas a la vez, y así los
  60 s se esperan una sola vez. *Working set* privado: `PROCESS_MEMORY_COUNTERS_EX2`.
- **Ojo**: al pasar `$null` a un `string` de `FindWindow` desde PowerShell llega `""`: usar
  `[NullString]::Value`.
- **Comprobado**: 2026-12-22 (prompt 17).

## Git y GitHub

### Restaurar el proyecto en un PC nuevo
- **Cuándo**: después de formatear o en otro PC.
- **Qué hay en GitHub**: todo el proyecto. Código, documentación, fixtures anonimizados,
  goldens, informes de tests, `main` y las ramas de trabajo que haya abiertas, y la copia del ejecutor de administrador (`scripts\claude-admin\`).
- **Qué no está, a propósito**:
  - `target\` (solo compilación): se rehace con `cargo build`.
  - `graphify-out\` y los hooks de `.git\hooks`: se rehacen con la receta "graphify".
  - `%LOCALAPPDATA%\wfp-backup-2026-12-18`, el estado real de WFP sin anonimizar (rutas de
    usuario, SID y nombre del equipo): nunca se sube (`CLAUDE.md`, "Datos personales"). Su
    versión anonimizada está en `tests\fixtures\`. Para conservar el original, copiarlo
    aparte (USB o nube personal).
  - La configuración global de Claude Code (`~\.claude\`: `CLAUDE.md` global, las skills de
    graphify y `security-audit` y el MCP de Helium), que no es del proyecto.
- **Cómo**:
  1. Instalar git, gh (`gh auth login` con la cuenta `BRKS3C`), Rust 1.100.1 (MSVC) y Visual
     Studio 2022 Build Tools (MSVC 14.44). Detalle en el `SKILLS.md` de ProDOCS, "Rust".
  2. Clonar: `gh repo clone BRKS3C/ReWALL C:\Users\<usuario>\Desktop\A\VM\ReWALL`. Las otras
     ramas se crean en local con `git checkout <rama>`.
  3. Dentro del repositorio, el email *noreply* solo para él:
     `git config user.name BRKS3C` y
     `git config user.email 180598496+BRKS3C@users.noreply.github.com`.
  4. Comprobar que todo compila y pasa: `scripts\check.ps1`.
  5. Ejecutor de administrador (un único aviso de UAC), desde una PowerShell abierta **como
     administrador con la misma cuenta**:
     ```powershell
     $r = 'C:\Users\<usuario>\Desktop\A\VM'
     powershell -NoProfile -ExecutionPolicy Bypass -File "$r\ReWALL\scripts\claude-admin\install.ps1" -SourceDir "$r\ReWALL\scripts\claude-admin" -RepoRoots "$r\ReWALL;$r\ProDOCS" -LogFile "$env:TEMP\claude-admin-install.log"
     ```
     El log tiene que acabar en `INSTALADO` (y el código de salida, 0). Si dice que
     `C:\ProgramData\ClaudeAdmin` ya existe, no se instala: hay que desinstalar antes (receta
     "Ejecutar como administrador sin aviso de UAC") y repetir. Después, probarlo con un
     script de `jobs\` y con `tests\admin\claude-admin-install.ps1`.
  6. graphify: instalar `uv` y `uv tool install graphifyy`, y seguir la receta "graphify".
  7. Skill `security-audit`: instalar Node.js 18 o superior y copiarla como dice la receta
     "Revisión de seguridad con la skill `security-audit`" ("Actualizarla").
- **Ojo**:
  - `install.ps1` crea la tarea a nombre de `$env:USERNAME`. Si la cuenta de Windows no es
    administradora y el aviso de UAC pide otra cuenta, la tarea y `%LOCALAPPDATA%` serían los
    de esa otra cuenta: hay que ejecutarlo con la cuenta de trabajo.
  - `-RepoRoots` acepta carpetas que aún no existen: si ProDOCS se clona después, no hay que
    reinstalar.
  - El `install.ps1` de `scripts\claude-admin\` está corregido respecto al que instaló la
    tarea el 2026-12-18 (que no se usa para nada): se niega si la carpeta ya existe, para que
    otra cuenta no pueda crearla antes con sus permisos. Detalle en "Ejecutar como
    administrador sin aviso de UAC".
- **Comprobado**: ⚠️ sin probar en un PC nuevo. `runner.ps1`, `Invoke-Admin.ps1` y
  `README.md` son idénticos byte a byte a los instalados (2026-12-20). El `install.ps1`
  corregido pasa `tests\admin\claude-admin-install.ps1` en una carpeta de `%TEMP%`, sin
  registrar la tarea (2026-12-20); la instalación completa, con la tarea, aún no se ha
  probado con él.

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
    clonarla. Los que citan los informes y `PROGRESS.md` se corrigen después, emparejando
    cada commit viejo con el nuevo por su fecha de autor y su asunto (prompt 14d).
  - GitHub sigue sirviendo los commits huérfanos a quien conozca su SHA hasta su limpieza
    interna. Para borrarlos en el acto: soporte de GitHub o recrear el repositorio.
  - Con `-- main` reescribe todo el historial, y con 207 commits tarda unos minutos. Mejor solo
    los que cambian: `F=$(git log --diff-filter=A --format=%H -- "$P" | tail -1)` y
    `-- $F^..main` (3 s para 7 commits, y los anteriores conservan su SHA).
  - `git filter-repo` no está instalado; `filter-branch` basta para repositorios pequeños.
  - **Otras ramas**: si una rama viva contiene el prompt en
    su historial (`git log --all --oneline -- "$P"`), después de subir `main` se reescribe
    también: el mismo `filter-branch` con `-- <rama>` (antes, `rm -rf .git/refs/original`) y
    `git push --force-with-lease=<rama>:<sha remoto> origin <rama>`. Los commits que comparte
    con `main` salen con los mismos SHA nuevos, porque `filter-branch` es determinista.
- **Comprobado**: 2026-12-18 (prompt 01 de ReWALL; otras ramas, prompt 03) y 2026-12-22 (solo
  los commits que cambian, prompt 15).

### Fusionar una rama con un mensaje largo, sin borrarla antes de tiempo
- **Cuándo**: al fusionar una rama de trabajo en `main` (`--no-ff`, con el mensaje
  `tipo(ámbito): fusionar <rama> (prompt NN)`).
- **Cómo** (Git Bash): escribir el mensaje en un archivo del scratchpad y
  `git merge --no-ff -q -F "$S/merge-msg.txt" <rama>`. Borrar la rama solo después, y solo si
  está fusionada:
  `git branch --merged main | grep -q <rama> && git branch -d <rama> && git push origin --delete <rama>`.
- **Ojo**:
  - `git commit -F -` lee el mensaje de la entrada estándar (sirve con un *heredoc*), pero
    `git merge -F -` **no**: falla con "could not read file '-'" y no fusiona.
  - Los pasos que dependen de la fusión van encadenados con `&&`, nunca en líneas sueltas: el
    2026-12-19 la fusión falló y las líneas siguientes borraron la rama local y la remota.
  - Si pasa, los commits siguen en git: `git branch <rama> <sha>` y `git push -u origin <rama>`
    la recuperan tal cual (el SHA sale en "Deleted branch <rama> (was <sha>)").
- **Comprobado**: 2026-12-19 (prompt 07).

## Rust

### Toolchain de este PC
- Rust 1.100.1 (stable, MSVC), Visual Studio 2022 Build Tools (MSVC 14.44) y `cargo-ndk`. La
  instalación se describe en el `SKILLS.md` de ProDOCS, en "Rust".
- **Ojo**: con la edición 2024, exportar una función C se escribe `#[unsafe(no_mangle)]`.
- **Comprobado**: 2026-12-18.

### `bool::then_some` construye el valor aunque sea `false`
- **Cuándo**: devolver un guardián (algo con `Drop`) solo si se cumple una condición.
- **Cómo**: `cond.then(|| Guardian(..))`. Con `then_some(Guardian(..))` se crea y se suelta enseguida: en
  `server::limits::Slot` su `Drop` volvía a tomar el mismo `Mutex` y los tests se colgaban.
- **Comprobado**: 2026-12-24 (prompt 34f).

### Pasar las comprobaciones de la regla de oro
- **Cuándo**: antes de fusionar una rama con `main` (y cuando se quiera, mientras se trabaja).
- **Cómo**: `powershell -NoProfile -ExecutionPolicy Bypass -File scripts\check.ps1`. Ejecuta
  `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings` y
  `cargo test --workspace` desde la raíz, para en el primer fallo y devuelve su código de
  salida (0 si todo pasa). Los tests de administrador van aparte (`tests/README.md`).
- **Ojo**: `cargo fmt --all` (sin `--check`) corrige el formato antes de volver a probar.
- **Comprobado**: 2026-12-18 (prompt 04): en verde, y con un fallo de formato provocado para
  en `fmt` y devuelve 1.

### Comparar con golden y regenerarlos
- **Cuándo**: un test compara una salida (el JSON o el texto de un diagnóstico) con un archivo
  de `tests/golden/`, y la salida cambia a propósito.
- **Cómo**: `golden::assert_golden("wfp/<origen>/<nombre>.<ext>", &salida)` en
  `tests/integration/`. Para regenerar:
  `$env:REWALL_UPDATE_GOLDEN = '1'; cargo test -p rewall-tests; Remove-Item Env:REWALL_UPDATE_GOLDEN`,
  revisar `git diff tests/golden` a mano y volver a pasar los tests sin la variable. Detalles y
  reglas en `tests/README.md`, "Convenciones".
- **Ojo**:
  - Las demás comprobaciones del test van **antes** de `assert_golden`: así, regenerar no
    puede guardar una salida que incumple lo que pide el plan (en CA1, filtro, peso, caso y
    acción se comprueban uno a uno).
  - En el texto, las frases se parten en líneas: los tests que buscan una frase la buscan en
    el texto aplanado (`split_whitespace` y `join(" ")`).
  - `format!("{:#06X}", 0xFFFEu16)` da `0xFFFE` (Rust escribe `0x` también con `X`).
- **Comprobado**: 2026-12-19 (prompt 07): con un golden alterado a mano el test falla y dice
  cómo regenerar; con la variable se escribe y sin ella vuelve a pasar.

### Tests de coste: medir estados, pasos y bytes, no tiempo
- **Cuándo**: un test vigila que un dato enorme o manipulado (una foto de WFP, unos eventos)
  no dispare el trabajo ni la memoria (W5), y tiene que fallar, no colgar la suite, si el
  arreglo falta.
- **Cómo**:
  - **Pasos**: `rewall_model::work::with_budget(tope, || f())` devuelve `(resultado, pasos)`
    y hay un pánico si `f` gasta más del tope. Cobran los recorridos enteros de la foto
    (`WfpSnapshot::filters`, `sublayers` y `providers`, todos sus elementos; los índices
    `filters_of_provider` y `sublayers_of_provider`, solo los que devuelven) y lo que cada crate
    cobre con `work::charge(n)` (el simulador, cada `transitions`). Solo cuenta con la feature
    `work-counter`, que activa `rewall-diag` en sus `dev-dependencies`: en el programa,
    `charge` no hace nada.
  - El tope, unas decenas de pasos por elemento de la entrada (`20 * (P + S + F)`): sobra para
    lo lineal y lo cuadrático lo agota enseguida.
  - **Bytes**: contarlos en el test, sin la cuenta que lleve la estructura (el módulo de tests
    es hijo y ve sus campos privados), y mirarlos cada pocas inserciones para cortar pronto.
  - **Estados**: comprobar el tope dentro del bucle, no al final.
  - Si el arreglo no debe cambiar resultados, un modelo de referencia en el test (el código de
    antes) y una comparación exhaustiva con entradas pequeñas (el simulador: 7381 secuencias).
- **Ojo**:
  - Cada test de Rust va en su hilo y el tope es `thread_local`: no afecta a los demás.
  - El contador solo ve lo que se le cobra: un bucle que recorre otra cosa (una lista del
    informe, por ejemplo) no lo ve; se cobra a mano o se cambia por un índice.
  - Con la feature en una `dev-dependency`, `cargo test --workspace` compila `rewall-model` con
    ella para todo el workspace (también sus propios tests); `cargo build --release`, no.
  - Echar un elemento de una tabla con claves largas no debe recalcular el hash de las demás:
    `DropGroups` guarda en el índice un número de orden creciente y busca la posición por
    búsqueda binaria (antes, un test con rutas de 16 KiB tardaba 67 s; ahora, 0,8 s).
- **Comprobado**: 2026-12-22 (prompt 14c1): los cuatro tests fallaban antes del arreglo (6
  estados tras 2 subcapas, tope de pasos, 19 MB y 17 MB retenidos) y pasan después.

### Workspace: lints compartidos y dependencias declaradas antes de usarse
- **Cuándo**: al añadir un crate al workspace o una dependencia a `[workspace.dependencies]`.
- **Cómo**: cada `Cargo.toml` de crate lleva `[lints]` con `workspace = true` (si falta, cargo
  avisa "missing `[lints]` to inherit `[workspace.lints]`"). Las dependencias que todavía no
  usa nadie (por ahora `windows`) no avisan gracias a
  `[workspace.lints.cargo] unused_workspace_dependencies = "allow"` en el `Cargo.toml` raíz.
  Los crates propios se añaden a `[workspace.dependencies]` cuando otro crate los usa.
  `[workspace.lints.clippy]` prohíbe `unwrap()` y `expect()` fuera de los tests (`clippy.toml` los permite en
  `#[test]` y `#[cfg(test)]`). Lo que solo usan los tests pero no está ahí (una función con `test-support`)
  lleva `#[allow(clippy::expect_used, reason = "…")]`.
- **Ojo**: esos avisos de dependencias son de cargo, no de rustc: `-D warnings` de clippy no los convierte en
  error, pero ensucian la salida.
- **Comprobado**: 2026-12-18 con cargo 1.100.1.

### Revisar las dependencias (antes con `cargo audit`)
- **Desde el 2026-12-20 no se usa `cargo audit`**: las dependencias se revisan con la skill
  `security-audit` (`scan-deps.cjs --advisories`, que consulta OSV, con los avisos de
  RustSec). Receta en "Revisión de seguridad con la skill `security-audit`".
- **Comprobado**: 2026-12-20 (decisión del usuario).

### Regenerar la tabla de GUID conocidos de WFP
- **Cuándo**: si cambia el Windows SDK o falta un nombre de `fwpmu.h` en
  `crates/rewall-model/src/wellknown.rs`.
- **Cómo**: `python scripts/gen-wellknown.py "C:/Program Files (x86)/Windows Kits/10/Include/10.0.26100.0/um/fwpmu.h"`
  y después `cargo fmt --all`. Saca los 318 `DEFINE_GUID` (capas, subcapas, campos,
  proveedores, callouts y módulos de claves), sin GUID repetidos, y dos tablas ordenadas
  (por nombre y por GUID) para buscar con `binary_search`.
- **Ojo**: `netsh wfp` escribe los nombres de `fwpmu.h` (`FWPM_SUBLAYER_MPSSVC_WF`) en vez del
  GUID. Todos los nombres de claves del estado real del 2026-12-18 están en la tabla, pero
  las flags no salen de ahí: Windows 11 26300 escribe `FWPM_FILTER_FLAG_HAS_FILTER_ORIGIN`
  para el bit que el SDK 26100 llama `RESERVED0` (0x1000), y la tabla de flags del modelo
  (`flags.rs`) lo lleva a mano con los dos nombres. Un test de `rewall-sys`
  (`los_guid_conocidos_coinciden_con_los_del_crate_windows`) compara los 316 GUID que también
  trae el crate `windows` 0.101 (le faltan `FWPM_CONDITION_ALE_PACKAGE_FAMILY_NAME` y
  `FWPM_CONDITION_RPC_OPNUM`), y otros, las flags, las acciones y las comparaciones.
- **Comprobado**: 2026-12-18 (prompt 04), SDK 10.0.26100.0.
