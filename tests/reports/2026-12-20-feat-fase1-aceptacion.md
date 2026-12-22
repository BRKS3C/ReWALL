# Informe de tests — feat/fase1-aceptacion

- **Fecha**: 2026-12-20
- **Rama**: `feat/fase1-aceptacion`
- **Commit probado**: `18a6d47` (prompt 14d, 2026-12-22; el primero fue `ffe76a3`)
- **Qué cambia**: aceptación de la fase 1 (prompt 14). Tests de administrador de CA4 y CA5, y
  un arreglo: el proveedor de Windows de *edge traversal*, que cambia de GUID en cada
  arranque, ya no sale como de otro programa.

## Comprobaciones

| Comprobación | Resultado | Notas |
| --- | --- | --- |
| `cargo fmt --all -- --check` | ✅ | `scripts/check.ps1` |
| `cargo clippy --workspace --all-targets -- -D warnings` | ✅ | también con `--features admin-tests` |
| `cargo test --workspace` | ✅ | 437 pasan, 0 fallan (374 en el prompt 14) |
| Tests de administrador (`admin/`) | ✅ | 14 pasan, 0 fallan (y los 60 de integración, elevados), con la tarea `\Claude\AdminRunner`. Prompt 14c2 (2026-12-22): 15 pasan (uno nuevo) y los 62 de integración, sin restos. Prompt 14c4 (2026-12-22): 16 pasan (uno nuevo) y los 62 de integración, sin restos. Prompt 14c5 (2026-12-22): 22 pasan (seis nuevos, con certificados de prueba) y los 62 de integración, sin restos en WFP ni certificados de prueba. Prompt 14d (2026-12-22, commit probado): 24 pasan y los 62 de integración, sin restos en WFP ni certificados de prueba |
| Dependencias (`security-audit`, `scan-deps.cjs --advisories`) | ✅ | 28 crates públicos (OSV, que incluye RustSec), **0 avisos** (2026-12-21, dentro de la auditoría completa). `Cargo.lock` no cambia en esta rama |
| Revisión de seguridad (`security-audit`, auditoría completa, *unit review*) | ⚠️ **25 hallazgos (4 medios, 21 bajos; ninguno alto ni crítico), todos arreglados** en los prompts 14c1 a 14c5 | sección «Auditoría completa» abajo |
| Revisión de seguridad (`security-audit`, *diff review* de la rama) | ✅ | `gate` 0 en las dos vueltas. La primera (`5526f97`) encontró 2 bajos y 2 restos de la auditoría, **los 4 arreglados**; la segunda (`18a6d47`), 0 hallazgos. Sección «*Diff review* de la rama» abajo |
| Sin restos de los tests en WFP | ✅ | 0 coincidencias (`RESTOS:` de `run-admin-tests.ps1`, y 0 en un `show state` tomado después) |
| Prueba manual | ✅ | CA4 y CA6 en vivo, como administrador, en `release` (abajo) |

## Criterios de aceptación

- **CA5** ✅ (`cli::ca5_why_last_explica_el_descarte_del_filtro_de_prueba`): con la sesión
  dinámica de los tests, conectar a `192.0.2.1:9` da 10013 y `rewall_cli::run` con
  `why --last` encuentra el descarte en el registro (en unos 0,1 s), nombra el filtro «ReWALL
  tests: bloquear TCP a 192.0.2.1:9», la subcapa «ReWALL tests» (peso `0xFFFE`) y el proveedor
  de los tests, y lo explica como **caso B** (dueño instalado, una prueba en curso, por debajo
  de la subcapa de ReWALL, `0xFFFF`).
- **CA4** ✅ en vivo, salida fuera del repositorio (`%LOCALAPPDATA%\ReWALL-aceptacion\`):
  - `why --last`: 113 eventos. Lo que importa eran restos de los tests de administrador (caso
    G, filtro dinámico ya cerrado), y 105 descartes de ruido, ocultos y contados aparte
    («escaneo de puertos»). Con `--details`, el ruido sale agrupado por filtro: el callout
    «Filtro de prevención de ataque de tipo "Port scan"» del Firewall de Windows.
  - Test `cli::ca4_los_descartes_del_firewall_de_windows_son_caso_a_o_e`: de 114 eventos del
    registro, 108 eran de filtros del Firewall de Windows (todos ruido de "Port scan"), y los
    108 se explican como caso A o E. En `why --last`, el ruido no se mezcla con lo que
    importa. Ese día no hubo descartes "Query User" en el registro; no se pueden provocar sin
    tocar el Firewall de Windows (no se hace sin que lo pida el usuario). Los dos casos reales
    del fixture ("Query User", A; "Port scan", E) siguen en los tests del prompt 07.
  - `status`: se entiende. Salía un proveedor «Microsoft Corporation» entre los de otros
    programas, «instalado» por coincidir el editor con programas de Microsoft: era el de *edge
    traversal* de Windows con un GUID nuevo. Arreglado (abajo); ahora dice «Ninguno: todos son
    de Windows» y cuenta 14 proveedores de Windows.
- **CA6** ✅ (`release`, 7 ejecuciones de cada orden, tiempo de punta a punta del proceso,
  medido con `Stopwatch` y `GetProcessMemoryInfo`; WFP de este PC: 14 proveedores, 20
  subcapas, 622 filtros; copia de 2,2 MB):

  | Orden | Mediana | Máximo | Pico de *working set* |
  | --- | --- | --- | --- |
  | `why curl.exe` (en vivo) | 86 ms | 87 ms | 11 MiB |
  | `why curl.exe --details` (en vivo) | 86 ms | 87 ms | 11 MiB |
  | `why --last` (en vivo, 113 eventos) | 108 ms | 110 ms | 17 MiB |
  | `why --last --details` (en vivo) | 109 ms | 115 ms | 17 MiB |
  | `status` (en vivo) | 64 ms | 65 ms | 8 MiB |
  | `why curl.exe --state` (copia de este PC) | 49 ms | 50 ms | 22 MiB |
  | `status --state` (copia de este PC) | 35 ms | 36 ms | 22 MiB |
  | `why java.exe --state` (fixture amwall) | 64 ms | 66 ms | 27 MiB |
  | `status --state` (fixture amwall) | 46 ms | 47 ms | 27 MiB |

  Todo por debajo de 1 s. Memoria privada de pico: 2,5–3,9 MiB en vivo y 24–31 MiB con
  `--state` (el XML entero en memoria). Binario `release`: 1 414 656 bytes (1 382 KiB).

## Tests nuevos o modificados

- `cli::ca5_why_last_explica_el_descarte_del_filtro_de_prueba` (admin): CA5.
- `cli::ca4_los_descartes_del_firewall_de_windows_son_caso_a_o_e` (admin): CA4. Decide qué es
  del Firewall de Windows sin la tabla de `rewall-diag` (subcapas `FWPM_SUBLAYER_MPSSVC_*` de
  `fwpmu.h` o proveedor con servicio `mpssvc`).
- `dueno::el_proveedor_de_edge_traversal_es_de_windows_aunque_cambie_su_guid`: reproducía el
  fallo (salía `ThirdParty`) antes del arreglo.
- `dueno::copiar_la_descripcion_de_edge_traversal_no_basta_para_ser_de_windows`: con un filtro
  fuera de su subcapa, con servicio, con subcapa propia o con otra descripción, es de otro
  programa.
- `known::los_proveedores_de_guid_cambiante_son_de_windows_y_su_subcapa_esta_en_la_tabla`.

Ningún test existente se ha cambiado.

## Seguridad

- No crea, borra ni desactiva objetos WFP, salvo los tests de administrador: solo en sesiones
  dinámicas con el proveedor y la subcapa de los tests, sin restos.
- No toca filtros ajenos. El arreglo solo cambia de quién se dice que es un proveedor: lo que
  se reconoce como de Windows no se ofrece borrar (si alguien copiara la descripción, hace
  falta además que todo lo demás cuadre; si no, sigue siendo de otro programa).
- Lo imprescindible y `remove-all`: no aplica (fase 1, solo lectura).

## Problemas encontrados

- El proveedor de *edge traversal* (arreglado, con sus tests).
- Observación, sin cambio: en `why --last`, cada descarte de un filtro dinámico ya cerrado
  (caso G) sale en un bloque propio aunque sea el mismo programa y el mismo destino (8 bloques
  iguales tras los tests de administrador). Es correcto, pero repetitivo: anotado en
  `PLANS.md` para los avisos agrupados de la fase 2.

## Auditoría completa de la fase 1 (prompt 14b, 2026-12-21)

Skill `security-audit`, modo *unit review*, sobre el commit `98ff456` de esta rama (`f6e817c` antes de borrar el prompt 14b del historial; el código es el mismo). Modelo
`claude-opus-5-5`, esfuerzo `high`, agentes de solo lectura (`run-agents.cjs --harness claude`).
Lo que sale de la skill (paquetes, respuestas, informes y `FINAL-REPORT.md`) se queda en el
PC, en `%LOCALAPPDATA%\security-audit\ReWALL\2026-12-21-fase1\`, no en el repositorio.

**Cobertura** (`final-report.cjs`: estado *complete*, sin huecos):

- Revisión por unidades: 15 de 15, y segunda pasada de 5 unidades. Segunda comprobación de
  todos los hallazgos.
- Pasada entre unidades: ronda 1; ronda 2 con el código de `roxmltree 0.21.3`; *parsers*
  (`roxmltree`); *history lens* (2 commits de arreglos de seguridad, 0 hallazgos nuevos);
  búsqueda de variantes (3 agentes) y cadenas (0 primitivas: no hay cadena que buscar).
- Dependencias: 28 crates públicos, 0 avisos; sin paso de alcance de avisos.
- No aplican (`advise.cjs` no los pide: 0 rutas HTTP y sin código de sesiones o tokens):
  pasada de ciclo de vida, de puntos de entrada y alcance de avisos.
- Incidencias de la ejecución, sin efecto en el resultado: el límite de uso cortó `v002` y
  `v003` (variantes) el 2026-12-21 a las 07:14 (se relanzaron ese día a las 14:19 y
  terminaron); una segunda ejecución concurrente de `u011` falló con `EEXIST` sin pisar nada.

**Resultado**: 25 hallazgos (medio 4, bajo 21; 23 confirmados y 2 con la segunda
comprobación en *unclear*), 0 primitivas, 5 refutados o no-seguridad y 14 hechos para los
dueños. Ninguno lo ha aceptado el usuario; **todos se tratan como bug que se arregla**: el
usuario no estaba en el PC y aceptar un hallazgo solo vale con su aprobación explícita
(`CLAUDE.md`). Cada arreglo lleva primero el test que lo reproduce.

| # | Id | Severidad | Hallazgo | Qué se hace |
| --- | --- | --- | --- | --- |
| 1 | `X-e3ce282cb3` | medio (condicional) | La copia de `--state` se abre sin controlar enlaces ni unidades de red | arreglado (`ff949ad`) |
| 2 | `F-97d430c466` | medio | Abrir un ejecutable puede esperar sin límite (falta `FILE_COMPLETE_IF_OPLOCKED`) | arreglado (`e2e0266`) |
| 22 | `F-a32c9b1cf1` | bajo | Mismo defecto que el 2, vista desde `files.rs` | arreglado (`e2e0266`, con el 2) |
| 3 | `F-0b89bb2e65` | medio (condicional) | La firma recibe la ruta real además del handle | arreglado (`7443602`) |
| 4 | `X-ebf7ebaeff` | medio (condicional; 2.ª comprobación *unclear*) | Lo mismo en la rama de catálogo | arreglado (`7443602`, con el 3) |
| 23 | `F-f76bfb6207` | bajo | El `.mui` se acepta si el firmante tiene el mismo nombre, sin comparar el certificado | arreglado (`671e5a2`) |
| 24 | `F-49de038701` | bajo (condicional) | La verificación de firma acepta raíces del almacén del usuario | arreglado (`e0cffe0`; test de administrador `ad5b794`) |
| 19 | `F-a3836e2f6b` | bajo | Firma y versión se leen de un handle con `FILE_SHARE_WRITE` | arreglado (`8a69bff`) |
| 21 | `F-c99d4aa839` | bajo | Mismo defecto que el 19 | arreglado (`8a69bff`, con el 19) |
| 20 | `F-cf1309bf8d` | bajo | Carpetas sensibles a mayúsculas: la ruta en minúsculas de WFP abre otro archivo | arreglado (`fb684eb`) |
| 25 | `F-a7cbc9f7f9` | bajo (condicional) | Mismo defecto que el 20 | arreglado (`fb684eb`, con el 20; la condición se cumple en este PC) |
| 5 | `F-c2aef2c916` | bajo | `display_text_lines` conserva saltos de línea de rutas ajenas | arreglado (`d15bca2`); endurecimiento U+2028/U+2029 (`1ac95b2`) |
| 13 | `F-6244f84f28` | bajo | Los errores de `roxmltree` copian nombres del XML sin recortar | arreglado (`75d1a53`) |
| 14 | `F-4c98b15fdb` | bajo | Mismo defecto que el 13 | arreglado (`75d1a53`, con el 13) |
| 15 | `F-4b4e80e053` | bajo | El XML se analiza sin tope de nodos | arreglado (`d90a3cf`): `MAX_NODES` 2²⁴; real, un nodo cada 16,3–16,5 bytes |
| 16 | `F-3374329d17` | bajo | Mismo defecto que el 15 | arreglado (`d90a3cf`, con el 15) |
| 17 | `X-1bca15e907` | bajo | Coste cuadrático con declaraciones `xmlns` repetidas (incluye `X-05877420ca`) | arreglado (`41abd14`): `xmlns` rechazado; real, ninguno |
| 18 | `X-68fa1faa26` | bajo (2.ª comprobación *unclear*) | Coste cuadrático con muchos atributos por elemento | arreglado (`41abd14`, con el 17): `MAX_ATTRIBUTES` 16; real, 1 |
| — | nuevo (14c3) | bajo | `roxmltree` reserva memoria según los `=` de todo el texto | arreglado (`71951a7`): `MAX_EQUALS_SIGNS` 2²⁰; real, 1452–2348 |
| 7 | `F-32c312c333` | bajo (informado como medio) | `combine` del simulador crece sin límite | arreglado (`48a7f43`) |
| 8 | `F-9fc9003852` | bajo | `status_report` hace trabajo cuadrático que el tope no limita | arreglado (`6cb2c73`) |
| 10 | `F-e51df0231a` | bajo (condicional) | `CachedProbe` limita por entradas, no por bytes | arreglado (`5fec5bf`) |
| 12 | `F-a1a1176ba8` | bajo | La tabla de descartes agrupados no tiene tope en bytes | arreglado (`d1a7af9`) |
| 6 | `F-e4eea91b07` | bajo | El tope `MAX_OWN_PROGRAMS` deja programas sin comprobar sin marcarlos | arreglado (`aff36e0`) |
| 9 | `F-8b8a199a8d` | bajo (condicional; informado como medio) | La caché de servicios pliega mayúsculas distinto que el SCM | arreglado (`b65a84a`) |
| 11 | `X-e45e7450ad` | bajo (condicional) | El simulador pliega mayúsculas Unicode donde WFP solo pliega ASCII | arreglado (`d4ad5b6`); decisión abajo: no se pliega solo ASCII |

**Arreglos del prompt 14c1** (2026-12-22): cada test se escribió antes del arreglo y falló con
el código de entonces; miden estados, pasos o bytes, no tiempo (los pasos, con el contador
`rewall_model::work`, que solo existe en los tests). Ningún test, fixture ni golden existente
se tocó, y `scripts/check.ps1` pasa.

- `F-32c312c333`: `los_estados_posibles_de_la_capa_no_crecen_con_las_subcapas` fallaba con
  «tras 2 subcapas hay 6 estados» y `miles_de_subcapas_con_callouts_no_disparan_el_trabajo`
  pasaba del tope de pasos. Un test exhaustivo (7381 secuencias de subcapas y todas sus
  excepciones) comprueba contra el combinador de antes que no cambia el veredicto ni quién lo
  decide; `diag_amwall` y los golden siguen igual.
- `F-9fc9003852`: `status_no_recorre_toda_la_foto_por_cada_proveedor` pasaba del tope de pasos
  (sin tope daba el mismo informe que ahora).
- `F-e51df0231a`: `la_memoria_que_guarda_tiene_tope_en_bytes` medía 19 MB a las 128 rutas;
  ahora no pasa de `MAX_CACHED_BYTES` (16 MiB). Lo que no cabe se cuenta y se dice en
  `rewall status` y en el resumen de `why --watch`.
- `F-a1a1176ba8`: `la_tabla_de_grupos_tiene_tope_en_bytes` medía 17 MB a los 352 destinos;
  ahora no pasa de `DropGroups::MAX_BYTES` (16 MiB) y lo que sale se cuenta en `dropped`.

**Arreglos del prompt 14c2** (2026-12-22): cada test se escribió antes del arreglo y falló con
el código de entonces. Ningún test, fixture ni golden existente se tocó, y `scripts/check.ps1`
pasa.

- `F-e4eea91b07`: `regresion_los_programas_que_deja_sin_mirar_el_tope_impiden_el_no_instalado`
  daba «NO instalado» con 8 copias viejas que faltaban y el programa de verdad sin mirar. Ahora
  el primer programa nuevo más allá del tope añade la prueba `MoreProgramsUnchecked`, que cuenta
  como un programa sin comprobar (I13): impide el «no» y la salida dice «no se pudo comprobar
  todo porque sus filtros nombran más de 8 programas suyos». Como cualquier prueba pendiente, aún
  deja «probablemente no instalado» si los que se miraron faltan (cabecera de `owner.rs`).
- `F-8b8a199a8d`: `regresion_un_servicio_con_letras_unicode_no_contamina_a_otro` devolvía el
  `Missing` de `I\u{212A}EEXT` para `IKEEXT`. La clave de la caché pliega ahora solo ASCII, lo que
  el SCM también da por igual: lo peor es repetir una consulta. La deduplicación de servicios
  de `owner::gather` pliega igual (hoy no se alcanza: ninguna entrada de terceros de la tabla
  tiene servicios, así que no tiene test propio).
- `X-e45e7450ad`: **decisión, comprobada en vivo**. El prompt pedía plegar solo ASCII si no se
  podía comprobar en Windows. Se comprobó con un test de administrador nuevo
  (`el_app_id_del_kernel_pliega_las_letras_con_su_propia_tabla`: una copia de `curl.exe` en una
  carpeta con letras de varios alfabetos, bloqueada por la sesión dinámica de prueba), y el
  hecho no era el que se suponía. `FwpmGetAppIdFromFileName0` y `dos_to_nt_path` solo pliegan
  ASCII. En cambio, el `appId` del kernel pliega también `Ñ Ω Ж Ա Ⅷ Ⓐ Ａ` con su propia tabla, y
  deja tal cual el signo Kelvin, el Ångström, el Ohm, `İ`, `ẞ`, `ǅ`, la georgiana Mtavruli y la
  de Deseret. Plegar solo ASCII también daría una explicación falsa: diría «sí» a la regla de
  un programa en una carpeta con `Ñ`, que el kernel escribe `ñ`. La primera versión de ese test
  esperaba lo que decía el prompt (que el kernel coincidiera con `dos_to_nt_path`) y falló: se
  reescribió, antes de subirlo, para comprobar lo que hace Windows. Falta saber si WFP compara el
  *blob* byte a byte, y para eso hace falta un filtro con `ALE_APP_ID` en la sesión de prueba
  (`rewall-sys`, fuera de este prompt): va al prompt `14c6`. Mientras, `appid.rs` responde
  «sí» si casan sin letras que Windows pueda plegar, «depende» si solo casan con ellas y «no» si
  no casan ni así. El «no» es cierto porque cada letra del kernel es la de la ruta o su
  `windows_fold`, lo que comprueba el test de administrador. Tests que fallaban antes:
  `regresion_app_id_con_letras_que_no_son_ascii` (`eval`),
  `regresion_un_programa_no_hereda_la_regla_de_otro_por_el_signo_kelvin`,
  `una_ruta_que_solo_cambia_en_letras_no_ascii_no_se_da_por_buena_ni_por_mala` (el texto decía
  que ReWALL «aún no evalúa» `ALE_APP_ID`),
  `regresion_los_ejemplos_de_otros_programas_salen_con_sus_letras` (paso 9),
  `regresion_el_signo_kelvin_no_junta_los_descartes_de_otro_programa` (`noise`), tres de
  `resolve.rs` (la regla y el filtro de `--watch` con el signo Kelvin; la `Ñ` de una regla y la
  `ñ` de un descarte son el mismo programa) y
  `los_descartes_recientes_cuentan_aunque_el_kernel_escriba_la_n_en_minuscula` (integración;
  lo rompía plegar solo ASCII en `resolve.rs`, y lo arregla `app_id_key` en `why.rs`).
- `X-e45e7450ad`, **cerrado en el prompt 14c6** (2026-12-22): WFP compara el *blob* byte a byte
  (D14). Lo comprueba en vivo `wfp_compara_el_app_id_del_filtro_byte_a_byte`, con copias de
  `curl.exe` y `TestBlockSession::open_for_app`:

  | Carpeta del programa | Filtro con | ¿Bloquea? |
  | --- | --- | --- |
  | `Ñ` / `Ж` | `Ñ` / `Ж` (`dos_to_nt_path`) | no |
  | `Ñ` / `Ж` | `ñ` / `ж` (kernel) | sí |
  | `ñ` | `ñ` / `Ñ` | sí / no |
  | signo Kelvin | signo Kelvin / `k` | sí / no |
  | `k` | `k` / signo Kelvin | sí / no |
  | `ascii` | `ascii` / `ASCII` | sí / no |

  `el_kernel_pliega_todo_el_latin_el_griego_y_el_cirilico` comprueba además 164 mayúsculas.
  `app_id_matches` compara ahora como WFP. **Tests existentes cambiados, con la aprobación
  explícita del usuario** (2026-12-22), porque esperaban *depende* solo por no saberse el hecho:
  `regresion_app_id_con_letras_que_no_son_ascii` (filtro con `Ñ`: *no*; con `ñ` y consulta con
  `Ñ`: *sí*) y `una_ruta_que_solo_cambia_en_letras_no_ascii_no_se_da_por_buena_ni_por_mala`, que
  se llama ahora `un_filtro_con_letras_que_el_kernel_pliega_no_bloquea_al_programa` y exige que
  ese filtro no salga como causa. Tests nuevos: `app_id_byte_a_byte_y_letras_sin_comprobar` y
  `una_letra_que_no_se_sabe_como_escribe_el_kernel_no_se_da_por_buena_ni_por_mala` (el Ohm sigue
  en *depende*; el texto dice «según cómo escriba Windows las letras no ASCII de su ruta»). Los
  cuatro fallaban con el código de antes. `scripts/check.ps1` pasa (433 tests), y los de
  administrador también (24, y los 62 de integración, elevados; sin restos).

**Arreglos del prompt 14c3** (2026-12-22): cada test se escribió antes del arreglo y falló con
el código de entonces; los de topes usan una entrada algo mayor que el tope y miden que se
rechaza, no el tiempo. Ningún test, fixture ni golden existente se tocó, y `scripts/check.ps1`
pasa. Los topes se midieron con el fixture de amwall (2,9 MB) y con un `show state` de este PC
(Windows 11 26300, 2,3 MB, 622 filtros; sacado fuera del repositorio con `\Claude\AdminRunner`
y no guardado), y son constantes con su razón en `crates/rewall-netsh/src/scan.rs`.

- `F-6244f84f28` y `F-4c98b15fdb`: `xml_errors_shorten_names_from_the_file` medía 20 052
  caracteres con un nombre de 10 000. `NetshError::Xml` guarda el texto de roxmltree con los
  nombres recortados por `shorten`, y el mensaje entero con tope (`MAX_XML_MESSAGE_CHARS`, 256).
- `F-4b4e80e053` y `F-3374329d17`: `too_many_nodes_are_rejected` (2²⁴ + 1 nodos con `<a/>x`,
  42 MB) se leía entero en 7 s. `scan::check` cuenta los nodos antes de analizar, sin construir
  nada, y rechaza con `TooManyNodes` desde `MAX_NODES` = 2²⁴ = `MAX_STATE_BYTES` / 16;
  `nodes_limit` queda como segunda barrera. Medido: un nodo cada 16,3 bytes (amwall, 177 736) y
  cada 16,5 (este PC, 139 216): el tope es 94 veces el fixture y cabe la copia real más grande
  que se acepta. La cuenta da 2 nodos de más en las dos copias y cuesta unos 2 ms.
- `X-1bca15e907` (con `X-05877420ca`) y `X-68fa1faa26`: `namespaces_are_rejected` y
  `too_many_attributes_in_a_tag_are_rejected` se aceptaban. El recorrido rechaza cualquier
  `xmlns` fuera de las comillas de una etiqueta (`Namespace`) y las etiquetas con más de
  `MAX_ATTRIBUTES` = 16 signos `=` fuera de comillas (`TooManyAttributes`), con la línea.
  Medido: ningún `xmlns` y como mucho un atributo por etiqueta (`numItems`).
- **Hallazgo nuevo** (al leer roxmltree 0.21.3 para el anterior): antes de analizar, reserva
  sitio para un atributo por cada `=` de todo el texto (hasta uno cada 5 bytes). Con 64 MiB de
  `=` en un texto, el pico de memoria comprometida pasó de 257 MB a 1053 MB; con 256 MiB serían
  unos 3 GB. `too_many_equals_signs_are_rejected` se aceptaba; ahora `MAX_EQUALS_SIGNS` = 2²⁰
  (`TooManyEqualsSigns`). Medido: 2348 en el fixture y 1452 en este PC, unos 210 000 en una
  copia real de 256 MiB.
- `F-c2aef2c916`: `las_rutas_de_fuera_no_empiezan_lineas_en_la_lista_de_ambiguos` daba líneas
  de más, con un candidato y una sugerencia falsos. La lista sale de `ambiguous_text`, que limpia
  cada ruta con `display_text` antes de meterla en la plantilla; `display_text_lines` se quita.
  En `THREAT-MODEL.md`, I34 aún la nombra: el cambio a `ambiguous_text` queda propuesto en
  `PROGRESS.md`, sin escribir, porque los cambios del modelo los revisa el usuario.
- Endurecimiento U+2028/U+2029: `los_separadores_de_linea_y_parrafo_cuentan_como_control`
  fallaba. `display_text` los pasa a espacio y `json_for_terminal` los escapa, lo que cubre
  `Io::fail` de la CLI y `cell` y `render_status_json` de `status.rs`.

**Arreglos del prompt 14c4** (2026-12-22): un commit por causa, cada uno con su test escrito
antes del arreglo y que falló con el código de entonces. Ningún test, fixture ni golden
existente se tocó. `scripts/check.ps1` pasa, y los tests de administrador también (16, uno
nuevo, y los 62 de integración, elevados, sin restos). Las consultas con oplock corren en otro
hilo con 10 s de límite, para que un fallo no cuelgue la suite.

- `F-97d430c466` y `F-a32c9b1cf1` (`e2e0266`): `un_oplock_sobre_el_programa_no_cuelga_la_identidad`
  y `un_oplock_sobre_el_mui_no_cuelga_la_identidad` se colgaban (10 s y fuera). `open_child`
  pasa `FILE_COMPLETE_IF_OPLOCKED`; ante `STATUS_OPLOCK_BREAK_IN_PROGRESS` (un código de
  **éxito**, con el handle abierto) lo cierra y responde «no se sabe» (`OpenError::Oplock`).
  El oplock lo pone `rewall_sys::test_support::Oplock` (RWH, `FSCTL_REQUEST_OPLOCK`, solo en
  tests y con la feature `test-support`), y el ayudante comprueba además que la consulta llegó
  a romperlo.
- `F-a3836e2f6b` y `F-c99d4aa839` (`8a69bff`): con otro programa escribiendo el archivo,
  `un_programa_que_otro_esta_escribiendo_no_tiene_identidad` daba una identidad y
  `un_mui_que_otro_esta_escribiendo_no_se_usa` abría el `.mui`. El último elemento se abre sin
  `FILE_SHARE_WRITE` cuando se lee su contenido (`share_for`): nadie puede escribirlo mientras
  tanto y, si alguien ya lo tenía abierto para escribir, `STATUS_SHARING_VIOLATION` da «no se
  sabe» (`OpenError::InUse`). Las carpetas y las consultas de atributos siguen compartidas del
  todo; un programa en marcha se sigue leyendo (su sección de imagen no es de escritura).
- `F-cf1309bf8d` y `F-a7cbc9f7f9` (`fb684eb`): en una carpeta con la distinción de mayúsculas
  activada (con `fsutil`, sin administrador: el hallazgo condicional se cumple en este PC) y
  `App.exe` y `app.exe`, `real_case` de la ruta de `App.exe` en minúsculas devolvía
  `…\app.exe`, el otro archivo. `open_in` consulta `FILE_CASE_SENSITIVE_INFO` en cada carpeta en
  la que busca un nombre y, si alguna distingue mayúsculas, «no se sabe»
  (`OpenError::CaseSensitive`); también si está en medio de la ruta. Un sistema de archivos sin
  esa consulta (FAT, exFAT, CDFS) cuenta como que no las distingue.
- `X-e3ce282cb3` y `X-ed8fda0091` (`ff949ad`): la copia de `--state` se leía con `File::open`.
  Fallaban: `la_copia_no_se_lee_a_traves_de_un_enlace` (un *junction*: la copia se leía),
  `una_copia_con_un_oplock_no_cuelga_rewall` (se colgaba) y, elevado,
  `la_copia_de_state_no_sigue_un_enlace_a_la_red` (un enlace simbólico a
  `\\192.0.2.1\recurso`: Windows lo seguía y el redirector respondía con el error 31 en 85 ms).
  Ahora la CLI lee los bytes con `rewall_sys::read_local_file` (`LocalPath` y
  `open_no_follow`: unidad local, sin seguir enlaces, sin escritores, sin esperar a un oplock y
  con tope de bytes) y se los pasa a `rewall_netsh::parse_state`; `rewall-netsh` sigue sin
  `unsafe` y sin depender de `rewall-sys`, y `read_state_file` queda para rutas de confianza
  (fixtures, ejemplos y tests). Una ruta relativa se completa con `std::path::absolute`, que no
  abre nada. La ayuda dice que la copia tiene que estar en una unidad de este PC, sin enlaces.
- **Un falso verde evitado**: la primera versión del test de administrador pasaba **antes** del
  arreglo porque buscaba «enlace» en el mensaje, y la carpeta temporal se llama
  `ReWALL-admin-enlace-copia-…`. Los tests de la copia buscan ahora el motivo entero («ReWALL no
  sigue enlaces», «no espera a que lo suelte»), y con eso fallaba antes del arreglo. El límite
  de 1 s no lo habría detectado: en este PC, seguir el enlace falló en 85 ms.
- **Consecuencia para el usuario**: una copia guardada en una carpeta de OneDrive (archivo de
  la nube), en una ruta de 260 caracteres o más o en una carpeta que distingue mayúsculas ya no
  se lee: «no se sabe», con el motivo.

**Arreglos del prompt 14c5** (2026-12-22): un commit por causa, cada uno con su test escrito
antes del arreglo y que falló con el código de entonces (salvo donde se dice). Ningún test,
fixture ni golden existente se tocó. `scripts/check.ps1` pasa (431 tests), y los tests de
administrador también (22, seis nuevos, y los 62 de integración, elevados, sin restos en WFP y
sin certificados de prueba).

- `F-0b89bb2e65` y `X-ebf7ebaeff` (`7443602`): **la condición se cumple en este PC**. Con el
  handle de `hosts` y el nombre de un `.msi` firmado, `WinVerifyTrust` da `TRUST_E_BAD_DIGEST`:
  el SIP de MSI leyó la firma abriendo el nombre y el resumen salió del handle; y un `.msi` con
  nombre `.exe` se verifica igual («válida», editor del `.msi`). Si el nombre es ya un enlace a
  `\\atacante\recurso`, se abre la red con la cuenta de ReWALL. `signature()` comprueba con
  `pe::is_image` que el handle es un PE antes de las dos llamadas (incrustada y catálogo); si no,
  «no se sabe» sin llamar a Windows. Fallaban
  `un_archivo_firmado_que_no_es_un_ejecutable_no_se_verifica` (un `.cat` con nombre de
  programa salía «firmado por Microsoft Windows») y
  `un_miembro_de_catalogo_que_no_es_un_ejecutable_no_se_busca_en_los_catalogos` (`system.ini`
  con nombre `.exe` y una ruta que no existe salía «firma válida de Microsoft Windows,
  catálogo»). `la_firma_incrustada_no_abre_el_nombre` y `la_firma_de_catalogo_no_abre_el_nombre`
  pasan un nombre con un oplock puesto: con un PE, Windows no lo abre en ninguna de las dos
  ramas (pasaban también antes: son la prueba de I24 para lo que sí se verifica). Con
  contenido PE, el SIP de PE gana aunque el nombre acabe en `.msi`, `.ps1`, `.cat` o `.appx`.
  **Decisión**: no se pasa además un nombre que no se pueda abrir. Con el PE, el hecho de
  Windows que decidiría el arreglo (si abre el nombre) sí se comprueba (el oplock), y los
  tests lo vigilan en cualquier Windows donde se ejecuten.
- `F-49de038701` (`e0cffe0`): si la verificación sale bien, cada cadena del firmante
  (`pChainContext`) tiene que acabar en un certificado de `LocalMachine\Root` (que trae también
  las de `AuthRoot`); si no, «no válida» y, si Windows no deja la cadena, «no se sabe».
  Fallaban `una_firma_incrustada_cuya_raiz_no_es_del_equipo_no_es_valida` (`curl.exe`) y
  `una_firma_de_catalogo_cuya_raiz_no_es_del_equipo_no_es_valida` (`cmd.exe`), verificadas
  con un almacén de máquina vacío (en memoria). **Cambio frente al prompt**: el prompt pedía
  reproducirlo con un certificado de prueba en `CurrentUser\Root`, y en este Windows no se
  puede sin el aviso de Windows: ese almacén solo da por buenas las raíces de
  `ProtectedRoots`, que escribe CryptSvc tras el aviso que pulsa el usuario (y el usuario no
  quiere avisos). Escrita a mano en el registro, `WinVerifyTrust` no la acepta (tampoco la de
  directiva del usuario). El test de administrador con esa raíz (`ad5b794`,
  `una_firma_cuya_raiz_solo_es_del_usuario_no_es_valida`) pasa con y sin el arreglo; lo deja
  vigilado en un Windows que sí la aceptara.
- `F-f76bfb6207` (`671e5a2`): el `.mui` se aceptaba con el mismo nombre simple del firmante.
  Comparar la huella o la clave del certificado no sirve: en este PC, Microsoft firma cada
  programa y su `.mui` con certificados y claves distintos y, en 67 de 224 pares de System32,
  de CA intermedias distintas (PCA 2011 y PCA 2026), siempre con el mismo DN y la misma raíz
  (363 de 363). Ahora `SignerId`: el DN completo (DER) del certificado que firma y la clave
  pública de la raíz. Tests de administrador con certificados de prueba
  (`certificados-de-prueba.ps1`: dos raíces en el almacén de la máquina mientras dura el test,
  claves borradas antes de confiar en ellas): fallaban
  `un_mui_de_otro_firmante_con_el_mismo_nombre_simple_no_se_usa` (otro DN, la misma CA) y
  `un_mui_con_el_mismo_nombre_y_otra_raiz_no_se_usa`; pasa, antes y después,
  `un_mui_de_otro_certificado_con_el_mismo_nombre_completo_y_la_misma_raiz_se_usa` (otra
  clave y otra CA intermedia, como Microsoft). Unitarios: `cmd.exe` y `where.exe` tienen el
  mismo firmante, `curl.exe` otro, y una firma no válida no dice quién firma.
- **Un error en una prueba a mano, corregido**: al probar dónde confía Windows en una raíz del
  usuario, un script borró entera `HKCU\Software\Policies\Microsoft\SystemCertificates`, que
  ya existía con subclaves vacías de Windows (`CA`, `Disallowed`, `trust`, `TrustedPeople`,
  `TrustedPublisher`). Se recreó enseguida, vacía y con los permisos heredados; la clave
  `Root`, que no existía antes, no se recreó. Anotado en `SKILLS.md`.
- **Consecuencia para el usuario**: un archivo que no es un ejecutable sale con la firma «no
  se sabe»; una firma cuya raíz solo admite el usuario sale «no válida», y su `.mui` no se usa.
  Los programas de Windows siguen saliendo traducidos.
- **Decisiones del usuario** (2026-12-22, prompt 14c7): aceptó las tres como están, sin cambiar
  código: cómo se reprodujo `F-49de038701` (D15), verificar solo ejecutables sin pasar además un
  nombre imposible de abrir (D16) y comparar el DN y la raíz para el `.mui` (D17). Motivos en
  `PLANS.md`, "Decisiones tomadas".

**Refutados o sin efecto de seguridad** (una línea y su motivo; el detalle, en `FINAL-REPORT.md`):

- `F-800df6d5d7` (refutado): no comprobar la revocación de certificados es una decisión
  documentada (sin conexiones de red) y no da nada que el atacante no tenga ya.
- `F-bce9c59602` (refutado): «no instalado» para un servicio declarado que no existe es una
  regla documentada y probada a propósito.
- `F-fc1cbe5828` (refutado): no avisar del origen de lo elegido por *App Paths* o por el `PATH`
  es intencionado (I36 solo cubre lo elegido por reglas y descartes).
- `F-9beba56650` (sin efecto de seguridad hoy): `DeleteProviderObjects` cuenta solo los filtros
  del proveedor huérfano y no hay código que lo ejecute; **se anota para la fase 4**
  (`PLANS.md`), cuando se implemente el borrado.
- `X-ed8fda0091` (sin efecto de seguridad según la 2.ª comprobación): `File::open` de la copia
  de `--state` sin `FILE_COMPLETE_IF_OPLOCKED`. Comparte causa con el 1 y el 2: arreglado de
  paso en el 14c4 (`ff949ad`, con su test).

**Hechos para los dueños** (14; comportamiento de Windows fuera del repositorio): 8 deciden un
hallazgo condicional (los arreglos no dependen de ellos), 2 son de las consolas con U+2028 y
U+2029 (endurecido en el 14c3, `1ac95b2`), 2 son de SIP y catálogo de `wintrust` (los
cubre el 3; el 14c5 comprobó que el SIP de MSI sí abre el archivo por su nombre), 1 es el tipo de acción desconocido de WFP y 1, los avisos de RustSec: ese se
resolvió con la comprobación de dependencias (0 avisos).

## *Diff review* de la rama (prompt 14d, 2026-12-22)

Sobre los 40 archivos de código del cambio, con la *baseline* de la auditoría. Ninguno alto ni
medio. Cada test se escribió antes que su arreglo y se vio fallar.

| Hallazgo | Severidad | Origen | Qué se hace |
| --- | --- | --- | --- |
| El recorrido previo del XML daba por cerrado `<!-->` y `roxmltree` no: unas comillas dentro del comentario escondían etiquetas, y los topes de `xmlns` y de atributos no se comprobaban (S1, W5) | bajo | lo introdujo el 14c3 | arreglado (`9aaa727`) |
| `resolve` recalculaba la clave de hasta 32 candidatos por cada ruta de las reglas (S4, W5) | bajo | lo introdujo el 14c2 | arreglado (`663f7f8`) |
| Proveedores con la misma clave en una copia manipulada: `status` recorría todos sus filtros por cada uno (W5) | bajo | quedaba abierto de `F-9fc9003852` | arreglado (`3c702a5`) |
| La ruta del programa del dueño se pasaba a minúsculas Unicode antes de buscarlo: con el signo Kelvin o la `İ` se buscaba otro archivo (I13, W2) | bajo | anterior a la rama, variante de `X-e45e7450ad` | arreglado (`18a6d47`) |

- **Mirado y descartado**: un `?>` dentro de un valor de la declaración XML (`roxmltree` no
  admite `<` en un valor) y el mismo `<!-->` en `trim.rs` (solo elige mal la raíz, y el
  documento se rechaza al analizarlo). Los scripts de administrador, leídos, sin hallazgos.
- El test del último no compara el veredicto sino la ruta por la que se pregunta, porque
  `FakeProbe` compara plegando Unicode, y NTFS no.
- `Cargo.lock` no cambia. `app_id_key` cuenta su trabajo solo con la *feature* de los tests.

## Veredicto

**Se fusiona** (2026-12-22). Los 25 hallazgos de la auditoría, el nuevo del 14c3 y los 4 del
*diff review* están arreglados, cada uno con su test, y ninguno se ha aceptado sin arreglar. El
usuario aceptó las decisiones D15 a D17 y aprobó los cambios de `THREAT-MODEL.md`.
