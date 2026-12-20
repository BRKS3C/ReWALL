# Informe de tests — feat/fase1-aceptacion

- **Fecha**: 2026-12-20
- **Rama**: `feat/fase1-aceptacion`
- **Commit probado**: `ffe76a3`
- **Qué cambia**: aceptación de la fase 1 (prompt 14). Tests de administrador de CA4 y CA5, y
  un arreglo: el proveedor de Windows de *edge traversal*, que cambia de GUID en cada
  arranque, ya no sale como de otro programa.

## Comprobaciones

| Comprobación | Resultado | Notas |
| --- | --- | --- |
| `cargo fmt --all -- --check` | ✅ | `scripts/check.ps1` |
| `cargo clippy --workspace --all-targets -- -D warnings` | ✅ | también con `--features admin-tests` |
| `cargo test --workspace` | ✅ | 374 pasan, 0 fallan |
| Tests de administrador (`admin/`) | ✅ | 14 pasan, 0 fallan (y los 60 de integración, elevados), con la tarea `\Claude\AdminRunner` |
| Dependencias (`security-audit`, `scan-deps.cjs --advisories`) | no aplica | `Cargo.lock` no cambia |
| Revisión de seguridad del cambio (`security-audit`, *diff review*) | **pendiente** | toca la identificación del dueño de un filtro con datos de WFP (nombre y descripción del proveedor). La cubre la auditoría completa del prompt 14b, que se hace sobre esta rama antes de fusionarla |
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

## Veredicto

**No se fusiona todavía**: falta la revisión de seguridad, que la hace la auditoría completa
del prompt 14b sobre esta rama (el usuario la dejó para la siguiente sesión).
