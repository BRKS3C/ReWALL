# Informe de tests — feat/wfp-events

- **Fecha**: 2026-12-20
- **Rama**: `feat/wfp-events` (prompt 12)
- **Commit probado**: `09188ba` (último commit de código; después solo hay documentación)
- **Qué cambia**: `rewall-sys` lee el estado de la recogida de eventos de red, el registro de
  WFP y se suscribe a los descartes en tiempo real (R09); `rewall-diag` separa el ruido de lo
  que importa y agrupa los descartes repetidos (R08). Con la feature `test-support`, una sesión
  WFP dinámica con un filtro de prueba para los tests de administrador.

## Comprobaciones

| Comprobación | Resultado | Notas |
| --- | --- | --- |
| `cargo fmt --all -- --check` | ✅ | `scripts/check.ps1` |
| `cargo clippy --workspace --all-targets -- -D warnings` | ✅ | también con `--features admin-tests` (activa `test-support`) |
| `cargo test --workspace` | ✅ | 331 pasan, 0 fallan |
| Tests de administrador (`admin/`) | ✅ | 8 pasan, 0 fallan (`run-admin-tests.ps1` con `\Claude\AdminRunner`), tres ejecuciones; la última, tras los arreglos de la revisión |
| Dependencias (`security-audit`, `scan-deps.cjs --advisories`) | no aplica | `Cargo.lock` no cambia |
| Revisión de seguridad del cambio (`security-audit`, *diff review*) | ✅ | Primera revisión: `gate` 0, **2 hallazgos `low`** (no bloquean), los dos arreglados con su test (ver "Problemas encontrados"). Segunda revisión, tras los arreglos: `gate` 0, 0 hallazgos. Tocaba: `unsafe` en `rewall-sys` (FFI de la suscripción, uniones del evento), datos que llegan de fuera (eventos de WFP) y escribir objetos de WFP (solo `test_support`, en sesión dinámica con los GUID de los tests) |
| Sin restos de los tests en WFP | ✅ | 0 coincidencias del proveedor y de la subcapa de los tests en `netsh wfp show filters verbose=on` y `show state`, en las tres ejecuciones |
| Prueba manual | no aplica | lo prueban los tests de administrador contra la WFP real |

## Tests nuevos o modificados

- `rewall-model`, `estado_de_la_recogida`: activada, apagada, palabras clave de fábrica, las de
  este PC (`0x23`) y un bit desconocido.
- `rewall-sys` (`wfp/tests.rs`), con estructuras `FWPM_NET_EVENT5` hechas a mano:
  - `las_constantes_de_eventos_coinciden_con_las_del_crate_windows`.
  - `un_descarte_v4_completo`: FILETIME UTC, IPv4 en orden de host, puertos, `appId` UTF-16LE y
    los dos SID como texto.
  - `solo_se_copian_los_campos_que_marcan_las_flags`: sin flag no se lee (ni un puntero
    basura); una dirección sin `IP_VERSION_SET` o con `FWP_IP_VERSION_NONE` no sale.
  - `ipv6_capacidades_y_otros_tipos_de_evento`: un descarte sin sus datos queda como `Other`.
  - `un_app_id_raro_no_rompe_nada`: sin cero final, byte suelto, sustituto suelto, vacío, sin
    datos.
  - `un_evento_tiene_presupuesto`, `la_recogida_apagada_se_reconoce_en_el_error` y
    `sin_administrador_los_eventos_dan_acceso_denegado`.
- `rewall-sys` (`wfp/events.rs`), el *callback*: canal lleno, pánico al convertir que no sale,
  sin receptor, punteros nulos y `lo_que_espera_en_la_cola_tiene_un_tope_de_bytes` (de la
  revisión).
- `rewall-diag` (`noise/tests.rs`), 16 tests con eventos sintéticos: qué importa (las cuatro
  capas de conexión en v4 y v6, loopback, capacidades), cada motivo de ruido, la capa
  desconocida (importa), la agrupación por programa, filtro y destino, el destino local de lo
  que entra, el tope de la tabla, la expulsión del ruido primero y
  `un_escaneo_de_puertos_no_esconde_los_descartes_que_importan` (de la revisión).
- `tests/admin/eventos_de_red.rs`:
  - `se_leen_el_estado_de_la_recogida_y_el_registro`: recogida activa (palabras clave `0x23`),
    unos 120 eventos en 7-8 ms, todos con fecha razonable y capa que existe.
  - `un_descarte_provocado_llega_por_la_suscripcion`: suscrito y con la sesión dinámica,
    conectar a `192.0.2.1:9` da 10013; llega el `ClassifyDrop` del filtro de prueba en
    `ALE_AUTH_CONNECT_V4` (en 1,015, 1,008 y 1,014 s), saliente, TCP, con la dirección, el
    puerto, el `appId` del ejecutable de tests y la fecha bien; importa para el clasificador;
    está también en el registro; `filter_by_id` lo resuelve en la subcapa de los tests; al
    cerrar la sesión no queda filtro, subcapa ni proveedor de los tests.

**Test existente cambiado, con aprobación del usuario**: `los_grupos_tienen_un_tope`
(`crates/rewall-diag/src/noise/tests.rs`, escrito en este mismo prompt y aún sin fusionar).
Pedía que, con la tabla de 4096 grupos llena, un grupo nuevo se rechazara y solo se contara
(`Grouped::Overflow`). La revisión de seguridad lo señaló como defecto: una avalancha (un
escaneo de puertos, o un programa bloqueado que conecta a miles de destinos) llena la tabla y
después no se ve el descarte que importa. Ahora pide que lo nuevo entre, que salga el grupo
visto hace más tiempo y que sus eventos se cuenten en `dropped()`. El usuario lo aprobó en la
sesión del prompt 12 (2026-12-20). Ningún otro test existente se ha cambiado; en
`los_descartes_repetidos_…` y en `tests/admin/eventos_de_red.rs` solo cambió el nombre de la
API (`overflow()` → `dropped()`, `receiver().recv_timeout` → `recv_timeout`), no lo que se
espera.

## Seguridad

- ¿Crea, borra o desactiva objetos WFP? Solo `test_support` (feature de tests, que no se
  publica): una sesión **dinámica** con el proveedor y la subcapa **de los tests** y un único
  bloqueo de TCP a `192.0.2.1:9`. Nada persistente; comprobado sin restos. ReWALL en sí sigue
  sin escribir en WFP: leer la recogida no la cambia.
- ¿Toca filtros ajenos? No.
- ¿Sigue pasando lo imprescindible? Sí: el filtro de prueba solo bloquea una dirección de
  documentación y un puerto.
- ¿`rewall remove-all` sigue borrándolo todo? No existe aún (fase 3); este cambio no crea
  objetos de ReWALL.

## Problemas encontrados

Los dos hallazgos `low` de la primera revisión (`security-audit`, *diff review*; paquetes e
informes en `%LOCALAPPDATA%\security-audit\ReWALL\2026-12-20-feat-wfp-events*`):

1. **La cola de la suscripción no tenía tope de bytes** (CWE-770): 4096 eventos de hasta
   256 KiB, hasta 1 GiB si el consumidor se para, con rutas largas que controla otra cuenta
   (P1). Test `lo_que_espera_en_la_cola_tiene_un_tope_de_bytes` (fallaba con 96 MB en cola).
   Arreglo: tope de `MAX_QUEUED_BYTES` (16 MiB) apartado antes de enviar y devuelto al recoger
   con `recv_timeout`/`try_recv`; el receptor pasa a ser privado.
2. **`DropGroups` rechazaba lo nuevo con la tabla llena** (CWE-400): un escaneo de puertos (un
   grupo de ruido por puerto local) escondía después el descarte que importa. Test
   `un_escaneo_de_puertos_no_esconde_los_descartes_que_importan` (fallaba). Arreglo: el ruido
   se agrupa por programa, filtro y motivo, sin destino, y con la tabla llena sale el grupo
   visto hace más tiempo, primero el ruido; el ruido nunca echa a uno que importa.

La segunda revisión no encontró nada. Sus `threat_model_updates` se aplicaron a
`THREAT-MODEL.md` como I31, I32 e I33 y una excepción en I28, marcados `(assumed)` hasta que el
usuario los revise. Nota de la revisión para la fase 2: echar un grupo cuesta una pasada por la
tabla (acotado, sin memoria sin límite).

## Veredicto

**Se fusiona**: pasan las comprobaciones, los tests de administrador y la segunda revisión de
seguridad, sin restos en WFP, y los dos hallazgos están arreglados con su test.
