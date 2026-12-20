# Informe de tests — feat/wfp-live-read

- **Fecha**: 2026-12-20
- **Rama**: `feat/wfp-live-read` (prompt 11)
- **Commit probado**: `0c8cff8` (el siguiente de la rama, `aa12047`, es solo de documentación). SHA tras borrar el prompt 11 del historial.
- **Qué cambia**: `rewall-sys` lee de la API de WFP (`rewall_sys::wfp`) el mismo `WfpSnapshot`
  que `rewall-netsh` saca de un XML: proveedores, subcapas, capas y filtros con todas sus
  condiciones, `filter_by_id` e `is_elevated`. Primeros tests de administrador de Rust
  (`tests/admin/`). Dos arreglos que sacó la comparación con netsh (flag 0x1000 y nombres
  recortados) y uno de la revisión de seguridad (presupuesto de lo que se copia).

## Comprobaciones

| Comprobación | Resultado | Notas |
| --- | --- | --- |
| `cargo fmt --all -- --check` | ✅ | `scripts/check.ps1` |
| `cargo clippy --workspace --all-targets -- -D warnings` | ✅ | más un paso nuevo de `check.ps1`: clippy de `rewall-tests` con `--features admin-tests` (compila los tests de administrador sin ejecutarlos) ✅ |
| `cargo test --workspace` | ✅ | 301 pasan, 0 fallan (diag 113, model 39, netsh 36, sys 71, integración 42) |
| Tests de administrador (`admin/`) | ✅ | 6 pasan, 0 fallan, con `tests/admin/run-admin-tests.ps1` y la tarea `\Claude\AdminRunner` (código 0). Los 42 de integración también pasan elevados |
| Dependencias (`security-audit`, `scan-deps.cjs --advisories`) | no aplica | `Cargo.lock` no cambia: solo se añaden features del crate `windows` (`Wdk_System_SystemServices`, `Win32_Security_Authorization`, `Win32_System_Rpc`, `Win32_System_Threading`) |
| Revisión de seguridad del cambio (`security-audit`, *diff review*) | ✅ | 1.ª revisión: `gate` 0, **1 hallazgo bajo** (CWE-770): `snapshot()` copiaba todo lo que da WFP sin tope, a diferencia del lector de netsh (`MAX_STATE_BYTES`) y del registro (`MAX_SUBKEYS`, `MAX_VALUE_BYTES`). Arreglado (ver "Problemas encontrados"). 2.ª revisión tras el arreglo: `gate` 0, 0 hallazgos. Puntos de la lista que tocaba: `unsafe` y `rewall-sys` (SAFETY, punteros y tamaños de la API, `Drop`), datos de fuera (WFP, que escribe P3) y un script que se ejecuta como administrador (`run-admin-tests.ps1`, test que no se publica, revisado a mano: solo ASCII, `netsh` en una carpeta de `%TEMP%` que borra; que un programa del usuario pueda cambiarlo es N1, riesgo aceptado). Paquetes e informes en `%LOCALAPPDATA%\security-audit\ReWALL\2026-12-20-feat-wfp-live-read*` |
| Sin restos de los tests en WFP | ✅ | 0 coincidencias del proveedor y la subcapa de los tests en `netsh wfp show filters verbose=on` y `netsh wfp show state` (lo comprueba `run-admin-tests.ps1` al acabar). Estos tests no crean nada en WFP |
| Prueba manual | ✅ | `snapshot()` en release (ejemplo `wfp_snapshot`, 30 vueltas, administrador): 14 proveedores, 20 subcapas, 99 capas y 622 filtros en 46,0 ms de mediana (45,6-49,3 ms; la primera, 49,3 ms). El prototipo: 47 ms sin capas ni condiciones |

## Tests nuevos o modificados

Sin administrador (`crates/rewall-sys/src/wfp/tests.rs`):

- `los_guid_conocidos_coinciden_con_los_del_crate_windows`: los 316 GUID de `wellknown` que
  también trae el crate `windows` 0.101 (capas, subcapas, campos, proveedores, callouts…) son
  los mismos, y la tabla de nombres los traduce de vuelta; incluye las 28 capas de ReWALL.
- `las_flags_coinciden_con_las_del_crate_windows`, `los_tipos_de_accion_coinciden_con_los_del_crate_windows`
  y `los_tipos_de_comparacion_coinciden_con_los_del_crate_windows`: las constantes del modelo
  frente a las del crate `windows`.
- `valores_de_condicion_de_todos_los_tipos`, `sid_y_descriptor_de_seguridad_como_texto` (con un
  descriptor recortado que no se lee fuera del blob), `lo_que_no_se_puede_leer_queda_como_desconocido`,
  `un_filtro_completo`, `pesos_callouts_y_campos_vacios_de_un_filtro` y
  `proveedor_subcapa_y_capa`: la conversión de estructuras de WFP hechas a mano.
- `lo_que_se_copia_de_wfp_tiene_un_presupuesto`: reproduce el hallazgo de la revisión de
  seguridad (se escribió antes del arreglo).
- `los_errores_dicen_que_funcion_fallo_y_por_que` y
  `sin_administrador_se_abre_el_motor_pero_leer_da_acceso_denegado`.

Otros sin administrador:

- `rewall-netsh` `names_keep_their_spaces`: reproduce la diferencia de nombres con la API (se
  escribió antes del arreglo).
- `rewall-model` `has_filter_origin_es_el_bit_0x1000_que_el_sdk_llama_reserved0`.

De administrador (`tests/admin/`, feature `admin-tests`):

- `snapshot_trae_proveedores_subcapas_capas_y_filtros_coherentes`: hay proveedores, subcapas y
  filtros; están las 28 capas de ReWALL; claves e ids sin repetir; cada filtro está en una
  capa y una subcapa que existen, con su proveedor; `filter_by_id` de la foto encuentra cada
  filtro.
- `filter_by_id_de_un_id_que_no_existe_da_no_encontrado`: `Ok(None)` para un id que no existe
  y para `u64::MAX`; uno que existe se lee igual que en la foto.
- `snapshot_coincide_con_netsh_wfp_show_state`: foto antes, `netsh wfp show state` en una
  carpeta de `%TEMP%`, foto después; coinciden claves, `filterId`, nombres, pesos (pedido y
  efectivo), flags, número **y valores** de las condiciones, capa, subcapa, proveedor y
  acción. Solo se toleran objetos dinámicos que cambien entre medias (en esta ejecución, 0).
  Resultado: 14 proveedores, 20 subcapas, 99 capas y 622 filtros comparados, sin diferencias.
- `un_enlace_simbolico_de_carpeta_a_la_red_en_medio_de_la_ruta_no_se_sigue`,
  `un_enlace_simbolico_de_archivo_a_la_red_al_final_de_la_ruta_no_se_sigue` y
  `los_enlaces_a_la_red_se_borran_al_acabar` (pendiente del prompt 10b): `program_identity`,
  `file_exists` y `dos_to_nt_path` dicen "no se sabe" con un motivo que habla del enlace, en
  144-271 µs cada una (límite: 1 s), y el test borra lo que crea.

**Tests existentes cambiados, con la aprobación del usuario** (2026-12-20, en esta sesión): la
comparación con netsh demostró que `FWPM_FILTER_FLAG_HAS_FILTER_ORIGIN`, que el modelo guardaba
como flag desconocida, es el bit 0x1000 (el `RESERVED0` del SDK 26100). Al enseñárselo al
modelo cambian los tests que la usaban como ejemplo de flag desconocida:

- `rewall-model` `from_names_keeps_unknown`: el ejemplo de desconocida pasa a ser un nombre
  inventado (`FWPM_FILTER_FLAG_INVENTADO`); sigue comprobando lo mismo.
- `rewall-model` `describe_like_prototype`: 0x1004 se describe como
  `HAS_PROVIDER_CONTEXT|HAS_FILTER_ORIGIN` (antes `…|RESERVED0`).
- `rewall-netsh` `reads_a_whole_filter`: el `catch-all` de amwall lleva el bit 0x1000 y ninguna
  flag desconocida.
- Integración `unknown_flags_of_windows_11_are_kept` pasa a
  `has_filter_origin_de_windows_11_se_lee_como_el_bit_0x1000`: los mismos 186 filtros del
  fixture, ahora con el bit 0x1000, y ninguna flag de filtro desconocida en todo el fixture
  (más estricto). Este se aprobó en una segunda pregunta, al aparecer al aplicar lo aprobado.

Ningún fixture ni golden se ha cambiado.

## Seguridad

- ¿Crea, borra o desactiva objetos WFP? No: sesión normal de solo lectura y transacción de
  solo lectura. Los tests tampoco crean nada.
- ¿Toca filtros ajenos? No.
- ¿Sigue pasando lo imprescindible (loopback, DHCP, DNS)? No cambia nada del tráfico.
- ¿`rewall remove-all` sigue borrándolo todo? No existe todavía; no se toca.

## Problemas encontrados

1. **Flag 0x1000** (186 de 622 filtros distintos entre netsh y la API): netsh de Windows 11
   la escribe `HAS_FILTER_ORIGIN` y el modelo solo conocía el nombre del SDK, `RESERVED0`.
   Arreglo en el programa: la tabla de flags muestra `HAS_FILTER_ORIGIN` y acepta los dos
   nombres (`FlagTable::aliases`). Cambió 4 tests existentes, con aprobación (ver arriba).
2. **Nombres recortados** (1 capa): `rewall-netsh` recortaba los espacios de nombres y
   descripciones, y Windows 11 tiene la capa «Nivel MAC nativo de salida rápido », con un
   espacio al final, que la API da así. Arreglo: el lector los guarda tal cual (test
   `names_keep_their_spaces` primero).
3. **Hallazgo bajo de la revisión de seguridad**: copia sin límite de lo que da WFP. Arreglo:
   presupuesto `MAX_SNAPSHOT_BYTES` (256 MiB por lectura, como netsh) que cobra cada objeto,
   condición, texto y blob antes de copiarlo; si se agota, `WfpError::TooLarge` (`WfpError`
   pasa a ser un enum). Test `lo_que_se_copia_de_wfp_tiene_un_presupuesto` primero; segunda
   revisión sin hallazgos.
4. Para el prompt 13, de la revisión: los nombres de la API pueden traer caracteres de control
   (ESC) y `render.rs` los interpola tal cual. Hoy no llegan a ninguna consola (nadie llama a
   `wfp::snapshot` fuera de los tests); queda como tarea del prompt 13 (hecha allí: `display_text`) y en
   `THREAT-MODEL.md` (I28-I30 nuevos, `(assumed)`, pendientes de que los revise el usuario).

## Veredicto

**Se fusiona**, porque pasan las comprobaciones de la regla de oro y los tests de
administrador, no quedan restos, y el único hallazgo de seguridad está arreglado y revisado de
nuevo.
