# Informe de tests — feat/program-identity

- **Fecha**: 2026-12-20
- **Rama**: `feat/program-identity` (prompts 10 y 10b)
- **Commit probado**: `c558cbb` (la rama con `main` dentro, justo antes de fusionar) y
  `9d4d9da` (la fusión en `main`), con `scripts/check.ps1` en verde en los dos (prompt 10b2).
  Son los SHA de después de borrar el prompt 10c del historial (antes, `f7beb8b` y
  `fff1ba6`). El `ad483fe` que citaba el prompt 10b ya no existe: ese commit se rehízo antes
  de subir la rama.
- **Qué cambia**: el diagnóstico dice qué programa es (R03): nombre legible, editor, versión y
  firma (incrustada o de catálogo), con la ruta en sus mayúsculas reales. Desde el prompt 10b,
  toda ruta se abre elemento a elemento **sin seguir enlaces** y todo se lee de ese handle, sin
  volver a abrirla por su nombre.

## Comprobaciones

| Comprobación | Resultado | Notas |
| --- | --- | --- |
| `cargo fmt --all -- --check` | ✅ | `scripts/check.ps1` |
| `cargo clippy --workspace --all-targets -- -D warnings` | ✅ | |
| `cargo test --workspace` | ✅ | 286 pasan, 0 fallan (256 al acabar el prompt 10) |
| Tests de administrador (`admin/`) | no aplica | No toca WFP, ni el servicio, ni el named pipe: solo lee archivos, sin administrador. El test con un enlace simbólico a la red necesita el Modo de desarrollador o administrador y va al prompt 11 |
| Dependencias (`security-audit`, `scan-deps.cjs --advisories`) | no aplica | `Cargo.lock` no cambia: solo se activan *features* del crate `windows` (`Wdk_Foundation`, `Wdk_Storage_FileSystem`, `Win32_Globalization`, `Win32_System_IO`; fuera `Win32_System_LibraryLoader`) |
| Revisión de seguridad del cambio (`security-audit`, *diff review*) | ✅ | Ver "Seguridad". Primera pasada: `gate` 0 con 3 hallazgos (1 medio, 2 bajos), todos arreglados con su test. Segunda pasada: `gate` 0 y ningún hallazgo |
| Sin restos de los tests en WFP | no aplica | Ningún test crea objetos de WFP |
| Prueba manual | ✅ | Ejemplo `identity` con `cmd.exe` (versión 10.0.26100.9818, catálogo «Microsoft Windows», «Procesador de comandos de Windows»), `curl.exe` (firma incrustada), `explorer.exe`, `SysWOW64\cmd.exe` (en inglés: no hay `.mui` en español) y una copia comprimida con WOF |

## Tests nuevos o modificados

Prompt 10 (detalle en `PROGRESS.md`): 14 unitarios de identidad en `rewall-diag`, los de
`rewall-sys` (mayúsculas reales, ida y vuelta, versión, códigos de `WinVerifyTrust`,
`clean_text`) y 6 de integración con `LiveProbe`.

Prompt 10b, escritos antes del arreglo y fallando con el código del prompt 10:

- `la_identidad_no_sigue_un_enlace_en_medio_de_la_ruta`, `..._al_final_de_la_ruta`,
  `file_exists_no_sigue_enlaces`, `la_ruta_nt_de_wfp_no_se_calcula_a_traves_de_un_enlace` y
  `la_ruta_nt_a_traves_de_un_enlace_se_queda_como_la_da_wfp` (`live_probe.rs`): un *junction*
  (`mklink /J`, sin privilegios) en medio o al final de la ruta da "no se sabe" con un motivo
  que habla del enlace, y la ruta se queda como la da WFP.
- `un_programa_llamado_com1_exe_es_el_archivo_y_no_el_puerto_serie`: ya pasaba en Windows 11;
  queda para Windows 10.
- `el_mui_de_otro_programa_no_se_usa` y `un_mui_cambiado_no_se_usa` (`identity.rs`): de la
  revisión de seguridad (ver abajo).

Prompt 10b, junto al arreglo: `la_firma_de_catalogo_se_lee_del_handle_y_no_de_la_ruta` y
`la_firma_incrustada_...` (`WinVerifyTrust` con una ruta que no existe y el handle bueno da la
firma correcta: no reabre la ruta), `la_ruta_nt_del_handle_es_la_que_da_wfp` (igual que
`FwpmGetAppIdFromFileName0`), `el_mui_del_programa_con_su_firma_se_usa`,
`sin_mui_salen_los_textos_del_propio_programa`, `un_programa_comprimido_con_wof_se_lee`,
`un_archivo_que_no_esta_en_el_disco_no_se_abre` (`attrib +O`), los del lector PE y de
`VS_VERSIONINFO` (cortados y con cada byte cambiado, sin pánicos) y los de la política de
puntos de reanálisis, nombres no válidos y la raíz.

**Tests existentes cambiados** (prompt 10; se adapta el programa a los tests salvo aprobación
del usuario):

- Dos titulares que comprueba `tests/integration/diag_amwall.rs`:
  - de `curl.exe tiene internet.` a `The curl executable (curl.exe) tiene internet.`;
  - de `java.exe no puede recibir conexiones.` a `Java(TM) Platform SE binary (java.exe) no
    puede recibir conexiones.`

  Motivo: el prompt 10 pide el nombre legible en el titular, como en el ejemplo del plan
  (`Java (java.exe) no tiene internet.`). **Aprobación del usuario: sí, el 2026-12-20**
  (prompt 10b2).
- Golden CA1–CA3 regenerados (`tests/golden/wfp/2026-12-18-amwall/`): solo cambian el
  titular, la fila "Programa" (nombre, editor y firma) y las mayúsculas de la ruta de curl.
- Expectativa corregida en `crates/rewall-sys/src/live.rs`: WFP solo pasa a minúsculas el
  ASCII, y la `Ñ` se queda (comprobado en Windows 11).
- La sonda falsa `AfterUninstall` (`diag_amwall.rs`) tiene ahora también `curl.exe`, con una
  identidad fija (la de este PC el 2026-12-19).

## Seguridad

- No crea, borra ni desactiva objetos WFP, ni toca filtros ajenos. Lo imprescindible y
  `rewall remove-all` no cambian.
- **Revisión del prompt 10** (antes de la skill): un hallazgo de confianza 6/10. Un enlace
  simbólico en una carpeta de la ruta del `appId` hacía que ReWALL abriera una ruta de red y
  se autenticara ante ella (con la cuenta del administrador de la CLI; en la fase 2, con la del
  equipo). **Arreglo** (prompt 10b, `files.rs`): `LocalPath::open_no_follow` abre la raíz y
  cada elemento relativo al handle del anterior (`NtCreateFile` con `RootDirectory`,
  `FILE_OPEN_REPARSE_POINT` y `FILE_OPEN_NO_RECALL`) y mira la etiqueta de cada uno: un enlace,
  otro punto de reanálisis, un archivo de la nube o uno que no está entero en el disco dan "no
  se sabe". Todo se lee de ese handle: existencia, mayúsculas reales, ruta NT
  (`GetFinalPathNameByHandleW`), versión (lector propio de PE y `VS_VERSIONINFO` en Rust
  seguro; fuera `GetFileVersionInfoW`, `VerQueryValueW` y `LoadLibraryExW`) y firma. Cerrado.
- **Revisión con `security-audit`, primera pasada** (`gate` 0; paquete completo con
  `--max-diff-bytes 400000`, 29 archivos, modelo de amenazas `THREAT-MODEL.md`):
  1. **Medio** (W4): el `.mui` se usaba sin comprobar que fuera del programa; quien pudiera
     crear una carpeta junto a un programa firmado le cambiaba el nombre y el editor. Test
     primero (`el_mui_de_otro_programa_no_se_usa`, `un_mui_cambiado_no_se_usa`) y arreglo:
     solo con firma válida del mismo firmante y la misma suma MUI (la suma sola no basta: es
     pública).
  2. **Bajo** (W3): `dos_to_nt_path` llamaba a `FwpmGetAppIdFromFileName0`, que vuelve a
     abrir la ruta por su nombre; entre la comprobación y esa apertura, el dueño podría
     convertir el archivo en un enlace (abrir para `FILE_WRITE_ATTRIBUTES` no cuenta en el
     modo de compartir). Arreglo: la ruta NT sale del handle; un test la compara con la de
     `FwpmGetAppIdFromFileName0`. La carrera no se puede reproducir sin el Modo de
     desarrollador.
  3. **Bajo**: abrir un archivo de la nube podía traer sus datos antes de comprobar sus
     atributos. Arreglo: `FILE_OPEN_NO_RECALL` en cada apertura.
- **Segunda pasada** (`gate` 0): ningún hallazgo. Sus sugerencias para el modelo de amenazas
  (I23–I27 en S2) están en `THREAT-MODEL.md`; el usuario las confirmó el 2026-12-20
  (prompt 10b2).
- Puntos de la lista de `CLAUDE.md` que tocaba: `unsafe` y `rewall-sys` (cada bloque con su
  `// SAFETY:`, handles con `Drop`), datos de fuera (rutas y archivos: sin pánicos ni lecturas
  sin límite; probado con datos cortados y cambiados) y rutas o nombres de archivo (ninguna
  ruta de red se abre).

## Problemas encontrados

- Con solo `FILE_READ_ATTRIBUTES`, el modo de compartir no impide renombrar (un test lo
  mostró): la idea de fijar la ruta durante `FwpmGetAppIdFromFileName0` no servía. Se dejó de
  volver a abrir la ruta.
- `FILE_OPEN_NO_RECALL` junto a `FILE_DIRECTORY_FILE` da `STATUS_INVALID_PARAMETER`: las
  carpetas se abren sin ese *flag* y su tipo se mira en los atributos.
- `FwpmGetAppIdFromFileName0` no abre carpetas (error 5): el test de equivalencia usa archivos.

## Veredicto

**Se fusiona**, porque todas las comprobaciones están en verde, la revisión de seguridad no deja
hallazgos abiertos y el usuario aprobó el 2026-12-20 (prompt 10b2) los dos titulares cambiados
en `tests/integration/diag_amwall.rs`.
