# Informe de tests — fix/auditoria-sys-archivos

- **Fecha**: 2026-12-24
- **Rama**: `fix/auditoria-sys-archivos`
- **Commit probado**: `741fe7a`
- **Qué cambia**: prompt 34g. Resuelve seis hallazgos de la auditoría de la fase 2 en `rewall-sys`: archivos,
  firma y registro. El detalle de cada uno está en el `FINAL-REPORT.md` de la auditoría, que no se sube.

## Hallazgos

| Identificador | Resultado | Arreglo | Test | ¿Se vio fallar? |
| --- | --- | --- | --- | --- |
| `F-cb38444509` | Arreglado | Las aperturas relativas llevan `OBJ_DONT_REPARSE`, y un reanálisis da «es un enlace» | `una_carpeta_convertida_en_enlace_tras_comprobarla_no_se_sigue` (*junction*), `una_carpeta_convertida_en_enlace_simbolico_tras_comprobarla_no_se_sigue` (administrador, local y de red) | Sí, los dos |
| `X-fef995a890` | **No era un fallo** | Ninguno: Windows 11 ya se niega a abrirlo | `un_archivo_con_una_vista_mapeada_con_escritura_no_se_lee` | No: pasa con el código que había |
| `F-629ec65f87` | Arreglado (**era real**) | `NtDeleteKey` sobre el handle: `RegDeleteKeyW` borraba el destino del enlace | `al_olvidar_los_avisos_se_borra_el_enlace_y_no_su_destino` | Sí |
| `F-bffb48fb80` | Arreglado | "App Paths" solo iguala mayúsculas ASCII | `dos_rutas_que_ntfs_distingue_no_se_dan_por_repetidas` | Sí |
| `F-49de038701` | Arreglado | Las cadenas de las contrafirmas también acaban en `LocalMachine\Root` | `un_sello_de_tiempo_cuya_raiz_no_es_del_equipo_no_vale` | Sí |
| `X-b6b8fb1f95` | Arreglado (**era real**) | La caducidad se comprueba en el propio código | `un_certificado_caducado_no_vale_aunque_el_usuario_ignore_la_caducidad` (administrador) | Sí |

Sobre `F-cb38444509`: en este PC, Windows 11 tampoco seguía el punto de reanálisis puesto sobre una carpeta ya
abierta, ni *junction* ni enlace simbólico (error 1921), así que no se podía explotar. `OBJ_DONT_REPARSE` lo
deja escrito en el programa.

### Encontrado al comprobar `F-49de038701`

Un barrido de 8.123 ejecutables y DLL del equipo dio, **solo la primera vez**, cuatro firmas legítimas como «la
raíz no está en el almacén del equipo». Windows instala las raíces de `AuthRoot` la primera vez que hacen falta,
durante la propia verificación, y el almacén que ReWALL había abierto antes no las veía (comprobado con la fecha
de las claves del registro). Con la raíz del firmante ya pasaba en `main`; exigir la del sello de tiempo lo
extendía. Ahora el almacén se vuelve a leer antes de decir que falta una.
Test: `una_raiz_instalada_despues_de_abrir_el_almacen_se_ve` (se vio fallar).

## Comprobaciones

| Comprobación | Resultado | Notas |
| --- | --- | --- |
| `cargo fmt --all -- --check` | ✅ | `scripts\check.ps1` |
| `cargo clippy --workspace --all-targets -- -D warnings` | ✅ | |
| `cargo test --workspace` | ✅ | 925 pasan, 0 fallan |
| Tests de administrador (`admin/`) | ✅ | 83 y 122 pasan, 0 fallan |
| Dependencias (`security-audit`, `scan-deps.cjs --advisories`) | no aplica | `Cargo.lock` no cambia (solo se activan funciones del crate `windows`) |
| Revisión de seguridad del cambio (`security-audit`, *diff review*) | ✅ | `gate` 0. Ver abajo |
| Sin restos de los tests en WFP | ✅ | 0 coincidencias de los GUID de los tests |
| Prueba manual | ✅ | barrido de firmas: los mismos veredictos (7.267 válidas, 5 no válidas) con el `signature.rs` de `main` y el de la rama, y ninguna marcada como caducada que Windows diera por buena |

### Revisión de seguridad

Toca `unsafe` en `rewall-sys`, rutas, registro y firma. Una pasada de la rama entera con la *baseline* de la
fase 2: **sin hallazgos**. La skill vio otra vez `F-800df6d5d7` (no se consulta la revocación guardada), de otro
prompt; el cambio no lo empeora. Los tests de `tests/admin/`, que no van en el paquete, se leyeron aparte.
Además, un archivo comprimido con WOF y otro en una carpeta comprimida se abren con `OBJ_DONT_REPARSE` (OneDrive
no está en este PC: sin probar con archivos de la nube).

`THREAT-MODEL.md`: cambian I23 e I42 y se añade I108, con `(assumed)`, para que los revise el usuario.

## Tests nuevos o modificados

Los de la tabla y el del almacén de raíces. **Ningún test existente espera otra cosa.** Cambió un ayudante de
los tests de `ui_setup.rs` (`keys::remove`): limpiaba con `RegDeleteKeyW`, que seguía los enlaces y los dejaba
puestos; ahora usa `NtDeleteKey`. Los 14 enlaces de prueba que habían quedado en `HKCU` se borraron.

`un_certificado_caducado…` cambia un momento `State` de WinTrust en el `HKCU` de quien ejecuta los tests de
administrador y lo deja como estaba. Si el proceso se matara justo ahí, quedaría ignorando la caducidad.

## Seguridad

No crea, borra ni desactiva objetos de WFP, propios ni ajenos, y no cambia lo que pasa por la red.

## Problemas encontrados

El de las raíces instaladas bajo demanda, arriba, ya resuelto.

## Veredicto

**Se fusiona**: los seis hallazgos tienen su test en verde, las comprobaciones pasan y la revisión no deja nada
abierto.
