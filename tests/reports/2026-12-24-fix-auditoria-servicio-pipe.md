# Informe de tests — fix/auditoria-servicio-pipe

- **Fecha**: 2026-12-24
- **Rama**: `fix/auditoria-servicio-pipe`
- **Commit probado**: `516c49f`
- **Qué cambia**: prompt 34f. Arregla siete hallazgos de la auditoría de la fase 2 en el servicio: lo que ve
  cada usuario por el pipe, el reparto del trabajo caro, la instalación y el borrado del historial. El detalle
  de cada hallazgo está en el `FINAL-REPORT.md` de la auditoría, que no se sube.

## Hallazgos arreglados

| Identificador | Arreglo | Test |
| --- | --- | --- |
| `F-03678ca73a` | El número de un bloqueo es la hora, más lo que el reloj haya retrocedido | `los_numeros_no_cuentan_los_bloqueos_de_otros`, `con_el_reloj_atrasado_los_numeros_tampoco_cuentan_los_de_otros` |
| `F-b9149bca4d` | Lo del sistema y lo desconocido queda pendiente para cada usuario que no lo haya recibido | `un_aviso_del_sistema_que_recoge_otro_sigue_pendiente_para_mi`, `lo_de_varios_que_no_llegue_a_leer_vuelve_aunque_otro_lo_recibiera` |
| `F-076b4a793b` | Un estado cortado por el plazo no se guarda para otros | `un_estado_a_medias_no_se_sirve_a_otros` |
| `X-86d6b17711` | El turno del trabajo caro se reparte entre usuarios | `quien_pide_mucho_no_acapara_el_turno`, `quien_se_cansa_de_esperar_no_bloquea_a_nadie` |
| `F-b67d5bcbe4` | La carpeta dudosa se abre una vez (`HeldFolder`) y se enumera y borra por su handle | `si_cambian_la_carpeta_entre_intentos_no_borra_nada_de_fuera`, `retenida_no_se_cambia_y_no_sigue_un_enlace_puesto_despues`, `de_lo_retenido_solo_se_borran_archivos`, `una_carpeta_ajena_retenida_por_su_dueno_no_hace_fallar` |
| `F-ad527ec911` | El logo de los avisos también dice que la carpeta es de ReWALL | `la_carpeta_con_solo_el_logo_sigue_siendo_de_rewall` |
| `F-8652ff186a` | Un flujo (`:`) no cuenta como archivo de `System32` | `las_de_este_pc` (caso añadido) |

Cada hallazgo tiene un test que se vio fallar antes de su arreglo (el de `X-86d6b17711`, quitando el
reparto), y va en el mismo commit. `quien_se_cansa_de_esperar_no_bloquea_a_nadie` y
`de_lo_retenido_solo_se_borran_archivos` cuidan las piezas nuevas y no se vieron fallar.

## Comprobaciones

| Comprobación | Resultado | Notas |
| --- | --- | --- |
| `cargo fmt --all -- --check` | ✅ | `scripts\check.ps1` |
| `cargo clippy --workspace --all-targets -- -D warnings` | ✅ | |
| `cargo test --workspace` | ✅ | 919 pasan, 0 fallan |
| Tests de administrador (`admin/`) | ✅ | 81 y 122 pasan, 0 fallan. Además, el de la carpeta retenida, también elevado |
| Dependencias (`security-audit`, `scan-deps.cjs --advisories`) | no aplica | `Cargo.lock` no cambia |
| Revisión de seguridad del cambio (`security-audit`, *diff review*) | ✅ | dos pasadas, `gate` 0 en las dos. Ver abajo |
| Sin restos de los tests en WFP | ✅ | 0 coincidencias de los GUID de los tests |
| Prueba manual | no aplica | el servicio de verdad lo ejercitan los tests de administrador |

### Revisión de seguridad

Toca el servicio, el named pipe, lo que se borra como administrador y `unsafe` (la enumeración de una carpeta
por su handle en `rewall-sys/src/files.rs`, con su `// SAFETY:`).

1. **Primera pasada** (la rama entera, con la *baseline* de la fase 2): tres hallazgos bajos que habían
   introducido los propios arreglos, los tres arreglados con su test.
   - Una carpeta ajena abierta por su dueño sin compartirla hacía fallar la desinstalación.
   - La carpeta retenida se seguía enumerando por su ruta.
   - Con el reloj atrasado, los números volvían a decir aproximadamente cuántos bloqueos había de otros.
2. **Segunda pasada** (con esos arreglos): sin hallazgos. Después solo cambió cómo se recorren dos bytes
   (`clippy`); el `gate` se repitió sobre el commit final.

La skill vio otra vez tres hallazgos ya conocidos de otros prompts o límites del modelo
(`F-cb38444509`, `F-7249aab88c`, `F-ae7421e1c8`); el cambio no los empeora.

## Tests nuevos o modificados

Los de la tabla. Se han adaptado a las firmas nuevas, sin cambiar lo que esperan: los dos de
`history/storage.rs` que borran en una carpeta (ahora le pasan la carpeta abierta) y el reloj falso de
`server/tests.rs` (puede dar saltos). Ningún test existente espera otra cosa.

## Seguridad

- No crea, borra ni desactiva objetos WFP, ni toca filtros ajenos.
- Lo imprescindible sigue pasando: no cambia nada de la red.

## Problemas encontrados

- Un interbloqueo propio al escribir el reparto del turno (`bool::then_some` creaba el guardián aunque no
  tocara): colgó los tests y se corrigió antes del commit (`SKILLS.md`, «Rust»).
- **Sin probar**: el rechazo de una conexión por la red y dos cuentas de verdad a la vez, como hasta ahora.
- **Por revisar por el usuario**: en `THREAT-MODEL.md`, I107 y los cambios de I63 e I90, con `(assumed)`.

## Veredicto

**Se fusiona**: los siete hallazgos tienen su test en verde, pasan las comprobaciones y la revisión no deja
nada abierto.
