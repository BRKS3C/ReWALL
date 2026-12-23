# Informe de tests — feat/servicio-base

- **Fecha**: 2026-12-22
- **Rama**: `feat/servicio-base`
- **Commit probado**: `2922b2a`
- **Qué cambia**: el servicio de Windows (`rewall-service`), que de momento arranca, espera y se para; las órdenes
  `rewall service install` y `uninstall`, y clippy prohíbe `unwrap()` y `expect()` fuera de los tests.

## Comprobaciones

| Comprobación | Resultado | Notas |
| --- | --- | --- |
| `cargo fmt --all -- --check` | ✅ | |
| `cargo clippy --workspace --all-targets -- -D warnings` | ✅ | Con `unwrap_used` y `expect_used` en todo el workspace. Fuera de los tests no había ninguno: solo se marcaron dos ayudantes de tests |
| `cargo test --workspace` | ✅ | 612 pasan, 0 fallan (597 en `main`) |
| Tests de administrador (`admin/`) | ✅ | 56 pasan, 0 fallan; 18 nuevos. «NO PROBADO», como antes, el rechazo del pipe por la red (prompt 33) |
| Dependencias (`security-audit`, `scan-deps.cjs --advisories`) | ✅ | 0 avisos. `Cargo.lock` solo suma el crate propio `rewall-service` |
| Revisión de seguridad del cambio (`security-audit`, *diff review*) | ✅ | Primera vuelta, `gate` 0 con tres hallazgos bajos: dos arreglados y uno falso (abajo); segunda, `gate` 0 sin hallazgos. Tocaba: `unsafe`, el servicio, rutas y tests de administrador. Estos no entran en el paquete de la skill: `servicio.rs` y `run-admin-tests.ps1` se leyeron aparte |
| Sin restos de los tests en WFP | ✅ | 0 |
| Sin restos del servicio | ✅ | 0 servicios y claves del registro, carpetas y procesos. Lo comprueba ahora `run-admin-tests.ps1` |
| Prueba manual | ✅ | Las dos órdenes reales en este PC, que no tenía ReWALL: instalado y en marcha, permisos heredados de `%ProgramFiles%`, segunda instalación rechazada y quitado sin dejar servicio, carpeta, clave ni proceso |

## Sin probar

- **Windows 10**: que un usuario que abre `rewall-service.exe` sin compartirlo no impide que el servicio se
  reinicie. El test está escrito; se pasa en la máquina virtual del prompt 33.
- **Un arranque del PC con el servicio instalado**: haría falta reiniciar. Se ha comprobado que está configurado
  para arrancar con Windows después de `BFE`.

## Tests nuevos o modificados

`tests/admin/servicio.rs`, con un servicio y una carpeta de nombre propio (`ReWALL-test-…`):

- `se_instala_arranca_para_y_se_quita_sin_dejar_nada` y `se_quita_tambien_parado`.
- `queda_configurado_como_dice_el_plan`: cuenta, comillas en la ruta, privilegios, SID, arranque y dependencia,
  leídos del registro.
- `con_un_solo_privilegio_lee_wfp_y_recibe_los_descartes`: **D7**. Este ejecutable, con la configuración de la
  instalación, dice quién es (`whoami`), lee WFP y recibe un descarte provocado.
- `si_falla_se_reinicia_con_esperas_crecientes`: la configuración, y un proceso matado que vuelve a los 5 s.
- `un_usuario_sin_administrador_no_puede_tocarlo`: ni el servicio ni sus archivos. Las mismas órdenes sí funcionan
  en una carpeta suya.
- `si_el_programa_no_arranca_como_servicio_se_deshace_todo`, `si_falta_un_programa_se_deshace_todo` e
  `instalar_dos_veces_no_rompe_lo_instalado`.
- `una_instalacion_a_medias_se_puede_quitar` y `con_el_servicio_abierto_por_otro_se_dice_y_termina_al_cerrarlo`.
- `un_servicio_ajeno_con_ese_nombre_no_se_toca`, `una_carpeta_ajena_con_ese_nombre_no_se_borra` y
  `quitarlo_no_sigue_un_enlace`.
- `regresion_un_programa_en_marcha_no_impide_quitar_el_servicio`,
  `un_usuario_con_un_archivo_abierto_no_impide_quitarlo` y `nadie_sin_administrador_impide_que_se_reinicie`.

Los demás, 15: en `rewall-sys`, 6 (`service/`); en `rewall-service`, 5; en `rewall-cli`, 1 (argumentos), y en
`tests/integration/cli.rs`, 3 (`service` con un PC falso). `cli_idiomas.rs` suma dos casos.

Ningún test de `main` ha cambiado lo que espera. `codigo_2_uso_incorrecto` falló al añadir `service` a la lista de
órdenes, y se cambió el texto del programa, no el test. Los tres sistemas falsos de los tests ganan las dos funciones
nuevas del *trait* `System`.

**Un test de esta rama se sustituyó antes de fusionar**: `con_un_programa_suyo_en_marcha_no_se_quita_a_medias`
pedía que, con `rewall.exe` en marcha, no se quitara nada. La revisión de seguridad vio que así cualquier usuario
impedía quitar el servicio, en contra de "Salida limpia" (`CLAUDE.md`). El que lo sustituye pide más: el servicio se
quita siempre, solo queda el archivo en uso y repetir la orden termina.

**Fallos puestos a propósito**: 3 (ruta sin comillas, sin recortar los privilegios y sin deshacer una instalación
fallida). Los tests los detectan todos.

## Seguridad

- ¿Crea, borra o desactiva objetos WFP? No. Los tests, solo la sesión dinámica de siempre.
- ¿Toca filtros ajenos? No.
- ¿Sigue pasando lo imprescindible (loopback, DHCP, DNS)? No cambia.
- ¿`rewall remove-all` sigue borrándolo todo? No aplica todavía.

Invariantes para `THREAT-MODEL.md` (los prepara el prompt 29):

- El servicio es LocalSystem con un solo privilegio y SID propio, y su ruta va entre comillas.
- `%ProgramFiles%` sale del registro, no de la variable de entorno. La carpeta se crea nueva y hereda sus permisos.
- Los programas se leen con las reglas de I23 (local, sin enlaces) antes de crear nada.
- Solo se borra un servicio que ejecuta el programa de ReWALL, y una carpeta que no es un enlace y que usa ese
  servicio, tiene un programa de ReWALL o está vacía.
- Un usuario sin administrador no puede impedir que se quite el servicio.
- Instalar copia los programas que hay al lado de `rewall.exe`: quien pueda cambiar uno puede cambiar el otro, que ya
  se ejecuta como administrador.

## Problemas encontrados

- **Cualquier usuario podía impedir que se quitara el servicio** (bajo), con un programa de la carpeta en marcha.
  Arreglado, con su test.
- **Una carpeta en la que solo quedaba `rewall.exe` ya no se reconocía como de ReWALL** (bajo), y no se podía
  terminar de quitar. Arreglado, con el mismo test.
- **Abrir `rewall-service.exe` en exclusiva no impide el reinicio** (hallazgo falso en Windows 11). El primer test
  no lo reproducía: Windows no hace caso de la exclusividad de quien no puede escribir el archivo. Queda como
  vigilancia, sin cambiar el programa.
- **Un test mal escrito** daba a su propio nombre por la ruta del informe, relativa, y el servicio de prueba tiene
  `System32` como carpeta actual. No llegó a escribir nada ahí (comprobado).

## Veredicto

**Se fusiona**: todas las comprobaciones pasan, no quedan restos ni hallazgos abiertos.
