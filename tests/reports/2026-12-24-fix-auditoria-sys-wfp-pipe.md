# Informe de tests — fix/auditoria-sys-wfp-pipe

- **Fecha**: 2026-12-24
- **Rama**: `fix/auditoria-sys-wfp-pipe`
- **Commit probado**: `2cac4b6`
- **Qué cambia**: arregla los cinco hallazgos del prompt 34h (auditoría de la fase 2): WFP, named
  pipe y procesos de `rewall-sys`.

| Hallazgo | Arreglo |
| --- | --- |
| `X-11f2cdb088` | Los nombres, descripciones y `serviceName` de WFP se recortan a 1024 unidades UTF-16, con `…`. |
| `F-3ba5e5c04c` | En la cola de la suscripción, un programa de un usuario no pasa de 1/4 y un usuario de 1/2, en eventos y en bytes. |
| `F-76ce55b268` | Si `rewall-ui.exe` no se puede abrir, se reintenta cada 250 ms y `rewall status` lo dice; la instalación la tiene cogida hasta que arranca el servicio, que la coge antes de decir que ha arrancado. |
| `F-82b5d67a56` | La ventana se abre con la interfaz instalada en `%ProgramFiles%\ReWALL`; sin instalación, solo si el `.exe` tiene un único nombre. |
| `F-201e20371f` | Un sustituto UTF-16 suelto en un `appId` pasa a `?`, que ningún nombre admite, igual en eventos y en filtros. |

## Comprobaciones

| Comprobación | Resultado | Notas |
| --- | --- | --- |
| `cargo fmt --all -- --check` | ✅ | con `scripts\check.ps1` |
| `cargo clippy --workspace --all-targets -- -D warnings` | ✅ | también con `--features admin-tests` |
| `cargo test --workspace` | ✅ | 936 pasan, 0 fallan |
| Tests de administrador (`admin/`) | ✅ | 83 de administrador y 122 de integración pasan, 0 fallan |
| Dependencias (`security-audit`, `scan-deps.cjs --advisories`) | no aplica | `Cargo.lock` no cambia |
| Revisión de seguridad del cambio (`security-audit`, *diff review*) | ✅ | ver abajo |
| Sin restos de los tests en WFP | ✅ | 0 coincidencias; tampoco certificados, pipes, servicios, interfaz ni cambios en la recogida de eventos |
| Prueba manual | no aplica | no se probó a mano abrir la ventana desde la bandeja instalada ni el aviso de `status` |

**NO PROBADO** (de siempre en este PC): el rechazo de una conexión por la red y dos usuarios a la vez
contra el servicio.

### Revisión de seguridad

*Diff review* con la *baseline* de la fase 2. Puntos de `CLAUDE.md` que tocaba: `unsafe`, datos de
fuera (eventos y objetos de WFP), named pipe y verificación del cliente.

- Primera pasada: `gate` 0, **un hallazgo bajo**, introducido por este cambio: la cuota por programa
  era común a todos los usuarios, así que uno podía llenar la de `curl.exe` y hacer perder los de los
  demás. Test que falla, arreglado en `846c11e`.
- Segunda pasada: `gate` 0, **0 hallazgos**. Conocido y ya visto: `F-63ca7044e4` (clasificado "no es
  de seguridad"): dos rutas con sustitutos distintos siguen dando el mismo texto, aunque ahora ese
  texto ya no puede ser el de ningún archivo.
- `THREAT-MODEL.md`: cambian I56 e I96, con `(assumed)`; **los tiene que revisar el usuario**.

## Tests nuevos o modificados

Cada test nuevo se vio fallar antes de su arreglo.

- `un_texto_enorme_de_wfp_se_recorta`: nombre, descripción y servicio quedan muy por debajo del tope
  del protocolo, sin partir un par de sustitutos.
- `un_programa_solo_no_llena_la_cola_de_los_demas`, `un_usuario_con_muchos_programas_no_llena_la_cola`,
  `un_programa_solo_no_agota_los_bytes_de_la_cola`,
  `un_usuario_no_gasta_la_parte_de_otro_en_un_programa_comun`: el reparto de la cola.
- `una_interfaz_acaparada_al_arrancar_se_coge_en_cuanto_se_suelta`,
  `status_dice_si_no_se_ha_podido_coger_la_interfaz`, `status_dice_si_la_interfaz_no_esta_cogida`,
  `un_programa_recien_escrito_no_se_puede_acaparar`.
- `no_se_lanza_el_nombre_de_un_enlace_duro`.
- `un_app_id_mal_formado_no_nombra_otro_archivo`.

**Test existente cambiado**: `un_app_id_raro_no_rompe_nada` esperaba `a\u{FFFD}b` para un `appId` con
un sustituto suelto, que era justo el fallo de `F-201e20371f` (U+FFFD vale en un nombre de archivo).
Ahora espera `a?b`. **Aprobado por el usuario el 2026-12-24.** En otros tests solo se ha añadido lo que
pedían los tipos nuevos para compilar (`ui_unheld`, la capacidad de la cola); no cambia lo que esperan.

## Seguridad

- ¿Crea, borra o desactiva objetos WFP? No.
- ¿Toca filtros ajenos? No.
- ¿Sigue pasando lo imprescindible (loopback, DHCP, DNS)? Sí: no se escriben filtros.
- ¿`rewall remove-all` sigue borrándolo todo? No cambia (aún no existe).

## Problemas encontrados

El hallazgo bajo de la revisión, arreglado. Límites que quedan:

- Quien tenga `rewall-ui.exe` en exclusiva sin soltarla sigue impidiendo silenciar hasta que la
  suelte; ahora `status` lo dice.
- En la cola, los descartes sin programa ni usuario no tienen cuota, y dos cuentas a la vez pueden
  ocuparla entera.
- De WFP solo se recortan nombres, descripciones y `serviceName`: los valores de las condiciones
  (textos, SDDL, un `ALE_APP_ID` de más de 64 KiB) siguen enteros.
- Sin ReWALL instalado, la bandeja compilada en `target\` no abre la ventana (cargo deja dos enlaces
  duros): `rewall-ui.exe --window`.

## Veredicto

**Se fusiona**: los cinco hallazgos tienen su test en verde, pasan las comprobaciones y la revisión no
deja nada abierto.
