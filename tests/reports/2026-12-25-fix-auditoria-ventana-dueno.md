# Informe de tests — fix/auditoria-ventana-dueno

- **Fecha**: 2026-12-25
- **Rama**: `fix/auditoria-ventana-dueno`
- **Commit probado**: `fbaf737`
- **Qué cambia**: arregla los 3 hallazgos de la auditoría de la fase 2 sobre la ventana y el dueño de un filtro
  (prompt 34j).

## Comprobaciones

| Comprobación | Resultado | Notas |
| --- | --- | --- |
| `cargo fmt --all -- --check` | ✅ | |
| `cargo clippy --workspace --all-targets -- -D warnings` | ✅ | también con `--features admin-tests` |
| `cargo test --workspace` | ✅ | 956 pasan, 0 fallan |
| Tests de administrador (`admin/`) | ✅ | 83 y 130 pasan, 0 fallan. Pasados porque cambian archivos de `rewall-sys` que usa el servicio. Sin probar, como antes: el rechazo de una conexión por la red (error 31 en este PC) |
| Dependencias | no aplica | no cambió `Cargo.lock` |
| Revisión de seguridad del cambio (*diff review*) | ✅ | ver abajo |
| Sin restos de los tests en WFP | ✅ | 0 coincidencias; tampoco de certificados, pipe, servicio, interfaz ni recogida de eventos |
| Prueba manual | no aplica | los tests cubren la selección de la ventana y el guardado sobre un disco real |

## Hallazgos de la auditoría

| Identificador | Qué pasa ahora |
| --- | --- |
| `F-30594b319b` | La ventana fija la entrada que enseña: un bloqueo que llega no cambia el panel ni a quién silencia el botón |
| `F-9ffbfe630a` | Guardar los ajustes abre la carpeta sin seguir enlaces, la mantiene abierta y borra, crea y renombra relativo a su handle (`rewall_sys::ProfileFolder`) |
| `F-bce9c59602` | Un servicio declarado que no existe ya no basta para «no instalado» si quedó sin comprobar un programa de sus filtros: sale «no se sabe», o «probablemente no» con otra ausencia comprobada |

Sobre `F-bce9c59602`: la regla anterior estaba documentada y probada, y el informe
`2026-12-20-feat-fase1-aceptacion.md` la daba por refutada. **El usuario decidió el 2026-12-25 cambiarla**.

Un cambio de comportamiento: si alguna carpeta del camino a `%LOCALAPPDATA%\ReWALL` es un enlace, los ajustes
ya no se guardan y la ventana lo dice. Antes se guardaban, pero no se volvían a leer.

## Tests nuevos o modificados

- `un_bloqueo_nuevo_no_cambia_el_que_se_esta_viendo` (`browse/tests.rs`).
- `un_enlace_en_una_carpeta_de_arriba_tampoco_se_sigue`,
  `si_la_carpeta_se_cambia_por_un_enlace_a_media_escritura_no_se_toca_fuera` y
  `si_la_carpeta_vacia_se_convierte_en_enlace_a_media_escritura_no_se_toca_fuera` (`settings.rs`).
- Cuatro tests de `ProfileFolder` (`rewall-sys/src/profile_folder.rs`).
- `caso_d_no_con_su_servicio_ausente_y_un_programa_sin_comprobar` (`rewall-diag/src/tests.rs`).

**Un test existente cambiado, con aprobación del usuario (2026-12-25)**:
`decision_un_programa_propio_sin_comprobar` esperaba «no instalado» con el servicio ausente y un programa sin
comprobar, justo lo que describe el hallazgo (contra I13 y W2 de `THREAT-MODEL.md`). Ahora espera «no se
sabe» y comprueba además los casos de alrededor.

## Seguridad

No crea, borra ni toca objetos de WFP. Toca de la lista de `CLAUDE.md`: `unsafe` de `rewall-sys` (el
renombrado, con `NtSetInformationFile`), escritura en una carpeta que controla otro programa y lo que decide
si se ofrece borrar un filtro ajeno (ahora solo más estricto).

*Diff review* con la *baseline* de la fase 2, en
`%LOCALAPPDATA%\security-audit\ReWALL\2026-12-25-fix-auditoria-ventana-dueno\`: `gate` 0, sin hallazgos. Pidió
dos cambios en el modelo de amenazas (la ruta nueva de S14 y el texto de I100), aplicados con `(assumed)`
para que los revise el usuario.

## Problemas encontrados

Ninguno.

## Veredicto

**Se fusiona.**
