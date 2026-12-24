# Informe de tests — fix/auditoria-identidad-vigilancia

- **Fecha**: 2026-12-24
- **Rama**: `fix/auditoria-identidad-vigilancia`
- **Commit probado**: `b494932`
- **Qué cambia**: prompt 34e. Arregla siete hallazgos de la auditoría de la fase 2: la identidad de un
  programa bloqueado queda atada al archivo y no a su ruta, se lee en un hilo aparte, y los avisos y el
  historial ya no esperan a que paren los descartes. El detalle de cada hallazgo está en el `FINAL-REPORT.md`
  de la auditoría, que no se sube.

## Hallazgos arreglados

| Identificador | Arreglo | Test |
| --- | --- | --- |
| `X-d274f9b37a` | La causa de una entrada del historial incluye la identidad que se enseña | `otro_archivo_en_la_misma_ruta_es_otra_entrada` |
| `F-b8df06e5cd` | Identidad desconocida si el archivo se creó o cambió después del descarte, o no es el que había al recibirlo | `un_archivo_puesto_despues_del_descarte_no_le_da_su_identidad`, `un_archivo_cambiado_mientras_espera_no_le_da_su_identidad` |
| `X-ab048f6883` | Lo que se repite desde otro archivo se explica aparte | `lo_que_se_repite_desde_otro_archivo_se_vuelve_a_explicar` |
| `F-2924274510` | La identidad en caché solo vale si el archivo es el mismo (`SystemProbe::file_stamp`) | `la_identidad_guardada_no_vale_para_otro_archivo_en_la_misma_ruta` |
| `F-ba7b69b7d6` | La identidad se lee en otro hilo y se sigue recibiendo | `mientras_se_lee_un_programa_se_sigue_recibiendo` |
| `X-4a3afc4cb4` | `tick` y `tell` también por tiempo, no solo tras una pausa | `con_descartes_sin_parar_los_avisos_y_el_historial_no_esperan` |
| `F-3f1ba352fa` | La base de los números de cada arranque es la hora por 65536 | `un_numero_no_se_reutiliza_al_reiniciar_aunque_no_se_guardara` |

Cada test se vio fallar antes de su arreglo y va en el mismo commit.

## Comprobaciones

| Comprobación | Resultado | Notas |
| --- | --- | --- |
| `cargo fmt --all -- --check` | ✅ | `scripts\check.ps1` |
| `cargo clippy --workspace --all-targets -- -D warnings` | ✅ | |
| `cargo test --workspace` | ✅ | 907 pasan, 0 fallan |
| Tests de administrador (`admin/`) | ✅ | 81 y 122 pasan, 0 fallan (dos binarios de test), sobre el código final |
| Dependencias (`security-audit`, `scan-deps.cjs --advisories`) | no aplica | `Cargo.lock` no cambia |
| Revisión de seguridad del cambio (`security-audit`, *diff review*) | ✅ | tres pasadas, `gate` 0 en las tres. Ver abajo |
| Sin restos de los tests en WFP | ✅ | 0 coincidencias de los GUID de los tests |
| Prueba manual | no aplica | el servicio de verdad lo ejercitan los tests de administrador |

### Revisión de seguridad

Toca datos de fuera (rutas del `appId`), el servicio y `unsafe` (la consulta de la huella en
`rewall-sys/src/files.rs`, con su `// SAFETY:`).

1. **Primera pasada** (la rama entera, con la *baseline* de la fase 2): tres hallazgos que habían
   introducido los propios arreglos, los tres arreglados con su test.
   - Medio: mirar el archivo de cada grupo nuevo se cobraba al tope de trabajo, y una inundación dejaba sin
     explicar los bloqueos de todos.
   - Bajo: si al recibir no había archivo, se aceptaba el que apareciera después.
   - Bajo: si el hilo aparte no traducía la ruta, el que recibe la leía sin comprobar.
2. **Segunda pasada** (esos arreglos): un bajo, arreglado: lo mirado hasta un segundo antes de un descarte
   se daba por bueno para él.
3. **Tercera pasada** (lo último): al leerla se vio que la hora de cada mirada se tomaba después de mirar; se
   corrigió y la pasada sobre el resultado no tiene hallazgos.

## Tests nuevos o modificados

- Los de la tabla de hallazgos.
- De la revisión: `una_inundacion_no_hace_mirar_el_archivo_cada_vez_ni_retrasa_a_los_demas`,
  `el_archivo_que_aparece_despues_de_recibir_no_da_su_identidad`,
  `sin_ruta_al_leer_aparte_no_se_lee_en_el_hilo_que_recibe`, `lo_mirado_antes_de_un_descarte_no_vale_para_el`.
- En Windows de verdad: `la_huella_cambia_al_tocar_el_archivo_o_poner_otro` (NTFS actualiza la hora de cambio
  al renombrar), `de_un_ejecutable_que_no_ha_cambiado_se_sabe_quien_es`, `el_hilo_lee_la_identidad_y_responde`.

No se ha cambiado lo que espera ningún test existente. Se adaptaron por dentro: las sondas falsas tienen ahora
`file_stamp`; la prueba de memoria de la caché lee la nueva forma de su mapa; y el PC falso de `watch` firma
sus programas (`v0`, `v1`…) para saber de qué archivo sale cada identidad.

## Seguridad

- No crea, borra ni desactiva objetos WFP, ni toca filtros ajenos.

## Límites que quedan

- Cambiar el archivo **entre el descarte y su recepción** (hasta un segundo) y falsificar además sus horas
  todavía da la identidad del otro archivo.
- **Sin probar**: qué `appId` da WFP de un programa renombrado en marcha. Si diera la ruta original, poner otro
  archivo en ella **antes** del descarte le daría su identidad.
- Si un antivirus o un instalador tocan el archivo justo después del bloqueo, ese bloqueo sale con la
  identidad desconocida.

## Problemas encontrados

- Ninguno fuera de los de la revisión.
