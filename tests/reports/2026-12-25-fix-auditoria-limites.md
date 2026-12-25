# Informe de tests — fix/auditoria-limites

- **Fecha**: 2026-12-25
- **Rama**: `fix/auditoria-limites`
- **Commit probado**: `d094801`
- **Qué cambia**: arregla los 8 hallazgos de límites de memoria, tiempo y pila de la auditoría de la fase 2
  (`F-9c4ae94c37`, `F-a3d869a183`, `F-c6a9de500f`, `F-e8dfba54e0`, `F-325e2a0e76`, `F-6791715b70`,
  `F-42800e870d` y `F-8325c7f489`).

## Comprobaciones

| Comprobación | Resultado | Notas |
| --- | --- | --- |
| `cargo fmt --all -- --check` | ✅ | |
| `cargo clippy --workspace --all-targets -- -D warnings` | ✅ | |
| `cargo test --workspace` | ✅ | 966 pasan, 0 fallan |
| Tests de administrador (`admin/`) | ✅ | 83 y 130 pasan, 0 fallan. Sin probar, como antes: el rechazo de una conexión por la red |
| Dependencias (`security-audit`, `scan-deps.cjs --advisories`) | no aplica | `Cargo.lock` no cambia |
| Revisión de seguridad del cambio (`security-audit`, *diff review*) | ✅ | Primera pasada: `gate` 0, un hallazgo `low` propio (las rutas de programa de más de 1024 caracteres dejaban de comprobarse), arreglado. Segunda pasada: `gate` 0, sin hallazgos. Los tests van fuera del paquete |
| Sin restos de los tests en WFP | ✅ | 0 coincidencias, y 0 del servicio, el pipe, la interfaz, los certificados y la recogida de eventos |
| Prueba manual | no aplica | |

## Tests nuevos o modificados

- `rewall-netsh`: `una_clave_de_capa_enorme_se_rechaza`, `ninguna_clave_que_se_copia_puede_ser_enorme`,
  `too_deep_nesting_is_rejected`, `too_many_cdata_sections_are_rejected`.
- `rewall-model`: `los_nombres_enormes_se_recortan`.
- `rewall-diag`: `juntar_excepciones_distintas_no_es_cuadratico`,
  `status_no_multiplica_nombres_ni_pruebas_por_subcapa`,
  `status_convierte_cada_nombre_una_sola_vez_al_ordenar`,
  `los_grupos_de_excepciones_tienen_tope_y_no_copian_claves_enormes`,
  `un_programa_de_ruta_larga_que_existe_sigue_contando`.

Ningún test existente, fixture ni golden se ha cambiado.

## Seguridad

- No crea, borra ni desactiva objetos de WFP, y no toca filtros ajenos.
- Límites nuevos, medidos contra datos reales (fixture de amwall y la copia del 2026-12-18): nombres de
  hasta 141 caracteres (tope 512), descripciones de 260 (1024) y claves de 49 bytes (256). Los tests de
  administrador leen una copia real de Windows 11 con ellos puestos.
- La `subLayerKey` es la única clave sin tope: no se copia por filtro, un test anterior usa una de 10 000
  caracteres, y al citarla se recorta.

## Problemas encontrados

- El hallazgo de la revisión de la tabla de arriba.
- El commit `e39f371` no compila por sí solo (un tipo); lo arregla el siguiente, `849ace3`.

## Veredicto

**Se fusiona.**
