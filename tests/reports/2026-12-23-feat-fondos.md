# Informe de tests — feat/fondos

- **Fecha**: 2026-12-23
- **Rama**: `feat/fondos`
- **Commit probado**: `f3e7480`
- **Qué cambia**: página «Apariencia» en la ventana (siete fondos quietos de D25 y cuatro temas), Mica con el
  fondo de Windows, ajustes por usuario y su borrado al desinstalar (prompt 32b).

## Comprobaciones

| Comprobación | Resultado | Notas |
| --- | --- | --- |
| `cargo fmt --all -- --check` | ✅ | |
| `cargo clippy --workspace --all-targets -- -D warnings` | ✅ | también con `--all-features` |
| `cargo test --workspace` | ✅ | 872 pasan, 0 fallan, 0 ignorados |
| Tests de administrador (`admin/`) | ✅ | 81 pasan, 0 fallan. Sin probar en este PC: el rechazo de una conexión por la red (va en el prompt 33) |
| Dependencias (`security-audit`, `scan-deps.cjs --advisories`) | ✅ | 567 paquetes; 7 avisos, todos de crates sin mantenimiento (ninguna vulnerabilidad), los mismos de antes |
| Revisión de seguridad del cambio (`security-audit`, *diff review*) | ✅ | `gate` 0. Un hallazgo bajo, arreglado con test (la ventana elevada escribía en la carpeta que dijera `HKCU`); la revisión del arreglo, sin hallazgos. El paquete del código de `rewall-ui` no se releyó entero: se revisó según se escribió |
| Sin restos de los tests en WFP | ✅ | 0 coincidencias; tampoco quedan certificados, pipes, servicios, interfaz ni ajustes |
| Prueba manual | ✅ | cada fondo en oscuro, claro y sin OpenGL (`winit-software`), Mica con la ventana activa, contraste alto e inglés simulados, tamaño mínimo y 200 %, teclado y árbol de UI Automation, elegir y reabrir |

## Medido (60 s por fondo, `release`, 1040 x 760, ventana abierta)

| Fondo | CPU | GPU | *Working set* | Privada |
| --- | --- | --- | --- | --- |
| `muro` | 0 ms | 0 ms | 94,7 MB | 105,4 MB |
| `radar` | 0 ms | 0 ms | 92,3 MB | 100,3 MB |
| `rejilla` | 0 ms | 0 ms | 89,6 MB | 97,0 MB |
| `circuito` | 16 ms | 0 ms | 92,0 MB | 99,5 MB |
| `lluvia` | 16 ms | 0 ms | 102,8 MB | 113,6 MB |
| `terminal` | 0 ms | 0 ms | 90,0 MB | 95,9 MB |
| `sistema` | 0 ms | 0 ms | 88,9 MB | 90,8 MB |

16 ms es un solo tic del reloj: ninguno gasta CPU en reposo. La ventana no entra en R35 (servicio y bandeja);
la bandeja no cambia.

## Tests nuevos o modificados

- `rewall-ui` `settings`: ida y vuelta, ausente, nombre fuera de la lista, malformado, versión posterior,
  enorme, enlace y ruta de red.
- `rewall-ui` `backgrounds`: ningún tamaño rompe ni crece sin fin, cada fondo es siempre igual, el muro son
  escudos, y un fallo deja el fondo liso.
- `rewall-ui` `palette`: contraste de los cinco juegos de colores, también con cada color de dibujo y Mica
  debajo de las tarjetas; qué colores salen de cada ajuste.
- `rewall-sys`: borrar de una carpeta sin seguir enlaces, perfiles del PC, carpeta propia desde `HKLM`,
  `set_mica` sin ventana.
- `tests/admin/servicio.rs`: desinstalar quita también los ajustes (se amplió
  `la_interfaz_arranca_con_la_sesion_y_al_quitar_se_cierra_y_no_queda_nada`).

Ningún test existente se ha rebajado. El de textos (`ningun_texto_en_ingles_es_igual_que_el_espanol…`) falló
con «Radar», «Terminal», «Windows» y «Hacker»: se cambiaron las etiquetas, no el test.

## Seguridad

- No crea, borra ni desactiva objetos WFP.
- Al desinstalar, un administrador borra un archivo en el perfil de cada usuario, sin seguir enlaces.

## Problemas encontrados

- Al elegir con el teclado, las miniaturas se recreaban y se perdía el foco: arreglado.
- Al volver de «Apariencia» no quedaba foco: vuelve al botón.
- El hallazgo de la revisión (arriba).

## Sin probar

Windows 10 (prompt 33), un lector de pantalla real, contraste alto y Windows en inglés de verdad.

## Veredicto

**Se fusiona.** El usuario delegó el visto bueno del aspecto («decide lo que veas mejor», no iba a estar para contestar): las capturas se le enviaron y están en `Escritorio\ReWALL-capturas`; lo que pida cambiar va en un prompt nuevo.
