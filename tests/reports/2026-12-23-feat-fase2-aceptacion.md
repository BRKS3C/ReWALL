# Informe de tests — feat/fase2-aceptacion (aceptación de la fase 2)

- **Fecha**: 2026-12-23
- **Rama**: `feat/fase2-aceptacion`
- **Commit probado**: `b4efef1`
- **Qué cambia**: la biblioteca de C va dentro de los `.exe` (en un Windows recién instalado no arrancaban) y
  la miniatura de la lluvia se ve sin OpenGL. El resto es la aceptación de CA7 a CA13 (prompt 33).

## Criterios de aceptación

Windows 11 Pro (26300, español) y Windows 10 Pro 22H2 (19045.2965, inglés) en VirtualBox sin 3D, es decir,
sin OpenGL. ReWALL instalado con `rewall service install`, en `release`.

| Criterio | Resultado | Cómo |
| --- | --- | --- |
| CA7 un solo aviso | ✅ | tests de administrador en los dos; instalado: 20 intentos, un aviso que pone «20 times»; 41 programas a la vez, un resumen y una entrada por programa |
| CA8 historial | ✅ | tests de administrador en los dos (reinicio, límite, permisos). Dos usuarios **a la vez** contra el servicio de verdad: sin probar (solo con un transporte falso) |
| CA9 solo la interfaz | ✅ | tests de administrador en los dos. **El rechazo por la red, probado por primera vez** (Windows 10: `desde_la_red_no_se_conecta_nadie` pasa) |
| CA10 consumo | ✅ | abajo |
| CA11 idioma | ✅ | español en Windows 11 (ventana, avisos, menú, CLI) e inglés en Windows 10 (lo mismo) |
| CA12 aspecto | ✅ | bandeja, avisos y ventana en claro y oscuro en los dos, y cada fondo en Windows 10 sin OpenGL. Capturas en `Escritorio\ReWALL-capturas`; el usuario delegó el visto bueno |
| CA13 salida limpia | ✅ | en los dos, el resumen de antes y el de después son iguales (servicio, carpetas, claves, arranque, iconos, procesos, ajustes del usuario), la recogida de eventos queda como estaba y no hay objetos WFP |

### CA10: servicio y bandeja en reposo (Windows 11, `release`)

| Cuándo | Servicio: *working set* / privada / CPU acumulada | Bandeja: lo mismo |
| --- | --- | --- |
| 2 min después de instalar | 12,7 MB / 3,2 MB / 141 ms | 14,8 MB / 2,9 MB / 16 ms |
| 30 min en reposo después | 12,9 MB / 3,5 MB / 234 ms | 15,1 MB / 2,9 MB / 31 ms |
| Tras 2000 conexiones y 40 programas bloqueados | 15,2 MB / 4,1 MB / 406 ms | 5,7 MB / 3,6 MB / 63 ms |
| 60 s después | 15,3 MB / 4,3 MB / 406 ms | 2,9 MB / 3,5 MB / 78 ms |

En los 30 min, el servicio gastó 93 ms (0,005 % de un núcleo) y la bandeja 15 ms. En Windows 10, recién
reiniciado: servicio 7,9 MB y bandeja 9,7 MB.

## Comprobaciones

| Comprobación | Resultado | Notas |
| --- | --- | --- |
| `cargo fmt --all -- --check` | ✅ | |
| `cargo clippy --workspace --all-targets -- -D warnings` | ✅ | |
| `cargo test --workspace` | ✅ | 875 pasan, 0 fallan |
| Tests de administrador (`admin/`), Windows 11 | ✅ | 81 pasan, 0 fallan |
| Tests en Windows 10 | ⚠️ | ver «Windows 10» |
| Dependencias | no aplica | `Cargo.lock` no cambia |
| Revisión de seguridad del cambio | ✅ | *diff review*: `gate` 0, sin hallazgos |
| Sin restos de los tests en WFP | ✅ | 0 en WFP, certificados, pipe, servicio, interfaz y recogida de eventos |

### Windows 10

Los ejecutables de prueba se compilaron en Windows 11 y se copiaron a la VM en la misma ruta.

- Unitarios e integración: pasan todos menos **9 que dan por hecho el PC de desarrollo** (no son fallos del
  programa): tres de `live_probe` (`este_pc_…`: `harddiskvolume2` es C: y amwall desinstalado), cuatro de
  firma (esperan que `curl.exe` lleve la firma dentro; en Windows 10 va por catálogo), el de la carpeta que
  distingue mayúsculas (`fsutil` no lo permite sin WSL) y el de Windows en español.
- Administrador: 79 de 81 a la primera. `un_mui_de_otro_certificado…` pide un Windows que no esté en inglés.
  `la_interfaz_arranca_con_la_sesion…` chocó con una clave volátil que dejó una prueba unitaria ejecutada antes
  (en Windows 10 `NotifyIconSettings` no existe): tras reiniciar, pasa. `nadie_sin_administrador_impide_que_se_reinicie`
  pasa: allí tampoco hace falta cambiar los permisos del programa.

## Tests nuevos o modificados

- `arranca_en_un_windows_limpio` (en `rewall-cli`, `rewall-service` y `rewall-ui`): ningún `.exe` pide las DLL
  de Visual C++. Fallaban los tres antes del arreglo.
- El lector de PE de `rewall-ui/tests/carga.rs` pasa a `tests/support/pe.rs`, sin cambios en lo que comprueba.

Ningún test existente se ha rebajado.

## Problemas encontrados

- **Los `.exe` no arrancaban en un Windows recién instalado** (pedían `VCRUNTIME140.dll`): arreglado.
- Miniatura de «Lluvia» casi vacía sin OpenGL: arreglada.

## Para que lo mire el usuario

- Los 9 tests de Windows 10 y los 2 de administrador que solo valen en el PC de desarrollo: ¿se hacen
  portables? Cambiar lo que esperan necesita su aprobación.
- En Windows 10, la prueba unitaria `al_olvidar_un_icono_no_se_sigue_un_enlace_del_registro` deja claves
  volátiles en `HKCU` hasta reiniciar (solo en el PC donde se ejecutan los tests).
- En Windows 10, Windows guarda su propia memoria de iconos de bandeja (`TrayNotify`): ReWALL no la toca.

## Sin probar

Un lector de pantalla real, contraste alto real, dos usuarios a la vez, una escala distinta del 100 % en
Windows 10 y que el servicio vuelva si BFE se cae de verdad.

## Veredicto

**Se fusiona.** La fase 2 cumple CA7 a CA13. Lo que queda por probar no bloquea; el visto bueno del aspecto y los tests que solo valen en el PC de desarrollo quedan para el usuario.
