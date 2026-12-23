# Informe de tests — feat/bandeja

- **Fecha**: 2026-12-23
- **Rama**: `feat/bandeja`
- **Commit probado**: `3b64f90`
- **Qué cambia**: `rewall-ui.exe`, el icono de bandeja con su menú, y `rewall service install` y `uninstall`
  con él.

## Comprobaciones

| Comprobación | Resultado | Notas |
| --- | --- | --- |
| `cargo fmt --all -- --check` | ✅ | |
| `cargo clippy --workspace --all-targets -- -D warnings` | ✅ | |
| `cargo test --workspace` | ✅ | 779 pasan, 0 fallan |
| Tests de administrador (`admin/`) | ✅ | 80 más 107 de integración, 0 fallan. No probado: el rechazo por la red (SMB deshabilitado; prompt 33) |
| Dependencias (`security-audit`) | ✅ | 67 crates públicos, 0 avisos. Cambia `Cargo.lock` solo por `rewall-ui` y por usar `windows-core`, que ya estaba |
| Revisión de seguridad del cambio (`security-audit`, *diff review*) | ✅ | 1.ª pasada: `gate` 0 y 1 hallazgo bajo, arreglado. 2.ª: `gate` 0, sin hallazgos |
| Sin restos de los tests en WFP | ✅ | 0 coincidencias; tampoco servicios, pipes, carpetas, procesos, certificados, arranques ni iconos apuntados |
| Prueba manual | ✅ | ver abajo |

## Prueba manual (ReWALL instalado en este PC y quitado al acabar)

| Qué | Resultado |
| --- | --- |
| Servicio en marcha | «ReWALL: Funcionando» |
| Servicio parado | «El servicio está parado»; al arrancarlo, «Funcionando» en 4 s |
| Servicio suspendido (colgado) | «El servicio no responde» en 9 s; al reanudarlo, «Funcionando» en 22 s |
| Bloqueo real de prueba (`examples/provocar.rs`) | «1 bloqueo nuevo»; al cerrar el menú, «Funcionando» |
| UI Automation | menú «ReWALL», el estado, «Abrir ReWALL» (desactivado) y «Salir», con foco; «Salir» invocado cierra la bandeja |
| Capturas | menú con acrílico en oscuro y en claro; menú e iconos a 100, 150 y 200 % dibujados aparte |
| Consumo (R35) | 11,4 MB (1,4 de *working set* privado); 17,3 tras abrir el menú, sin crecer en diez veces; 16 ms de CPU en 60 s |
| `rewall service uninstall` | sin servicio, proceso, carpeta, historial, arranque ni icono apuntado |

Sin probar: Windows 10, un lector de pantalla de verdad, el reinicio del Explorador (solo su mensaje
`TaskbarCreated`) y el teclado desde el propio icono.

## Tests nuevos o modificados

- `rewall-ui`: estados, textos en los dos idiomas, esperas de reconexión y comprobación, con un servicio y un
  reloj falsos (16). `tests/carga.rs`: solo DLL de System32, con DLL falsas al lado, y manifiesto e icono
  dentro; sin `/DEPENDENTLOADFLAG` fallan. `tests/servicio_falso.rs`: la conexión real por un pipe.
- `rewall-sys::ui` y `ui_setup`: el `.ico`, el menú que se pinta y se lee, el icono que se cambia o se pone,
  la instancia única, los iconos apuntados (enlaces del registro, entradas que no se dejan borrar) y cerrar
  solo el programa instalado.
- `admin/servicio.rs`: la interfaz arranca con la sesión, al quitar se cierra sola y no queda nada; un
  arranque ajeno no se toca.
- Tests existentes, solo más exigentes: la instalación de prueba copia `rewall-ui.exe` y mira que no quede su
  arranque, `integration/textos.rs` mira también `rewall-ui`, y `run-admin-tests.ps1` busca restos de la
  interfaz.

## Seguridad

- ¿Crea, borra o desactiva objetos WFP? No (la prueba manual usó el filtro dinámico de los tests).
- ¿Toca filtros ajenos? No.
- ¿Sigue pasando lo imprescindible? Sí: no crea filtros.
- ¿`rewall remove-all` sigue borrándolo todo? Aún no existe (fase 3).
- Puntos de la lista de `CLAUDE.md`: `unsafe` nuevo (`rewall_sys::ui` y `ui_setup`), avisos que llegan por el
  pipe, registro, procesos terminados con `SeDebugPrivilege` y los tests de administrador (leídos aparte: el
  paquete de la skill no los lleva).
- `THREAT-MODEL.md`: S12, I78–I84 y añadidos, con `(assumed)` hasta que los revise el usuario.

## Problemas encontrados

Todos arreglados, cada uno con un test que primero fallaba:

- **Al quitar, borrar el icono apuntado seguía enlaces del registro** (antes de la revisión con la skill): un
  usuario podía hacer que el administrador que desinstala borrara claves de otro sitio.
- **Un usuario podía hacer fallar la desinstalación** con una clave dentro de su entrada (hallazgo bajo de la
  skill).
- El icono dejaba de actualizarse si Windows reenviaba `TaskbarCreated` al cambiar la escala.
- La «×» del icono de parado se veía a cuadros desde 24 px.
- La limpieza de emergencia del test habría cerrado cualquier `rewall-ui.exe` del PC (no llegó a pasar).

## Veredicto

**Se fusiona**, porque todo pasa y lo encontrado está arreglado.
