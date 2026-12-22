# Informe de tests — feat/servicio-historial

- **Fecha**: 2026-12-22
- **Rama**: `feat/servicio-historial`
- **Commit probado**: `2ecb57e`
- **Qué cambia**: el servicio guarda los bloqueos explicados en `%ProgramData%\ReWALL`, para que sobrevivan a un
  reinicio. Cada usuario puede ver solo lo suyo y lo del sistema. Todavía no hay forma de consultarlo desde fuera:
  el named pipe es de los prompts 28 y 29.

## Comprobaciones

| Comprobación | Resultado | Notas |
| --- | --- | --- |
| `cargo fmt --all -- --check` | ✅ | |
| `cargo clippy --workspace --all-targets -- -D warnings` | ✅ | También con `admin-tests` |
| `cargo test --workspace` | ✅ | 681 pasan, 0 fallan (645 en `main`) |
| Generador del logo (`scripts/logo`) | ✅ | |
| Tests de administrador (`admin/`) | ✅ | 69 pasan, 0 fallan; 8 nuevos. «NO PROBADO», como antes, el rechazo del pipe por la red (prompt 33) |
| Dependencias (`security-audit`, `scan-deps.cjs --advisories`) | ✅ | 0 avisos. `Cargo.lock` solo cambia porque `rewall-service` usa `rewall-ipc`, `serde` y `serde_json`, que ya estaban |
| Revisión de seguridad del cambio (`security-audit`, *diff review*) | ✅ | Primera vuelta, `gate` 0 con dos hallazgos bajos, arreglados (abajo); segunda, `gate` 0 sin hallazgos. Tocaba: `unsafe`, datos de fuera, el servicio y scripts de administrador. Los tests de administrador no entran en el paquete: se miraron aparte |
| Sin restos de los tests en WFP | ✅ | 0. La recogida de eventos, como estaba |
| Sin restos del servicio | ✅ | 0 servicios, claves del registro y procesos, y 0 carpetas en `%ProgramFiles%` y `%ProgramData%` |
| RAM y CPU (R35) | ✅ | Recién arrancado, 3,0 MB; después de una ráfaga, 5,0 MB; con el historial lleno (8 MB en el disco), 5,6 MB y 0,3 s de CPU al arrancar. Versión sin optimizar |

## Tests nuevos o modificados

En `rewall-service`, 27: 19 del historial (`history/tests.rs`) con un disco y un reloj falsos, escritos antes que él;
7 del bucle, y 1 de borrar los archivos. Lo que piden:

- Lo guardado sigue igual al reiniciar, y un programa que reintenta es una sola entrada, vaya a donde vaya.
- El archivo cortado en cualquier punto y las líneas corruptas: se salta y se cuenta solo lo roto.
- El disco lleno: se sigue viendo todo, y se escribe cuando hay sitio. La memoria tiene tope.
- Nunca más de 10 MB, ni un momento, y a los 30 días desaparece también del disco.
- Un usuario con 12 000 programas inventados no echa el historial de otro.
- El reloj dos años hacia atrás, o una hora: no se pierde nada y se sigue escribiendo.
- Páginas que no cambian mientras se leen, y quién ve qué (D19).

En `rewall-sys`, 7: 6 de la carpeta privada y 1 de dónde está `%ProgramData%`. En `rewall-diag`, 2: los descartes de
dos usuarios no se juntan, y lo que dice `status`.

En `tests/admin/historial.rs`, 8:

- `el_historial_sigue_ahi_al_reiniciar_el_servicio`: 50 conexiones bloqueadas, reiniciar y 10 más son una entrada.
- `un_usuario_no_entra_en_la_carpeta_del_historial`: 9 intentos de un proceso sin administrador, con el servicio en
  marcha y parado. Los 9 funcionan en una carpeta suya y ninguno en esta. La ACL se le pregunta a `Get-Acl`.
- `la_carpeta_que_creo_antes_un_usuario_no_se_usa_ni_se_borra` y `un_enlace_a_otra_carpeta_no_se_sigue`.
- `con_otros_permisos_no_se_usa_pero_al_quitarlo_se_borra`, `una_desinstalacion_cortada_se_termina_repitiendo_la_orden`,
  `con_el_historial_lleno_gasta_poco` y
  `regresion_la_carpeta_de_otro_programa_no_se_borra_al_desinstalar`.

**Ningún test de `main` ha cambiado lo que espera.** Los que hacen de `Listener` tienen sus métodos nuevos, y el
mensaje de estado de `rewall-ipc` lleva además el historial.

De los tests nuevos, dos se corrigieron porque el dato estaba mal escrito (una ruta que no era la que se quería probar,
y un espacio detrás del punto final), sin cambiar lo que piden. Otro tenía razón y se arregló el programa: si al arrancar un archivo no se
dejaba leer, un bloqueo nuevo podía llevar el número de uno de los suyos.

**Fallos puestos a propósito**: 12. Los tests detectaron 11 y dejaron pasar uno, reutilizar los números de un historial
vaciado: se añadió `un_numero_no_se_reutiliza`, que lo detecta.

## Seguridad

- ¿Crea, borra o desactiva objetos WFP? No.
- ¿Toca filtros ajenos? No.
- ¿Sigue pasando lo imprescindible (loopback, DHCP, DNS)? No cambia.
- ¿`rewall remove-all` sigue borrándolo todo? No aplica todavía. `rewall service uninstall` borra el historial.

Invariantes para `THREAT-MODEL.md` (los prepara el prompt 29):

- La carpeta se crea con su dueño y su ACL de una vez; si ya existe, solo se usa con el dueño y la ACL exactos y sin
  ser un enlace, y se mantiene abierta sin dejar que se borre ni cambie de nombre
  (`crates/rewall-sys/src/private_folder.rs` `PrivateFolder::open_or_create`).
- Al desinstalar solo se borra entera la que es de ReWALL sin duda
  (`crates/rewall-service/src/history/storage.rs` `remove`).
- Un usuario ve solo sus entradas y las del sistema; sin SID, solo el administrador
  (`crates/rewall-service/src/history/mod.rs` `Viewer::sees`, `history/record.rs` `Owner::of`).
- 10 MB en el disco y 2 MiB en memoria; si falta sitio, sale lo del usuario que más ocupa (`make_room`, `trim_memory`).
- Activo nuevo: el historial de cada usuario, con las rutas de sus programas.
- G1: `rewall-service` también prohíbe `unsafe`.
- **Límite conocido**: cualquier usuario puede crear la carpeta antes que ReWALL y dejarlo sin historial en el disco. Se
  dice en `status`.

## Problemas encontrados

- **Los descartes de dos usuarios con el mismo programa se contaban juntos** (D19), desde antes de esta rama: cada uno
  habría visto las veces del otro, o el segundo no habría visto nada. Ahora el usuario es parte del grupo
  (`los_descartes_de_dos_usuarios_no_se_juntan`). En `why --watch` salen también por separado.
- **Al desinstalar se podía borrar la carpeta de otro programa** (bajo, W7): bastaba con que fuera de Administradores, y
  un usuario puede darle el nombre de la de ReWALL a una que le dejen modificar. Test de administrador
  `regresion_la_carpeta_de_otro_programa_no_se_borra_al_desinstalar`.
- **Escribir el historial no contaba en el tope de trabajo** (bajo, W5): test
  `regresion_escribir_el_historial_cuenta_en_el_tope_de_trabajo` (35,9 s de trabajo en 100 s; ahora, menos de 13).
- **Si no se podía saber qué archivos había al arrancar, se podía escribir encima de uno** (sin atacante): ahora sigue
  solo en memoria. Test `si_no_se_sabe_que_hay_en_la_carpeta_no_se_escribe_en_ella`.
- **Para el prompt 28**: una explicación puede nombrar programas de otros usuarios (las condiciones del filtro y los
  ejemplos de programas con permiso). Hoy nadie sin administrador llega al historial; hay que quitarlo antes de
  mandarlo por el pipe. Está escrito en ese prompt.

## Veredicto

**Se fusiona**: todas las comprobaciones pasan, no quedan restos ni hallazgos abiertos.
