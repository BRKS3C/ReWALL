# Informe de tests — feat/servicio-descartes

- **Fecha**: 2026-12-22
- **Rama**: `feat/servicio-descartes`
- **Commit probado**: `485580a`
- **Qué cambia**: el servicio recibe los descartes de WFP y explica cada grupo una vez, y enciende la recogida de
  eventos si está apagada; al quitar ReWALL queda como estaba.

## Comprobaciones

| Comprobación | Resultado | Notas |
| --- | --- | --- |
| `cargo fmt --all -- --check` | ✅ | |
| `cargo clippy --workspace --all-targets -- -D warnings` | ✅ | También con `admin-tests` |
| `cargo test --workspace` | ✅ | 645 pasan, 0 fallan (612 en `main`) |
| Generador del logo (`scripts/logo`) | ✅ | |
| Tests de administrador (`admin/`) | ✅ | 61 pasan, 0 fallan; 5 nuevos. «NO PROBADO», como antes, el rechazo del pipe por la red (prompt 33) |
| Dependencias (`security-audit`, `scan-deps.cjs --advisories`) | ✅ | 0 avisos. `Cargo.lock` solo cambia porque `rewall-service` usa `rewall-diag` |
| Revisión de seguridad del cambio (`security-audit`, *diff review*) | ✅ | Primera vuelta, `gate` 0 con un hallazgo bajo, arreglado (abajo); segunda, `gate` 0 sin hallazgos. Tocaba: `unsafe`, datos de fuera, el servicio, escribir en WFP y scripts de administrador. Los tests de administrador y `run-admin-tests.ps1` no entran en el paquete: se leyeron aparte |
| Sin restos de los tests en WFP | ✅ | 0. La recogida de eventos, como estaba (`netevents=on`, palabras clave `0x23`) |
| Sin restos del servicio | ✅ | 0 servicios, claves del registro, carpetas y procesos |
| RAM y CPU (R35) | ✅ | Abajo |

## RAM y CPU (R35)

Versión `release`, instalada con `rewall service install` en este PC (622 filtros) y quitada después. RAM: *working
set* privado, la del Administrador de tareas. CPU: de un núcleo.

| Momento | RAM | CPU |
| --- | --- | --- |
| En reposo, 40 s | 2,9 MB | 0,04 % |
| Durante una ráfaga (2000 conexiones y 40 programas distintos), 24 s | 4,6 MB al final; pico del *working set* entero, 21,5 MB | 0,84 % |
| Un minuto después, 62 s | 3,3 MB | 0,00 % |

## Sin probar

- **BFE se cae de verdad** y el servicio vuelve a conectar: solo con el PC falso. Matar BFE dejaría este PC sin
  cortafuegos por un momento, y no se ha hecho sin permiso.

## Tests nuevos o modificados

En `rewall-service`, 27: `watch/tests.rs` (22), con un PC falso cuyo reloj solo avanza cuando algo espera o tarda,
escritos antes que el bucle; `waiting.rs` (4) y `effort.rs` (1). Lo que piden:

- Una ráfaga de 10 000 descartes se explica una vez y WFP se lee una vez; el ruido no pregunta nada.
- **De un filtro nuevo nunca se dice que ya no existe**; los que desaparecen antes de consultarlos se juntan, y
  lo que desaparece mientras espera se explica igual, con su proveedor.
- Con miles de programas todo se explica o se cuenta, y el trabajo no pasa del 10 % de un núcleo. Un programa que
  inunda no retrasa a los demás, y lo que no cupo se explica si se repite.
- WFP deja de responder: esperas crecientes, los números de filtro de antes no valen después y no se pierde lo que
  ya se sabía. La parada, enseguida, también a mitad o mientras espera.
- La recogida: se anota antes de encenderla, no se enciende si no se puede anotar, y se vuelve a encender si otro
  la apaga.

En `tests/admin/servicio_descartes.rs`, 5 (uno es el ejecutable haciendo de servicio):

- `una_conexion_bloqueada_acaba_explicada_con_su_proveedor`: con un filtro creado después de arrancar el servicio, y
  con otro que ya no existe cuando llega el descarte. Tarda 1,2 s; WFP los entrega por lotes de un segundo.
- `la_recogida_apagada_se_enciende_y_al_quitarlo_queda_apagada` y
  `la_recogida_encendida_sigue_encendida_al_quitarlo`, con el servicio de verdad.
- `en_reposo_gasta_poco_tambien_despues_de_una_rafaga` (R35).

Los demás, 6: en `rewall-diag`, 3; en `rewall-model`, 1, y en `rewall-sys`, 2.

**Ningún test de `main` ha cambiado lo que espera.** El del servicio con un solo privilegio (D7) usa ahora ayudantes
compartidos con los nuevos.

La primera versión del bucle falló cinco de los tests nuevos. Dos tenían razón y se arregló el programa: al parar
quedaban descartes en la cola sin contar (ahora se vacía antes de explicar), y un filtro nuevo obligaba a leer WFP
otra vez para explicar los de antes. Los otros tres montaban mal el caso (descartes que llegaban con WFP ya caído, y
un programa que no costaba nada mirar por estar en la caché) y se corrigieron, sin cambiar lo que esperan.

**Fallos puestos a propósito**: 8 (dar por desaparecido un filtro nuevo, perder lo que desaparece, sin turnos, sin
tope de trabajo, encender sin anotar, esperas que no crecen, no comprobar que WFP responde y no contar lo que falta).
Los tests los detectan todos.

## Seguridad

- ¿Crea, borra o desactiva objetos WFP? No. El servicio solo cambia una opción del motor, la recogida de eventos.
- ¿Toca filtros ajenos? No.
- ¿Sigue pasando lo imprescindible (loopback, DHCP, DNS)? No cambia.
- ¿`rewall remove-all` sigue borrándolo todo? No aplica todavía. `rewall service uninstall` deja la recogida como
  estaba.

Invariantes para `THREAT-MODEL.md` (los prepara el prompt 29):

- El servicio recibe datos de P1 y P3 como LocalSystem. Solo mira los programas con `LiveProbe` (I6, I23, I24).
- Los topes de grupos, de espera y de trabajo de `rewall_service::watch`, y los turnos entre usuarios.
- Un filtro solo se da por desaparecido si WFP lo dice después de recibir el descarte (completa I33).
- I28: la única escritura en WFP es `Engine::set_event_collection`, y solo con la nota ya guardada.
- I10: `rewall-sys` escribe además un número en la clave `Parameters` de su propio servicio, con el nombre validado (I9).

## Problemas encontrados

- **Los programas de otra cuenta podían retrasar o echar los bloqueos de los demás usuarios** (bajo, W5): los
  turnos eran por programa, y a P1 le bastaban cientos de enlaces a un `.exe` enorme, que cuesta mirar. Arreglado con
  turnos entre usuarios; test
  `regresion_los_programas_de_un_usuario_no_retrasan_a_los_de_otro`. Entre los programas de **una misma cuenta** (P2) van
  por orden de llegada: el que no quepa se cuenta y se explica si se repite. Lo tiene en cuenta el prompt 27.
- **`why --watch` sigue diciendo de un filtro nuevo que ya no existe**, entre lectura y lectura. Su test espera
  que no los junte sin saberlo, y eso no ha cambiado.

## Veredicto

**Se fusiona**: todas las comprobaciones pasan, no quedan restos ni hallazgos abiertos.
