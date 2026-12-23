# Informe de tests — feat/toast

- **Fecha**: 2026-12-23
- **Rama**: `feat/toast`
- **Commit probado**: `4284640`
- **Qué cambia**: los avisos *toast* de `rewall-ui.exe` con la explicación y «Silenciar este programa», su
  activador COM, y el registro del AUMID en `rewall service install` y `uninstall`.

## Comprobaciones

| Comprobación | Resultado | Notas |
| --- | --- | --- |
| `cargo fmt --all -- --check` | ✅ | |
| `cargo clippy --workspace --all-targets -- -D warnings` | ✅ | También con `admin-tests` |
| `cargo test --workspace` | ✅ | 807 pasan, 0 fallan |
| Tests de administrador (`admin/`) | ✅ | 81 más 107 de integración, 0 fallan. No probado: el rechazo por la red y dos usuarios a la vez (prompt 33) |
| Dependencias (`security-audit`) | no aplica | `Cargo.lock` solo cambia porque `rewall-ui` usa `rewall-diag`, del propio workspace: ningún crate de fuera |
| Revisión de seguridad del cambio (`security-audit`, *diff review*) | ✅ | 1.ª pasada: `gate` 0 y 1 hallazgo bajo (cola de clics sin tope), arreglado. 2.ª y 3.ª, tras los arreglos: `gate` 0, sin hallazgos |
| Sin restos de los tests en WFP | ✅ | 0 coincidencias; tampoco servicios, pipes, carpetas, procesos, certificados, arranques, iconos ni avisos apuntados |
| Prueba manual | ✅ | ver abajo |

## Prueba manual (ReWALL instalado en este PC y quitado al acabar)

| Qué | Resultado |
| --- | --- |
| Bloqueo de prueba que reintenta 75 s (`provocar.exe 75`) | **un solo aviso**, con la cuenta al día («75 veces») |
| Cuatro programas bloqueados a la vez | un solo resumen: «Programas: powershell.exe, alfa.exe, beta.exe y 1 más.» |
| «Silenciar este programa» con la bandeja abierta | silenciado en el servicio; el aviso desaparece |
| El mismo botón con la bandeja cerrada | Windows la arranca (`-ToastActivated -Embedding`) y silencia |
| Desde un proceso de integridad baja, activar el CLSID | no queda ningún proceso |
| `rewall service uninstall` con un aviso puesto | sin avisos, registro, ajustes por usuario, carpeta, historial ni procesos |
| Capturas | aviso en oscuro y en claro, y desplegado en el centro de notificaciones; enviadas al usuario |
| Consumo (R35) | 12,6 MB al arrancar; **20,4 MB justo tras un aviso** (23 con el menú abierto), por encima de los 20; en la comprobación de cada 30 s devuelve la memoria: 5,4 MB en reposo y 2,8 privados |

Sin probar: Windows 10 (prompt 33), «No molestar» activado (Windows lo aplica; el XML no pide saltárselo), un
lector de pantalla con el aviso y los avisos de otro usuario sin su bandeja.

## Tests nuevos o modificados

- `rewall-ui::toast`: qué dice cada caso (A a H) en los dos idiomas, certeza del dueño, editor solo con firma
  válida, nombres larguísimos y con `<`, `&`, saltos de línea e inversión del texto, resumen, argumentos del
  clic y tope de la cola.
- `rewall-ui`: `tests/servicio_falso.rs` (silenciar por un pipe de verdad, y no silenciar otro), `tests/carga.rs`
  (con integridad baja no arranca) y `link` (cada aviso llega).
- `rewall-sys::ui`: lo de fuera es texto y nunca un elemento; sin `scenario` ni activación `protocol`; tope de
  lo que llega del clic; DACL del proceso; apartamento de WinRT.
- `admin/servicio.rs`: instalar registra los avisos y quitar no deja ninguno ni su rastro, sin tocar lo de otra
  aplicación.
- Tests existentes: ninguno cambia lo que esperaba. `run-admin-tests.ps1` busca además restos de los avisos.

## Seguridad

- ¿Crea, borra o desactiva objetos WFP? No (la prueba manual usó el filtro dinámico de los tests).
- ¿Toca filtros ajenos? No.
- ¿Sigue pasando lo imprescindible? Sí: no crea filtros.
- ¿`rewall remove-all` sigue borrándolo todo? Aún no existe (fase 3).
- Puntos de la lista de `CLAUDE.md`: `unsafe` nuevo (`rewall_sys::ui`, `ui_setup` y `token`), datos de fuera en
  los avisos, lo que llega por el activador, registro de `HKLM` y de las colmenas de usuario, y los tests y el
  script de administrador (leídos aparte: el paquete de la skill no los lleva).
- Desde un aviso solo se puede silenciar. Cualquier programa del usuario puede llamar al activador (N2).
- `THREAT-MODEL.md`: S13, I85–I94, I79 reescrito y N2 ampliado, con `(assumed)` hasta que los revise el usuario.

## Problemas encontrados

Todos arreglados, cada uno con un test que primero fallaba (salvo donde se dice):

- **Con la bandeja cerrada el clic no silenciaba**: Windows arranca el proceso con una DACL que a SYSTEM solo le
  deja esperarlo, y el servicio le cerraba el pipe.
- **Un proceso de integridad baja podía dejar al usuario sin bandeja**: activaba el CLSID, Windows la arrancaba
  en baja y se quedaba con la instancia única.
- **Violación de acceso** al acabar un hilo que había usado WinRT (la sacó `check.ps1`).
- La cola de clics no tenía tope (hallazgo bajo de la skill).
- La línea del resumen empezaba con un nombre de fuera.
- Con un proceso sin DACL, abrirle la consulta a SYSTEM habría dejado fuera a los demás (no visto en la
  práctica).
- Más de 20 MB tras un aviso (sin test: se mide a mano).

## Veredicto

**Se fusiona**, porque todo pasa y lo encontrado está arreglado.
