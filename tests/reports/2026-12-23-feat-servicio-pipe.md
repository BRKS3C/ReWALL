# Informe de tests — feat/servicio-pipe

- **Fecha**: 2026-12-23
- **Rama**: `feat/servicio-pipe`
- **Commit probado**: `8ab6464`
- **Qué cambia**: el servicio atiende el named pipe; `rewall log` es nuevo, y `status` y `why` preguntan al
  servicio si está en marcha, sin administrador.

## Comprobaciones

| Comprobación | Resultado | Notas |
| --- | --- | --- |
| `cargo fmt --all -- --check` | ✅ | |
| `cargo clippy --workspace --all-targets -- -D warnings` | ✅ | |
| `cargo test --workspace` | ✅ | 0 fallan |
| Tests de administrador (`admin/`) | ✅ | 78 más 107 de integración, 0 fallan |
| Dependencias (`security-audit`) | ✅ | 67 crates públicos, 0 avisos (`rewall-cli` usa `rewall-ipc`) |
| Revisión de seguridad del cambio (`security-audit`, *diff review*) | ✅ | 1.ª pasada: `gate` 0 y 1 hallazgo bajo, arreglado. 2.ª: `gate` 0, sin hallazgos |
| Sin restos de los tests en WFP | ✅ | 0 coincidencias; tampoco servicios, pipes, carpetas, procesos ni certificados |
| Prueba manual | no aplica | lo que se probaría a mano lo hacen los tests de administrador con el servicio de prueba |

## Tests nuevos o modificados

- `rewall-service::server::tests`: estado, historial, explicar, avisos, silenciar, privacidad, topes y quien no
  se puede identificar (19).
- `integration/cli_servicio.rs`: `log`, `status` y `why` con un servicio falso, también cuando no contesta (13).
- `admin/servicio_pipe.rs`: el servicio de verdad y `rewall` **sin elevar**: 60 bloqueos de `192.0.2.1:9` son
  una entrada en `log` y un solo aviso; silenciar desde otro programa falla, también elevado; `status` dice
  por qué no se guarda el historial; al quitarlo no queda nada.
- `admin/named_pipe.rs`: un cliente elevado es administrador; quien se conecta como usuario estándar, no.
- `rewall-sys`: el token de la conexión confirma quién es; un cliente anónimo se rechaza; administrador es
  tener el grupo activado.
- Ningún test existente se ha cambiado en lo que espera. A los falsos de `cli.rs` se les añadió el servicio.

## Seguridad

- ¿Crea, borra o desactiva objetos WFP? No.
- ¿Toca filtros ajenos? No.
- ¿Sigue pasando lo imprescindible? Sí: no crea filtros.
- ¿`rewall remove-all` sigue borrándolo todo? Aún no existe (fase 3).
- Puntos de la lista de `CLAUDE.md`: `unsafe` nuevo (`Token::is_administrator`, `Token::of_pipe_client`, y en
  `test_support` suplantar a un usuario estándar), datos del pipe, quién puede cambiar algo y los tests de
  administrador.
- **`THREAT-MODEL.md` sin tocar**: la propuesta está en `prompts/29b-modelo-de-amenazas.md`, a falta de que el
  usuario la apruebe.

## Problemas encontrados

- **La identidad del cliente salía solo de su número de proceso** (bajo, teórico): Windows puede darlo a otro
  proceso antes de que el servicio lo mire. Ahora se contrasta con el token de la conexión. Tests primero:
  `un_cliente_que_no_deja_saber_quien_es_se_rechaza`, `a_quien_no_se_confirma_quien_es_no_se_le_contesta`.
- Lo del sistema que la interfaz no llegaba a recibir se perdía (prompt 28). Arreglado con su test.

Sin probar:

- Dos usuarios distintos a la vez contra el servicio de verdad (haría falta otra cuenta): solo con un
  transporte falso.
- El rechazo por la red (SMB deshabilitado; prompt 33).

Límites conocidos:

- El servicio es LocalSystem: su `HKEY_CURRENT_USER` no es el del usuario, así que un programa instalado solo
  para un usuario puede no verse al comprobar el dueño (viene del prompt 25; ahora afecta a `status` y `why`
  por el servicio). Hay que resolverlo antes de ofrecer borrar nada (fase 4).
- Un programa sin administrador puede crear el pipe antes que el servicio: los clientes lo rechazan, pero la
  interfaz se queda sin servicio.

## Veredicto

**Se fusiona**, porque todo pasa y el hallazgo está arreglado.
