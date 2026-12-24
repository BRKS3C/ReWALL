# tests/ — Pruebas de ReWALL

Toda función nueva o modificación se testea aquí **antes** de fusionarse con `main`, la
aplicación oficial. La política completa está en `CLAUDE.md`, en "Regla de oro"; los
principios de seguridad que estos tests deben respetar, en "Seguridad".

**Se adapta el programa a los tests, no los tests al programa** (decisión del usuario,
2026-12-19), para que los tests y las pruebas de seguridad sean efectivos y reales:

- Lo que espera cada test sale de la especificación y de los principios de seguridad, no de
  lo que el código hace en ese momento.
- Si un test falla, se arregla el programa. No se cambia lo que espera ni se rebaja su
  exigencia para que pase.
- Los fixtures reales y los golden no se retocan para que el programa los acierte.
- Un test que se crea erróneo solo se cambia con la aprobación explícita del usuario, y el
  motivo se anota en el informe de `reports/`.

Detalle en `CLAUDE.md`, "Se adapta el programa a los tests, no los tests al programa".

## Estructura

| Carpeta | Qué contiene | Cómo se ejecuta |
| --- | --- | --- |
| `integration/` | Tests que combinan varios módulos **sin tocar WFP real**: motor de diagnóstico con fixtures, traducción de rutas NT, protocolo del named pipe, iconos de `assets/logo/` | `cargo test --workspace` |
| `admin/` | Tests que **necesitan administrador**: crear y borrar objetos WFP reales, leer el estado real, instalar el servicio | aparte, en consola elevada (ver abajo) |
| `fixtures/` | Estados de WFP (`netsh wfp show state` / `show filters`) y eventos de descarte, **anonimizados**. Su origen se anota en `fixtures/README.md` | los usan los tests de arriba |
| `golden/` | Salidas esperadas (por ejemplo, la explicación que da el motor de diagnóstico para un evento) | los usan los tests de arriba |
| `reports/` | Un informe por cada ejecución de tests previa a una fusión, a partir de `reports/_PLANTILLA.md` | se escriben a mano o con un script |

Los **tests unitarios** no van aquí. En Rust viven junto al código que prueban, en un módulo
`#[cfg(test)] mod tests` dentro del mismo archivo, y nunca necesitan administrador. Tampoco va aquí
`crates/rewall-cli/tests/binario.rs`, que lanza `rewall.exe`, ni `crates/rewall-ui/tests/`
(`carga.rs`, de dónde carga sus DLL `rewall-ui.exe`, y `servicio_falso.rs`, su conexión contra un
servicio falso por un pipe de verdad): Cargo solo dice dónde está el binario a los tests de su propio
crate.

Esta carpeta es un crate miembro del workspace, `rewall-tests` (`tests/Cargo.toml`), para que
`cargo test --workspace` ejecute `integration/` (el test `integration`, con su raíz en
`integration/main.rs`) junto a todo lo demás.

## Tests que necesitan administrador

Crear, borrar o leer objetos de la WFP real exige permisos de administrador. Esos tests se
separan para que `cargo test --workspace` funcione siempre en una consola normal y sin efectos
sobre la red del PC.

### Cómo se separan

1. Viven en `admin/`, que se compila como un test aparte con `required-features =
   ["admin-tests"]`. Sin esa *feature* ni siquiera se compilan, así que `cargo test
   --workspace` no los ejecuta.
2. Cada test empieza llamando a un ayudante `require_admin()`, que comprueba que el token del
   proceso está elevado. Si no lo está, el test **falla** con un mensaje claro ("ejecuta los
   tests de administrador desde una consola elevada"). Nunca se salta en silencio ni da un
   falso verde.
3. No se usa `#[ignore]` para separarlos: en este proyecto `#[ignore]` solo se usa con la
   aprobación del usuario (ver "Regla de oro").
4. El motor de diagnóstico **no** necesita administrador para testearse: trabaja con fixtures
   de `fixtures/`. Solo la capa que lee o escribe la WFP real se prueba en `admin/`.

### Cómo se ejecutan

Desde una consola de PowerShell **abierta como administrador**, en la raíz del repositorio:

```powershell
cargo test -p rewall-tests --features admin-tests -- --test-threads=1
```

`--test-threads=1` es obligatorio: todos los tests comparten el mismo motor WFP y en paralelo
podrían interferir entre sí.

Claude Code no se ejecuta elevado y el usuario no quiere aceptar avisos de UAC. Claude los
lanza con la tarea de administrador (`SKILLS.md`, "Ejecutar como administrador sin aviso de
UAC") mediante `tests/admin/run-admin-tests.ps1` (solo ASCII). Antes de nada comprueba, con
`comprobar-carpetas-cargo.ps1`, que ninguna otra cuenta pueda escribir la configuración de cargo o de
rustup del repositorio o de una carpeta de arriba (si puede, no lanza nada; donde solo podría crear
`.cargo`, como en `C:\`, la crea vacía y protegida). Ese script compila antes
`rewall.exe`, `rewall-service.exe` y `rewall-ui.exe` (los lanza el test de `rewall why --watch` y los
instalan los del servicio), ejecuta
`cargo test -p rewall-tests --features admin-tests -- --test-threads=1 --nocapture` con la
salida en `target\admin-tests.log` y después hace la comprobación de restos (ver "Los tests
que crean filtros usan sesiones WFP dinámicas") y la de certificados de prueba
(`certificados-de-prueba.ps1 -Action Comprobar`, abajo) y la de la interfaz (arranques con la sesión e
iconos de bandeja apuntados de `ReWALL-test*`), cuyos resultados añade al final del log
(`RESTOS: …`). Sale con el código de cargo si algún test falla, con 1 si quedan restos o no se
pudieron comprobar y con 0 si todo va bien.

Se compila antes como usuario normal, se lanza desde una consola normal y después se lee el
log:

```powershell
cargo build -p rewall-cli -p rewall-service -p rewall-ui
cargo test -p rewall-tests --features admin-tests --no-run
powershell -NoProfile -ExecutionPolicy Bypass -File C:\ProgramData\ClaudeAdmin\Invoke-Admin.ps1 -Script tests\admin\run-admin-tests.ps1 -TimeoutSec 1800
Get-Content target\admin-tests.log -Tail 40
```

`scripts/check.ps1` también los compila y los revisa con clippy (`--features admin-tests`),
pero no los ejecuta.

El primer script de `admin/` es `claude-admin-install.ps1` (2026-12-20): prueba el
`install.ps1` de la copia del ejecutor (`scripts/claude-admin/`) en una carpeta de `%TEMP%`,
imprime OK o FALLA por cada comprobación y sale con 0 o 1. Se lanza igual, con
`-Script tests\admin\claude-admin-install.ps1 -TimeoutSec 300`, y no deja restos. Lo que de esos
scripts se puede probar sin elevar (las carpetas que se rechazan y la auditoría del ejecutor) está en
`integration/scripts_admin.rs` y pasa con `cargo test --workspace`.

Los tests de administrador de Rust están comprobados desde el 2026-12-20 (prompt 11):
`admin/wfp_en_vivo.rs` (la WFP real leída con `rewall_sys::wfp`, sola y frente a `netsh wfp
show state`), `admin/enlace_a_la_red.rs` (enlaces simbólicos a `\\192.0.2.1\recurso` que
`LiveProbe` no sigue, ni la lectura de la copia de `--state` desde el prompt 14c4) y, desde el prompt 12, `admin/eventos_de_red.rs` (la recogida, el
registro y un descarte provocado que llega por la suscripción). Solo este último crea objetos
en WFP, y lo hace con `rewall_sys::wfp::test_support` (feature `test-support`, que activa
`admin-tests`): una sesión dinámica con el proveedor y la subcapa de los tests y un único
bloqueo de TCP a `192.0.2.1:9` en `ALE_AUTH_CONNECT_V4`, que se puede limitar además a un
programa (`TestBlockSession::open_for_app`, prompt 14c6). Un test nuevo que necesite un
filtro de prueba lo saca de ahí, sin crear otros a mano. La receta, con lo que hay que saber, está
en `SKILLS.md`, "Tests de administrador de Rust (`tests/admin/`)".

Desde el prompt 14c5, `admin/firma.rs` prueba la firma digital con **certificados de prueba**
que crea y quita `admin/certificados-de-prueba.ps1` (lo lanza el propio test, ya elevado): dos
raíces, dos CA intermedias y varios firmantes, creados con `New-SelfSignedCertificate`. Firma
copias de `cmd.exe` y de su `.mui` en la carpeta de `%TEMP%` del test, **borra las claves** y
solo entonces confía en las raíces: dos en el almacén `Root` de la máquina y una solo en el del
usuario (en el registro), mientras dura el test. Al soltar la prueba se quita todo, y
`run-admin-tests.ps1` comprueba que no queda ningún certificado con «ReWALL prueba» en los
almacenes ni en el registro. Ningún certificado ni clave va al repositorio. Receta en
`SKILLS.md`, "Certificados de prueba para los tests de firma".

Desde el prompt 23, `admin/named_pipe.rs` prueba el named pipe con el servidor elevado y clientes
**sin administrador**, que son este mismo ejecutable lanzado con menos permisos. Solo uno de sus tests,
`cliente_en_otro_proceso`, no exige administrador si se lanza así: es lo que hace el cliente. Crea una
carpeta `ReWALL-test-<proceso>` en `%ProgramFiles%` y una tarea programada como SYSTEM, y lo borra todo.

Desde el prompt 24, `admin/servicio.rs` instala, arranca, para y quita el servicio de verdad, siempre con
otro nombre y otra carpeta (`ReWALL-test-<proceso>-<número>`, en `%ProgramFiles%`). Lo que queda en Windows
se le pregunta al registro, a `sc.exe` y a `whoami.exe`, no a ReWALL. `servicio_en_otro_proceso` no es un
test: es este ejecutable haciendo de servicio, con la cuenta y los privilegios de la instalación, para ver
qué puede hacer con WFP. Cada `Trial` lo quita todo al soltarse, también si el test falla.

Desde el prompt 25, `admin/servicio_descartes.rs` prueba el servicio vigilando la WFP real, con la misma
instalación de prueba: explica un descarte provocado, y gasta poco en reposo y después de una ráfaga. Dos de
sus tests **cambian la recogida de eventos de WFP, que es de todo el PC**: cada uno la deja como la encontró,
también si falla (`Collection`), y `run-admin-tests.ps1` la compara con la de antes y, si no es la misma, la
restaura y sale con un fallo. `vigilante_en_otro_proceso` no es un test: es este ejecutable haciendo de servicio.

Desde el prompt 26, `admin/historial.rs` prueba el historial en `%ProgramData%\ReWALL-test-<proceso>-<número>`: su
ACL, que sobreviva a reiniciar el servicio, y lo que puede hacer antes un usuario **sin administrador** (crear la
carpeta, poner un enlace o darle ese nombre a la carpeta de otro programa).

`run-admin-tests.ps1` comprueba después que no quedan procesos, pipes, carpetas, archivos de `%TEMP%` ni
tareas de esos tests, y enseña las líneas **`NO PROBADO: …`** del log: lo que un test no ha podido montar en
ese PC. No es un fallo, pero tampoco está probado, y va al informe.

## Los tests que crean filtros usan sesiones WFP dinámicas

Un test que falla a medias no puede dejar filtros en el sistema: es exactamente el problema que
dejaron simplewall y amwall. Por eso, **todo test que cree objetos WFP**:

1. **Abre el motor con una sesión dinámica**: `FwpmEngineOpen0` con un `FWPM_SESSION0` cuyo
   campo `flags` incluye `FWPM_SESSION_FLAG_DYNAMIC`. Windows borra todos los objetos creados
   en esa sesión cuando se cierra el handle **o cuando el proceso muere** (pánico, Ctrl+C,
   cierre de la consola).
2. **Nunca crea objetos persistentes ni de arranque** (`FWPM_FILTER_FLAG_PERSISTENT`,
   `FWPM_PROVIDER_FLAG_PERSISTENT`, `FWPM_FILTER_FLAG_BOOTTIME` y equivalentes).
3. **Usa el proveedor y la subcapa de los tests**, con los GUID de `CLAUDE.md` ("Seguridad"),
   distintos de los de ReWALL. Así un test nunca puede tocar una instalación real.
4. **Limita sus filtros**: a un ejecutable de prueba compilado para ese fin o a direcciones
   reservadas para documentación (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`). Nunca
   bloquea todo el tráfico: el PC, y Claude Code con él, se quedaría sin red mientras dura el
   test.
5. **No toca filtros ajenos**. Los casos de "desactivar o borrar una regla ajena" se prueban
   contra objetos que el propio test ha creado, en su sesión dinámica, con otro proveedor de
   prueba.

Al acabar una ejecución de `admin/`, se comprueba que no quedan restos: en una carpeta
temporal (no en el repositorio), `netsh wfp show filters` y buscar el GUID del proveedor de los
tests. Debe haber **cero** coincidencias. El resultado se anota en el informe.

## Convenciones

- **Nombres de los tests**: describen el comportamiento, en español.
  Ejemplo: `filtro_de_proveedor_desinstalado_se_marca_como_huerfano`.
- **Fixtures**: `fixtures/<tipo>/<origen>/<archivo>`.
  Ejemplo: `fixtures/wfp/2026-12-18-amwall/filters.xml`. Se guardan tal cual (sin
  conversión de finales de línea, ver `.gitattributes`), solo con lo necesario y
  **anonimizados**: rutas de usuario, SID y nombre del equipo sustituidos por valores
  inventados y fijos. Origen y anonimización se anotan en `fixtures/README.md`.
- **Golden**: misma ruta que el fixture del que salen, con la extensión de la salida.
  Ejemplo: `golden/wfp/2026-12-18-amwall/java-evento.json` (y `.txt`, el texto que lee el
  usuario; `.en.txt`, el mismo en inglés). Los tests los comparan con `golden::assert_golden` (`integration/golden.rs`): byte
  a byte, con finales LF (`.gitattributes`). Para **regenerarlos a propósito**, después de un
  cambio de la salida:
  ```powershell
  $env:REWALL_UPDATE_GOLDEN = '1'; cargo test -p rewall-tests; Remove-Item Env:REWALL_UPDATE_GOLDEN
  ```
  Con la variable, cada test escribe su golden en vez de compararlo (las demás comprobaciones
  del test se siguen haciendo antes). Después: revisar el diff a mano (`git diff tests/golden`;
  el texto tiene que poder leerlo alguien que no sabe qué es WFP), volver a pasar los tests sin
  la variable y anotar en el informe de `reports/` qué golden cambió y por qué. Un golden no
  se regenera para que pase un test que falla por un fallo del programa (`CLAUDE.md`, "Se
  adapta el programa a los tests").
- **Informes**: `reports/AAAA-MM-DD-<rama>.md`, a partir de `reports/_PLANTILLA.md`.
- **Bugs**: cada bug arreglado deja un test que lo reproduce, con el nombre
  `regresion_<descripción>`.
