# Informe de tests — feat/diag-owner

- **Fecha**: 2026-12-19
- **Rama**: `feat/diag-owner`
- **Commit probado**: `b040dbd` (código). Los commits siguientes de la rama son solo de
  documentación.
- **Qué cambia**: el dueño completo del filtro (prompts 09 y 09b). Añade:
  - la tabla de proveedores y subcapas conocidos (`known.rs`);
  - la clase del dueño (cortafuegos, VPN, antivirus o desconocido) y cómo se identificó;
  - las pruebas de "¿sigue instalado?": servicio, programas de sus filtros, "Programas
    instalados" y pistas de la tabla;
  - `LiveProbe` en `rewall-sys`, el `SystemProbe` real: servicios, archivos, programas
    instalados, carpetas de programas y rutas NT a rutas normales.

  El prompt 09b arregla el fallo de lógica que encontró la revisión del 09: la pista de la
  tabla bastaba para decir "NO instalado" aunque el programa propio no se hubiera podido
  comprobar.

## Comprobaciones

| Comprobación | Resultado | Notas |
| --- | --- | --- |
| `cargo fmt --all -- --check` | ✅ | con `scripts/check.ps1` |
| `cargo clippy --workspace --all-targets -- -D warnings` | ✅ | con `scripts/check.ps1` |
| `cargo test --workspace` | ✅ | 216 pasan, 0 fallan (por crate, abajo). Al acabar el 09 eran 202; el 09b añade 14 |
| Tests de administrador (`admin/`) | no aplica | no toca WFP, el servicio ni el named pipe. `LiveProbe` solo hace consultas que no necesitan administrador, y sus tests de integración corren sin él |
| `cargo audit` | ✅ | `Cargo.lock` cambia en el 09 (`windows` 0.101 y sus crates, y `syn` 2 para sus macros, `windows-implement` y `windows-interface`). `cargo audit --deny warnings`: 0 vulnerabilidades y 0 avisos en 34 paquetes, igual al acabar el 09 y otra vez antes de fusionar (base de 1663 avisos). El 09b no cambia `Cargo.lock` |
| Revisión de seguridad del cambio | ✅ | Dos revisiones con `/security-review` sobre `main...feat/diag-owner` y la lista de `CLAUDE.md` (detalle abajo). La del 09 no dejó hallazgos de seguridad, pero sí el fallo de lógica que arregla el 09b. La del 09b, ninguno con confianza ≥ 8 |
| Sin restos de los tests en WFP | no aplica | ningún test crea objetos WFP |
| Prueba manual | ✅ | revisé a mano los golden CA1 y CA2 (abajo). Con `LiveProbe` en este PC, amwall sale "NO instalado" por su propio «Allow amwall.exe»: ni `C:\program files\amwall\amwall.exe` ni su carpeta, sin la pista de la tabla. En este PC, `C:` es `\Device\HarddiskVolume2` (comprobado con `QueryDosDevice`) |

### Tests por crate

| Crate | Tests | Nuevos en la rama |
| --- | --- | --- |
| `rewall-diag` | 99 | 31: 3 de la tabla (`known.rs`) y 28 del dueño (`tests/dueno.rs`), 2 de ellos del 09b |
| `rewall-model` | 37 | ninguno (el test del *trait* gana `known_folder`) |
| `rewall-netsh` | 35 | ninguno |
| `rewall-sys` | 17 | 17: 5 del 09 (`files.rs`, `lib.rs` y `services.rs`) y 12 de rutas NT del 09b (`paths.rs`) |
| Integración (`tests/`) | 28 | 10 de `LiveProbe` (`live_probe.rs`) |

## Revisiones de seguridad

1. **Prompt 09** (commit `58e948a`): sin hallazgos de seguridad con confianza ≥ 8. Salió un
   **fallo de lógica**: como vulnerabilidad se puntuó 2/10, porque no abre ningún agujero,
   pero la conclusión era errónea. `decide()` trataba la pista de la tabla
   (`Evidence::KnownProgram`, la carpeta por defecto `C:\Program Files\simplewall`) igual que
   el programa propio de los filtros (`Evidence::Program`). Además ignoraba un programa propio
   sin comprobar (`exists: None`).

   Ejemplo: simplewall portable o de Scoop, sin servicio, sin entrada de desinstalación y con
   su programa sin comprobar (entonces `LiveProbe` no traducía rutas NT). Salía **NO
   instalado**, caso D, y se ofrecía borrar todos sus filtros. En `main` daba "no se sabe".
   El usuario aprobó arreglarlo en el prompt 09b sin fusionar antes.

   **Cómo se arregló** (commit `8ffd3c6`), con los tests escritos antes:
   - Un programa propio sin comprobar impide "no instalado", como ya lo impedía un servicio
     sin comprobar.
   - Si algún programa propio quedó sin comprobar, la ausencia en la ubicación de la tabla no
     cuenta, ni fuerte ni débil. Que esté ahí sí cuenta: cualquier prueba de que está sigue
     ganando.
   - Un servicio declarado que ya no existe sigue diciendo "no instalado": es la prueba más
     fiable (cabecera de `owner.rs`).

   Antes del arreglo, los dos tests nuevos fallaban con `left: NotInstalled, right: Unknown`.
   Además, `LiveProbe` ya traduce rutas NT (commit `b040dbd`), así que el programa propio
   casi siempre se puede comprobar.
2. **Prompt 09b** (commit `b040dbd`, la rama entera): ningún hallazgo con confianza ≥ 8. Se
   revisó:
   - El `unsafe` nuevo de `paths.rs`:
     - buffers propios con su longitud y la lectura acotada a lo que devuelve la API;
     - `QueryDosDeviceW` con el nombre terminado en cero, y un buffer que crece una sola vez;
     - `GetLastError` justo después de la llamada que falla;
     - los `// SAFETY:` son correctos.
   - Las rutas NT de fuera:
     - `\device\mup\…` se traduce solo como texto, y `file_exists` lo rechaza;
     - `\device\mupx\…`, `\device\mup` y un dispositivo sin `\` detrás dan `None`;
     - un redirector de red solo encaja por su letra, que se rechaza por ser `DRIVE_REMOTE`;
     - `..`, `\\?\` o `//` dentro de una ruta `C:\…` traducida no salen del volumen local;
     - `strip_prefix_ci` no provoca pánicos con textos que no son ASCII.
   - El cambio de `decide()`: solo añade condiciones que impiden "no instalado".
   - De nuevo `files.rs`, `registry.rs` y `services.rs`.

   Quedaron dos notas por debajo del umbral, que no son de seguridad (problemas 4 y 5).

## Tests nuevos o modificados

### Prompt 09

- `crates/rewall-diag/src/known.rs`: claves sin repetir, los 14 proveedores y las 20 subcapas
  de Microsoft de este PC, simplewall, amwall y los cuatro GUID de `CLAUDE.md`.
- `crates/rewall-diag/src/tests/dueno.rs`:
  - quién es (por la tabla, por la subcapa o por una palabra);
  - "Programas instalados" (nombre, editor, nombres de la tabla, lista que no se puede leer,
    límites y textos del registro limpios);
  - pistas de la tabla;
  - las reglas de `decide` prueba a prueba;
  - la frase de cada prueba y el JSON del dueño.
- `crates/rewall-sys`: rutas que no son locales sin consultarlas, nombres de servicio no
  válidos, `wide` y `short`.
- `tests/integration/live_probe.rs`, sin administrador:
  - BFE existe y arranca solo; un servicio inventado no existe;
  - hay programas instalados;
  - una ruta de red da error al instante; una letra libre no es "no existe";
  - las carpetas de programas;
  - en este PC, amwall sale como no instalado.

### Prompt 09b

- `simplewall_portable_con_su_programa_sin_comprobar_no_se_sabe` (`tests/dueno.rs`):
  simplewall con su «Allow simplewall.exe» fuera de `Program Files` y sin la carpeta de la
  tabla, en dos variantes: un volumen sin letra y una sonda que no puede traducir rutas NT
  (`paths_fail`, nuevo en la sonda falsa). Da `InstallState::Unknown`, no es el caso D, no
  ofrece borrar nada y el texto no dice "NO está instalado".
- `decision_un_programa_propio_sin_comprobar`:
  - `[NoServiceDeclared, program(None, None), known_program(Some(false), Some(false))]` da
    `Unknown`, y lo mismo con la carpeta de la tabla presente;
  - un programa propio sin comprobar y otro que no está, ni él ni su carpeta, da
    `ProbablyNotInstalled`;
  - la presencia en la tabla sigue dando `Installed`;
  - un servicio declarado que ya no existe sigue dando `NotInstalled`.
- `crates/rewall-sys/src/paths.rs`, 12 tests:
  - los tres portados del prototipo;
  - `volume1` frente a `volume13`, en los dos órdenes;
  - ruta vacía y `System`;
  - mayúsculas;
  - el dispositivo solo o sin separador, incluido `\device\mupx\…`, que el prototipo
    traducía mal;
  - textos raros sin pánico;
  - una ruta de red sin consultar nada;
  - una ruta más larga que una ruta NT;
  - solo letras de unidad;
  - la unidad del sistema de este equipo tiene su dispositivo.

### Cambios de tests existentes, aprobados por el usuario

- **Prompt 09**: `caso_d_ajeno_huerfano_sin_servicio_y_sin_carpeta` y
  `caso_d_tambien_si_su_servicio_ya_no_existe` (`crates/rewall-diag/src/tests.rs`) se
  ampliaron con la prueba nueva `NoUninstallEntry`. El dueño ahora mira también "Programas
  instalados", y no aparecer ahí es una prueba más que se muestra. No se rebaja nada de lo que
  ya exigían.
- **Prompt 09b**, en `tests/integration/live_probe.rs`:
  - `este_pc_amwall_sale_como_no_instalado`: la comprobación de
    `Evidence::KnownProgram { exists: Some(false), folder_exists: Some(false), .. }` acepta
    también `Evidence::Program` con lo mismo. Es la misma ruta
    (`C:\Program Files\amwall\amwall.exe`), que ahora sale de su filtro y no de la tabla, y se
    exige lo mismo. El resto del test no cambia.
  - `las_rutas_nt_llegan_en_el_prompt_10` dejaba de valer: esperaba un error porque
    `LiveProbe` no traducía rutas NT. Ahora exige que
    `\device\harddiskvolume2\windows\system32\cmd.exe` se traduzca a
    `C:\Windows\System32\cmd.exe` (sin distinguir mayúsculas), y que `System` y la ruta vacía
    den `Ok(None)`. Cambia de nombre a `este_pc_la_ruta_nt_de_cmd_exe_se_traduce`, porque el
    anterior ya no era cierto y depende de este PC (`C:` es `HarddiskVolume2`).

### Golden CA1 y CA2, revisados a mano

`java-evento` (CA1) y `java-estatico` (CA2), en `.json` y `.txt`, cambian solo en el dueño:

- `kind: firewall`;
- `identified_by: { source: table, key: {c6d7462a-…} }`, el proveedor de amwall en la tabla;
- la prueba `no_uninstall_entry`;
- el texto dice "del cortafuegos amwall" en vez de "del programa amwall", y la lista de
  pruebas añade "no aparece entre los programas instalados".

El resto, igual. CA3 (`curl-estatico`) no cambia, porque un programa con paso no calcula
dueño. El 09b no cambia ningún golden: la sonda falsa de los golden traduce el volumen del
fixture.

Ningún fixture se ha cambiado.

## Seguridad

- No crea, borra ni desactiva objetos WFP: solo lee una foto y consulta el sistema.
- No toca filtros ajenos. El caso D (ofrecer borrar lo ajeno) ya no sale si un programa
  propio queda sin comprobar.
- Lo imprescindible (loopback, DHCP, DNS) y `rewall remove-all`: no aplica, todavía no hay
  reglas propias.
- `LiveProbe` nunca toca la red. `file_exists` solo consulta `X:\` de una unidad que no sea
  de red. `nt_to_dos_path` trata la ruta NT solo como texto: solo consulta las letras de
  unidad y sus dispositivos, y una ruta `\device\mup\…` se traduce a `\\…` sin abrirla.
  `file_exists` la rechaza después.
- Todo el `unsafe` nuevo está en `rewall-sys`, con su `// SAFETY:`: buffers propios con su
  longitud, nombres terminados en cero y sin ceros dentro, y handles liberados con `Drop`.

## Problemas encontrados

1. **La pista de la tabla bastaba para "NO instalado" aunque el programa propio no se hubiera
   podido comprobar** (revisión del 09). Arreglado en el 09b, con sus tests (arriba).
2. **El `paths.rs` del prototipo traducía `\device\mupx\a` como `\x\a`** y devolvía tal cual
   una ruta que no reconocía. Arreglado al portarlo: `\device\mup` exige `\` detrás y lo que
   no se reconoce da `None`. Tiene su test.
3. **Una pista de la tabla sin comprobar no impide "no instalado" por otra pista de la tabla**
   (por ejemplo, `Program Files\simplewall` comprobado y ausente, y `Program Files
   (x86)\simplewall` con acceso denegado). No se tocó: el prompt no lo pedía y cambiaría lo
   aprobado. Es poco probable, porque las dos carpetas se leen igual, pero queda anotado para
   decidirlo.

4. **Si los filtros de un simplewall portable no nombran su propio programa**, no queda nada
   suyo sin comprobar. Entonces basta su ausencia en `Program Files` para concluir "NO
   instalado" (nota de la revisión del 09b). Es la regla que ya funcionaba para amwall antes
   de traducir rutas NT. Cambiarla es una decisión de diseño: queda para el usuario.
5. **Solo se comprueban 8 programas propios por proveedor** (`MAX_OWN_PROGRAMS`, para que un
   estado de WFP enorme no provoque consultas sin límite). Si los 8 comprobados faltan, ni
   ellos ni su carpeta, y el actual es el noveno, sale "NO instalado" sin haberlo mirado
   (nota de la revisión del 09b). Para que lo no comprobado impida el "no", habría que
   anotarlo como prueba. Queda para el usuario.

Ninguno de los problemas 3 a 5 lo puede provocar un atacante, y borrar lo ajeno siempre pide
confirmación y guarda antes una copia de WFP.

## Veredicto

**Se fusiona**:
- todas las comprobaciones están en verde;
- los tests nuevos del 09b fallaban antes del arreglo y ahora pasan;
- los golden CA1 y CA2 están revisados;
- la revisión de seguridad no deja nada pendiente.

Los problemas 3 a 5 quedan anotados como observaciones para decidir.
