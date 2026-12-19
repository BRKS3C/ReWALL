# Informe de tests — feat/diag-simulator

- **Fecha**: 2026-12-19
- **Rama**: `feat/diag-simulator`
- **Commit probado**: `b0c947d` (código). Antes era `a4ccd21`: el SHA cambió al borrar el
  prompt 08 del historial, pero el contenido probado es el mismo. Los commits siguientes de la
  rama son solo de documentación.
- **Qué cambia**: el simulador de arbitraje en `rewall-diag` (prompt 08). Añade la consulta
  (`Query`) con lógica de tres valores (`Truth`), el evaluador de condiciones (`eval_filter`) y
  `simulate_layer`. Añade también `explain_program` (diagnóstico sin evento, CA2 y CA3) y el
  paso 9 ("por qué otros sí") en `explain_event` y `explain_program`. El texto gana las filas
  "Resultado", "Lo permite", "Otros sí" y "Excepciones".

## Comprobaciones

| Comprobación | Resultado | Notas |
| --- | --- | --- |
| `cargo fmt --all -- --check` | ✅ | con `scripts/check.ps1` |
| `cargo clippy --workspace --all-targets -- -D warnings` | ✅ | tras juntar un `if` anidado (`collapsible_if`) |
| `cargo test --workspace` | ✅ | 158 pasan, 0 fallan: 68 de `rewall-diag` (45 nuevos), 37 de `rewall-model`, 35 de `rewall-netsh` y 18 de integración (4 nuevos) |
| Tests de administrador (`admin/`) | no aplica | no toca WFP, el servicio ni el named pipe: trabaja sobre una foto. El test de administrador del arbitraje es de la fase 3 |
| `cargo audit` | ✅ | `Cargo.lock` solo gana un enlace entre crates (`rewall-diag` → `rewall-netsh`, como dependencia de desarrollo del ejemplo `explain_time`). 0 vulnerabilidades y 0 avisos en 20 crates, base de 1662 avisos; `--deny warnings` devuelve 0 |
| Revisión de seguridad del cambio | ✅ | `/security-review` sobre `main...feat/diag-simulator` y la lista de `CLAUDE.md`, porque el cambio procesa datos de fuera: condiciones y nombres de filtros del estado de WFP. Ningún hallazgo con confianza ≥ 8. Antes, en mi propia revisión de la lista ("consumo sin límite"), salieron dos costes cuadráticos con fotos enormes: arreglados y con su test (abajo) |
| Sin restos de los tests en WFP | no aplica | ningún test crea objetos WFP |
| Prueba manual | ✅ | revisé a mano los golden nuevos (`java-estatico` y `curl-estatico`) y el cambio del de CA1, contrastando los números con el fixture (45 permisos del paso 9 y 4 permisos por puerto contados por separado). También medí el tiempo en release (abajo) |

## Tiempo (CA6, parte estática)

`cargo run -p rewall-diag --release --example explain_time -- tests/fixtures/wfp/2026-12-18-amwall/state.xml 50`:

| Qué | Tiempo |
| --- | --- |
| Leer el XML del fixture (1094 filtros), una vez | 26,1 ms |
| `explain_program` de `java.exe` (bloqueado), 50 veces | mín 0,66 ms, mediana 0,67 ms, máx 0,80 ms |
| `explain_program` de `curl.exe` (permitido), 50 veces | mín 0,33 ms, mediana 0,33 ms, máx 0,34 ms |

En total, menos de 30 ms: muy por debajo del objetivo del plan (< 1 s). En debug, unos 6 y 3 ms.
El test `ca6_explicar_un_programa_sobre_el_fixture_tarda_menos_de_un_segundo` lo vigila.

## Tests nuevos o modificados

En `crates/rewall-diag/src/eval.rs` (evaluador), con lo que piden `PLANS.md` y el SDK:

- Enteros: igual, distinto, mayor, menor, mayor o igual, menor o igual, rangos y las tres flags.
- Direcciones IPv4 e IPv6: sueltas, con máscara o prefijo, rangos y versión que no coincide.
- `ALE_APP_ID` sin distinguir mayúsculas, prefijos y distinto. SID del paquete. Flags de
  loopback (con y sin loopback, y otras flags que nunca se saben). Dirección del tráfico.
- Un dato que no se sabe da *depende*, salvo que la condición valga para cualquier valor.
- Comparaciones sin sentido para el tipo y campos desconocidos dan *depende*.
- Mismo campo, O; campos distintos, Y; tablas de verdad de tres valores (en `query.rs`).
- `un_filtro_con_miles_de_condiciones_no_dispara_el_tiempo`: reproduce el hallazgo de la
  revisión (abajo).

En `crates/rewall-diag/src/simulate/tests.rs` (simulador):

- Los tres casos de `SKILLS.md`, "Desbloquear", punto 6:
  `bloqueo_duro_abajo_y_permitir_duro_arriba_permite`,
  `bloqueo_duro_arriba_y_permitir_duro_abajo_bloquea` y
  `permitir_blando_arriba_y_bloqueo_abajo_bloquea`.
- Orden de subcapas y filtros; sin coincidencias, la capa permite; desactivados, de arranque y
  de otra capa no cuentan.
- Callouts: terminante, inspección, el que puede seguir, veto de un permiso duro y bloqueo duro
  que no cambia.
- Empates: callout con bloqueo (el caso 90253/90255), permitir con bloquear, y los que hacen lo
  mismo.
- Filtros dudosos y excepciones agrupadas; permiso tras permiso.
- `miles_de_filtros_dudosos_no_disparan_el_tiempo`: reproduce el otro hallazgo.

En `crates/rewall-diag/src/tests.rs`: paso 9 (con y sin permisos, sin programa) y
`explain_program`:

- bloqueado, con el mismo análisis que el evento;
- permitido;
- depende por un callout;
- capas según la dirección y el destino;
- sin programa.

En `tests/integration/diag_amwall.rs`, sobre el fixture:

- `ca2_java_sin_evento_llega_a_la_misma_conclusion_que_ca1`:
  - bloqueado en v4 (90255) y v6 (90256);
  - el mismo filtro, subcapa, proveedor, fuerza, arbitraje, dueño, caso D, acciones y paso 9
    que el evento de CA1;
  - golden `java-estatico`.
- `ca3_curl_sin_evento_lo_permite_allow_curl_con_mas_peso_que_el_catch_all`:
  - permitido en v4 por el 90173 «Allow curl.exe»;
  - en la misma subcapa y con más peso efectivo que el 90255, que figura entre los bloqueos
    superados;
  - en v6, también por un «Allow curl.exe»;
  - golden `curl-estatico`.
- `el_curl_de_git_tambien_tiene_su_permiso` (90197) y
  `ca6_explicar_un_programa_sobre_el_fixture_tarda_menos_de_un_segundo`.
- `ca1_el_evento_de_java_se_explica_como_resto_de_amwall` gana las comprobaciones del paso 9
  (45 permisos para 45 programas, ninguno para `java.exe`) antes del golden.

**Golden de CA1**: el prompt pedía actualizarlo con el paso 9. Lo regeneré y revisé el diff a
mano: solo añade la fila "Otros sí" en el texto, y en el JSON `others` más los campos nuevos
vacíos (`query: null` y `simulation: []`). Nada de lo que ya estaba cambia.

Ningún otro test existente se ha cambiado, y ningún fixture.

## Seguridad

- No crea, borra ni desactiva objetos WFP: solo lee una foto.
- No toca filtros ajenos.
- Lo imprescindible (loopback, DHCP, DNS) y `rewall remove-all`: no aplica, todavía no hay
  reglas propias.
- Las rutas sacadas de filtros ajenos (paso 9) solo se usan como texto: no se le pasan a
  `SystemProbe`, así que no hay accesos a archivos ni a rutas de red controlados por quien creó
  el filtro.

## Problemas encontrados

1. **La regla literal del prompt ("la subcapa da *depende* si un filtro dudoso va antes") hacía
   imposibles CA2 y CA3.** En `curl.exe`, los 166 `spy_<ip>` van antes que «Allow curl.exe».
   En `java.exe`, el callout 90253 empata en peso con el catch-all. Solución, sin tocar ningún
   test:
   - el veredicto es el del caso general, y los filtros dudosos que lo cambiarían se listan
     como excepciones;
   - un callout empatado con un filtro normal no decide;
   - Microsoft no documenta el orden a igual peso, y el evento real citó el 90255.

   Queda anotado en `PLANS.md` ("Simulador de arbitraje" y "Decisiones tomadas").
2. **`curl.exe` salía permitido por "Default Outbound"**, el permiso general del Firewall de
   Windows (subcapa de peso 2), en vez de por «Allow curl.exe». Solución: un permiso blando
   tras otro permiso no cambia qué filtro explica el paso, y uno duro sí. Tiene su test.
3. **Revisión de seguridad: coste cuadrático con datos enormes del estado de WFP.** Probar cada
   filtro dudoso recorría otra vez toda la capa, y agrupar las condiciones por campo buscaba en
   una lista. Lo arreglé:
   - forzar un filtro solo cambia la decisión de su subcapa, y basta con volver a combinar las
     subcapas;
   - las condiciones se agrupan con un índice.

   Escribí primero los tests que lo reproducen. Con el agrupado anterior, el de 50.000
   condiciones tardó 13,6 s y falló; ahora tarda 0,06 s.

## Veredicto

**Se fusiona**: todas las comprobaciones están en verde, CA2 y CA3 pasan con sus golden
revisados, el golden de CA1 tiene el paso 9 y la revisión de seguridad no deja nada pendiente.
