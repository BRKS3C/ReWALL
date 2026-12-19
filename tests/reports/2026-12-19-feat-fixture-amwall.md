# Informe de tests — feat/fixture-amwall

- **Fecha**: 2026-12-19
- **Rama**: `feat/fixture-amwall`
- **Commit probado**: `2622382` (era `8b7ed62`: el SHA cambió al borrar el prompt 05 del
  historial; el contenido probado es el mismo)
- **Qué cambia**: añade el fixture real del caso amwall
  (`tests/fixtures/wfp/2026-12-18-amwall/state.xml`), anonimizado con
  `tests/fixtures/tools/anonymize-wfp-state.ps1` y comprobado con
  `tests/fixtures/tools/verify-amwall-fixture.ps1` (prompt 05). No toca código Rust.

## Comprobaciones

| Comprobación | Resultado | Notas |
| --- | --- | --- |
| `cargo fmt --all -- --check` | ✅ | con `scripts/check.ps1` |
| `cargo clippy --workspace --all-targets -- -D warnings` | ✅ | sin avisos |
| `cargo test --workspace` | ✅ | 37 pasan, 0 fallan (sin cambios: la rama no toca código Rust) |
| Tests de administrador (`admin/`) | no aplica | no toca WFP, el servicio ni el named pipe |
| `cargo audit` | no aplica | `Cargo.lock` no cambia |
| Revisión de seguridad del cambio | ✅ | `/security-review` sobre el diff de la rama, con la lista de `CLAUDE.md` (datos externos: XML de netsh; datos personales en el repositorio). Sin hallazgos con confianza ≥ 8; detalle abajo |
| Sin restos de los tests en WFP | no aplica | ningún test crea objetos WFP |
| Comprobaciones del fixture (punto 4 del prompt 05) | ✅ | 20 de 20 con `verify-amwall-fixture.ps1`; salida completa abajo |
| Prueba manual | ✅ | el verificador, pasado sobre la copia original **sin anonimizar**, falla en las 9 comprobaciones que debe (secciones, usuario, equipo, SID, IPs, perfiles, dominios SID, IPv6 y hash), así que detecta fugas de verdad. A ojo: el hexadecimal de `<data>` dice lo mismo que su `<asString>` |

## Salida de las comprobaciones del fixture

`powershell -NoProfile -ExecutionPolicy Bypass -File tests\fixtures\tools\verify-amwall-fixture.ps1`
(devuelve 0). Los valores reales se buscan en tiempo de ejecución y nunca se imprimen:

```
Fixture: tests\fixtures\wfp\2026-12-18-amwall\state.xml (2896741 bytes)
[OK]    sin BOM
[OK]    UTF-8 valido
[OK]    termina en </wfpstate> (sin basura tras la raiz)
[OK]    solo secciones de la lista blanca: timeStamp, layers, providers, providerContexts, subLayers
Blobs <data> examinados: 1474
[OK]    usuario del entorno ausente (1 valor(es): nombre de usuario, carpeta del perfil y nombre completo si lo hay): 0 aparicion(es)
[OK]    equipo del entorno ausente (1 valor(es): NetBIOS y DNS): 0 aparicion(es)
[OK]    SID del usuario ausente (dominio y sus tres numeros, en texto, UTF-16LE, UTF-8 y binario): 0 aparicion(es)
[OK]    IPs actuales del equipo ausentes (4 direccion(es), 2 prefijo(s) IPv6 /64 global(es)): 0 aparicion(es)
[OK]    MAC de los adaptadores ausentes (1 adaptador(es)): 0 aparicion(es)
[OK]    rutas \users\<nombre>\: 208 encontradas, perfiles: usuario; con otro nombre: 0
[OK]    SID S-1-5-21: 260 encontrados, todos del dominio inventado: True
[OK]    IPv6 en el texto: 230 valores, no genericos: 0
[OK]    filtros con el proveedor de amwall {c6d7462a-f26f-4f18-9f35-5ed442a6d98e}: 472 (se esperan 472)
[OK]    filtro 'amwall default-catch-all' con filterId 90255: FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWP_ACTION_BLOCK
[OK]    subcapa {af715b16-1777-40d4-a7ca-3ed388fa5201}: peso 65534 (0xFFFE; se espera 0xFFFE)
[OK]    filtros 'Allow curl.exe': 8 (al menos 1)
[OK]    filtros 'Allow java.exe': 0 (ninguno)
[OK]    mismos recuentos que la copia original: providers=15, providerContexts=339, subLayers=21, layers=99, layers.filters=1094, layers.callouts=78
[OK]    dos ejecuciones del anonimizador dan el mismo archivo: 992C12FA8E163CE6D33B00D5A34714887C1BF82DEE532420B153D8779F7ABE44 / 992C12FA8E163CE6D33B00D5A34714887C1BF82DEE532420B153D8779F7ABE44
[OK]    el fixture del repositorio es el que genera el script: SHA256 992C12FA8E163CE6D33B00D5A34714887C1BF82DEE532420B153D8779F7ABE44

RESULTADO: OK (20 comprobaciones)
```

Salida del anonimizador:

```
Raiz <wfpstate>: recortados 66 caracteres de basura tras el cierre.
Secciones conservadas: timeStamp, layers, providers, providerContexts, subLayers
Secciones quitadas:    sessions, subscriptions, ipsecSaContexts, aleConnectedEndpoints, ikeextStatistics, ipsecStatistics, ikeextSas
Datos personales: 1 nombre(s) de usuario, 1 nombre(s) de equipo buscados, 1 dominio(s) de SID, 1 prefijo(s) IPv6, 0 identificador(es) de interfaz IPv6.
Sustituciones: 264 nodo(s) de texto y 176 blob(s) hexadecimal(es).
Recuentos: providers=15, providerContexts=339, subLayers=21, layers=99, filters=1094, callouts=78, elements=60705
Escrito tests\fixtures\wfp\2026-12-18-amwall\state.xml (2896741 bytes, UTF-8 sin BOM).
```

`.gitattributes`: `git ls-files --eol` da `i/crlf w/crlf attr/-text` para el fixture (no se
convierten sus finales de línea) e `i/lf w/lf attr/text eol=lf` para los dos scripts, que son
solo ASCII (0 bytes fuera de ASCII).

## Tests nuevos o modificados

- Ningún test de Rust todavía. El fixture lo usarán los tests de los prompts 06–08; sus datos
  están en `tests/fixtures/README.md`.
- `tests/fixtures/tools/verify-amwall-fixture.ps1`: las 20 comprobaciones de arriba.

Se adapta el programa a los tests, no los tests al programa: ningún test existente se ha
cambiado. Los datos del caso que comprueba el verificador (472 filtros, `filterId` 90255,
peso `0xFFFE`, "Allow curl.exe" sí y "Allow java.exe" no) vienen del prompt 05 y de
`SKILLS.md`, no del fixture generado.

## Seguridad

- ¿Crea, borra o desactiva objetos WFP? No. Solo lee una copia guardada en disco.
- ¿Toca filtros ajenos? No.
- ¿Sigue pasando lo imprescindible (loopback, DHCP, DNS)? No aplica.
- ¿`rewall remove-all` sigue borrándolo todo? No aplica.
- **Datos personales**: es el riesgo principal de la rama. Ningún archivo nuevo contiene el
  usuario, el equipo ni el SID reales (búsqueda con `git grep --cached` y los valores leídos
  en tiempo de ejecución). Además del usuario, el SID y el equipo, salió algo que no estaba
  previsto: el prefijo IPv6 /64 de la conexión (lo asigna el ISP) en los rangos de "subred
  local" de las reglas del Firewall. También se anonimiza.

### Revisión de seguridad del cambio

Hecha con `/security-review` sobre `main...feat/fixture-amwall`. Se descartó todo lo que no
llegaba a confianza 8 de 10. Resultado: **ningún hallazgo**. Qué se miró:

- **Datos personales en el fixture**, buscados de forma independiente al verificador: usuario,
  carpeta del perfil, equipo (NetBIOS y DNS) y los tres números del dominio del SID dan 0
  apariciones. Se buscaron en texto, en texto con puntos, como UTF-16LE (alineado y desplazado),
  UTF-8 y Latin-1 dentro de `<data>`, y el SID también en binario. Las rutas `\users\` solo
  llevan `usuario`. El único S-1-5-21 es el inventado. Las IPv4 son la lista `spy_` de amwall y
  rangos reservados. Las IPv6, genéricas o `2001:db8:1:1::/64`. Sin emails, URLs ni nombres de
  equipo.
- **Scripts y `.gitattributes`**: 0 apariciones de usuario, equipo o dominio del SID. Los
  commits usan el email *noreply*.
- **XXE**: los dos scripts leen el XML con `DtdProcessing=Prohibit` y `XmlResolver=$null`.
- **Inyección de comandos**: el único proceso que se lanza (el anonimizador, desde el
  verificador) recibe parámetros, variables de entorno y una ruta temporal con GUID, nunca
  datos del XML. Sin `Invoke-Expression` ni deserialización. Las XPath son constantes.
- **Salida para el informe**: solo recuentos, nombres de sección, perfiles inventados, GUID y
  hashes. Los mensajes de error son genéricos.
- **Nota, no es un hallazgo**: el fixture sigue mostrando qué programas hay instalados (rutas
  bajo el perfil anonimizado y paquetes de AppContainer). No entra en la definición de dato
  personal del proyecto y no identifica al usuario ni al PC. Si se quisiera quitar, habría que
  añadir una regla al anonimizador.

## Problemas encontrados

- Los datos personales no solo estaban en texto: también en hexadecimal UTF-16LE (`<data>`) y
  en texto con un punto tras cada byte (`asString` de `providerContexts`). El script trata
  las cuatro formas.
- `$PSScriptRoot` está vacío en los valores por defecto de `param()` en PowerShell 5.1; se
  resolvió en el cuerpo del script (anotado en `SKILLS.md`).
- `SKILLS.md` decía que los "Allow <programa>.exe" eran de rangos 9 y 13; en el fixture son
  todos de rango 9 (los de rango 13 son los bloqueos `spy_<ip>`). Corregido.

## Veredicto

**Se fusiona**: pasan `scripts/check.ps1` y las 20 comprobaciones del fixture, y la revisión
de seguridad no encontró nada.
