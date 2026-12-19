# fixtures/ — Origen de los fixtures

Cada fixture se anota aquí: de dónde sale, qué se anonimizó y para qué sirve. Las
convenciones están en `tests/README.md`.

Un fixture **nunca** se sube con datos personales sin anonimizar: rutas de usuario, SID,
nombre del equipo o cualquier otro dato que identifique al usuario o a su PC.

| Archivo | Origen | Anonimización | Para qué sirve |
| --- | --- | --- | --- |
| `wfp/2026-12-18-amwall/state.xml` | `netsh wfp show state` de este PC el 2026-12-18, con amwall instalado | `tools/anonymize-wfp-state.ps1` | Caso real del incidente: lector de netsh y diagnóstico (prompts 06–08) |

`tools/` guarda los scripts que generan y comprueban los fixtures (solo ASCII; `.gitattributes`
los trata como texto normal, no byte a byte).

## `wfp/2026-12-18-amwall/state.xml`

### Origen

- Estado de WFP de este PC tomado el 2026-12-18 a las 16:56:54 UTC (`timeStamp`), antes de la
  limpieza y con amwall todavía instalado. Copia original:
  `%LOCALAPPDATA%\wfp-backup-2026-12-18\state.xml` (UTF-8 con BOM, CRLF, unos 3 MB y con
  basura tras la raíz). No se sube.
- El fixture es UTF-8 **sin BOM**, conserva los CRLF de netsh y se guarda byte a byte:
  `git ls-files --eol` da `i/crlf w/crlf attr/-text` (regla `tests/fixtures/** -text`).

### Qué se quitó

- La basura tras `</wfpstate>`: un `<firewallState>` de 66 caracteres.
- Las secciones de primer nivel que el diagnóstico no usa: `sessions` (PID, usuario y SID de
  cada sesión), `subscriptions`, `ipsecSaContexts`, `aleConnectedEndpoints` (conexiones
  abiertas, con la IP local, las IPs remotas y el programa), `ikeextStatistics`,
  `ipsecStatistics` e `ikeextSas`.
- El script conserva por **lista blanca** `timeStamp`, `providers`, `providerContexts`,
  `subLayers` y `layers` (con sus filtros, condiciones y callouts), así que cualquier sección
  nueva de netsh se quita. Las localiza con `XmlReader`, no por número de línea ni por
  sangría, y después comprueba que el XML es válido y que no ha cambiado ningún recuento.

### Qué se anonimizó y cómo

Los valores reales del usuario, el equipo y el SID se leen del entorno al ejecutar el script
(`$env:USERNAME`, la carpeta del perfil, `$env:COMPUTERNAME`, el nombre DNS y el SID del
usuario actual). Además, el script detecta por regla en el XML los perfiles de las rutas
`\users\<nombre>\`, los dominios `S-1-5-21-…` y las IPv6 que no son genéricas. Ningún archivo
del repositorio contiene un dato real.

| Dato | Dónde estaba | Valor inventado |
| --- | --- | --- |
| Nombre de usuario | Rutas `\users\<usuario>\` de las condiciones `ALE_APP_ID`, y nombres de reglas del Firewall en `providerContexts` | `usuario` |
| SID del usuario | `<sd>` (SDDL de `ALE_USER_ID`), y nombres de reglas en `providerContexts` | `S-1-5-21-1000000000-2000000000-3000000000-<RID>` (conserva el RID, `1000`) |
| Nombre del equipo | `sessions` (sección quitada) | `EQUIPO`, por si apareciera en otro sitio |
| Prefijo IPv6 /64 de la conexión (lo asigna el ISP) | Rangos de "subred local" de reglas del Firewall (`FWP_BYTE_ARRAY16_TYPE`) | `2001:db8:1:1::/64` (rango de documentación) |

- Cada dato se sustituye sin distinguir mayúsculas y en todas las formas en que netsh lo
  escribe: texto normal; texto con un punto tras cada byte (el `asString` de los blobs que
  netsh no sabe decodificar, como los nombres de reglas de `providerContexts`); hexadecimal en
  `<data>`, como UTF-16LE o UTF-8; y, el dominio del SID, también en binario. Así cada
  `<data>` sigue diciendo lo mismo que su `<asString>`.
- **No se tocó, a propósito**: las IPv4 (solo hay rangos genéricos o reservados, como la
  subred `192.168.1.0/24`, y las IPs públicas de Microsoft de los filtros anti-telemetría
  `spy_<ip>` de amwall), las rutas de los programas (sin el usuario no identifican a nadie),
  los GUID y los `filterId`.

### Cómo regenerarlo y comprobarlo

Desde la raíz del repositorio, con el usuario que hizo la copia (no como SYSTEM, porque el
script lo rechaza):

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File tests\fixtures\tools\anonymize-wfp-state.ps1 `
    -InputPath "$env:LOCALAPPDATA\wfp-backup-2026-12-18\state.xml" `
    -OutputPath tests\fixtures\wfp\2026-12-18-amwall\state.xml
powershell -NoProfile -ExecutionPolicy Bypass -File tests\fixtures\tools\verify-amwall-fixture.ps1
```

`verify-amwall-fixture.ps1` imprime una línea `[OK]` o `[FALLO]` por comprobación, sin
escribir nunca los valores reales, y devuelve 0 si todo pasa. Comprueba:

- El formato: UTF-8 válido sin BOM, nada tras la raíz y solo las secciones de la lista blanca.
- Que no aparece ningún dato del entorno (usuario, nombre completo, equipo, SID, y las IPs y
  MAC actuales del equipo) en ninguna de sus formas. La búsqueda es independiente del
  anonimizador y no exige límites de palabra.
- Que las reglas genéricas no encuentran perfiles, dominios de SID ni IPv6 reales.
- Los datos del caso de la sección siguiente y los mismos recuentos que la copia original.
- Que dos ejecuciones del anonimizador dan un archivo idéntico, y que es el del repositorio
  (SHA-256 `992C12FA8E163CE6D33B00D5A34714887C1BF82DEE532420B153D8779F7ABE44`).

Para comprobar que detecta fugas, se pasó sobre la copia original sin anonimizar: falla en
todas las comprobaciones de datos personales y de secciones.

### Para qué sirve

Es el caso real del incidente y la prueba de aceptación de ReWALL. Lo usan los tests del lector
de netsh (prompt 06), del diagnóstico a partir de un evento (07) y del simulador de arbitraje
(08). Golden que salen de él, en `tests/golden/wfp/2026-12-18-amwall/`:

- `java-evento.json` y `.txt` (CA1): el evento de `java.exe` es inventado en el test, porque
  la copia no guarda eventos.
- `java-estatico.json` y `.txt` (CA2) y `curl-estatico.json` y `.txt` (CA3): `java.exe` y
  `curl.exe` sin evento, con el simulador.

### Datos del caso (comprobados en el fixture)

- **Recuentos**: 15 proveedores, 339 contextos de proveedor, 21 subcapas, 99 capas, 1094
  filtros y 78 callouts.
- **Proveedor de amwall**: `{c6d7462a-f26f-4f18-9f35-5ed442a6d98e}`, nombre `amwall`,
  descripción "Rust port of simplewall — Windows Filtering Platform firewall", flag
  `FWPM_PROVIDER_FLAG_PERSISTENT` y **sin `serviceName`**.
- **Subcapa de amwall**: `{af715b16-1777-40d4-a7ca-3ed388fa5201}`, `amwall sublayer`, peso
  **65534 (`0xFFFE`)**. La siguiente más alta pesa 49152 (`0xC000`).
- **Filtros de amwall**: 472, todos con su `providerKey` (en su subcapa no hay ninguno sin él)
  y 16 de arranque (`FWPM_FILTER_FLAG_BOOTTIME`). Por capa: 245 en `ALE_AUTH_CONNECT_V4`, 75
  en `ALE_AUTH_CONNECT_V6`, 68 en cada `ALE_AUTH_RECV_ACCEPT` (V4 y V6) y 16 en otras
  (`IPFORWARD`, `*_ICMP_ERROR` y `INBOUND_TRANSPORT_*_DISCARD`).
- **`amwall default-catch-all`**: bloqueo, peso de rango 8 (`effectiveWeight`
  `0x8000000000000000`) y flags `PERSISTENT|CLEAR_ACTION_RIGHT`. Hay uno por capa ALE:

  | `filterId` | Capa |
  | --- | --- |
  | **90255** | `FWPM_LAYER_ALE_AUTH_CONNECT_V4` (el que descartaba las conexiones de `java.exe`) |
  | 90256 | `FWPM_LAYER_ALE_AUTH_CONNECT_V6` |
  | 90257 | `FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4` |
  | 90258 | `FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6` |

- **"Allow \<programa\>.exe"**: 172 filtros de permitir, todos de rango 9 y con condición
  `ALE_APP_ID`. **"Allow curl.exe"**: 8, es decir, dos `curl.exe` (el de `system32` y el de
  Git) en las cuatro capas ALE. En `ALE_AUTH_CONNECT_V4` son el 90173 (`system32`) y el 90197
  (Git). **Ningún "Allow java.exe"**.
- **Pesos (rango `uint8`) de los filtros de amwall**: permitir 9 (172), 10 (41) y 15 (75);
  bloquear 8 (10, entre ellos los catch-all), 9 (2), 13 (166, los `spy_<ip>`) y 14 (2);
  callout 8 (2) y 14 (2).
- 68 filtros llevan rutas de `\users\usuario\` (programas instalados en el perfil).
- **En `ALE_AUTH_CONNECT_V4`, con más peso que el catch-all** (contados a mano en el prompt
  08): 45 permisos con condición `ALE_APP_ID` (43 «Allow \<programa\>.exe», «KMS service» y
  «Security policy»), 166 bloqueos `spy_<ip>` (rango 13) y permisos por puerto sin programa
  («WS-Discovery [events]», dos «UPnP», «NetBIOS [outbound]»). Empata con el catch-all un
  callout: `amwall block-connection-tcp-templates` (90253 en v4, 90254 en v6). Ningún filtro de
  arranque en `ALE_AUTH_CONNECT`.
