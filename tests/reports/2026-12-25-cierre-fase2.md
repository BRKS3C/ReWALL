# Informe de tests — cierre de la fase 2 (en `main`)

- **Fecha**: 2026-12-25
- **Rama**: `main`
- **Commit probado**: `b58368f`
- **Qué cambia**: nada de código. Comprueba la fase 2 después de los arreglos de la auditoría (prompts
  34d a 34k), que tocaron el servicio, el pipe y la interfaz.

## Auditoría

Los 46 hallazgos y la primitiva de `2026-12-24-auditoria-fase2.md` están en los informes
`fix-auditoria` del 24 y el 25, cada rama con su *diff review*. No queda ninguna rama sin fusionar
(`proto/ui`, el prototipo, se ha borrado).

## Criterios de aceptación repetidos

Windows 11 Pro (26300, español), `release`, instalado con `rewall service install`, con el filtro de los
tests (sesión dinámica, solo `192.0.2.1:9`) y copias de `curl.exe` como programas bloqueados.

| Criterio | Resultado | Cómo |
| --- | --- | --- |
| CA7 un solo aviso | ✅ | 20 intentos: una entrada con 20 y un aviso, que nombra el programa, el filtro y de quién es; 40 más: la misma entrada con 60 y el mismo aviso. La cuenta del pie del aviso no se puede leer del historial de avisos de Windows: se comprobó en `rewall log` |
| CA10 consumo | ✅ | abajo. Ráfaga: 2000 conexiones de 40 programas, 40 entradas con 50 cada una y un solo aviso de resumen |
| CA13 salida limpia | ✅ | el resumen de antes de instalar y el de después de `uninstall` son iguales: servicio, carpetas, claves, arranque con la sesión, iconos, procesos, recogida de eventos (`on`, `0x23`) y 0 objetos WFP de ReWALL y de los tests |

### CA10: servicio y bandeja

*Working set* / *working set* privado / CPU acumulada.

| Cuándo | Servicio | Bandeja |
| --- | --- | --- |
| 2 min después de instalar | 15,2 MB / 4,5 MB / 172 ms | 0,2 MB / 0,1 MB / 31 ms |
| 30 min en reposo después | 15,2 MB / 4,4 MB / 266 ms | 5,6 MB / 1,3 MB / 47 ms |
| Tras la ráfaga (15 s) | 16,9 MB / 6,2 MB / 578 ms | 8,7 MB / 1,6 MB / 47 ms |
| 60 s después | 16,1 MB / 5,3 MB / 578 ms | 2,1 MB / 0,6 MB / 47 ms |

En los 30 min, el servicio gastó 94 ms (0,005 % de un núcleo) y la bandeja 16 ms. El servicio ocupa unos
2 MB más que en la aceptación del 2026-12-23 (12,9 MB); sigue bajo los 20 MB de R35.

## Comprobaciones

| Comprobación | Resultado | Notas |
| --- | --- | --- |
| `cargo fmt --all -- --check` | ✅ | |
| `cargo clippy --workspace --all-targets -- -D warnings` | ✅ | |
| `cargo test --workspace` | ✅ | 966 pasan, 0 fallan |
| Tests de administrador (`admin/`) | ✅ | 83 pasan, y 130 de integración elevados; 0 fallan |
| Dependencias | no aplica | `Cargo.lock` no cambia |
| Revisión de seguridad del cambio | no aplica | solo documentación |
| Sin restos de los tests en WFP | ✅ | 0 en WFP, certificados, pipe, servicio, interfaz y recogida de eventos |

`NO PROBADO` en los tests de administrador: el rechazo de una conexión por la red (en este PC no se llega
a ningún pipe por `\\localhost`) y dos usuarios a la vez contra el servicio de verdad.

## Tests nuevos o modificados

Ninguno.

## Problemas encontrados

Ninguno del programa. El primer intento de la prueba instalada se paró por un error del guion de la
prueba (una función con el nombre del alias `history`); desinstaló limpio y se repitió entera.

## Veredicto

La fase 2 queda **cerrada**.
