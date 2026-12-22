# Prompt 91 — Botón de actualizar (2/3): buscar, descargar y verificar

**Es de la fase 5** y va después del prompt 90, que lo ajusta a lo decidido en D22.

Objetivo: saber si hay una versión nueva, descargarla y demostrar que es auténtica, sin instalar
nada todavía (R45).

Lee solo:
- `PLANS.md`: R32, R45, la fila D22 y el diseño que dejó el prompt 90.
- `PROGRESS.md`: la entrada del prompt 90.
- `THREAT-MODEL.md`: las entradas del actualizador.
- `SKILLS.md`: "Revisión de seguridad con la skill `security-audit`".
- Código, con graphify: `rewall-sys` y cómo limita `rewall-ipc` lo que lee.

Haz (rama `feat/actualizar`):
1. Tests primero, con un servidor local falso y claves de prueba: sin red, respuesta enorme,
   cortada o malformada, redirección a otro sitio, firma falsa, firmado con otra clave, versión
   igual o anterior, archivo de otro producto y archivo cambiado después de comprobarlo.
2. Crate `rewall-update`, con `#![forbid(unsafe_code)]`: compara versiones, lee la respuesta con
   topes de tamaño y de tiempo y verifica la firma. Las llamadas a WinHTTP, en `rewall-sys`.
3. Solo se conecta si el usuario lo pide o ha encendido la búsqueda automática. No envía nada que
   identifique al equipo o al usuario: un `User-Agent` genérico y nada más.
4. Script que firma una versión en el PC del usuario, con la clave fuera del repositorio.
5. Dependencias nuevas (la de la firma): `scan-deps.cjs` y su licencia.
6. Regla de oro y *diff review* de lo hecho. La rama **no se fusiona** hasta el prompt 92.

Terminado cuando:
- Cada caso del punto 1 se rechaza con su motivo y solo pasa una versión mayor bien firmada.
- La rama está subida y en verde.

Al acabar: regla 4 de "Prompts por partes" (`CLAUDE.md`). Siguiente:
`prompts/92-actualizar-instalar.md`.
