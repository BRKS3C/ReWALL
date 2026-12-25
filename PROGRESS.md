# PROGRESS.md — Registro de progreso

Diario del proyecto entre sesiones. La entrada más reciente va **arriba** del historial. Cada
entrada indica qué se hizo, el estado de los tests y el siguiente paso.

## Estado actual

- **Fase**: 2 (servicio y avisos), **planificada el 2026-12-22** en los prompts 16 a 35. La 1 (diagnóstico de solo lectura) se cerró el mismo día.
  Arreglos de la auditoría de la fase 2 (34a–34k) terminados el 2026-12-25; **siguiente**: el cierre, `prompts/35-cierre-fase2.md`.
- **Último hito**: prompt 33, **aceptación de la fase 2**: CA7–CA13 cumplidos en Windows 11 y Windows 10
  (`feat/fase2-aceptacion`, fusionada; informe `tests/reports/2026-12-23-feat-fase2-aceptacion.md`).
- **Antes**: prompt 32b, fondos y apariencia (`feat/fondos`, informe `tests/reports/2026-12-23-feat-fondos.md`).
- **Hito anterior**: prompt 32, la ventana «Por qué» (`feat/ventana`, informe
  `tests/reports/2026-12-23-feat-ventana.md`).
- **Antes**: prompt 14d. `feat/fase1-aceptacion` está fusionada en `main`: CA1–CA6
  cumplidos, los 25 hallazgos de la auditoría completa y los 4 del *diff review* arreglados,
  437 tests y 24 de administrador en verde, sin restos (informe
  `tests/reports/2026-12-20-feat-fase1-aceptacion.md`). El binario `rewall` tiene `why`,
  `why --last`, `why --watch`, `status` y `--state`.
- **Modelo de amenazas**: `THREAT-MODEL.md`, **revisado entero por el usuario**: el 2026-12-20,
  W1–W8, V1–V5, I23–I27 y N1; el 2026-12-22 (prompt 14c7) dio por buenas todas las que llevaban
  `(assumed)` (I21, I28–I38, las entradas de S4 y las notas de S2) y aprobó las propuestas de
  los prompts 14c1 a 14c6, ya escritas (I39–I43 y los cambios de I1, I5, I13, I23, I24, I26,
  I28, I33, I34, I37 e I38). No rechazó ninguna. El mismo día aprobó también lo del named pipe (prompt 23:
  S7, con I50–I58, N2, y los cambios de System, W1, S2 e I46), y el 2026-12-23 (prompt 29b) lo del
  servicio (S8–S11, I59–I77, A9, A10 y la ampliación de N2). Pendientes, los `(assumed)` de abajo.
  Quedan los controles que faltan (no tienen invariante): la escritura en WFP de reglas y la copia previa
  aún no tienen código.
- **Para decidir** (problemas 3 a 5 del informe `tests/reports/2026-12-19-feat-diag-owner.md`):
  hay casos raros en los que el dueño aún puede salir "NO instalado" sin haberlo comprobado
  todo:
  - una pista de la tabla sin comprobar no frena a otra;
  - un simplewall portable cuyos filtros no nombran su programa.

  Ninguno lo provoca un atacante, y borrar siempre pide confirmación. (El de "más de 8
  programas propios" lo resolvió el 14c2: ya no puede salir «NO instalado», aunque, como con
  cualquier prueba pendiente, puede salir «probablemente no instalado».)
- **Copia del ejecutor de administrador**: fusionada en `main`.
  `scripts/claude-admin/` tiene el `install.ps1` corregido, que se niega si
  `C:\ProgramData\ClaudeAdmin` ya existe y la crea de forma atómica; el instalado no se usa
  para nada.
- **Seguridad**: desde el 2026-12-20, todas las búsquedas de vulnerabilidades y auditorías,
  con la skill `security-audit` (`CLAUDE.md`, "Revisión de seguridad de cada cambio"). El
  hallazgo medio de su primera revisión (`install.ps1`) está arreglado (prompt 10c), el bajo
  del prompt 11 (copia sin límite de lo que da WFP), también, y los dos bajos del prompt 12
  (cola de la suscripción sin tope de bytes; un escaneo de puertos llenaba la tabla de grupos),
  también, igual que los cuatro bajos del prompt 13 (consultas sin caché ni tope en `status` y
  `--watch`, candidatos sin tope y el origen de un programa elegido por los descartes).
- **Interfaz (D1, cerrada)**: la ventana se hace con **Slint** (elección del usuario). Los
  prototipos siguen en la rama `proto/ui`, sin fusionar: los usan los prompts 30, 32 y 32b, y se
  borran en el 35.
- **Peticiones del usuario** (2026-12-22): logo (R43, hecho), fondos para elegir (R44, prompt 32b) y
  botón de actualizar (R45, D22, prompts 90 a 92, fase 5).
- **Logo** (D24): **elegido por el usuario**, un escudo atravesado por un pulso, en `assets/logo/`. El
  prototipo de `proto/ui` aún lleva la sirena; la ventana de verdad (prompt 32) usará el nuevo.
- **Estilo y fondos** (D25): tema propio y siete fondos, con `muro` de fábrica, elegidos por Claude por
  encargo. **El usuario no los quiere animados**: van quietos y sin ajuste de movimiento. Falta su visto
  bueno al resto; en el prototipo se ven quietos con `prototypes\ui\target\release\proto-slint.exe`
  (F2 cambia de fondo).
- **Textos** (R42): todo lo que imprime `rewall` sale en español o en inglés, según Windows.
- **Servicio** (prompts 24 a 27): `rewall-service` recibe los descartes, explica cada bloqueo una vez, lo guarda en su
  historial, que sobrevive a un reinicio, y decide cuándo avisar (D28: solo lo de salida). Se consulta por el pipe; la
  bandeja cuenta los avisos y enseña los *toast* (prompt 31). Enciende la recogida de eventos si está apagada, y al quitarlo queda como estaba. En
  reposo, 2,9 MB y 0,04 % de un núcleo (R35). LocalSystem con un solo privilegio (D7, comprobado en vivo). `rewall service install` y `uninstall` lo ponen y lo quitan; en este PC **no está
  instalado**. Probado en Windows 10 con reinicio (prompt 33). **Sin probar**: que vuelva a
  conectar si BFE se cae de verdad (solo con un PC falso).
- **Bandeja** (prompt 30, fusionada): `rewall-ui.exe` pone el icono, que dice si el servicio funciona, si hay
  bloqueos nuevos o si está parado o no responde, con menú propio accesible. `rewall service install` la deja
  arrancando con la sesión y `uninstall` la quita entera. En este PC **no está instalada**. **Sin probar**:
  un lector de pantalla real (solo el árbol de UI Automation), escalas mayores del 100 % en pantalla y el
  reinicio del Explorador (solo con su mensaje).
- **Avisos** (prompt 31, fusionada): la bandeja enseña un *toast* por programa con la explicación, lo pone al día
  sin volver a enseñarlo y junta varios en un resumen. «Silenciar este programa» funciona con la bandeja abierta
  o cerrada. `uninstall` quita el registro, los avisos y lo que Windows apuntó. **Sin probar**: «No
  molestar» activado, un lector de pantalla con el aviso y los avisos de otro usuario sin su bandeja (caducan
  solos a los 3 días).
- **Named pipe** (prompts 21 a 23, 28 y 29): el servicio lo atiende (estado, historial, explicar, avisos y
  silenciar) y `rewall log`, `status` y `why` le preguntan sin administrador. El rechazo por la red, probado en
  Windows 10. **Sin probar**: dos usuarios a la vez contra el servicio de verdad.
- **Límites a resolver**: el servicio es LocalSystem y no ve lo instalado solo para un usuario (su `HKCU` es
  otro): **antes de ofrecer borrar nada** (fase 4) hay que resolverlo.
- **Para que lo mire el usuario** (prompts 18 a 21, 26, 27 y 30):
  - las capturas de la bandeja (se le enviaron; aprobó el prompt 30 antes de verlas) y las de los avisos en claro
    y oscuro (prompt 31);
  - `THREAT-MODEL.md`: S13, I85–I94, el nuevo I79 y la ampliación de N2, con `(assumed)`;
  - `THREAT-MODEL.md`: S12, I78–I84 y los añadidos de S9 y G1, con `(assumed)`;
  - D28: los bloqueos de entrada no avisan; lo decidió Claude por encargo;
  - el límite de "Servicio (fase 2)": mientras otro programa de la misma cuenta invente miles, uno sin firmar y
    fuera de Archivos de programa puede quedarse sin aviso propio;
  - D27 en `PLANS.md`: una entrada del historial por programa y causa, sin la lista de todos los destinos;
  - los añadidos `(assumed)` de S2, S4, I33 e I40 en `THREAT-MODEL.md`, y la superficie nueva S6
    (I44–I49, el protocolo del pipe; I46 ya está aprobado) y `rewall-ipc` en G1;
  - el test `probe::tests::trait_object`, que ahora espera las comillas de «el servicio «secreto»»
    (motivo, en `tests/reports/2026-12-22-feat-textos-diag.md`);
  - el test `lang::tests::este_pc_tiene_windows_en_espanol` (`rewall-sys`) solo pasa en un Windows en
    español, y eso no cuadra con R41: ¿se quita? El anterior a él ya comprueba lo mismo en cualquier PC.
- **Ventana** (prompt 32, fusionada): `rewall-ui.exe --window`, en Slint, con la lista de bloqueos, la
  explicación de `rewall why --last`, silenciar y «Acerca de». Probada en Windows 10, sin OpenGL y en inglés.
  **Sin probar**: contraste alto y 200 % reales (solo simulados) y un lector de pantalla. Para el
  usuario: I95–I98 de `THREAT-MODEL.md`, con `(assumed)`.
- **Apariencia** (prompt 32b, D31): página «Apariencia» con los siete fondos quietos y los temas Como
  Windows, Claro, Oscuro y Modo hacker; Mica con «El de Windows»; ajustes por usuario que desinstalar quita.
  Medido: CPU 0 en reposo y 89–103 MB con la ventana abierta. **Para que lo mire el usuario**: el aspecto
  (capturas en `Escritorio\ReWALL-capturas`; delegó el visto bueno) e I99–I102 de `THREAT-MODEL.md`, con
  `(assumed)`.
- **Windows 10** (D33, 2026-12-24): ya no se prueba. Borrados VirtualBox, la máquina virtual, la ISO
  (`C:\VMs`, 20 GB) y `scripts/vm/`. Los tests que allí fallaban dejan de ser algo pendiente.
- **Para que lo mire el usuario** (prompt 33): el visto bueno del aspecto, con las capturas en
  `Escritorio\ReWALL-capturas`.
- **Auditoría completa de la fase 2, hecha** (prompts 34 y 34b): 46 hallazgos (1 alto, 7 medios, 38 bajos)
  y 1 primitiva, **sin arreglar**. Resumen en `tests/reports/2026-12-24-auditoria-fase2.md`; detalle en
  `%LOCALAPPDATA%\security-audit\ReWALL\2026-12-24-fase2\FINAL-REPORT.md`.
- **Arreglos**: repartidos en prompts (34c). Hechos el 34d (scripts de administrador y carga de DLL, con el
  alto), el 34e (identidad del programa bloqueado y vigilancia), el 34f (servicio y clientes del pipe), el 34g
  (archivos, firma y registro), el 34h (WFP, named pipe y procesos), el 34i (`rewall` y lo que escribe en la
  consola) y el 34j (la ventana y el dueño de un filtro); queda `prompts/34k`.
  **Para el usuario**: el ejecutor instalado en `C:\ProgramData\ClaudeAdmin` sigue sin actualizar, e I103–I108
  (y los cambios de I23, I42, I56, I63, I90, I96 e I100) de `THREAT-MODEL.md` por revisar.
- **Siguiente paso**: `prompts/34k-arreglos-limites.md`.

## Historial

### 2026-12-25 — Prompt 34k: límites de memoria, tiempo y pila al leer y explicar

- Arreglados `F-9c4ae94c37`, `F-a3d869a183`, `F-c6a9de500f`, `F-e8dfba54e0`, `F-325e2a0e76`, `F-6791715b70`,
  `F-42800e870d` y `F-8325c7f489`. Rama `fix/auditoria-limites`, fusionada.
- `netsh` rechaza más de 64 niveles, más de 16 CDATA y claves de más de 256 bytes; toda foto de WFP recorta
  nombres (512) y descripciones (1024). Falta que el usuario revise I109–I111 de `THREAT-MODEL.md`.
- `check.ps1` (966 tests) y los de administrador (83 y 130) en verde, sin restos; la revisión halló un fallo
  `low` del propio cambio, ya arreglado. Informe `tests/reports/2026-12-25-fix-auditoria-limites.md`.
- Siguiente: `prompts/35-cierre-fase2.md`.

### 2026-12-25 — Prompt 34j: la ventana y el dueño de un filtro

- Arreglados `F-30594b319b`, `F-9ffbfe630a` y `F-bce9c59602`. Rama `fix/auditoria-ventana-dueno`, fusionada.
- El usuario decidió que, con un programa sin comprobar, el servicio ausente ya no basta para «no instalado»,
  y aprobó cambiar el test que lo exigía.
- `check.ps1` (956 tests) y los de administrador (83 y 130) en verde, sin restos; revisión sin hallazgos.
  Informe `tests/reports/2026-12-25-fix-auditoria-ventana-dueno.md`.
- Siguiente: `prompts/34k-arreglos-limites.md`.

### 2026-12-25 — Prompt 34i: `rewall` y lo que escribe en la consola

- Arreglados `F-89d34fceaa`, `X-6368065c8d`, `F-91dd023c64`, `X-8b19fbe52f`, `F-bd244436f8` y `F-e550f28d6f`;
  `X-76bb47abdd` ya lo arreglaba el 34e y solo se añadió su test. Rama `fix/auditoria-cli-consola`, fusionada.
- La revisión del cambio halló cuatro fallos bajos en los propios arreglos, ya arreglados.
- `check.ps1` (947 tests) en verde. Informe `tests/reports/2026-12-25-fix-auditoria-cli-consola.md`.
- Siguiente: `prompts/34j-arreglos-ventana-dueno.md`.

### 2026-12-24 — Prompt 34h: WFP, named pipe y procesos

- Arreglados `X-11f2cdb088`, `F-3ba5e5c04c`, `F-76ce55b268`, `F-82b5d67a56` y `F-201e20371f`, y un fallo bajo que
  la revisión encontró en el arreglo de la cola. Rama `fix/auditoria-sys-wfp-pipe`, fusionada.
- El usuario aprobó cambiar un test: un `appId` con un sustituto suelto da `a?b`, no `a\u{FFFD}b`.
- `check.ps1` (936 tests) y los de administrador (83 y 122) en verde, sin restos. Informe
  `tests/reports/2026-12-24-fix-auditoria-sys-wfp-pipe.md`, con los límites que quedan.
- Siguiente: `prompts/34i-arreglos-cli-consola.md`.

### 2026-12-24 — Prompt 34g: archivos, firma y registro

- Arreglados `F-cb38444509`, `F-629ec65f87`, `F-bffb48fb80`, `F-49de038701` y `X-b6b8fb1f95`. `X-fef995a890` no
  era un fallo (Windows ya se niega); queda su test. De paso, la primera verificación de un archivo cuya raíz
  Windows aún no había instalado salía «no válida»: arreglado. Rama `fix/auditoria-sys-archivos`, fusionada.
- `check.ps1` (925 tests) y los de administrador (83 y 122) en verde, sin restos. Informe
  `tests/reports/2026-12-24-fix-auditoria-sys-archivos.md`.
- Siguiente: `prompts/34h-arreglos-sys-wfp-pipe.md`.

### 2026-12-24 — Prompt 34f: el servicio y los clientes del pipe

- Arreglados `F-03678ca73a`, `F-b9149bca4d`, `F-076b4a793b`, `X-86d6b17711`, `F-b67d5bcbe4`, `F-ad527ec911` y
  `F-8652ff186a`, y tres fallos bajos que la revisión encontró en los propios arreglos. Rama
  `fix/auditoria-servicio-pipe`, fusionada.
- `check.ps1` (919 tests) y los de administrador (81 y 122) en verde, sin restos. Informe
  `tests/reports/2026-12-24-fix-auditoria-servicio-pipe.md`.
- Siguiente: `prompts/34g-arreglos-sys-archivos.md`.

### 2026-12-24 — Prompt 34e: identidad del programa bloqueado y vigilancia del servicio

- Arreglados `X-d274f9b37a`, `F-b8df06e5cd`, `X-ab048f6883`, `F-2924274510`, `F-ba7b69b7d6`, `X-4a3afc4cb4` y
  `F-3f1ba352fa`, y cuatro fallos que la revisión encontró en los propios arreglos (uno medio). Rama
  `fix/auditoria-identidad-vigilancia`, fusionada.
- `check.ps1` (907 tests) y los de administrador (81 y 122) en verde, sin restos. Informe
  `tests/reports/2026-12-24-fix-auditoria-identidad-vigilancia.md`.
- **Sin probar**: qué `appId` da WFP de un programa renombrado en marcha (`PLANS.md`, "Riesgos").
- Siguiente: `prompts/34f-arreglos-servicio-pipe.md`.

### 2026-12-24 — Prompt 34d: scripts de administrador y carga de DLL

- Arreglados `X-543924027b` (el alto), `F-a6a5e5ce42`, `F-f90ef1d926` y `F-ee89dbc977`, y un hallazgo
  bajo de la revisión del cambio. Rama `fix/auditoria-admin-dll`, fusionada.
- `check.ps1` (892 tests) y 81 de administrador en verde, sin restos. Informe
  `tests/reports/2026-12-24-fix-auditoria-admin-dll.md`.
- En este PC se ha creado `C:\.cargo` (vacía, protegida). El ejecutor **instalado** sigue como estaba:
  pendiente de que el usuario decida si se actualiza.
- `THREAT-MODEL.md`: I103–I106 e I78 con `(assumed)`, para que el usuario los revise.
- Siguiente: `prompts/34e-arreglos-identidad-vigilancia.md`.

### 2026-12-24 — Prompt 34c: reparto de los hallazgos en prompts de arreglo

- Los 47 identificadores (46 hallazgos y 1 primitiva) están en 8 prompts, `34d` a `34k`, agrupados por
  pieza o por causa. Solo llevan identificador y archivo; el detalle se queda en este PC.
- Solo documentación: no se han ejecutado tests. Siguiente: `prompts/34d-arreglos-admin-dll.md`.

### 2026-12-24 — Prompt 34b: fin de la auditoría, y sin Windows 10

- El usuario decidió no probar más en Windows 10 (D33): regla en `CLAUDE.md`; borrados VirtualBox, la
  máquina virtual, la ISO y `scripts/vm/`.
- Auditoría terminada: 46 hallazgos y 1 primitiva. Sin cambios en el programa; los tests no se han ejecutado.
- Con la sesión al 75 % del límite, el reparto en prompts de arreglo pasa a `prompts/34c-planificar-arreglos.md`.

### 2026-12-24 — Prompt 34: auditoría completa de la fase 2, primera parte

- El usuario aprobó la auditoría completa con Sonnet 5.6, las descargas de fuentes y corregir
  `THREAT-MODEL.md` (rutas de S14, arranque del servicio en S11 y textos viejos).
- Con la sesión al 75 % del límite, pidió dejar el resto para otra: `prompts/34b-auditoria-continuar.md`.
- Sin cambios de código; los tests no se han ejecutado.

### 2026-12-23 — Prompt 33: aceptación de la fase 2

- **CA7–CA13 cumplidos** en Windows 11 y Windows 10 22H2 (máquina virtual en VirtualBox, preparada en el
  prompt por Claude: el usuario delegó las decisiones). `feat/fase2-aceptacion`, fusionada en `main`.
- **Un fallo de verdad**: los `.exe` no arrancaban en un Windows recién instalado (faltaba `VCRUNTIME140.dll`);
  la biblioteca de C va ahora dentro (D32). También, la miniatura de «Lluvia» sin OpenGL.
- CA10: tras 30 min en reposo, servicio 12,9 MB y bandeja 15,1 MB, con la CPU a cero; 15,3 y 2,9 MB después de
  una ráfaga.
- 875 tests y 81 de administrador en verde en Windows 11; en Windows 10, 80 de 81 de administrador (el otro pide
  un Windows que no esté en inglés).
- **Sin probar**: lector de pantalla y contraste alto reales, dos usuarios a la vez, escalas en Windows 10.

### 2026-12-23 — Prompt 32b: fondos y apariencia

- **`feat/fondos`, fusionada en `main`**. Informe: `tests/reports/2026-12-23-feat-fondos.md`. El usuario no iba
  a estar: delegó las decisiones («decide lo que veas mejor») y el visto bueno del aspecto.
- Página «Apariencia»: una miniatura por fondo (`muro` de fábrica, `radar`, `rejilla`, `circuito`, `lluvia`,
  `terminal`, `sistema`) y tema. El muro y el sol, con el escudo del logo. Ajustes en
  `%LOCALAPPDATA%\ReWALL\settings.json`, que desinstalar borra de todos los perfiles sin seguir enlaces.
- 872 tests y 81 de administrador en verde. Un hallazgo bajo de la revisión, arreglado.
- **Sin probar**: Windows 10 (prompt 33), lector de pantalla real, contraste alto y Windows en inglés de verdad.

### 2026-12-23 — Prompt 32: la ventana «Por qué»

- **`feat/ventana`, fusionada en `main`**. Informe: `tests/reports/2026-12-23-feat-ventana.md`. El usuario dio
  por buenas las capturas y D30 (en claro, la variante clara del tema propio).
- `rewall-ui.exe --window [<bloqueo>]` en Slint: lista con búsqueda, la explicación de `rewall why --last`,
  silenciar, «Acerca de»; la abren el aviso («Ver por qué»), el icono y «Abrir ReWALL».
- 847 tests y 81 de administrador en verde; dos hallazgos bajos de la revisión, arreglados.
- **Sin probar**: Windows 10, sin OpenGL de verdad, Windows en inglés, contraste alto y 200 % reales, lector de
  pantalla.
- **Para el prompt 32b**: receta en `SKILLS.md`, "La ventana de ReWALL". El fondo se pinta en `window.slint`
  (ahora el degradado de `terminal`) y los colores salen de `rewall_ui::palette`. Con el dibujo por CPU, los
  `Path` necesitan la *feature* `software-renderer-path` de Slint.

### 2026-12-23 — Prompt 31: los avisos *toast*

- **`feat/toast`, fusionada en `main`**. Informe: `tests/reports/2026-12-23-feat-toast.md`.
- `rewall-ui` enseña los avisos (`toast.rs` dice qué; `rewall_sys::ui::toast`, cómo) y atiende «Silenciar este
  programa» por un activador COM. `rewall service install` registra el AUMID `ReWALL` y `uninstall` lo quita
  todo. Receta en `SKILLS.md`, "Avisos *toast* de una aplicación sin empaquetar".
- De punta a punta en este PC: un bloqueo que reintentó 75 s dio **un solo aviso** (cuenta al día), varios
  programas a la vez dieron un resumen, el botón silenció con la bandeja abierta y cerrada, y al desinstalar no
  quedó nada.
- Fallos encontrados probando, arreglados con test: con la bandeja cerrada el clic no silenciaba (la DACL del
  proceso no dejaba identificarla), un proceso de integridad baja podía dejar al usuario sin bandeja, caída por
  violación de acceso al acabar un hilo que había usado WinRT, y más de 20 MB tras un aviso.
- **Para el prompt 32**:
  - El aviso ya lleva `launch="open=<id>"` y `rewall_ui::toast::Activation::Open` se lee: falta abrir la ventana
    en `act` (`app.rs`) y añadir el botón «Ver por qué» en `block` (`toast.rs`).
  - La interfaz solo carga DLL de System32, no arranca con integridad baja y devuelve su memoria cada 30 s.
  - La ventana que abra la bandeja es su hija; la que arranque COM tiene una DACL distinta
    (`allow_service_to_identify`).

### 2026-12-23 — Prompt 30: `rewall-ui`, el icono de bandeja

- **`feat/bandeja`, fusionada en `main`**. Informe: `tests/reports/2026-12-23-feat-bandeja.md`.
- `rewall-ui.exe` (icono, menú propio con acrílico y UI Automation, conexión que se rehace sola) y
  `rewall service install`/`uninstall` con él. Probado de punta a punta en este PC: funcionando, parado,
  colgado («no responde» en 9 s) y con un bloqueo real; al desinstalar no queda nada.
- La revisión de seguridad y la relectura sacaron tres fallos, arreglados con test: borrar iconos apuntados
  seguía enlaces del registro (un usuario podía hacer que el administrador borrara otras claves), un usuario
  podía hacer fallar la desinstalación, y el icono dejaba de actualizarse tras un cambio de escala.
- La «×» del icono de parado se veía a cuadros desde 24 px: `bandeja-parado-grande.svg`.
- **Para los prompts 31 y 32**: cualquier programa de la sesión puede elegir órdenes de la interfaz (UI
  Automation o mensajes de ventana, N2): lo que cambie algo cuenta con ello. La interfaz solo carga DLL de
  System32: comprobar que la ventana de Slint se abre así, y sus DLL.
- El usuario dormía y pidió apagar el PC al acabar.

### 2026-12-23 — Prompt 29b: el modelo de amenazas con el servicio

- El usuario aprobó toda la propuesta: `THREAT-MODEL.md` tiene S8–S11 (I59–I77), A9, A10, la ampliación de
  N2 y los cambios de System, P2, I9, I10, I28, I47, G1 y S7. Se comprobó contra el código. Solo
  documentación.

### 2026-12-23 — Prompt 29: `rewall log`, tests del servicio con el pipe y fusión

- **`feat/servicio-pipe`, fusionada en `main`** (prompts 28 y 29). Informe:
  `tests/reports/2026-12-23-feat-servicio-pipe.md`.
- `rewall log`; `status` y `why` por el servicio, sin administrador. El pipe de cada servicio lleva su nombre
  (`Endpoint::of_service`), así que el de prueba no toca el de una instalación.
- Revisión de seguridad: un hallazgo bajo arreglado (la identidad del cliente se contrasta con el token de su
  conexión). 78 tests de administrador en verde, sin restos.
- El usuario dormía: **`THREAT-MODEL.md` no se ha tocado**; la propuesta está en el prompt 29b.

### 2026-12-23 — Prompt 28: el servicio atiende el named pipe (rama `feat/servicio-pipe`, sin fusionar)

- `rewall-service::server`: estado, historial, explicar un programa, avisos (con `Notice::Update`
  para la cuenta que sube) y silenciar. 18 tests con transporte, reloj y PC falsos.
- A quien no es administrador no le llegan rutas de programas ajenos (`server/privacy.rs`): condiciones
  del filtro, ejemplos, pruebas del dueño y cualquier otro texto con `\`. Administrador = grupo
  Administradores activado (`Peer::is_administrator`), no `is_elevated`.
- La ruta que manda un cliente no llega a la sonda: ni se abre ni se comprueba.
- Topes: 40 puntos por usuario y 4 por segundo (explicar y estado gastan 5), un trabajo caro a la vez
  y 5 s de plazo; pendiente, 16 avisos por dueño.
- **Para la interfaz (prompt 30)**: una conexión sin suscribir que no pide nada en 5 s se cierra; el
  cliente abre una por tanda de consultas y deja otra solo para los avisos.
- Tests: `scripts\check.ps1` en verde. Los de administrador y la revisión de seguridad, en el prompt 29.
- **Queda para el prompt 29**: `rewall log`, `status` y `why` por el servicio, tests de administrador
  del conjunto, revisión, modelo de amenazas, informe y fusión.

### 2026-12-23 — Prompt 27: cuándo avisar

- **`feat/servicio-avisos`, fusionada en `main`**. `rewall_service::alerts` decide los avisos y `desk` los junta con el
  historial. Reglas, en `PLANS.md`, "Servicio (fase 2)"; uso y tests, en `SKILLS.md`, "Los avisos del servicio".
- **D28**: los bloqueos de entrada no avisan. En 21 min con el servicio puesto: 0 avisos, 289 eventos, todos ruido.
- **Contra la inundación**: al explicar y al nombrar van primero los programas instalados (`Protected`).
- **Tres fallos bajos de la revisión de seguridad, arreglados**: un usuario podía borrar lo que se recordaba de otro, lo
  que esperaba no tenía tope de bytes y lo que un resumen solo contaba no se avisaba nunca.
- **Tests**: normales y de administrador en verde, sin restos. Informe: `tests/reports/2026-12-23-feat-servicio-avisos.md`.
- **Para el prompt 28**:
  - `serve()` pasa a `Desk` un `entregar` vacío: hay que mandar cada `Delivery` por el pipe. `Desk` se usa desde el
    hilo que vigila y desde el pipe: hace falta un cerrojo.
  - `Alert::Update` no es un aviso nuevo, y el protocolo (`Notice`) no los distingue: falta esa variante.
  - Los de `Owner::System` se filtran por destinatario con `Alerts::is_muted` (`Desk` no lo expone todavía); los de
    `Owner::Unknown`, solo a un administrador. `Desk::page` pide el SID de quien pregunta.
  - `Alert::Many` puede llevar 32 rutas enormes (o ninguna y solo `more`): que quepa en `MAX_RESPONSE_BYTES`.
- **Para el prompt 29**: la superficie del servicio en `THREAT-MODEL.md` incluye `alerts.json`, silenciar y el reparto
  contra la inundación.

### 2026-12-22 — Prompt 26: el historial de bloqueos del servicio

- **`feat/servicio-historial`, fusionada en `main`**. `rewall_service::history` guarda en `%ProgramData%\ReWALL` una
  entrada por usuario, programa y causa (D27), con sus veces, 30 días o 10 MB. Cómo funciona, en `PLANS.md`, "Servicio
  (fase 2)"; cómo se usa y se prueba, en `SKILLS.md`, "El historial del servicio".
- **La consulta** (`History::page`) recibe quién pregunta y da solo lo suyo y lo del sistema (D19). La une al pipe el
  prompt 28.
- **La carpeta** (`rewall_sys::PrivateFolder`) se crea con su ACL de una vez. Si un usuario la creó antes, o es un
  enlace, no se usa: el historial queda en memoria. `StatusReport::history` lo dice, en español e inglés, pero
  `rewall status` no lo enseñará hasta que se lo pregunte al servicio (prompt 29).
- **Desinstalar borra el historial**.
- **Arreglado de paso**: los descartes de dos usuarios con el mismo programa se contaban juntos.
- **Dos fallos bajos de la revisión de seguridad, arreglados**: desinstalar podía borrar la carpeta de otro programa a la
  que un usuario le hubiera cambiado el nombre, y escribir el historial no contaba en el tope de trabajo.
- **Tests**: 681 normales y 69 de administrador en verde, sin restos. Informe:
  `tests/reports/2026-12-22-feat-servicio-historial.md`.
- **Siguiente**: prompt 27, cuándo avisar.

### 2026-12-22 — Prompt 25: el servicio recibe los descartes y los explica

- **`feat/servicio-descartes`, fusionada en `main`**. `rewall_service::watch` recibe, separa el ruido, agrupa y explica
  cada grupo una vez, con topes de memoria y de trabajo. Lo que se pierde se cuenta. Cómo se usa, en `SKILLS.md`,
  "Vigilar los descartes desde el servicio"; qué decide y sus números, en `PLANS.md`, "Servicio (fase 2)".
- **De un filtro nuevo nunca dice que ya no existe**: pregunta por él a WFP. `why --watch` no ha cambiado en eso.
- **Si WFP deja de responder**, vuelve a conectar con esperas de 1 s a 1 min. Si alguien para BFE, Windows para
  también ReWALL y no lo arranca después.
- **Recogida de eventos**: la enciende si está apagada, lo apunta en su clave del registro, y al quitar ReWALL queda
  como estaba.
- **R35, medido**: 2,9 MB y 0,04 % de un núcleo en reposo; 4,6 MB después de una ráfaga.
- **Un fallo bajo de la revisión de seguridad, arreglado**: otra cuenta con muchos programas podía retrasar los
  bloqueos de los demás usuarios.
- **Compartido con `why --watch`**: `EventSource`, `RenewedProbe` y `NetEvent::filter_id`.
- **Tests**: 645 normales y 61 de administrador en verde, sin restos. Informe:
  `tests/reports/2026-12-22-feat-servicio-descartes.md`.
- **Para el prompt 26**: `Listener::explained` llega una vez por grupo. Las veces que se repite después aún no se
  cuentan a nadie.
- **Siguiente**: prompt 26, el historial.

### 2026-12-22 — Prompt 24: el servicio de Windows, instalarlo y quitarlo

- **`feat/servicio-base`, fusionada en `main`**. Crate nuevo `rewall-service` y módulo `rewall_sys::service`, solo con
  el crate `windows`. El servicio todavía no hace nada: arranca, espera y se para.
- **D7, comprobado en vivo**: con `SeChangeNotifyPrivilege` y nada más lee WFP, se suscribe y recibe los descartes.
  Si falla, Windows lo reinicia a los 5 s, a los 30 s y a los 5 min.
- **`rewall service install` y `uninstall`**, en español e inglés. Instalar se deshace entero si algo falla; quitar no
  toca lo que no es de ReWALL.
- **Sin pánicos (R36)**: clippy prohíbe `unwrap()` y `expect()` en todo el workspace, fuera de los tests. No había
  ninguno que arreglar.
- **Dos fallos bajos de la revisión de seguridad, arreglados**: un usuario podía impedir que se quitara el servicio
  dejando en marcha un programa de la carpeta, y una desinstalación a medias no se podía terminar.
- **Tests**: 612 normales y 56 de administrador en verde, sin restos. Informe:
  `tests/reports/2026-12-22-feat-servicio-base.md`.
- **Siguiente**: prompt 25, recibir los descartes y explicarlos.

### 2026-12-22 — Prompt 23: el named pipe, probado como administrador y fusionado

- **`feat/pipe`, fusionada en `main`**. `tests/admin/named_pipe.rs` prueba el pipe con el servidor elevado y
  clientes sin administrador: la ACL, quién consigue un cambio, un servidor falso y clientes que inundan, callan o
  se cortan. `run-admin-tests.ps1` comprueba que no queda nada del pipe.
- **Dos fallos bajos, arreglados**: con el pipe inundado otro usuario tardaba segundos en conectar, y cualquiera
  podía impedir los cambios abriendo `rewall-ui.exe` en exclusiva.
- **Decisiones del usuario**: aprobado el modelo de amenazas del pipe (S7, N2, I46), y la interfaz instalada vale
  aunque se lance a través de un enlace (D26). A cambio, solo debe cargar DLL de System32: está en el prompt 30.
- **Sin probar** (en el informe): la conexión por la red (prompt 33), dos personas a la vez, una sesión
  desconectada o de Escritorio remoto, y el servicio de verdad como servidor (prompts 24 a 29).
- **Para el prompt 28**: `Peer::is_elevated` no basta para saber que alguien es administrador. Está en el prompt.
- **Tests**: 597 en verde y 38 de administrador, sin restos; repetidos después de un corte de luz, que no dañó
  nada. *Diff review* sin hallazgos en la segunda vuelta y 0 avisos en las dependencias. Informe:
  `tests/reports/2026-12-22-feat-pipe.md`.
- Prompt 23 borrado (también del historial).
- **Siguiente**: prompt 24, el servicio de Windows.

### 2026-12-22 — Prompt 22: el named pipe en `rewall-sys`

- **En la rama `feat/pipe`, sin fusionar**: servidor, cliente y verificación (`rewall_sys::pipe`). Diseño
  en `PLANS.md`, "Named pipe (fase 2)"; cómo se usa, en `SKILLS.md`, "Named pipe (`rewall_sys::pipe`)".
- **Probado sin administrador**: ida y vuelta, topes (de clientes y por usuario), cliente que gotea, que
  calla, que no lee o que se va a medias, parada, segundo servidor, ACL real, dueño del pipe, que el
  servidor no puede suplantar al cliente, y quién puede pedir un cambio: solo el `rewall-ui.exe`
  instalado; ni otro programa, ni una copia, ni un enlace duro, ni una carpeta cambiada por un enlace.
- **Falta por probar como administrador (prompt 23)**:
  - servidor elevado y cliente sin elevar, con `TestServer::Elevated`: hasta ahora los dos son del mismo
    usuario, y conectar solo se ha probado con el permiso de más de `TestServer::ThisUser`;
  - que el cliente acepta un pipe cuyo dueño es Administradores o SYSTEM;
  - el servicio de verdad como servidor (`TestServer::Service`);
  - el rechazo de una conexión por la red (`\\localhost\pipe\…`);
  - una carpeta de instalación en `%ProgramFiles%`;
  - y, si se puede montar, dos usuarios a la vez y una sesión desconectada o de Escritorio remoto.
- **Dos cosas que Windows hace de otra forma**:
  - Al abrir el pipe **como cliente** no mira `FILE_CREATE_PIPE_INSTANCE`, tampoco con `GENERIC_WRITE`.
    Un test nuevo esperaba que se rechazara y se le quitó esa parte antes de subirlo. Crear una
    instancia, que es lo que importa, sí se deniega.
  - Lanzada por una *junction*, la interfaz instalada **es** la interfaz: Windows da su ruta de verdad y
    se acepta. El prompt 23 pide que no valga «un enlace que lleve a él»: está cubierto el enlace duro y
    el cambio de carpeta, y este caso lo tiene que decidir el usuario.
- **Para el prompt 30** (`rewall-ui`): que solo cargue DLL de System32 (`SetDefaultDllDirectories` y
  `/DEPENDENTLOADFLAG:0x800`), porque lanzada por un enlace las buscaría en la carpeta del enlace.
- **Dependencias**: ninguna nueva; en `Cargo.lock` solo cambia que `rewall-sys` usa `rewall-ipc`, por
  `VerifiedClient`.
- **Tests**: `check.ps1` pasa, 596 en verde (40 nuevos). Sin *diff review* ni informe: son del prompt 23.
- Prompt 22 borrado (también del historial de `main`, `feat/pipe` y `proto/ui`).
- **Siguiente**: `prompts/23-pipe-tests-y-fusion.md`.

### 2026-12-22 — Prompt 21: `rewall-ipc`, el protocolo del named pipe

- **Fusionado en `main`**: crate puro con la trama, el saludo con la versión, los mensajes y sus topes
  (`PLANS.md`, "Named pipe (fase 2)"; receta en `SKILLS.md`, "Protocolo del named pipe").
- **Para el prompt 22**: lo que da la verificación del cliente implementa `rewall_ipc::VerifiedClient`, y es
  lo único que lo implementa fuera de los tests. `read_request` no tiene plazos: un cliente que manda un
  byte cada rato lo corta el pipe, con un tiempo límite para el mensaje entero, no para cada lectura.
- **Para los prompts 26 a 28**:
  - `HistoryPage::fill` llena la página con lo que cabe; las entradas le llegan ya filtradas por usuario
    (D19) y del `id` más alto al más bajo. El `id` no cambia aunque el bloqueo se repita.
  - Explicar la ruta de un cliente con `LiveProbe` la abriría: hace falta un `SystemProbe` que no toque el
    disco.
  - Un aviso `Notice::Many` que no cabe se manda más corto, sumando a `more` los que se quitan.
  - `StatusReport` no tiene dónde decir que no hay historial en disco (prompt 26): se añade entonces.
- **Fallo de antes, arreglado**: una condición con NaN o infinito se escribía como `null` y su diagnóstico
  no se podía volver a leer.
- **Tests**: 556 en verde (47 nuevos). *Diff review* sin hallazgos y 0 avisos en las dependencias. Informe:
  `tests/reports/2026-12-22-feat-ipc.md`.
- Prompt 21 borrado (también del historial).
- **Siguiente**: `prompts/22-pipe-sys.md`.

### 2026-12-22 — Prompt 20: regla que no casa por las letras y bloques repetidos

- **Fusionado en `main`**. Si el programa está bloqueado y hay un permiso cuya ruta solo se diferencia en
  las mayúsculas (`Ñ`/`ñ`), el diagnóstico dice qué regla es, de quién y que Windows no la aplica porque
  compara letra a letra (`Note::PermitLetterCase`). El veredicto no cambia.
- **Bloques repetidos**: los descartes de filtros que ya no existen (caso G) se juntan por programa,
  destino, capa y dirección, en `why --last` y en `--watch`, y se dice cuántos filtros eran
  (`DropGroup::gone_filters`, hasta 64 por grupo, dentro del tope de bytes).
- **Dos fallos de antes, arreglados**: el paso 9 contaba esa regla como de otro programa («por eso esos
  sí tienen internet»), y `why --last` leía el estado antes que los descartes, así que un filtro recién
  creado podía salir como desaparecido.
- **Abierto**: `why --watch` lee el estado como mucho cada 5 s, y de un filtro nuevo puede decir que ya
  no existe. Está apuntado en el prompt 25, para que el servicio no lo herede.
- **Tests**: 509 en verde (26 nuevos) y 25 de administrador, sin restos. *Diff review* sin hallazgos.
  Informe: `tests/reports/2026-12-22-feat-diag-avisos.md`.
- Prompt 20 borrado (también del historial).
- **Siguiente**: `prompts/21-ipc-protocolo.md`.

### 2026-12-22 — Prompt 19: textos de `status`, la CLI y los errores en español e inglés

- **Fusionado en `main`**: el idioma lo da `System::lang`, que `LiveSystem` lee de Windows. Los textos de
  `status` están en `rewall-diag/src/texts/status.rs`, y los de la CLI, en `rewall-cli/src/texts/`.
- **Los errores son datos**: `UsageError` (uso), `WfpReason` (leer WFP, también en
  `EventCollection::Unknown`) y `NetshError` con `Place` y `XmlError` (la copia de netsh). Los de un XML
  mal formado salían siempre en inglés; ahora, en los dos idiomas y con su línea y columna.
- **`tests/integration/textos.rs`** recorre los textos en el código fuente: falla si uno queda sin
  traducir, con español en el inglés o suelto fuera de una pareja.
- **Comprobado**: los golden en español no han cambiado, y 325 órdenes sobre la copia real dan lo mismo
  byte a byte que antes. En vivo, `status`, `why` y `why --last` en los dos idiomas; el inglés, leído
  entero. Para repetirlo: el ejemplo `rewall_lang` (`SKILLS.md`, "Textos en español e inglés").
- **Tests**: 483 en verde (24 nuevos) y 25 de administrador (1 nuevo), sin restos. *Diff review* sin
  hallazgos. Informe: `tests/reports/2026-12-22-feat-textos-cli.md`.
- Prompt 19 borrado (también del historial).
- **Siguiente**: `prompts/20-diag-mayusculas-y-grupos.md`.

### 2026-12-22 — Prompt 18: textos del diagnóstico en español e inglés, logo y fondos

- **Textos**, fusionado en `main`: `Lang` (`rewall-model`) va siempre como parámetro y, sin una
  traducción, no compila. Los textos del diagnóstico están juntos en `rewall-diag/src/texts/`.
- **`Diagnosis` son datos**: notas (`Note`), motivos (`ProbeReason`, `SignatureReason`) y nombres que
  pone ReWALL (`OwnerName`). También los motivos de `rewall-sys`, que acababan ahí escritos en español.
  Hay dos JSON: el de `serde`, para el pipe, y `DiagnosisJson`, con textos, para `--json`.
- **`rewall_sys::ui_lang`**: español si el primer idioma preferido del usuario es español; si no, inglés.
  La CLI aún no lo usa: `Io::lang` (`rewall-cli/src/lib.rs`) y `LANG` (`status.rs`) son español.
- **Comprobado**: los golden en español no han cambiado, y 215 órdenes sobre la copia real dan lo mismo
  byte a byte que antes. Los tres golden en inglés se escribieron a mano antes que el código.
- **Logo** (petición del usuario), fusionado: el escudo con el pulso sustituye a la sirena (D24), con los
  tres estados de la bandeja a juego. Informe: `tests/reports/2026-12-22-feat-logo-pulso.md`.
- **Fondos** (petición del usuario): sin animación (D25). Cambiados R44, `SKILLS.md` y el prompt 32b; aún
  no hay código que cambiar, salvo el prototipo, que no se toca.
- **Tests**: 459 en verde (20 nuevos) y 24 de administrador, sin restos. *Diff review* sin hallazgos.
  Informe: `tests/reports/2026-12-22-feat-textos-diag.md`.
- Prompt 18 borrado (también del historial).
- **Siguiente**: `prompts/19-textos-cli.md`.

### 2026-12-22 — Prompt 17c: tema propio y fondos en el prototipo de Slint

- **El usuario delegó la elección** (se fue a dormir) y lo verá después. Elegido (D25): los siete fondos,
  con `muro` de fábrica, el tema propio y el verde de marca como acento.
- **Hecho** en `proto/ui` (subida, no se fusiona): el logo en la ventana y en la barra de título, el tema
  propio y los fondos `terminal`, `lluvia`, `rejilla`, `circuito`, `radar` y `muro`, además de
  `sistema`. `muro` no estaba en el prompt: es un muro de celdas con la forma del logo en el que los
  paquetes pasan o se quedan.
- **Medido** (60 s, `release`): como mucho el 1,92 % de un núcleo (0,16 % del equipo) y el 0,2 % de la GPU;
  sin el foco, tapada o minimizada, 0. La primera versión de la lluvia gastaba el 9 % de un núcleo. El
  peor contraste es 6,6:1 en el tema propio y 4,8:1 en el claro.
- **Ojo**: este PC tiene quitadas las animaciones de Windows, así que los fondos salen quietos si no se
  pide lo contrario (`--animar si`). Por eso el prompt 32b lleva un ajuste «Movimiento».
- **Sin probar**: Windows 10, gráficas integradas, escalas reales mayores del 100 % y contraste con Mica.
- **Tests**: no hay (código de usar y tirar); `fmt` y `clippy` limpios en los crates tocados. El código de
  ReWALL no cambia. Dependencias del prototipo: los mismos 7 avisos de crates sin mantenimiento.
- Prompt 17c borrado (también del historial).
- **Siguiente**: `prompts/18-textos-diagnostico.md`.

### 2026-12-22 — Prompt 17b: logo de ReWALL

- **El usuario delegó la elección** ("sin preguntarme, sorpréndeme") y verá el resultado después.
- **Hecho**, fusionado en `main`: cuatro propuestas en SVG con su lámina (sirena, pulso, alerta e
  interferencia), a seis tamaños y en claro y oscuro. **Elegida la sirena** (D24): `>_` en la cúpula,
  dentro de un hexágono. Verde de marca: `#1EDC7E` en oscuro y `#007A41` en claro.
- `assets/logo/`: SVG grande y pequeño, `rewall.ico` y los tres estados de la bandeja, con siluetas
  distintas. Los genera `scripts/logo` (workspace aparte: `resvg` no entra en el `Cargo.lock` de
  ReWALL), y `scripts/check.ps1` comprueba que están al día.
- **Tests**: 439 en verde (2 nuevos, `tests/integration/logo.rs`). 67 crates y 0 avisos. Informe:
  `tests/reports/2026-12-22-feat-logo.md`.
- Prompt 17b borrado (también del historial).
- **Siguiente**: `prompts/17c-estilo-y-fondos.md`.

### 2026-12-22 — Prompt 17: prototipo Win32, medidas y elección de Slint (D1)

- **Decisión del usuario**: la ventana, con **Slint**. Pidió además un logo verde de estilo hacker
  con un símbolo de emergencia, fondos para elegir y un botón de actualizar desde GitHub.
- **Hecho** en `proto/ui` (subida, no se fusiona): la pantalla en Win32 (Direct2D y DirectWrite), el
  icono de bandeja con dos menús (nativo y propio con acrílico), las capturas con Mica de los tres y
  los scripts `medir.ps1` y `capturar-bandeja.ps1`. Todo, en su `README.md`.
- **Medidas** (mediana de 7: Slint, egui y Win32): arranque 209, 174 y 52 ms; *working set* 83, 66
  y 29 MB; `.exe` 11,8, 5,9 y 0,3 MB; CPU en reposo, 0. La bandeja sola, 10 MB; en el `.exe` de
  Slint, 13 MB, y 17 tras abrir el menú: la ventana y la bandeja van en un solo `rewall-ui.exe`.
- **Recomendé Win32** por ligereza y por llevar menos código ajeno en el proceso que podrá
  desbloquear; el usuario prefirió el diseño. Consecuencias anotadas: citar a Slint en "Acerca de",
  `deny` en vez de `forbid(unsafe_code)` y probar sin OpenGL.
- **Menú de la bandeja**: el usuario no contestó; queda el propio (D23) y se le confirma en el
  prompt 30.
- **Actualizaciones**: necesitan instalador y un sitio público desde el que descargar (hoy el
  repositorio es privado). Por eso van en la fase 5.
- **Tests**: no hay (código de usar y tirar); `fmt` y `clippy` limpios en los crates nuevos. El
  código de ReWALL no cambia. Sin dependencias externas nuevas en el `Cargo.lock` del prototipo.
- Prompt 17 borrado (también del historial).
- **Siguiente**: `prompts/17b-logo.md`.

### 2026-12-22 — Prompt 16: prototipos de la ventana en Slint y egui

- **Hecho**, en `prototypes/ui/` de la rama `proto/ui` (subida, no se fusiona): la misma
  pantalla en Slint 1.19.1 y egui 0.38.1, con datos fijos del caso amwall, en claro y oscuro.
  Descripción, capturas, licencias y trabas en su `README.md`.
- **Resultado**: los dos quedan casi iguales y con aspecto de Windows 11. Slint: 387 líneas,
  264 crates y 12,1 MB. egui: 439 líneas, 125 crates y 6,0 MB.
- **Licencias**: las dos sirven para publicar el `.exe`, con el código abierto o cerrado. La
  gratuita de Slint exige citarlo (widget `AboutSlint` o insignia en la web de descarga).
- **Pendiente** (pasa al prompt 17): las capturas son con fondo liso, porque el PC estaba
  bloqueado y Mica solo se puede copiar de la pantalla. DWM acepta activarla en los dos, pero
  no se ha visto el resultado.
- **Dependencias**: 7 avisos de crates sin mantenimiento, ninguno de una vulnerabilidad; al
  `.exe` de Windows llegan dos (`chrono` y `pin-utils`), por Slint.
- **Tests**: no hay (código de usar y tirar). Los dos compilan en `release` y pasan clippy. El
  código de ReWALL no cambia.
- Prompt 16 borrado (también del historial).
- **Siguiente**: prompt 17.

### 2026-12-22 — Prompt 15: plan de la fase 2

- **Aprobado por el usuario** el desglose de la fase 2: 20 prompts, del 16 al 35, ya creados y
  en el índice (`prompts/README.md`). El primero es el prototipo de interfaz que decide D1.
- **Decisiones** (en `PLANS.md`): D7 (LocalSystem con privilegios recortados), D10 (JSON con
  longitud y versión), D18 (ventana mínima de solo lectura en la fase 2), D19 (cada usuario ve
  solo los bloqueos de sus programas y los del sistema), D20 (probar en Windows 10 22H2 con una
  máquina virtual, en el prompt 33) y D21 (historial de 30 días o 10 MB).
- `PLANS.md` gana los criterios de aceptación de la fase 2, CA7 a CA13.
- `THREAT-MODEL.md`, con el visto bueno del usuario: ya no cita la rama `proto/wfp-read`. El
  comentario de `crates/rewall-sys/src/paths.rs` que remite a ella lo corrige el prompt 18.
- Queda por preguntar al usuario, en el prompt 27: si los bloqueos de entrada también avisan.
- **Tests**: no se han ejecutado (no cambia código).
- Prompt 15 borrado (también del historial).
- **Siguiente**: `prompts/16-prototipo-ui-slint-egui.md`.

### 2026-12-22 — Prompt 14d: fusión de la aceptación y cierre de la fase 1

- ***Diff review* de la rama**: 4 hallazgos bajos, arreglados con su test escrito antes: el
  recorrido previo del XML no cortaba `<!-->` como `roxmltree` (`9aaa727`), el coste de
  comparar candidatos en `resolve` (`663f7f8`), los proveedores repetidos en `status`
  (`3c702a5`) y la ruta del programa del dueño plegada en Unicode (`18a6d47`). Los dos primeros
  los habían introducido arreglos de la auditoría. La segunda vuelta, sin hallazgos.
- **Fusionada** `feat/fase1-aceptacion` en `main` y borrada. Borrada también `proto/wfp-read`
  (último commit `4658b11`): su código está en `rewall-sys`, y sus resultados, en `SKILLS.md`.
- Fase 1 cerrada en `PLANS.md`. Creado `prompts/15-plan-fase2.md`.
- `THREAT-MODEL.md` aún cita la rama borrada: el prompt 15 propone al usuario quitarlo.
- **Tests**: `scripts/check.ps1` en verde (437); tests de administrador, 24, y los 62 de
  integración, elevados, sin restos. `Cargo.lock` no cambia.
- Prompt 14d borrado (también del historial, que se reescribió: cambiaron los SHA desde el
  2026-12-21, ya corregidos aquí y en el informe; los mensajes de commit conservan los de
  antes).
- **Siguiente**: `prompts/15-plan-fase2.md`.

### 2026-12-22 — Prompt 14c7: decisiones del usuario (firma y modelo de amenazas)

- **Hecho**, en `feat/fase1-aceptacion` (sin fusionar), solo documentos: el usuario aceptó las
  tres decisiones del 14c5 como están (D15 a D17 en `PLANS.md`), aprobó las propuestas de los
  prompts 14c1 a 14c6 para `THREAT-MODEL.md` y dio por buenas todas las invariantes
  `(assumed)`. Antes de escribirlas se comprobó en el código cada función y constante que citan.
- Ninguna respuesta pide cambiar código: no hay prompt 14c8.
- **Tests**: no se han ejecutado (no cambia código). Los últimos, los del 14c6, en verde.
- Prompt 14c7 borrado (también del historial de la rama).
- **Siguiente**: `prompts/14d-cierre-fase1.md`.

### 2026-12-22 — Prompt 14c6: cómo casa WFP el `ALE_APP_ID` (D14)

- **Hecho**, en `feat/fase1-aceptacion` (sin fusionar): comprobado en vivo que **WFP compara
  byte a byte**. Una regla con la ruta de `FwpmGetAppIdFromFileName0` para un programa en una
  carpeta con `Ñ` o `Ж` no casa; con la del kernel (`ñ`, `ж`), sí. Tampoco casan las mayúsculas
  ASCII ni el signo Kelvin con la `k`. El kernel pliega las 164 mayúsculas probadas del latín,
  el griego y el cirílico.
- `TestBlockSession::open_for_app` y dos tests de administrador nuevos; `app_id_matches`
  compara como WFP. El usuario aprobó cambiar lo que esperaban dos tests del 14c2.
- D14 cerrada en `PLANS.md`, con un requisito para la fase 2 (decir por qué una regla ajena no
  casa) y otro para la 3 (filtros con la ruta del kernel). `SKILLS.md` al día.
- **Tests**: `scripts/check.ps1` en verde (433); tests de administrador, 24 (dos nuevos), y los
  62 de integración, elevados, sin restos. `Cargo.lock` no cambia: sin comprobación de dependencias. La revisión del
  diff de la rama la hace el 14d.
- Prompt 14c6 borrado (también del historial de la rama).
- **Siguiente**: `prompts/14c7-revisar-decisiones.md`.

### 2026-12-22 — Prompt 14c5: `rewall-sys`, verificación de la firma digital (auditoría)

- **Hecho**, en `feat/fase1-aceptacion` (sin fusionar), un commit por causa, cada uno con su
  test escrito antes:
  - `F-0b89bb2e65` y `X-ebf7ebaeff` (`7443602`): **la condición se cumple en este PC**: el SIP
    de MSI lee la firma abriendo el archivo por su nombre aunque reciba el handle, y un `.msi`
    con nombre `.exe` se verifica igual. `signature()` solo llama a `WinVerifyTrust` (en las
    dos ramas) si `pe::is_image` dice que el handle es un PE; si no, «no se sabe». Fallaban un
    `.cat` y `system.ini` con nombre `.exe` («firmado por Microsoft Windows» y «válida,
    catálogo»). Dos tests con un oplock en el nombre confirman que, con un PE, Windows no abre
    el nombre (por eso no se pasa además un nombre que no se pueda abrir: el hecho se comprueba).
  - `F-49de038701` (`e0cffe0`): cada cadena del firmante tiene que acabar en un certificado de
    `LocalMachine\Root`; si no, «no válida». Fallaban `curl.exe` y `cmd.exe` con un almacén de
    máquina vacío. **No se pudo reproducir con una raíz de prueba en `CurrentUser\Root`** (lo
    pedía el prompt): sin el aviso de Windows (ProtectedRoots, que escribe CryptSvc) no la
    acepta `WinVerifyTrust`, y el usuario no quiere avisos. El test de administrador con esa
    raíz (`ad5b794`) pasa con y sin el arreglo.
  - `F-f76bfb6207` (`671e5a2`): el `.mui` se aceptaba con el mismo nombre simple. Ahora
    `SignerId`: el DN completo del certificado que firma y la clave de la raíz. Ni la huella ni
    la CA intermedia: Microsoft firma programa y `.mui` con certificados distintos y, en 67 de
    224 pares de System32, de CA intermedias distintas; el DN y la raíz coinciden en 363 de 363.
    Tests de administrador nuevos (`tests/admin/firma.rs`) con certificados de prueba de
    `certificados-de-prueba.ps1` (raíces en el almacén de la máquina mientras dura el test,
    claves borradas antes): fallaban el `.mui` de otro DN y el de otra raíz.
- **Error corregido**: una prueba a mano borró `HKCU\Software\Policies\Microsoft\
  SystemCertificates`, que ya existía con subclaves vacías de Windows; se recreó enseguida
  (vacía, permisos heredados). Anotado en `SKILLS.md` ("Certificados de prueba para los tests
  de firma").
- **Tests**: `scripts/check.ps1` en verde (431); tests de administrador, 22 (seis nuevos) y 62
  de integración, elevados, sin restos en WFP y sin certificados de prueba
  (`run-admin-tests.ps1` lo comprueba ahora). No se tocó ningún test, fixture ni golden
  existente. `Cargo.lock` no cambia: sin comprobación de dependencias. La revisión del diff de
  la rama la hace el 14d. Informe: `tests/reports/2026-12-20-feat-fase1-aceptacion.md`
  ("Arreglos del prompt 14c5").
- `THREAT-MODEL.md` no se toca: los cambios para I24, I26, una invariante nueva de S2 y el
  script de certificados quedan propuestos en "Estado actual".
- Prompt 14c5 borrado (también del historial de la rama, que se reescribió: cambiaron los SHA
  desde `c567f58`, ya corregidos aquí y en el informe; los mensajes de commit conservan los de
  antes).
- **Siguiente**: `prompts/14c6-appid-comparacion.md`.

### 2026-12-22 — Prompt 14c4: `rewall-sys`, abrir archivos de forma segura (auditoría)

- **Hecho**, en `feat/fase1-aceptacion` (sin fusionar), un commit por causa, cada uno con su
  test escrito antes y que fallaba con el código de entonces:
  - `F-97d430c466` y `F-a32c9b1cf1` (`e2e0266`): `open_child` pasa
    `FILE_COMPLETE_IF_OPLOCKED`, y `STATUS_OPLOCK_BREAK_IN_PROGRESS` (código de éxito) cierra
    el handle y da «no se sabe» (`OpenError::Oplock`). Los tests ponen un oplock RWH con
    `rewall_sys::test_support::Oplock` (feature `test-support`) y consultan en otro hilo con
    10 s de límite: antes se colgaban.
  - `F-a3836e2f6b` y `F-c99d4aa839` (`8a69bff`): el último elemento se abre sin
    `FILE_SHARE_WRITE` si se lee su contenido; con un escritor, «no se sabe»
    (`OpenError::InUse`). Vale para el programa y su `.mui`.
  - `F-cf1309bf8d` y `F-a7cbc9f7f9` (`fb684eb`): `open_in` rechaza las carpetas que distinguen
    mayúsculas (`OpenError::CaseSensitive`). La condición del hallazgo se cumple en este PC:
    `fsutil` la activa sin administrador, y la ruta en minúsculas de `App.exe` abría `app.exe`.
  - `X-e3ce282cb3` y `X-ed8fda0091` (`ff949ad`): la CLI lee la copia de `--state` con
    `rewall_sys::read_local_file` (nuevo) y la analiza con `parse_state`; `read_state_file`
    sigue en `rewall-netsh` para rutas de confianza. Fallaban un *junction* (se leía), un
    oplock (se colgaba) y, elevado, un enlace simbólico a `\\192.0.2.1\recurso` (Windows lo
    seguía: error 31 del redirector en 85 ms).
- **Falso verde evitado**: la primera versión del test de administrador pasaba antes del
  arreglo porque buscaba «enlace» y la carpeta temporal lleva esa palabra; ahora busca el
  motivo entero. Receta nueva en `SKILLS.md` ("Probar que una consulta no se cuelga con un
  oplock ni lee un archivo a medio escribir"), con la trampa de `fsutil` (sale con 0 sin
  activar nada si la carpeta no está vacía).
- **Consecuencia**: una copia de `--state` en OneDrive (archivo de la nube), en una ruta de 260
  caracteres o más o en una carpeta que distingue mayúsculas ya no se lee; lo dice el motivo y
  la ayuda.
- **Tests**: `scripts/check.ps1` en verde; tests de administrador, 16 (uno nuevo) y 62 de
  integración, elevados, sin restos. No se tocó ningún test, fixture ni golden existente.
  `Cargo.lock` no cambia (solo features de `windows` y una dev-dependency de un crate del
  workspace): sin comprobación de dependencias. La revisión de seguridad del diff de la rama
  la hace el 14d. Informe: `tests/reports/2026-12-20-feat-fase1-aceptacion.md` ("Arreglos del
  prompt 14c4").
- `THREAT-MODEL.md` no se toca: los cambios para I1, I23, I24 y una invariante nueva de S4
  quedan propuestos en "Estado actual".
- Prompt 14c4 borrado (también del historial de la rama, que se reescribió: cambiaron los SHA
  desde `c567f58`, también los de los arreglos del 14c1, 14c2 y 14c3, ya corregidos aquí y en
  el informe).
- **Siguiente**: `prompts/14c5-sys-firma.md`.

### 2026-12-22 — Prompt 14c3: lector de netsh y textos de la CLI (auditoría)

- **Hecho**, en `feat/fase1-aceptacion` (sin fusionar), un commit por causa, cada uno con su
  test escrito antes y que fallaba con el código de entonces:
  - `F-6244f84f28` y `F-4c98b15fdb` (`75d1a53`): `NetshError::Xml` guarda el texto de
    roxmltree con los nombres del archivo recortados (`xml_message`) y con tope de 256
    caracteres.
  - `F-4b4e80e053` y `F-3374329d17` (`d90a3cf`): módulo nuevo `rewall_netsh::scan`, que
    recorre el texto antes de analizarlo, sin construir nada, y rechaza más de `MAX_NODES`
    (2²⁴ = `MAX_STATE_BYTES` / 16) nodos (`TooManyNodes`); `nodes_limit`, como segunda
    barrera.
  - `X-1bca15e907` (con `X-05877420ca`) y `X-68fa1faa26` (`41abd14`): `scan` rechaza `xmlns`
    (`Namespace`) y las etiquetas con más de `MAX_ATTRIBUTES` (16) atributos
    (`TooManyAttributes`), con la línea.
  - **Hallazgo nuevo** (`71951a7`): roxmltree reserva un atributo por cada `=` de todo el
    texto antes de analizar (64 MiB de `=` subían el pico de memoria comprometida de 257 a
    1053 MB). Tope `MAX_EQUALS_SIGNS` (2²⁰, `TooManyEqualsSigns`).
  - `F-c2aef2c916` (`d15bca2`): la lista de programas ambiguos sale de `ambiguous_text`, que
    limpia cada ruta antes de meterla en la plantilla; `display_text_lines` se quita.
  - Endurecimiento (`1ac95b2`): `display_text` pasa U+2028 y U+2029 a espacio y
    `json_for_terminal` los escapa.
- **Medido** (2026-12-22): el fixture de amwall (2,9 MB) y un `show state` de este PC
  (Windows 11 26300, 2,3 MB, 622 filtros; con `\Claude\AdminRunner`, fuera del repositorio y
  no guardado) tienen un nodo cada 16,3 y 16,5 bytes (177 736 y 139 216 nodos), como mucho un
  atributo por etiqueta, ningún `xmlns` y 2348 y 1452 signos `=`. La cuenta de `scan` da 2
  nodos de más y cuesta unos 2 ms. Recetas en `SKILLS.md` ("Leer una copia de `netsh wfp show
  state`").
- **Tests**: `scripts/check.ps1` en verde (fmt, clippy y 406 tests). No se tocó ningún test,
  fixture ni golden existente. No cambia `Cargo.lock` ni toca `rewall-sys` ni WFP: sin tests
  de administrador. La revisión de seguridad del diff de la rama la hace el 14d. Informe:
  `tests/reports/2026-12-20-feat-fase1-aceptacion.md` ("Arreglos del prompt 14c3").
- `THREAT-MODEL.md` no se toca: los cambios para I5, I34 y una invariante nueva de los topes
  quedan propuestos en "Estado actual".
- Prompt 14c3 borrado (también del historial de la rama, que se reescribió: cambiaron los SHA
  desde `c567f58`, también los de los arreglos del 14c1 y del 14c2, ya corregidos aquí y en el
  informe).
- **Siguiente**: `prompts/14c4-sys-archivos.md`.

### 2026-12-22 — Prompt 14c2: dueños y comparación de rutas (auditoría)

- **Hecho**, en `feat/fase1-aceptacion` (sin fusionar), un commit por hallazgo, cada uno con
  su test escrito antes y que fallaba con el código de entonces:
  - `F-e4eea91b07` (`aff36e0`): el primer programa propio más allá de `MAX_OWN_PROGRAMS`
    añade la prueba `MoreProgramsUnchecked`, que cuenta como un programa sin comprobar: el
    dueño ya no puede salir «NO instalado» y la salida dice «no se pudo comprobar todo porque
    sus filtros nombran más de 8 programas suyos».
  - `F-8b8a199a8d` (`b65a84a`): la caché de servicios (y la deduplicación de `gather`) pliega
    solo ASCII, como el SCM.
  - `X-e45e7450ad` (`d4ad5b6`): **el hecho de Windows se comprobó en vivo y no era el que se
    suponía.** El kernel pliega en el `appId` letras no ASCII con su propia tabla (`Ñ Ω Ж Ա Ⅷ
    Ⓐ Ａ`) y deja el Kelvin, el Ångström, el Ohm, `İ`, `ẞ`, `ǅ`, la georgiana y la de Deseret;
    `FwpmGetAppIdFromFileName0` y `dos_to_nt_path` solo pliegan ASCII. Plegar solo ASCII (lo
    que pedía el prompt si no se podía comprobar) también daba explicaciones falsas. Módulo
    nuevo `rewall_diag::appid`: «sí» si casan sin letras que Windows pueda plegar, «depende» si
    solo casan con ellas, «no» si no casan ni así; `app_id_key` para saber si dos rutas son del
    mismo programa (`resolve`, `--watch`, la nota de descartes recientes y la agrupación de
    descartes). Test de administrador nuevo:
    `el_app_id_del_kernel_pliega_las_letras_con_su_propia_tabla`.
- **Abierto**: si WFP compara el *blob* byte a byte decide D14 (`PLANS.md`): si es así, los
  filtros de programa de `FwpmGetAppIdFromFileName0` no casan con programas en carpetas con
  esas letras (un usuario `Иван`), y ReWALL tendrá que escribir los suyos como el kernel. Lo
  comprueba el prompt nuevo `14c6`, antes del 14d. `SKILLS.md` ("Rutas NT a rutas normales")
  corregido: aconsejaba lo contrario.
- **Tests**: `scripts/check.ps1` en verde (fmt, clippy y 397 tests) y los de administrador
  (15 y los 62 de integración, elevados; sin restos). No se tocó ningún test, fixture ni
  golden existente. La primera versión del test de administrador nuevo esperaba la hipótesis
  del prompt y falló; se reescribió para comprobar el hecho antes de subirlo (anotado en el
  informe). La revisión de seguridad del diff de la rama la hace el 14d. Informe:
  `tests/reports/2026-12-20-feat-fase1-aceptacion.md` ("Arreglos del prompt 14c2").
- Prompt 14c2 borrado (también del historial de la rama, que se reescribió: cambiaron los SHA
  desde `2fba0b8`, también los de los arreglos del 14c1, ya corregidos). Prompt nuevo: `14c6`.
- **Siguiente**: `prompts/14c3-netsh-y-cli.md`.

### 2026-12-22 — Prompt 14c1: topes de memoria y de trabajo de `rewall-diag` (auditoría)

- **Hecho**, en `feat/fase1-aceptacion` (sin fusionar), un commit por hallazgo, cada uno con
  su test escrito antes y que fallaba con el código de entonces (miden estados, pasos o bytes,
  no tiempo):
  - `F-32c312c333` (`48a7f43`): el simulador guarda un estado por acción y derecho (como mucho
    5) y prueba cada dudoso con `Reach` (huecos antes de cada subcapa y adónde lleva cada uno)
    en vez de recombinar todas las subcapas; índices de grupos en `prepare` y `filter_ref`. Un
    test exhaustivo (7381 secuencias) comprueba contra el combinador de antes que no cambia el
    veredicto ni quién lo decide. Sin topes que dejen nada sin probar.
  - `F-9fc9003852` (`6cb2c73`): `WfpSnapshot` indexa los filtros y las subcapas de cada
    proveedor (`filters_of_provider`, `sublayers_of_provider`); `status_report`,
    `own_programs` y `volatile_windows_provider` ya no recorren la foto por cada proveedor.
  - `F-e51df0231a` (`5fec5bf`): `CachedProbe` con `MAX_CACHED_BYTES` (16 MiB) además de
    `MAX_ENTRIES`; lo que no cabe se cuenta (`not_stored`) y se dice en `rewall status`
    (`uncached_answers` y una nota) y en el resumen de `why --watch`.
  - `F-a1a1176ba8` (`d1a7af9`): `DropGroups::MAX_BYTES` (16 MiB); lo que sale se cuenta en
    `dropped`. El índice guarda un número de orden: echar un grupo ya no recalcula el hash de
    las claves de los demás (con rutas largas, el test bajó de 67 s a 0,8 s).
  - Contador de trabajo para los tests: `rewall_model::work` (feature `work-counter`, solo en
    las `dev-dependencies`). Receta nueva en `SKILLS.md`, "Tests de coste".
- **Tests**: `scripts/check.ps1` en verde (fmt, clippy y 384 tests). No se tocó ningún test,
  fixture ni golden existente. No toca `rewall-sys` ni WFP: sin tests de administrador. La
  revisión de seguridad del diff de la rama la hace el 14d. Informe:
  `tests/reports/2026-12-20-feat-fase1-aceptacion.md` (tabla de la auditoría y "Arreglos del
  prompt 14c1").
- Prompt 14c1 borrado (también del historial de la rama, que se reescribió: cambiaron los SHA
  desde `535acf0`).
- **Siguiente**: `prompts/14c2-diag-correccion.md`.

### 2026-12-21 — Prompt 14b: auditoría completa de la fase 1

- **Hecho**: terminada la auditoría completa (skill `security-audit`, *unit review*, Opus 5.5
  a esfuerzo `high`) del commit `98ff456` de `feat/fase1-aceptacion` (antes `f6e817c`): relanzado `u011`, segunda
  comprobación, pasada entre unidades (rondas 1 y 2), *parsers* de `roxmltree`, *history lens*,
  variantes (`v002` y `v003` se relanzaron tras cortarlas el límite de uso) y informe final
  (`final-report.cjs`: *complete*, sin huecos, 0 primitivas, así que no hay paso de cadenas).
  Dependencias: 28 crates, 0 avisos. Detalle y salida en
  `%LOCALAPPDATA%\security-audit\ReWALL\2026-12-21-fase1\` (fuera del repositorio).
- **Resultado**: 25 hallazgos (medio 4, bajo 21), 5 refutados o sin efecto de seguridad y 14
  hechos para los dueños. Ninguno aceptado: todos se arreglan. Resumen con ids, severidad y
  destino de cada uno en `tests/reports/2026-12-20-feat-fase1-aceptacion.md`.
- **Prompts de arreglo** (todos en la rama `feat/fase1-aceptacion`): `14c1` topes de recursos
  de `rewall-diag` (4), `14c2` dueños y comparación de rutas (3), `14c3` lector de netsh y
  textos de la CLI (7), `14c4` `rewall-sys` archivos (7 + 1 sin efecto) y `14c5` `rewall-sys`
  firma (4). `F-9beba56650` se anotó en `PLANS.md`, fase 4.
- Tests: no cambian (solo documentación y prompts). Prompt 14b borrado.
- **Siguiente**: `prompts/14c1-diag-topes-de-recursos.md`.

### 2026-12-20 — Prompt 14: aceptación de la fase 1 (sin fusionar)

- Rama `feat/fase1-aceptacion`, subida y sin fusionar.
- **CA5**: test de administrador `cli::ca5_why_last_explica_el_descarte_del_filtro_de_prueba`
  (filtro, subcapa y proveedor de los tests, caso B).
- **CA4**: `why --last`, `--details` y `status` en vivo, con la salida en
  `%LOCALAPPDATA%\ReWALL-aceptacion\`; test `cli::ca4_los_descartes_del_firewall_de_windows_son_caso_a_o_e`
  (108 descartes del Firewall de Windows en el registro, todos ruido de "Port scan", todos A o
  E). Arreglado, con sus tests, el proveedor de *edge traversal* de GUID cambiante (tabla
  `VOLATILE` de `known.rs`).
- **CA6**: medido en `release` (receta en `SKILLS.md`, "Medir el tiempo y la memoria de
  `rewall`"): 35-115 ms por orden, 8-27 MiB de pico; binario de 1 382 KiB.
- Sin restos del proveedor de los tests.
- Tests: 374 y 14 de administrador en verde.
- Auditoría completa: `advise.cjs` calculó 15 unidades, 81 archivos y unos 41 agentes
  (0,9 h a *medium*). El usuario la dejó para el prompt 14b (quedaban pocos tokens) y decidió:
  segunda pasada por unidades, sí; descargas de código de dependencias para la ronda 2 y los
  *parsers*, sí.
- Prompt 14 borrado; lo que falta (auditoría, fusión, cierre de la fase 1 y prompt 15), en
  `prompts/14b-auditoria-cierre-fase1.md`.
- **Siguiente**: `prompts/14b-auditoria-cierre-fase1.md`.

### 2026-12-20 — Prompt 13: CLI `rewall` (`why` y `status`)

- **Hecho**:
  - Rama `feat/cli`. `rewall-cli`: la lógica en la biblioteca (`run(args, salida, errores,
    sistema)`, *trait* `System` y `LiveSystem`) y `main.rs` mínimo. Analizador de argumentos a
    mano (medido: a mano 129 KiB, `lexopt` 147 KiB, `clap` 578 KiB), ayuda en español con los
    códigos de salida (0 hecho, 1 error de lectura, 2 uso, 3 administrador, 4 no encontrado,
    5 ambiguo). Decisiones en `PLANS.md`.
  - Buscar el programa: ruta NT o normal; un nombre, en el `PATH` y en App Paths (nuevo
    `LiveProbe::app_paths`) y, si no, en las reglas de WFP y los descartes recientes; varios,
    se listan y se pide la ruta. En una copia, si sus reglas tienen el programa en otro
    volumen, se usa su ruta.
  - `why --last` y `--watch`: sin ruido (agrupado y aparte con `--details`); `--watch` explica
    cada grupo nuevo, resume los repetidos en 2, 4, 8… veces y Ctrl+C (nuevo
    `rewall_sys::console::CtrlC`) cancela la suscripción.
  - `rewall-diag`: `status_report` y `render_status_text`, la sección "Detalles"
    (`render_text_with`), `CachedProbe` y `display_text` / `json_for_terminal`, que limpian
    controles (ESC) y cambios de dirección antes de imprimir (pendiente del prompt 11).
    `owner.rs` valora también proveedores y subcapas sueltos.
  - Consola: la biblioteca estándar ya escribe en UTF-16 en una consola; comprobado en
    PowerShell 5.1 (página 850) y en Windows Terminal leyendo el búfer. Al redirigir, UTF-8; en
    PowerShell 5.1 hace falta `[Console]::OutputEncoding = UTF8` (lo dice la ayuda).
  - Tests: 18 de integración con `--state` y el fixture (golden `tests/golden/cli/`), 4 de
    administrador (también `--watch` real: descarte provocado y Ctrl+Break, sale con 0) y
    unitarios. Prueba a mano con el `java.exe` real de este PC y en vivo como administrador.
  - Revisión de seguridad (`security-audit`, *diff review*): cuatro hallazgos bajos, arreglados
    con su test; la segunda revisión sale limpia. Dependencias: 0 avisos. `THREAT-MODEL.md`
    actualizado con `(assumed)`.
  - Recetas en `SKILLS.md`: CLI `rewall`, test de administrador con Ctrl+Break, acentos en la
    consola y un índice 2D de PowerShell.
- **Tests**: `scripts/check.ps1` en verde (371); 12 de administrador en verde, sin restos.
- **Siguiente**: `prompts/14-aceptacion-fase1.md`.

### 2026-12-20 — Prompt 12: eventos de red (registro, suscripción y recogida)

- **Hecho**:
  - Rama `feat/wfp-events`. `rewall-model`: `EventCollectionStatus` y los bits de las palabras
    clave. `rewall_sys::wfp`: `Engine::event_collection_status` (`FwpmEngineGetOption0`, solo
    lee), `Engine::net_events` (`FwpmNetEventEnum5` por páginas) y la suscripción
    (`FwpmNetEventSubscribe4`, `NetEventSubscription` con `recv_timeout`, `try_recv` y `lost`):
    el *callback* convierte y manda por un canal acotado sin esperar, `catch_unwind` evita que
    un pánico cruce la frontera de FFI y `Drop` libera el contexto solo cuando
    `FwpmNetEventUnsubscribe0` vuelve (espera al *callback* en curso, según Microsoft).
    Conversión de `FWPM_NET_EVENT5`: FILETIME UTC, IPv4 en orden de host, IPv6, puertos,
    `appId` UTF-16LE, SID a texto y solo lo que marcan las flags (una dirección pide también
    `IP_VERSION_SET`).
  - Feature `test-support` (la activa `admin-tests`): `TestBlockSession`, sesión dinámica con
    el proveedor y la subcapa de los tests y un bloqueo duro de TCP a `192.0.2.1:9` en
    `ALE_AUTH_CONNECT_V4`.
  - `rewall-diag`: `classify_event` (R08; importa lo que trae `appId` en las cuatro capas de
    conexión; ruido con su motivo: no es un descarte, *port scan*, descubrimiento de la red
    local que entra, sin programa, otra capa; ante la duda, importa) y `DropGroups` (programa,
    filtro y destino; el ruido, sin destino). Decisión en `PLANS.md`.
  - Tests de administrador (`tests/admin/eventos_de_red.rs`): se leen la recogida (activa,
    palabras clave `0x23`) y el registro (~120 eventos en 7-8 ms, casi todo *port scan* del
    Firewall de Windows); el descarte provocado da 10013, llega por la suscripción en ~1 s
    (1,015, 1,008 y 1,014 s) y está en el registro 6 ms después; `filter_by_id` lo resuelve en
    la subcapa de los tests, y al cerrar la sesión no queda nada.
  - *Diff review* con `security-audit`: dos hallazgos bajos, arreglados con su test primero:
    la cola de la suscripción no tenía tope de bytes (ahora 16 MiB) y un escaneo de puertos
    llenaba la tabla de grupos y escondía lo que importa (ahora el ruido se agrupa sin destino
    y, con la tabla llena, sale lo visto hace más tiempo, primero el ruido). Cambia el test
    `los_grupos_tienen_un_tope`, del mismo prompt, **con la aprobación del usuario**. Segunda
    revisión sin hallazgos; dejó I31–I33 en `THREAT-MODEL.md` (`(assumed)`).
  - Recetas en `SKILLS.md` ("Eventos de red" y "Eventos de red en vivo"). Fusión `--no-ff` en
    `main`; rama borrada en local y en GitHub.
- **Tests**: `scripts/check.ps1` en verde (fmt, clippy y 331 tests); 8 tests de
  administrador en verde y 0 restos del proveedor de los tests.
- **Siguiente paso**: el prompt 13 (CLI `rewall`), hecho después.

### 2026-12-20 — Prompt 11: WFP en vivo y primeros tests de administrador

- **Hecho**:
  - Rama `feat/wfp-live-read`. `rewall_sys::wfp`: `Engine` (`FwpmEngineOpen0`, sesión normal
    de solo lectura, `Drop` con `FwpmEngineClose0`), enumeraciones de proveedores, subcapas,
    capas y filtros con todas sus condiciones (handles y arrays con `Drop`), `filter_by_id`
    (`Ok(None)` con `FWP_E_FILTER_NOT_FOUND`), `snapshot()` en una transacción de solo
    lectura e `is_elevated()`. SID y descriptores de seguridad como texto (el descriptor,
    validado contra su blob). Ejemplo `wfp_snapshot` para medir.
  - Tests sin administrador: las constantes del modelo (316 GUID, flags, acciones y
    comparaciones) frente al crate `windows`, y la conversión de estructuras hechas a mano.
  - Tests de administrador (`tests/admin/`, feature `admin-tests`, `run-admin-tests.ps1` con
    la tarea): `snapshot()` coherente, `filter_by_id` de un id que no existe, **coherencia
    total con netsh** (antes y después, solo se toleran objetos dinámicos) y los enlaces
    simbólicos a `\\192.0.2.1\recurso` pendientes del prompt 10b (no se siguen, en ~0,2 ms).
    `check.ps1` compila y revisa con clippy los de administrador.
  - La comparación con netsh sacó dos fallos del programa: la flag 0x1000 se llama
    `HAS_FILTER_ORIGIN` en Windows 11 (el modelo la guardaba como desconocida: cambian 4
    tests existentes, **con la aprobación del usuario**) y el lector de netsh recortaba los
    nombres (una capa de Windows 11 acaba en espacio). Arreglados, con su test primero.
  - *Diff review* con `security-audit`: un hallazgo bajo (la foto copiaba todo sin límite).
    Arreglado con un presupuesto de 256 MiB por lectura (`MAX_SNAPSHOT_BYTES`,
    `WfpError::TooLarge`) y su test; segunda revisión sin hallazgos. Dejó I28–I30 en
    `THREAT-MODEL.md` (`(assumed)`) y la limpieza de nombres para el prompt 13.
  - `snapshot()` en release: 46 ms de mediana con 622 filtros (el prototipo, 47 ms con menos
    datos). Recetas en `SKILLS.md` ("Leer WFP en vivo" y "Tests de administrador de Rust").
    Fusión `--no-ff` en `main`; rama borrada en local y en GitHub.
- **Tests**: `scripts/check.ps1` en verde (fmt, clippy y 301 tests); 6 tests de
  administrador en verde y 0 restos del proveedor de los tests.
- **Siguiente paso**: `prompts/12-eventos-de-red.md`.

### 2026-12-20 — Prompt 10c: carpeta atómica del ejecutor de administrador

- **Hecho**:
  - Rama `fix/admin-install-atomic`. Primero el test: caso D de
    `tests\admin\claude-admin-install.ps1`, un vigilante en un *runspace* que lee en bucle el
    dueño y la ACL de la carpeta mientras `install.ps1` la crea y guarda cada estado distinto.
    Con el `install.ps1` de entonces falló 3 de 3: entre `New-Item` y `icacls` la carpeta
    heredaba los permisos de la de arriba.
  - Arreglo: `CreateDirectoryW` por P/Invoke (`Add-Type`) con el descriptor
    `O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)`; falla con 183 (o con
    cualquier error) y no instala. Fuera `Test-Path` y el primer `icacls`. Casos A, B, C y D en
    verde, 3 de 3.
  - *Diff review* con `security-audit`: `gate` 0, ningún hallazgo. Propuso actualizar I21 de
    `THREAT-MODEL.md`: aplicado y marcado `(assumed)`.
  - Informe, `SKILLS.md` ("Ejecutar como administrador sin aviso de UAC") y fusión `--no-ff` en
    `main`; rama borrada en local y en GitHub. No se tocó `C:\ProgramData\ClaudeAdmin` ni la
    tarea.
- **Tests**: `scripts/check.ps1` en verde (fmt, clippy y 286 tests) y el test de
  administrador, en verde.
- **Siguiente paso**: `prompts/11-wfp-en-vivo.md`.

### 2026-12-20 — Prompt 10b2: aprobación y fusión de `feat/program-identity`

- **Hecho**:
  - El usuario **aprobó** los dos titulares que cambió el prompt 10 en
    `tests/integration/diag_amwall.rs` (`The curl executable (curl.exe) tiene internet.` y
    `Java(TM) Platform SE binary (java.exe) no puede recibir conexiones.`). Anotado en el
    informe, con veredicto **Se fusiona**.
  - `main` traído a la rama, `scripts/check.ps1` en verde (286 tests), fusión `--no-ff` en
    `main` (`feat(sys,diag): fusionar feat/program-identity (prompts 10 y 10b)`),
    `scripts/check.ps1` en verde en `main` y rama borrada en local y en GitHub.
  - `THREAT-MODEL.md`: el usuario confirmó W1–W8, V1–V5 e I23–I27 (fuera los `(assumed)`) y
    pasó a `Not wanted` (N1) que un programa con su cuenta use el ejecutor de administrador
    (riesgo aceptado; no se publica). `plan-units.cjs`: ningún `paths:` sin archivos.
- **Tests**: `scripts/check.ps1` en verde en `main`: fmt, clippy y 286 tests.
- **Siguiente paso**: `prompts/10c-carpeta-atomica-ejecutor.md`.

### 2026-12-20 — Prompt 10b: rutas sin enlaces (sin fusionar)

- **Hecho** (rama `feat/program-identity`, subida, sin fusionar; el usuario estaba ausente y
  pidió no preguntar):
  - `main` fusionado en la rama, que así tiene `THREAT-MODEL.md` en su base.
  - **Tests primero**: *junctions* (`mklink /J`) en medio y al final de la ruta; fallaban con
    el código del prompt 10 (la identidad, `file_exists` y la ruta NT seguían el enlace).
  - **Arreglo** en `rewall-sys`: `LocalPath::open_no_follow` abre la raíz y cada elemento
    relativo al anterior (`NtCreateFile`, `FILE_OPEN_REPARSE_POINT`, `FILE_OPEN_NO_RECALL`); un
    enlace, otro punto de reanálisis, un archivo de la nube o uno que no está en el disco dan
    "no se sabe". Todo se lee del handle: la versión con un lector propio de PE y
    `VS_VERSIONINFO` en Rust seguro (fuera `GetFileVersionInfoW`, `VerQueryValueW` y
    `LoadLibraryExW`), la firma (`WinVerifyTrust` no reabre la ruta: test con una que no
    existe), las mayúsculas reales y la ruta NT (ya sin `FwpmGetAppIdFromFileName0`). El
    `.mui` se abre relativo a la carpeta y solo se usa con la misma firma y la misma suma MUI.
  - **Revisión de seguridad** con `security-audit`: primera pasada con 3 hallazgos (medio: el
    `.mui` sin comprobar; bajos: `FwpmGetAppIdFromFileName0` reabría la ruta y faltaba
    `FILE_OPEN_NO_RECALL`), arreglados con su test; segunda pasada sin hallazgos. El hallazgo
    del prompt 10 (6/10) queda cerrado.
  - Documentación en la rama: `SKILLS.md` ("`LiveProbe`" sin los ⚠️ de enlaces y nombres de
    dispositivo, "Identidad de un programa", "Rutas NT a rutas normales"), `PLANS.md` (R03
    hecho y lo pendiente), `THREAT-MODEL.md` (I23–I27) e informe en `tests/reports/`.
  - En `main`: el test con un enlace simbólico de verdad a la red va al prompt 11 (este PC no
    tiene el Modo de desarrollador) y lo que falta (aprobar los dos titulares y fusionar), al
    prompt 10b2. El 10b se borra.
- **Tests**: `scripts/check.ps1` en verde en la rama, con 286 tests (30 nuevos en el 10b).
- **Siguiente paso**: `prompts/10b2-aprobar-y-fusionar.md`.

### 2026-12-20 — Prompt 10a: borrador del modelo de amenazas

- **Hecho**:
  - `THREAT-MODEL.md` en la raíz (230 líneas, formato 1 de la skill `security-audit`), en una
    pasada de solo lectura: principales P1–P5 (otra cuenta sin administrador, programas con la
    cuenta del usuario, quien escribe objetos y eventos de WFP, el usuario de la interfaz y el
    administrador), activos A1–A8, `Wanted` W1–W8, `Validation` V1–V5, superficies S1–S5
    (lector de netsh y modelo, `rewall-sys`, motor de diagnóstico, CLI, ejecutor y tests de
    administrador) con 22 invariantes y 3 globales, cada uno con su archivo y símbolo. El
    servicio, el named pipe y la interfaz van en "System" como piezas previstas.
  - `CLAUDE.md` ("Estructura del repositorio") y `SKILLS.md` (receta de la skill: que existe,
    cómo llega a una rama y cómo se comprueban sus `paths:`).
  - **Sin revisión del usuario**: estaba durmiendo y pidió no preguntar. Lo que falta por
    revisar está en "Estado actual".
- **Tests**: solo documentación. `plan-units.cjs`: 10 unidades, 60 archivos, 5 superficies y
  `unmatched_paths` vacío.
- **Siguiente paso**: `prompts/10b-rutas-sin-enlaces.md`.

### 2026-12-20 — Skill `security-audit` para toda la seguridad (sin prompt)

- **Hecho**:
  - Instalada la skill de Cloudflare (`github.com/cloudflare/security-audit-skill`, MIT,
    commit `ff8913c`) en `~\.claude\skills\security-audit`, a nivel de usuario (sirve
    también en ProDOCS). Antes se revisaron sus scripts: solo usan la red para OSV y los
    registros de paquetes, y lanzan los CLI de los agentes.
  - Decisión del usuario: **todas las búsquedas de vulnerabilidades y auditorías, con esa
    skill**, en lugar de `/security-review` y `cargo audit`. Dependencias con
    `scan-deps.cjs --advisories`, con su aprobación permanente para enviar a OSV los crates
    públicos. Regla en `CLAUDE.md`, R40 y decisión en `PLANS.md`, `MEMORY.md`, receta en
    `SKILLS.md`, plantilla de informes, prompts 10b y 14, y lo mismo en ProDOCS.
  - Prompts nuevos: 10a (borrador de `THREAT-MODEL.md`, antes del 10b) y 10c (crear la
    carpeta del ejecutor de forma atómica).
  - Además, en ReWALL y ProDOCS: cada prompt se borra en cuanto deja de servir, y
    `prompts/README.md` dice cuál es el siguiente.
- **Tests**: la skill, probada en Windows: `advise.cjs` (9 unidades), `scan-deps.cjs` (28
  crates públicos, 0 avisos) y un *diff review* completo del cambio del 10c, con `gate.cjs`
  en 0 y un hallazgo medio, que no bloquea: la carrera de `install.ps1`. El usuario decidió
  arreglarlo (prompt 10c).
- **Siguiente paso**: `prompts/10a-modelo-de-amenazas.md`.

### 2026-12-20 — Prompt 10c: copia del ejecutor de administrador, terminada

- **Hecho**:
  - `tests/admin/claude-admin-install.ps1`: prueba `install.ps1` en `%TEMP%` con
    `-InstallDir` y `-NoTask` (casos A: carpeta que ya existe con `Todos:(OI)(CI)F`; B:
    carpeta nueva y sus permisos; C: junction). Falló antes del arreglo (A y C).
  - `install.ps1` corregido: se niega si la carpeta ya existe o es un enlace, pone los
    permisos antes de copiar, comprueba `$LASTEXITCODE` de cada `icacls`, revisa con
    `Get-Acl` la carpeta y cada archivo antes de registrar la tarea y sale con 0 o 1.
  - `SKILLS.md` ("Ejecutar como administrador sin aviso de UAC" y "Restaurar el proyecto en
    un PC nuevo") y `tests/README.md` al día. Rama `feat/admin-runner-backup` fusionada y
    borrada.
  - Decisión del usuario: cada prompt se borra en cuanto deja de servir, sin esperar, y
    `prompts/README.md` dice siempre cuál es el siguiente (`CLAUDE.md`, reglas 4 y 6;
    `MEMORY.md`). Por eso se borró también el prompt 10, que ya estaba hecho y lo que le
    faltaba está en el 10b.
- **Tests**: `scripts\check.ps1` en verde (216). Test de administrador nuevo, 23 OK. Nueva
  revisión de seguridad sin hallazgos; uno por debajo del umbral (la comprobación de carpeta
  nueva no es atómica, confianza 0,5), anotado en el informe
  `tests/reports/2026-12-20-feat-admin-runner-backup.md` como endurecimiento opcional.
- **Siguiente paso**: `prompts/10b-rutas-sin-enlaces.md`.

### 2026-12-19 — Copia del ejecutor de administrador (sin terminar, sin prompt)

- **Hecho** (rama `feat/admin-runner-backup`, subida, sin fusionar): copia de
  `C:\ProgramData\ClaudeAdmin` en `scripts/claude-admin/` y la receta "Restaurar el proyecto
  en un PC nuevo" en `SKILLS.md`, para no perder nada si se formatea. Todo lo demás ya estaba
  en GitHub (3 ramas, sin commits pendientes). `%LOCALAPPDATA%\wfp-backup-2026-12-18` no se
  sube porque tiene datos personales sin anonimizar.
- **Tests**: `scripts\check.ps1` en verde (216). La revisión de seguridad encontró un fallo
  en `install.ps1`: reutiliza la carpeta si otra cuenta la creó antes.
- **Siguiente paso**: el prompt 10c (test, arreglo, informe y fusión).

### 2026-12-19 — graphify: grafo solo de código y hooks de git (sin prompt)

- **Hecho**: grafo de graphify construido. Primero con código y documentos (unos 547 000
  tokens en subagentes para leer los 25 documentos). Después, por decisión del usuario, solo
  con el código: `.graphifyignore` deja fuera `*.md` y `*.txt`, y los hooks de git de
  graphify (`post-commit`, `post-checkout`, `post-merge` y `post-rewrite`) lo rehacen sin
  gastar tokens. Regla en `CLAUDE.md`; receta en `SKILLS.md` ("graphify").
- **Tests**: no aplica (sin cambios de código). El hook y `graphify update .` se probaron a
  mano; detalle en la receta.
- **Siguiente paso**: sin cambios, `prompts/10b-rutas-sin-enlaces.md`.

### 2026-12-19 — Prompt 10 (sin terminar): identidad del programa

- **Hecho** (rama `feat/program-identity`, subida, sin fusionar):
  - `rewall-model`: `SystemProbe::program_identity` y los tipos `ProgramIdentity`,
    `VersionInfo`, `Signature` y `SignatureSource`.
  - `rewall-sys`:
    - mayúsculas reales de las rutas (`GetFinalPathNameByHandleW`, en `nt_to_dos_path`);
    - normal → NT (`LiveProbe::dos_to_nt_path`, con `FwpmGetAppIdFromFileName0`, sin
      administrador);
    - recurso de versión, con la versión numérica leída del recurso crudo, porque
      `GetFileVersionInfoW` da 6.2 por 10.0 a los procesos sin manifiesto;
    - firma con `WinVerifyTrust` sin interfaz ni red, incrustada y de catálogo.

    Todo pasa por `LocalPath`, que solo acepta unidades locales, y los textos del archivo se
    limpian (`clean_text`). Hay un ejemplo `identity` para verlo a mano.
  - `rewall-diag`: `Program` gana `name` (descripción, si no producto y si no ejecutable) e
    `identity` (`IdentityStatus`: conocida, el archivo ya no existe o no se sabe). El texto la
    muestra como en el ejemplo del plan.
  - Golden CA1–CA3 regenerados con una identidad fija de Java y curl. Cambiaron dos titulares
    en `tests/integration/diag_amwall.rs`: pendiente de la aprobación del usuario.
  - `SKILLS.md`: "Identidad de un programa: versión y firma", y añadidos en "Rutas NT a rutas
    normales" y "`LiveProbe`".
- **Tests**: `scripts/check.ps1` en verde en la rama (256 tests). Nuevos:
  - 14 unitarios de identidad en diag;
  - los de `rewall-sys` (mayúsculas reales, ida y vuelta, `appId`, versión, códigos de
    `WinVerifyTrust` y `clean_text`);
  - 6 de integración con `LiveProbe`: `cmd.exe` tiene firma de catálogo de Microsoft y versión
    10.0; el binario de tests no tiene firma; `\device\mup\…` sale "no se sabe" sin tocar la
    red.
- **Revisión de seguridad**: sin hallazgos de confianza alta. Uno de confianza 6/10: un enlace
  simbólico en una carpeta de la ruta del `appId` lleva a la red. Se arregla en el prompt 10b
  antes de fusionar.
- **Siguiente paso**: `prompts/10b-rutas-sin-enlaces.md`.

### 2026-12-19 — Prompts 09 y 09b: dueño del filtro, rutas NT y fusión

- **Hecho** (09b, sobre la rama del 09):
  - **Arreglo de `decide()`** (`owner.rs`), con los tests escritos antes y que fallaban sin
    él:
    - un programa propio sin comprobar impide "no instalado", como un servicio sin comprobar;
    - si queda alguno sin comprobar, la ausencia en la ubicación de la tabla no cuenta.

    simplewall portable o de Scoop ya no sale como caso D.
  - **`LiveProbe::nt_to_dos_path`**: `paths.rs` portado del prototipo a `rewall-sys`, con
    `GetLogicalDriveStringsW` y `QueryDosDeviceW`. `\device\mup\…` se traduce a `\\…` solo
    como texto. Dos arreglos frente al prototipo: `\device\mupx\…` y las rutas que no
    reconoce.
  - **Cambios de tests aprobados por el usuario** en `tests/integration/live_probe.rs`:
    - `este_pc_amwall_sale_como_no_instalado` acepta `Program` además de `KnownProgram`;
    - `las_rutas_nt_llegan_en_el_prompt_10` pasa a ser
      `este_pc_la_ruta_nt_de_cmd_exe_se_traduce`.
  - **Documentación**:
    - en `SKILLS.md`, "Tabla de proveedores conocidos: añadir una entrada" y "`LiveProbe`:
      qué consulta al sistema y con qué límites";
    - en `PLANS.md`, el riesgo de la pista de la tabla;
    - el prompt 10, ajustado a lo que ya está hecho.
  - Informe `tests/reports/2026-12-19-feat-diag-owner.md`. Rama fusionada en `main`, subida y
    borrada. Prompts 09 y 09b borrados del PC, de GitHub y del historial.
- **Tests**: `scripts/check.ps1` en verde con 216 tests (99 de `rewall-diag`, 37 de
  `rewall-model`, 35 de `rewall-netsh`, 17 de `rewall-sys` y 28 de integración).
  `cargo audit --deny warnings`: 0 vulnerabilidades y 0 avisos en 34 paquetes.
- **Revisión de seguridad** (`/security-review` de la rama entera): sin hallazgos con
  confianza ≥ 8. Dejó dos notas que no son de seguridad; están en "Para decidir", arriba.
- **Siguiente paso**: `prompts/10-identidad-programa.md`.

### 2026-12-19 — Prompt 09 (sin terminar): dueño del filtro y `LiveProbe`

- **Hecho**, en la rama `feat/diag-owner` (2 commits, subida y sin fusionar):
  - Tabla de proveedores conocidos en `rewall-diag`: 14 proveedores y 20 subcapas de
    Microsoft de este PC, simplewall, amwall y los cuatro GUID de `CLAUDE.md`.
  - Dueño completo: clase de producto, cómo se identificó y pruebas de servicio, programas,
    "Programas instalados" y pistas de la tabla.
  - `SystemProbe::known_folder`.
  - `LiveProbe` en `rewall-sys`: servicios, archivos solo en unidades locales, desinstalación
    en HKLM 64/32 y HKCU, y `Program Files`. Las rutas NT siguen pendientes.
- **Tests**: `scripts/check.ps1` en verde con 202 tests. `cargo audit --deny warnings`: 0
  vulnerabilidades y 0 avisos en 34 paquetes. Golden CA1 y CA2 regenerados y revisados.
- **Cambios de tests aprobados por el usuario**: se ampliaron dos tests del prompt 07 con la
  prueba `NoUninstallEntry`.
- **Revisión de seguridad**: sin hallazgos de seguridad. Encontró un fallo de lógica: la
  carpeta por defecto de la tabla basta para decir "NO instalado" aunque el programa propio
  no se haya podido comprobar (simplewall portable). El usuario se quedó sin tokens y pidió
  dejarlo para la siguiente sesión.
- **Siguiente paso**: `prompts/09b-arreglo-dueno.md`. Arregla el fallo, porta las rutas NT,
  escribe el informe y fusiona.

### 2026-12-19 — Prompt 08: condiciones y simulador de arbitraje (CA2 y CA3)

**Hecho**
- `rewall-diag`:
  - `Query` (lo que se sabe de una conexión, todo opcional; `Query::outbound_tcp` es la consulta
    por defecto) y `Truth` (Sí, No, Depende).
  - `eval_filter` / `eval_condition`: campos de la fase 1 y la dirección del tráfico, todos los
    `FWP_MATCH_*` para los tipos del modelo, `ALE_APP_ID` sin distinguir mayúsculas; mismo
    campo O, campos distintos Y.
  - `simulate_layer` (`LayerSimulation`): subcapas por peso, filtros por peso efectivo, derecho
    duro o blando por subcapa, callouts, empates, veredicto del **caso general** con
    **excepciones** agrupadas y bloqueos superados. Reglas y motivo en `PLANS.md`, "Simulador de
    arbitraje".
  - `explain_program`: `ALE_AUTH_CONNECT` v4 y v6 (o `RECV_ACCEPT`, o solo la versión del
    destino), y si bloquea, el mismo análisis que un evento (refactorizado en `analyze_block`).
  - Paso 9 (`OthersAllowed`) en los dos diagnósticos. El texto gana "Resultado", "Lo permite",
    "Otros sí" y "Excepciones".
  - Ejemplo `explain_time` para medir en release.
- Decisión (en `PLANS.md`): con la regla literal del prompt ("depende si un filtro dudoso va
  antes") CA2 y CA3 eran imposibles, por los `spy_<ip>` de amwall y por el callout TCP
  templates, que empata con el catch-all. Por eso el veredicto es el del caso general y las
  dudas van como excepciones. Ningún test se cambió.
- Lecciones en `SKILLS.md`:
  - el orden a igual peso no está documentado;
  - qué acciones deciden;
  - `FWP_DIRECTION` (0 y 1);
  - las flags de loopback;
  - el SID nulo de los programas de escritorio.

  Las consulté en learn.microsoft.com con Helium, que se cerró después.
- Revisión de seguridad: dos costes cuadráticos con fotos enormes (probar cada filtro dudoso y
  agrupar condiciones), arreglados con sus tests; `/security-review` sin hallazgos ≥ 8.
  `cargo audit` sin avisos.
- Rama `feat/diag-simulator` fusionada en `main` y borrada. Prompt 08 borrado (regla 6).

**Tests**: `scripts/check.ps1` en verde (158 tests: 68 de `rewall-diag`, 37 de `rewall-model`,
35 de `rewall-netsh` y 18 de integración). Informe en
`tests/reports/2026-12-19-feat-diag-simulator.md`.

**Siguiente paso**: ver "Estado actual".

### 2026-12-19 — Prompt 07: diagnóstico de un evento de descarte (CA1)

**Hecho**
- `rewall-model`:
  - `identity`: GUID fijos de ReWALL y de los tests y el peso `0xFFFF` de su subcapa (D4), con
    un test que los compara con `CLAUDE.md`.
  - `SystemProbe::nt_to_dos_path`. `file_exists` vale también para carpetas, y el trait dice
    que **nunca toca la red**.
- `rewall-diag`:
  - `Diagnosis` serializable: programa (ruta NT, ruta normal y ejecutable), veredicto,
    conexión, capa, filtro, subcapa, proveedor (y si salió de la subcapa), fuerza, arbitraje
    (subcapas más pesadas en la capa, la de Windows más alta y ReWALL arriba, empatado o
    debajo), dueño (`OwnerStatus` con su estado y las pruebas), caso, acciones y notas.
  - `explain_event`: pasos 1–8 y 10. Firewall de Windows reconocido por las claves `MPSSVC_*`
    del fixture. Casos B y C frente a `0xFFFF`, con el empate dicho como tal (C solo puede ser
    un empate: el peso es un `UINT16`). Reglas en `PLANS.md`, "Casos y lo que ReWALL dice y
    ofrece".
  - Dueño mínimo: servicio del proveedor y, para programas de terceros, hasta 8 rutas
    `ALE_APP_ID` de sus filtros cuyo ejecutable o carpeta se llaman como el proveedor.
  - `render_text`, revisado a mano para quien no sabe qué es WFP, y `render_json`.
- Tests: 23 unitarios en `rewall-diag` (uno por caso `A`–`H`, el dueño, la salida y una
  regresión), CA1 de integración (comprueba cada dato y después los golden) y dos casos reales
  del Firewall de Windows del fixture: "Query User" (A) y el callout "Port scan" (E).
- Golden regenerables con `REWALL_UPDATE_GOLDEN=1` (`tests/README.md`, `SKILLS.md`).
- `cargo audit` sin avisos. `/security-review`: ningún hallazgo con confianza ≥ 8. Aplicados
  dos avisos: un filtro ajeno en la subcapa de ReWALL ya no se trata como propio (test de
  regresión) y el ancho del texto usa `saturating_sub`. El tercero queda para los prompts 09
  y 10: una sonda real que abriera rutas de red entregaría la autenticación del equipo. Está
  escrito en el trait, en los prompts y en `PLANS.md`, "Riesgos".
- Incidente al fusionar: `git merge -F -` no lee de la entrada estándar, y como los comandos
  iban encadenados se borró la rama local y la remota antes de fusionar. Se recuperaron del
  mismo commit (`git branch` + `git push`) y se fusionó con el mensaje en un archivo. Sin
  pérdidas.
- Rama `feat/diag-event` fusionada en `main` y borrada. Prompt 07 borrado (regla 6).

**Tests**: `scripts/check.ps1` en verde (109 tests) en la rama; `main` quedó con el mismo
árbol. Informe en `tests/reports/2026-12-19-feat-diag-event.md`.

**Siguiente paso**: ver "Estado actual".

### 2026-12-19 — Prompt 06: `rewall-netsh`, lector de `netsh wfp show state`

**Hecho**
- `crates/rewall-netsh` con `roxmltree` 0.21.3 (sin DTD):
  - `trim_document`: quita la BOM y la basura tras la raíz (`<firewallState>`), sobre los
    bytes y antes de validar el UTF-8; rechaza DTD y UTF-16.
  - `read_state_file` / `parse_state`: proveedores, subcapas, capas (con `layerId`) y
    filtros con flags, pesos, acción (con la clave del callout, que netsh escribe en
    `<filterType>`) y condiciones de todos los tipos (IPv4 escritas con puntos en los
    `FWP_UINT32`, IPv6 en los `BYTE_ARRAY16`, *blobs* en hexadecimal, máscaras, rangos, SID,
    SDDL…).
  - Lo desconocido se guarda como desconocido (claves, flags, acciones, comparaciones y valores
    de condición), y los bits sin nombre (`00000020`) van a `Flags::bits`. Lo imprescindible
    que falta o no es un número da un `NetshError` con el elemento y la línea.
  - Límite de 256 MiB (`MAX_STATE_BYTES`); sin `unwrap` ni `unsafe` fuera de los tests.
- Ejemplo `cargo run -p rewall-netsh --release --example read_state -- <state.xml>`: tiempos y
  recuentos. Fixture (2,9 MB, 1094 filtros): **26 ms en release** (21 son de `roxmltree`) y
  **217 ms en debug**. La copia original sin anonimizar da los mismos recuentos.
- Tests: 35 unitarios con XML pequeños y 10 de integración sobre el fixture (recuentos, los 472
  filtros de amwall por capa, el catch-all 90255, pesos de subcapa, proveedor sin
  `serviceName`, `effective_provider`, capas `*_DISCARD`, "Allow curl.exe" con su ruta NT y
  ningún valor de condición sin entender).
- Datos que no cuadraban, investigados y corregidos donde tocaba:
  - El prompt decía que los 16 filtros de amwall fuera de las capas ALE eran los de arranque:
    hay 16 de cada, pero 12 de arranque están en esas capas y 4 en `ALE_AUTH_RECV_ACCEPT`.
    `SKILLS.md` lo dejaba ambiguo; corregido.
  - Ningún filtro del caso amwall estaba sin `providerKey` (ni en `show state` ni en
    `show filters`). Corregidos dos comentarios de `rewall-model` y anotado en
    `prompts/especificacion.md` y `SKILLS.md`; el caso sigue en R05 y en los tests unitarios.
- `SKILLS.md`: receta "Leer una copia de `netsh wfp show state`" (formato de netsh, trampas,
  rendimiento y que una copia se puede falsificar).
- `cargo audit`: 0 vulnerabilidades y 0 avisos (20 paquetes). Revisión de seguridad
  (`/security-review` y *fuzzing* desechable de 400 000 mutaciones): sin hallazgos ni pánicos;
  se aplicaron dos mejoras menores (recortar claves y nombres de raíz en los errores, con test,
  y el comentario del ejemplo).
- Rama `feat/netsh-reader` fusionada en `main` y borrada. Prompt 06 borrado (regla 6).

**Tests**: `scripts/check.ps1` en verde (82 tests) en la rama y después de fusionar. Informe
en `tests/reports/2026-12-19-feat-netsh-reader.md`, con las medidas de tiempo.

**Siguiente paso**: ver "Estado actual".

### 2026-12-19 — Prompt 05: fixture del caso amwall, anonimizado

**Hecho**
- `tests/fixtures/wfp/2026-12-18-amwall/state.xml`: el estado real de WFP del 2026-12-18 (con
  amwall instalado), anonimizado. UTF-8 sin BOM, con los CRLF de netsh, guardado byte a byte.
- `tests/fixtures/tools/anonymize-wfp-state.ps1` (solo ASCII, sin ningún dato personal):
  - Recorta la basura tras la raíz y conserva por lista blanca `timeStamp`, `providers`,
    `providerContexts`, `subLayers` y `layers`, localizadas con `XmlReader`.
  - Sustituye usuario → `usuario`, equipo → `EQUIPO`,
    SID → `S-1-5-21-1000000000-2000000000-3000000000-<RID>` y el prefijo IPv6 /64 del ISP →
    `2001:db8:1:1::/64`. Lo hace en texto, en texto con un punto tras cada byte, en
    hexadecimal UTF-16LE o UTF-8 de `<data>` y, el SID, también en binario.
  - Los valores reales los lee del entorno o los detecta por regla. Es determinista.
- `tests/fixtures/tools/verify-amwall-fixture.ps1`: 20 comprobaciones, todas en verde. Mira el
  formato, que no quede ningún dato del entorno en ninguna forma, las reglas genéricas, los
  datos del caso, que los recuentos sean los mismos y que dos ejecuciones den el mismo hash.
  Pasado sobre la copia sin anonimizar, falla donde debe.
- Hallazgos: los datos personales salían también en hexadecimal y en `asString` con puntos, y
  el estado traía el prefijo IPv6 del ISP en los rangos de "subred local" del Firewall.
  `sessions` y `aleConnectedEndpoints` (IPs de las conexiones abiertas) se quitan.
- `tests/fixtures/README.md`: origen, anonimización, cómo regenerarlo y los datos del caso
  para los prompts 06–08 (GUID, `filterId` 90255–90258 de los catch-all, recuentos y pesos).
- `SKILLS.md`: receta "Anonimizar un `netsh wfp show state` para un fixture", trampa de
  `$PSScriptRoot` en `param()` y una corrección (los 172 "Allow <programa>.exe" son de rango 9;
  los de rango 13 son los bloqueos `spy_<ip>`).
- `.gitattributes`: los scripts de `tests/fixtures/tools/` son texto normal.
- Revisión de seguridad (`/security-review`): sin hallazgos. Nota: el fixture sigue mostrando
  qué programas hay instalados. No entra en la definición de dato personal; se dejó así.
- Rama `feat/fixture-amwall` fusionada en `main` y borrada. Prompt 05 borrado (regla 6).

**Tests**: `scripts/check.ps1` en verde (37 tests) antes y después de fusionar. Informe en
`tests/reports/2026-12-19-feat-fixture-amwall.md`, con la salida de las comprobaciones del
fixture y la revisión de seguridad.

**Siguiente paso**: ver "Estado actual".

### 2026-12-19 — Regla: se adapta el programa a los tests, no los tests al programa

**Hecho**
- Decisión del usuario, aquí y en ProDOCS: para que los tests y las pruebas de seguridad sean
  efectivos y reales, si fallan se arregla el programa. Lo que espera un test sale de la
  especificación, los fixtures reales y los golden no se retocan, y un test solo se cambia con
  la aprobación explícita del usuario.
- ReWALL: punto 8 y sección nueva en "Regla de oro" de `CLAUDE.md`, y una línea en "Revisión
  de seguridad de cada cambio" (el arreglo va en el programa). También en `MEMORY.md`,
  `tests/README.md` y `tests/reports/_PLANTILLA.md`.
- ProDOCS: lo mismo en su `CLAUDE.md` (punto 7), `MEMORY.md`, `tests/README.md` y plantilla.

**Tests**: solo documentación, directa a `main` en los dos repositorios.

### 2026-12-19 — Prompt 04a: primera revisión con `cargo audit`

**Hecho**
- `cargo audit` (cargo-audit 0.23.0, base de RustSec con 1662 avisos, primera descarga en
  este PC): 0 vulnerabilidades y 0 avisos en los 19 paquetes de `Cargo.lock` (`serde`,
  `serde_json`, `thiserror` y sus dependencias, más los 6 crates propios). `windows` aún no
  está en el lock porque nadie la usa: se auditará cuando entre.
- Revisión de seguridad de `crates/rewall-model`, a mano con la lista de `CLAUDE.md` (la rama
  ya estaba fusionada, así que `/security-review` no tenía diff): sin `unsafe`, sin E/S y sin
  pánicos fuera de los tests. Comprobado con una prueba desechable de texto aleatorio en debug
  (unos 1,5 millones de llamadas a `Guid::from_str`, `Key::parse`, serde de `WfpSnapshot` y
  demás, y textos de 10 MB): 0 pánicos.
- Dos observaciones para más adelante, en el informe: `ConditionValue::Range` es recursivo
  (serde_json corta a 128 niveles; si el named pipe usa otro formato, comprobar su límite) y
  `GuidParseError` guarda el texto entero (recortarlo al registrarlo).
- Filas "`cargo audit`" y "Revisión de seguridad del cambio" en
  `tests/reports/2026-12-18-feat-workspace-model.md`, marcadas como hechas después de fusionar.
- Receta "Revisar las dependencias con `cargo audit`" en `SKILLS.md`, "Rust", con los códigos
  de salida comprobados también con dependencias vulnerables en un proyecto desechable.
- Prompt 04a borrado (regla 6).

**Tests**: sin cambios de código; solo documentación, directa a `main`.

**Siguiente paso**: ver "Estado actual".

### 2026-12-18 — Revisión de seguridad de cada cambio e interfaz moderna

**Hecho**
- Petición del usuario: tras cada cambio, si hace falta, pruebas de vulnerabilidades. Sección
  "Revisión de seguridad de cada cambio" en `CLAUDE.md` (cuándo, `cargo audit`, revisión del
  diff con `/security-review`), paso en la regla de oro, R40 en `PLANS.md` y filas nuevas en
  la plantilla de informes.
- Petición del usuario: la interfaz lo más moderna posible. R39 en `PLANS.md`, aspecto en
  "Bandeja y ventana" y D1 (el prototipo elige también por aspecto).
- Las dos preferencias, en `MEMORY.md`.

**Tests**: sin código; solo documentación. `cargo audit` quedó pendiente para el prompt 04a
(hecho el 2026-12-19).

**Siguiente paso**: ver "Estado actual".

### 2026-12-18 — Prompt 04: workspace de Cargo, `rewall-model` y `scripts/check.ps1`

**Hecho**
- Workspace (edición 2024, `resolver = "3"`, perfil `release` con `lto`, `codegen-units = 1`
  y `strip`) con `crates/*` y `tests` (`rewall-tests`, test `integration`). Lints de cargo
  compartidos (`[workspace.lints]`).
- Crates `rewall-netsh`, `rewall-diag`, `rewall-sys` (sin `forbid(unsafe_code)`) y
  `rewall-cli` (binario `rewall`), vacíos y documentados.
- `rewall-model`: `Guid`; `Key` (GUID o nombre desconocido; los nombres de `fwpmu.h` se
  convierten en su GUID); `wellknown` con los 318 GUID de `fwpmu.h`, generado por
  `scripts/gen-wellknown.py`; tabla de las 28 capas ALE y de transporte (`layer`); `Flags`
  con nombres desconocidos; `ActionType`, `FilterAction` y `ActionStrength`
  (`Filter::action_strength`); `Condition`, `MatchType` y `ConditionValue`; `Provider`,
  `SubLayer`, `LayerInfo`, `Filter` y `RequestedWeight`; `NetEvent` con `UtcTime`
  (`FILETIME`); `WfpSnapshot` con índices y `effective_provider`; *trait* `SystemProbe`
  (archivo, servicio y entradas de desinstalación, con `ProbeError`).
- **Cambio respecto al prompt**: las claves son `Key`, no `Guid`, porque el prompt 06 pide
  guardar como "desconocidos" los nombres que no estén en las tablas (decisión en `PLANS.md`).
- Recetas nuevas en `SKILLS.md` ("Rust"): `check.ps1`, lints del workspace y la tabla de GUID.
- Rama `feat/workspace-model` fusionada en `main` y borrada; prompt 04 borrado (regla 6).

**Tests**: 37 pasan (36 unitarios y 1 de integración); fmt y clippy limpios. Informe en
`tests/reports/2026-12-18-feat-workspace-model.md`.

**Para el prompt 06**: `netsh` escribe nombres de `fwpmu.h` en las claves (se leen con
`Key::parse`) y de flags (con `Flags::from_names`); en el estado real aparece
`FWPM_FILTER_FLAG_HAS_FILTER_ORIGIN`, que el SDK 26100 no trae.

**Siguiente paso**: ver "Estado actual".

### 2026-12-18 — Regla: subir a GitHub cada cambio

**Hecho**
- Petición del usuario: cada cambio se sube a GitHub en cuanto se hace (commit y push, también
  en las ramas de trabajo), aquí y en ProDOCS. Sección nueva en `CLAUDE.md` ("Todo se sube a
  GitHub, cada cambio") y línea en `MEMORY.md`. Lo mismo en ProDOCS.

**Tests**: sin código; solo documentación.

**Siguiente paso**: ver "Estado actual".

### 2026-12-18 — Prompt 03: plan del proyecto y prompts de la fase 1

**Hecho**
- `PLANS.md` completo y aprobado por el usuario:
  - Requisitos R01–R38 con prioridad y fase.
  - Especificación del diagnóstico: pasos, simulador de arbitraje con lógica de tres valores,
    casos A–H, salida de ejemplo y criterios CA1–CA6.
  - Arquitectura: `rewall-model`, `rewall-netsh`, `rewall-diag`, `rewall-sys`, `rewall-cli` y
    `rewall-tests` en la fase 1; servicio, pipe y bandeja después.
  - Decisiones aprobadas: D6 (permitir blando, "forzar" duro), D11 (sin UAC para tocar filtros
    ajenos, con confirmación y copia) y D12 (comando de emergencia en tres niveles). D4
    (subcapa `0xFFFF`) y D5 (`serviceName`) aprobadas, pendientes de comprobar en la fase 3.
    D8: uso personal hasta la fase 5.
  - Cambios de fase respecto a la especificación: análisis estático, `--watch`, `--state` y
    `rewall status` en la fase 1.
- Prompts 04–14 de la fase 1 creados y en `prompts/README.md`.
- Prompt 03 borrado de `main` y también de la rama `proto/wfp-read`, que lo arrastraba en su
  historial (lección añadida a la receta de `SKILLS.md`).

**Tests**: sin código; solo documentación.

**Siguiente paso**: ver "Estado actual".

### 2026-12-18 — Administrador sin UAC y cerrar el navegador del MCP

**Hecho**
- Petición del usuario: no tener que aceptar avisos de UAC, aquí y en ProDOCS. Instalada la
  tarea programada `\Claude\AdminRunner` (`C:\ProgramData\ClaudeAdmin`), con un último aviso
  de UAC. Ejecuta sin aviso los scripts de `%LOCALAPPDATA%\ClaudeAdmin\jobs\` y `tests\admin\`,
  rechaza los demás y lo registra todo. Receta en `SKILLS.md`; `CLAUDE.md`, `MEMORY.md` y
  `tests/README.md` actualizados.
- Petición del usuario: cerrar el navegador del MCP en cuanto no haga falta. Receta en
  `SKILLS.md`, regla en `CLAUDE.md` y `MEMORY.md`. Lo mismo en ProDOCS.

**Tests**: tarea comprobada (script permitido, script rechazado, ejecutor protegido y
`wfp-read` a través de ella). Sin cambios de código en el repositorio.

**Siguiente paso**: ver "Estado actual".

### 2026-12-18 — Prompt 02: investigación de WFP y prueba de concepto de solo lectura

**Hecho**
- Documentación de Microsoft leída con Helium; las versiones mínimas de `FwpmNetEventEnum5` y
  `FwpmNetEventSubscribe4` (Windows 10 1809) salen de `fwpmu.h` del SDK. Todo en `SKILLS.md`,
  "WFP: arbitraje y API", con enlaces.
- Prueba de concepto `prototypes/wfp-read` (Rust, crate `windows` 0.101) en la rama
  `proto/wfp-read`, subida pero **sin fusionar**: el plan decidirá si sirve de base. Se
  ejecutó dos veces como administrador; la salida se quedó fuera del repositorio porque lleva
  rutas e IP reales.
- Copia de amwall analizada: evento + filtro + subcapa (peso `0xFFFE`) + proveedor (sin
  `serviceName`) bastan para explicar el caso. Además, `netsh wfp show filters` ocultaba 6 de
  sus 472 filtros (`verbose=off` por defecto).
- Hallazgos para el plan:
  - Un permitir duro en una subcapa de más peso gana a un bloqueo de filtro; contra un bloqueo
    en una subcapa de más peso solo cabe borrarlo. Falta comprobarlo con un test de
    administrador (casos en `SKILLS.md`).
  - El registro de eventos guarda unos 120 y se vacía al reiniciar: el servicio tiene que
    suscribirse. La suscripción funciona (44 descartes en 3 minutos).
  - Sin administrador no se puede leer WFP: hace falta el servicio.
  - Casi todos los descartes de este PC son ruido de entrada del Firewall de Windows.
- **El Firewall de Windows está activado** en los tres perfiles, aunque `CLAUDE.md` y
  `MEMORY.md` decían que estaba desactivado: corregidos. No se ha tocado su estado.
- Prompt 02 borrado, también del historial de git.

**Tests**: prototipo con `cargo fmt --check`, `cargo clippy -D warnings` y `cargo test` (11
tests) en verde. No se fusiona con `main`, así que no hay informe en `tests/reports/`.

**Siguiente paso**: ver "Estado actual".

### 2026-12-18 — Regla: borrar los prompts que ya no sirven

**Hecho**
- Petición del usuario: un prompt terminado u obsoleto se borra del PC y de GitHub, siempre,
  en ReWALL y en ProDOCS. Queda en la regla 6 de "Prompts por partes" (`CLAUDE.md`), en
  `MEMORY.md` y en `prompts/README.md`, aquí y en ProDOCS.
- Borrado `prompts/01-base-del-proyecto.md` (terminado), también del historial de git: se
  reescribió `main` con `git filter-branch`, se subió con `--force-with-lease` y se limpiaron
  los objetos viejos del PC. **Cambiaron los SHA de todos los commits.** Lo que hizo el prompt
  está en la entrada "Prompt 01" de este historial.
- El usuario pidió después que no quede rastro de lo innecesario: la regla 6 incluye ahora
  reescribir el historial, y la receta está en `SKILLS.md` ("Git y GitHub").
- GitHub aún sirve los commits huérfanos a quien conozca su SHA, hasta su limpieza interna.
- La carpeta de ProDOCS ya es `..\ProDOCS`: corregido en `MEMORY.md` y en
  `prompts/especificacion.md`.

**Tests**: no aplica (solo documentación).

**Siguiente paso**: ver "Estado actual".

### 2026-12-18 — Prompt 01: base del proyecto

**Hecho**
- `CLAUDE.md` ampliado con el mismo esquema que ProDOCS: resumen de la especificación, regla
  de oro, principios de seguridad, convenciones, herramientas, estructura y entorno. Se
  conservan las secciones de memoria, documentos, inicio y fin de sesión y prompts por partes.
- **GUID fijos generados** y documentados en `CLAUDE.md` ("Seguridad"): proveedor y subcapa
  de ReWALL, y proveedor y subcapa propios de los tests, para que un test nunca toque una
  instalación real.
- Regla nueva en la regla de oro: los cambios solo de documentación pueden ir directos a
  `main`.
- `tests/` con `integration/`, `admin/`, `fixtures/` (con `README.md` para anotar el origen),
  `golden/` y `reports/_PLANTILLA.md`. `tests/README.md` explica cómo se separan los tests de
  administrador (*feature* `admin-tests`, `require_admin()` que falla si no hay elevación) y
  cómo se ejecutan, y que los que crean filtros usan sesiones WFP dinámicas con filtros
  acotados.
- `.gitignore` (Rust, secretos, volcados de `netsh wfp` en la raíz, `graphify-out/`) y
  `.gitattributes` (LF; fixtures con `-text`; `.bat`/`.cmd` con CRLF).

**Pendiente de comprobar**: la receta para lanzar los tests de administrador desde Claude Code
(`Start-Process -Verb RunAs`, en `tests/README.md`). Se comprobará con los primeros tests y
entonces pasará a `SKILLS.md`.

**Tests**: no aplica (todavía no hay código).

**Siguiente paso**: ver "Estado actual".

### 2026-12-18 — Creación del proyecto (desde una sesión de ProDOCS)

**Hecho**
- Especificación de partida en `prompts/especificacion.md`, escrita a partir de lo que pidió
  el usuario y del incidente de red de ese mismo día (amwall y simplewall).
- Repositorio privado `BRKS3C/ReWALL`.
- Prompts por partes 01–03 y documentos base.
- `SKILLS.md` arranca con la receta, ya comprobada, del diagnóstico manual de aquel
  incidente.

**Tests**: no aplica (todavía no hay código).

**Siguiente paso**: ver "Estado actual".
