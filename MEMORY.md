# MEMORY.md — Memoria del proyecto

Hechos y preferencias duraderas que Claude debe tener siempre presentes. `CLAUDE.md` importa
este archivo, así que se carga solo en cada sesión. Debe ser **breve**: una línea por hecho,
con su fecha.

**Lo que no va aquí**: el progreso (`PROGRESS.md`), los requisitos y decisiones de producto
(`PLANS.md`) y las recetas técnicas (`SKILLS.md`). Si un hecho deja de ser cierto, se corrige o
se borra.

## El usuario y cómo quiere trabajar

- Habla en español. La documentación y los commits, en español. (2026-12-18)
- Trabaja con **prompts por partes** y hace `/clear` entre uno y otro para ahorrar tokens.
  Prefiere que Claude lea lo mínimo. (2026-12-18)
- Todo se prueba antes de llegar a `main`. (2026-12-18)
- **Todo se sube a GitHub, cada cambio**: commit y push en cuanto se hace, también en las
  ramas de trabajo; nada se queda solo en local. Aquí y en ProDOCS. Regla en `CLAUDE.md`.
  (2026-12-18)
- Para tareas web usa el navegador **Helium** (MCP `helium`), no Chrome. (2026-12-18)
- Para ahorrar tokens, **graphify solo con el código**: sin documentos y al día con los
  hooks de git, sin gastar tokens. Regla en `CLAUDE.md`. (2026-12-19)
- **Un prompt que ya no sirve (terminado u obsoleto) se borra sin dejar rastro**: del PC, de
  GitHub y del historial de git, siempre, aquí y en ProDOCS. Solo lo innecesario (regla 6 de
  "Prompts por partes" en `CLAUDE.md`). (2026-12-18)
- **Y se borra en cuanto deja de servir, sin esperar**: aunque su rama no esté fusionada o lo
  que falte pase a otro prompt. Si quedan prompts viejos, el usuario se lía y no sabe cuál
  toca en la siguiente sesión; `prompts/README.md` dice siempre cuál es el siguiente.
  (2026-12-20)
- **No quiere aceptar avisos de UAC** (quiere poder no estar delante del PC): lo que necesite
  administrador va por la tarea `\Claude\AdminRunner`, aquí y en ProDOCS. (2026-12-18)
- **El navegador del MCP se cierra en cuanto deja de hacer falta**, para que no se quede en
  segundo plano; aquí y en ProDOCS. (2026-12-18)
- Tiene otro proyecto Rust, **ProDOCS** (`..\ProDOCS`), con la misma organización.
  (2026-12-18)
- **Tras cada cambio, si hace falta, pruebas de vulnerabilidades** (dependencias y revisión
  del cambio). Regla en `CLAUDE.md`, "Revisión de seguridad de cada cambio". (2026-12-18)
- **Todas las búsquedas de vulnerabilidades y auditorías, con la skill `security-audit`** de
  Cloudflare (`~\.claude\skills\security-audit`), no con `/security-review` ni
  `cargo audit`. Aquí y en ProDOCS. Aprobó de forma permanente que su comprobación de
  dependencias envíe a OSV los nombres y versiones de los crates públicos sin preguntar.
  (2026-12-20)
- **La interfaz de ReWALL tiene que verse lo más moderna posible**, que no quede fea.
  Requisito R39 en `PLANS.md`. (2026-12-18)
- **La ventana, con Slint** (D1): eligió el diseño por encima de la ligereza. Quiere un estilo
  **hacker, futurista y oscuro**, un logo verde y fondos para elegir. R43 y R44 en `PLANS.md`.
  (2026-12-22)
- **El logo es el que eligió el usuario** (escudo con un pulso, D24), y **los fondos no son
  animados** (D25): no volver a proponer ni una cosa ni la otra. (2026-12-22)
- **Quiere un botón de actualizar** que instale solo lo que se publique en GitHub. R45 y D22 en
  `PLANS.md`; fase 5. (2026-12-22)
- **ReWALL se publicará como `.exe` para que lo use quien quiera**, no solo el usuario: todo
  se piensa para cualquier PC y usuario, no solo para el de este equipo. Requisito R41 y
  decisión D8 en `PLANS.md`. (2026-12-19)
- **ReWALL tiene que verse en español e inglés**, según el idioma de Windows. Requisito R42
  y decisión D9 en `PLANS.md`. (2026-12-19)
- **Se adapta el programa a los tests, no los tests al programa**, para que los tests y las
  pruebas de seguridad sean efectivos y reales. Si fallan, se arregla el programa; un test
  solo se cambia con su aprobación. Aquí y en ProDOCS. Regla en `CLAUDE.md`, "Regla de oro".
  (2026-12-19)
- **No probar más en Windows 10: las pruebas, solo en Windows 11.** Se borraron VirtualBox, la
  máquina virtual y la ISO. Regla en `CLAUDE.md`, "Regla de oro". (2026-12-24)
- Con el límite de uso hacia el 75 %, lo que gaste mucho se deja en un prompt para otra sesión; lo que
  gaste poco se termina. (2026-12-24)

## Origen y decisiones

- ReWALL nace del incidente del 2026-12-18: programas sin red por filtros persistentes de
  **amwall** y **simplewall**, ya desinstalados. Ese caso es su prueba de aceptación.
  (2026-12-18)
- Desinstalar simplewall fue petición suya. **No quiso activar el Firewall de Windows**; aun
  así, en el prompt 02 estaba activado en los tres perfiles (`netsh advfirewall`). Su estado
  no se toca sin que lo pida. (2026-12-18)
- No quiso que Claude escribiera en su `CLAUDE.md` global (`~/.claude/CLAUDE.md`).
  (2026-12-18)

## Datos fijos

- GitHub: cuenta `BRKS3C`, repositorio **privado** `BRKS3C/ReWALL`, rama `main`. Los commits
  usan el email *noreply* de GitHub, configurado solo en este repositorio.
- Carpeta local: `C:\Users\zJuanlx\Desktop\A\VM\ReWALL`.
- Copia del estado de WFP de antes de la limpieza (fixture real):
  `%LOCALAPPDATA%\wfp-backup-2026-12-18`.
