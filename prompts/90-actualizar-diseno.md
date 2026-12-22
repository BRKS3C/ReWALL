# Prompt 90 — Botón de actualizar (1/3): diseño y decisiones (D22)

**Es de la fase 5: no toca hasta que exista el instalador (D2).** Va antes de publicar la primera
versión, porque una versión sin actualizador ya no se puede actualizar sola.

Objetivo: decidir con el usuario cómo se actualiza ReWALL desde GitHub (R45) sin que el
actualizador sea una puerta de entrada: quien lo controle ejecuta código como LocalSystem.

Lee solo:
- `PLANS.md`: R30, R32, R37, R38, R41, R45, "Arquitectura" → "Piezas", las filas D2, D3, D13 y D22,
  y "Fase 5".
- `THREAT-MODEL.md`: "System", "Principals" y "Not wanted".
- `SKILLS.md`: lo que haya del instalador.

Haz (solo documentación, sin código):
1. Comprobar en la documentación oficial y con una prueba: API de *releases* de GitHub sin cuenta,
   límites de uso y descarga con WinHTTP (sin crates nuevos). Un repositorio **privado no sirve**:
   descargar de él pide un token, y un token no puede ir en el `.exe`.
2. Preguntar al usuario, con una recomendación en cada una:
   - **Dónde se publica**: abrir `BRKS3C/ReWALL` (D13) o un repositorio público solo para los
     instaladores.
   - **Cuándo se busca**: siempre con el botón "Actualizar". Además, una búsqueda automática que
     viene **apagada** y se enciende en los ajustes o al instalar (R32: sin conexiones que el usuario
     no haya pedido). Y si, encendida, solo avisa o también instala sola.
   - **La clave de firma** de las actualizaciones: dónde la guarda. Nunca en el repositorio ni en
     GitHub Actions sin su permiso.
3. Diseño, con esta base: la ventana busca y descarga con la cuenta del usuario; el **servicio
   nunca se conecta a internet**. El servicio copia el instalador a una carpeta donde solo escribe
   él y, sobre **esa copia**, comprueba la firma (clave pública dentro del programa), que sea ReWALL
   y que la versión sea **mayor** que la instalada; solo entonces lo ejecuta. Qué pasa si se corta la
   luz, falla a medias, no hay red o el propio ReWALL u otro cortafuegos bloquea la descarga. Las
   reglas y el historial se conservan, y el PC no se queda sin filtros ni sin red mientras tanto.
4. Proponer al usuario los cambios de `THREAT-MODEL.md` (la descarga, la firma, volver a una
   versión vieja, cambiar el archivo entre comprobarlo y ejecutarlo). **Esperar su aprobación.**
5. Cerrar D22 en `PLANS.md` y ajustar los prompts 91 y 92 a lo decidido.

Terminado cuando:
- D22 está cerrada, el modelo de amenazas, aprobado, y los prompts 91 y 92, al día.

Al acabar: regla 4 de "Prompts por partes" (`CLAUDE.md`). Siguiente:
`prompts/91-actualizar-comprobar.md`.
