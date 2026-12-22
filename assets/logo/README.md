# Logo de ReWALL (R43, D24)

Una sirena de emergencia dentro de un hexágono, con el indicador de una terminal (`>_`) en la
cúpula y soldada al marco como a un circuito. Dibujado desde cero para ReWALL.

| Archivo | Para qué |
| --- | --- |
| `rewall.svg` | Logo grande: 32 px o más |
| `rewall-pequeno.svg` | Simplificado, ajustado a la rejilla de 16 px: 16 a 24 px |
| `rewall.ico` | Icono del programa, la ventana y el instalador |
| `bandeja-activo.ico` | Bandeja: funcionando. Es el logo pequeño |
| `bandeja-bloqueos.svg`, `.ico` | Bandeja: bloqueos nuevos. Disco rojo con «!» que muerde el hexágono |
| `bandeja-parado.svg`, `.ico` | Bandeja: servicio parado. Hexágono hueco y gris, y disco ámbar con «×» |

Cada `.ico` lleva 16, 20, 24, 32, 40, 48, 64 y 256 px. Los tres de la bandeja tienen siluetas
distintas, no solo colores, y sirven igual en una barra de tareas clara y en una oscura.

## Verde de marca

| Tema | Verde | Texto encima | Contraste |
| --- | --- | --- | --- |
| Oscuro | `#1EDC7E` | `#04140C` | 10,4:1; el verde sobre el gris de Windows (`#202020`), 9,0:1 |
| Claro | `#007A41` | `#FFFFFF` | 5,4:1; el verde sobre el gris de Windows (`#F3F3F3`), 4,9:1 |

## Cambiarlo

Los `.ico` no se editan: se cambia el SVG y se generan otra vez.

```
cargo run --release --manifest-path scripts/logo/Cargo.toml
```

`scripts/check.ps1` comprueba que cada `.ico` sale de su SVG, y `tests/integration/logo.rs`, que
lleva todos los tamaños y que los estados de la bandeja no se distinguen solo por el color.

## Propuestas

`propuestas/` guarda las cuatro que se dibujaron, con una lámina de cada una y otra de la bandeja.
Se borra cuando el usuario dé el logo por bueno. Para cambiar a otra: copiar su SVG a `rewall.svg`
y el `-16` a `rewall-pequeno.svg`, rehacer las dos variantes de la bandeja y generar.
