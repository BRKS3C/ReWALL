# Logo de ReWALL (R43, D24)

Un escudo con el pulso de una red viva: la línea entra por la izquierda, late dentro y sale por la
derecha hasta el cursor de una terminal, por dos huecos del marco. Elegido por el usuario el
2026-12-22. Dibujado desde cero para ReWALL.

| Archivo | Para qué |
| --- | --- |
| `rewall.svg` | Logo grande: 32 px o más |
| `rewall-pequeno.svg` | Simplificado, con el marco cerrado y sin cursor: 16 a 24 px |
| `rewall.ico` | Icono del programa, la ventana y el instalador |
| `rewall-aviso.png` | El logo en los avisos de Windows (256 px), que la instalación copia a su carpeta |
| `bandeja-activo.ico` | Bandeja: funcionando. Es el logo pequeño |
| `bandeja-bloqueos.svg`, `.ico` | Bandeja: bloqueos nuevos. Disco rojo con «!» que muerde el escudo |
| `bandeja-parado.svg`, `.ico` | Bandeja: servicio parado. Escudo hueco y gris, con el pulso plano, y disco ámbar con «×» |
| `bandeja-parado-grande.svg` | Lo mismo desde 24 px, con la «×» en diagonales: la de 16 y 20 px, píxel a píxel, se ve a cuadros |

Cada `.ico` lleva 16, 20, 24, 32, 40, 48, 64 y 256 px. Los tres de la bandeja tienen siluetas
distintas, no solo colores, y sirven igual en una barra de tareas clara y en una oscura.

## Verde de marca

El de la interfaz (texto, bordes y botones). El logo lleva además tonos más claros y más oscuros.

| Tema | Verde | Texto encima | Contraste |
| --- | --- | --- | --- |
| Oscuro | `#1EDC7E` | `#04140C` | 10,4:1; el verde sobre el gris de Windows (`#202020`), 9,0:1 |
| Claro | `#007A41` | `#FFFFFF` | 5,4:1; el verde sobre el gris de Windows (`#F3F3F3`), 4,9:1 |

## Cambiarlo

Los `.ico` y el `.png` no se editan: se cambia el SVG y se generan otra vez.

```
cargo run --release --manifest-path scripts/logo/Cargo.toml
```

`scripts/check.ps1` comprueba que cada `.ico` sale de su SVG, y `tests/integration/logo.rs`, que
lleva todos los tamaños y que los estados de la bandeja no se distinguen solo por el color.
