//! La geometría de los fondos de la ventana (D25). Cada uno es una **imagen quieta**: la del segundo 8 de los
//! prototipos, la de sus capturas. No hay temporizadores: se calcula una vez por tamaño. Sin Slint ni Windows.
//!
//! Lo que se ve entero es la columna de la izquierda por debajo de la lista; el resto asoma entre las tarjetas.
//! Por eso el radar y el horizonte se centran ahí.

use std::f32::consts::{PI, TAU};
use std::fmt::Write as _;
use std::panic::{UnwindSafe, catch_unwind};

use crate::settings::Background;

/// El instante que se dibuja, en segundos.
const INSTANT: f32 = 8.0;

/// Ancho de la columna izquierda de la ventana.
const COLUMN: f32 = 332.0;

/// Ni una pantalla de 8K con la escala al 100 % llega a esto: lo de más no se dibuja.
const MAX_SIDE: f32 = 8192.0;

/// Una celda del muro encendida: su contorno y cuánto.
#[derive(Debug, Clone, PartialEq)]
pub struct Cell {
    pub commands: String,
    /// De 0 a 1.
    pub strength: f32,
    pub blocked: bool,
}

/// Una señal del radar.
#[derive(Debug, Clone, PartialEq)]
pub struct Blip {
    pub x: f32,
    pub y: f32,
    pub strength: f32,
    pub blocked: bool,
    pub label: &'static str,
}

/// Una columna de la lluvia: las letras y, en fracciones del alto, dónde está la gota que las destapa.
#[derive(Debug, Clone, PartialEq)]
pub struct Drop {
    pub x: f32,
    pub letters: String,
    pub from: f32,
    pub body: f32,
    pub to: f32,
    /// Cuánto se tapan la cola y la cabeza.
    pub cover: f32,
    pub head_cover: f32,
}

/// Una cuña del barrido del radar.
#[derive(Debug, Clone, PartialEq)]
pub struct Wedge {
    pub commands: String,
    pub strength: f32,
}

/// Todo lo que se pinta encima del color de base, en píxeles lógicos.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Scene {
    pub width: f32,
    pub height: f32,
    /// Trazos finos.
    pub lines: String,
    /// Lo que pasa y lo que se bloquea.
    pub passing: String,
    pub blocked: String,
    pub cells: Vec<Cell>,
    pub blips: Vec<Blip>,
    pub wedges: Vec<Wedge>,
    pub drops: Vec<Drop>,
    /// Filas de texto de la lluvia.
    pub rows: u32,
    /// El sol de la rejilla.
    pub sun: String,
    pub horizon: f32,
    /// El centro de la luz difusa del radar y de la rejilla.
    pub center: Option<(f32, f32)>,
}

/// El fondo para ese tamaño.
pub fn scene(background: Background, width: f32, height: f32) -> Scene {
    let side = |v: f32| {
        if v.is_finite() {
            v.clamp(0.0, MAX_SIDE)
        } else {
            0.0
        }
    };
    let (width, height) = (side(width), side(height));
    let mut scene = Scene {
        width,
        height,
        ..Scene::default()
    };
    if width < 1.0 || height < 1.0 {
        return scene;
    }
    match background {
        Background::Wall => wall(&mut scene),
        Background::Radar => radar(&mut scene),
        Background::Grid => grid(&mut scene),
        Background::Circuit => circuit(&mut scene),
        Background::Rain => rain(&mut scene),
        Background::Terminal | Background::System => {}
    }
    scene
}

/// Si el dibujo falla, `None`: la ventana pinta el fondo liso, y la explicación se ve igual.
pub fn or_plain(build: impl FnOnce() -> Scene + UnwindSafe) -> Option<Scene> {
    catch_unwind(build).ok()
}

/// Número de 0 a 1 que depende solo de sus dos semillas (splitmix64).
fn random(a: u32, b: u32) -> f32 {
    let mut z = (u64::from(a) << 32 | u64::from(b)).wrapping_add(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    ((z ^ (z >> 31)) >> 40) as f32 / (1u32 << 24) as f32
}

fn between(a: u32, b: u32, min: u32, max: u32) -> u32 {
    min + (random(a, b) * max.saturating_sub(min) as f32) as u32
}

/// Sube de 0 a 1 sin saltos.
fn smooth(x: f32) -> f32 {
    let x = x.clamp(0.0, 1.0);
    x * x * (3.0 - 2.0 * x)
}

fn line(s: &mut String, points: &[(f32, f32)]) {
    for (i, (x, y)) in points.iter().enumerate() {
        let _ = write!(s, "{}{x:.1} {y:.1}", if i == 0 { 'M' } else { 'L' });
    }
}

fn ring(s: &mut String, x: f32, y: f32, r: f32) {
    let d = r * 2.0;
    let _ = write!(
        s,
        "M{:.1} {y:.1}a{r:.1} {r:.1} 0 1 0 {d:.1} 0a{r:.1} {r:.1} 0 1 0 {:.1} 0",
        x - r,
        -d
    );
}

// El escudo del logo (D24), sobre su centro: del `viewBox` de 256 de `assets/logo/rewall.svg`, en las que
// mide 94 de medio ancho y 114 de medio alto.
type Point = (f32, f32);

/// Sus tramos desde la punta de arriba, en el sentido del reloj: cada uno, dos controles y el final. Los lados
/// rectos van como curvas sin curvatura.
const SHIELD: [[Point; 3]; 6] = [
    [(28.0, -94.0), (60.0, -84.0), (94.0, -82.0)],
    [(94.0, -82.0), (94.0, -4.0), (94.0, -4.0)],
    [(94.0, 52.0), (58.0, 90.0), (0.0, 114.0)],
    [(-58.0, 90.0), (-94.0, 52.0), (-94.0, -4.0)],
    [(-94.0, -4.0), (-94.0, -82.0), (-94.0, -82.0)],
    [(-60.0, -84.0), (-28.0, -94.0), (0.0, -114.0)],
];
const TOP: Point = (0.0, -114.0);

/// El contorno de un escudo centrado en `(x, y)`, escalado por `k`.
fn shield(s: &mut String, x: f32, y: f32, k: f32) {
    let at = |(px, py): Point| (x + px * k, y + py * k);
    let (tx, ty) = at(TOP);
    let _ = write!(s, "M{tx:.1} {ty:.1}");
    for [c1, c2, end] in SHIELD {
        let ((ax, ay), (bx, by), (ex, ey)) = (at(c1), at(c2), at(end));
        let _ = write!(s, "C{ax:.1} {ay:.1} {bx:.1} {by:.1} {ex:.1} {ey:.1}");
    }
    s.push('Z');
}

/// La mitad derecha del escudo como una línea quebrada, de arriba abajo, sin escalar.
fn shield_side() -> Vec<Point> {
    const STEPS: u8 = 48;
    let mut side = vec![TOP];
    let mut from = TOP;
    for [c1, c2, end] in &SHIELD[..3] {
        for i in 1..=STEPS {
            let t = f32::from(i) / f32::from(STEPS);
            let u = 1.0 - t;
            let mix = |a: f32, b: f32, c: f32, d: f32| {
                u * u * u * a + 3.0 * u * u * t * b + 3.0 * u * t * t * c + t * t * t * d
            };
            side.push((
                mix(from.0, c1.0, c2.0, end.0),
                mix(from.1, c1.1, c2.1, end.1),
            ));
        }
        from = *end;
    }
    side
}

/// Medio ancho del escudo (sin escalar) a la altura `y`.
fn half_width(side: &[Point], y: f32) -> f32 {
    let mut width: f32 = 0.0;
    for pair in side.windows(2) {
        let ((x0, y0), (x1, y1)) = (pair[0], pair[1]);
        if y >= y0.min(y1) && y <= y0.max(y1) {
            let x = if (y1 - y0).abs() < f32::EPSILON {
                x0.max(x1)
            } else {
                x0 + (x1 - x0) * (y - y0) / (y1 - y0)
            };
            width = width.max(x);
        }
    }
    width
}

/// Celdas del muro: medio alto y medio ancho, y cada cuánto se repiten.
const CELL_HALF: f32 = 30.0;
const PITCH_X: f32 = 58.0;
const PITCH_Y: f32 = 54.0;

fn cell_center(col: i32, row: i32) -> Point {
    let shift = if row & 1 == 0 { 0.0 } else { PITCH_X / 2.0 };
    (col as f32 * PITCH_X + shift, row as f32 * PITCH_Y)
}

/// Un muro de celdas con la forma del logo. Los paquetes entran por la izquierda y encienden la celda en la que
/// dan: los que pasan siguen y los bloqueados se quedan en ella.
fn wall(scene: &mut Scene) {
    const SPEED: f32 = 210.0;
    const TRIP: f32 = 1.7;
    let k = CELL_HALF / 114.0;
    let (width, height) = (scene.width, scene.height);
    for row in 0..=(height / PITCH_Y) as i32 + 1 {
        for col in 0..=(width / PITCH_X) as i32 + 1 {
            let (x, y) = cell_center(col, row);
            shield(&mut scene.lines, x, y, k);
        }
    }
    let (cols, rows) = ((width / PITCH_X) as u32, (height / PITCH_Y) as u32);
    // Ocho paquetes en la ventana normal; más, si es más grande.
    let count = (width * height / 98_800.0).clamp(6.0, 20.0) as u32;
    let half = 94.0 * k;
    for i in 0..count {
        let period = 6.0 + 4.0 * random(1, i);
        let cycle = INSTANT / period + random(2, i);
        let (turn, u) = (cycle as u32, cycle.fract() * period);
        let seed = i * 7919 + turn;
        // La mitad, en la zona despejada de la izquierda.
        let (col, row) = if i % 2 == 0 {
            (between(3, seed, 2, 5), between(4, seed, rows * 5 / 9, rows))
        } else {
            (between(3, seed, 5, cols), between(4, seed, 0, rows + 1))
        };
        let (col, row) = (col as i32, row as i32);
        let (x, y) = cell_center(col, row);
        let blocked = random(5, seed) < 0.38;
        let mut packet = |head: f32, from: f32, to: f32| {
            let (a, b) = ((head - 64.0).max(from), head.min(to));
            if b > a {
                let into = if blocked {
                    &mut scene.blocked
                } else {
                    &mut scene.passing
                };
                line(into, &[(a, y), (b, y)]);
            }
        };
        let hit = u - TRIP;
        packet(x - half + hit * SPEED, -80.0, x - half);
        if !blocked {
            packet(x + half + hit * SPEED, x + half, x + half + 300.0);
        }
        if hit <= 0.0 {
            continue;
        }
        let lasts = if blocked { 1.5 } else { 0.8 };
        let glow = |t: f32| smooth(t / 0.35) * (-(t - 0.35).max(0.0) / lasts).exp();
        let mut light = |col: i32, row: i32, strength: f32| {
            if strength > 0.02 {
                let (x, y) = cell_center(col, row);
                let mut commands = String::new();
                shield(&mut commands, x, y, k * 0.92);
                scene.cells.push(Cell {
                    commands,
                    strength,
                    blocked,
                });
            }
        };
        light(col, row, glow(hit));
        let d = (row & 1) - 1;
        for (c, r) in [(-1, 0), (1, 0), (d, -1), (d + 1, -1), (d, 1), (d + 1, 1)] {
            light(col + c, row + r, 0.32 * glow(hit - 0.3));
        }
    }
}

/// Barrido de radar. Las señales llevan puertos: unas pasan y otras se bloquean.
fn radar(scene: &mut Scene) {
    const TURN: f32 = 12.0;
    const PORTS: [&str; 10] = [
        ":443", ":53", ":80", ":8080", ":22", ":123", ":3389", ":5353", ":25565", ":993",
    ];
    let (width, height) = (scene.width, scene.height);
    let (cx, cy) = (COLUMN / 2.0, (height - 178.0).max(height * 0.6));
    scene.center = Some((cx, cy));
    let far = (width - cx).abs().hypot(cy);
    let mut r = 48.0;
    while r < far {
        ring(&mut scene.lines, cx, cy, r);
        r += 48.0;
    }
    for i in 0..12u8 {
        let (sin, cos) = (f32::from(i) * PI / 6.0).sin_cos();
        line(
            &mut scene.lines,
            &[
                (cx + 14.0 * cos, cy + 14.0 * sin),
                (cx + far * cos, cy + far * sin),
            ],
        );
    }
    // El barrido: cuñas que se apagan por detrás.
    let angle = (INSTANT / TURN).fract() * TAU;
    let reach = 1.2 * width.max(height);
    let step = PI / 24.0;
    for i in 0..12u8 {
        let (start, end) = (angle - f32::from(i + 1) * step, angle - f32::from(i) * step);
        let at = |a: f32| (cx + reach * a.cos(), cy + reach * a.sin());
        let ((x1, y1), (x2, y2)) = (at(start), at(end));
        let mut commands = String::new();
        let _ = write!(
            commands,
            "M{cx:.1} {cy:.1}L{x1:.1} {y1:.1}A{reach:.1} {reach:.1} 0 0 1 {x2:.1} {y2:.1}Z"
        );
        let fade = 1.0 - f32::from(i) / 12.0;
        scene.wedges.push(Wedge {
            commands,
            strength: fade * fade * fade,
        });
    }
    for i in 0..22u32 {
        let angle = random(40, i) * TAU;
        // Unas en la zona despejada y otras por toda la ventana.
        let r = if i < 9 {
            48.0 + 100.0 * random(41, i)
        } else {
            160.0 + (width - cx - 200.0) * random(41, i)
        };
        let age = (INSTANT / TURN - angle / TAU).rem_euclid(1.0) * TURN;
        let strength = smooth(age / 0.3) * (-(age / 5.0)).exp();
        let (sin, cos) = angle.sin_cos();
        let (x, y) = (cx + r * cos, cy + r * sin);
        if strength > 0.03 && x < width && y > 0.0 && y < height {
            scene.blips.push(Blip {
                x,
                y,
                strength,
                blocked: random(42, i) < 0.35,
                label: PORTS[i as usize % PORTS.len()],
            });
        }
    }
}

/// Suelo en perspectiva y un sol con la forma del logo en el horizonte.
fn grid(scene: &mut Scene) {
    const RADIUS: f32 = 78.0;
    let (width, height) = (scene.width, scene.height);
    let (cx, y0) = (COLUMN / 2.0, (height * 0.66).max(height - 280.0));
    scene.horizon = y0;
    scene.center = Some((cx, y0));
    // Separadas 72 px abajo y 9 en el horizonte, hasta que cubren también la derecha.
    for i in -(cx / 9.0) as i32..=((width - cx) / 9.0) as i32 {
        let i = i as f32;
        line(
            &mut scene.lines,
            &[(cx + i * 9.0, y0), (cx + i * 72.0, height)],
        );
    }
    let advance = (INSTANT * 0.45).fract();
    for i in 1..18u8 {
        let z = f32::from(i) - advance;
        let y = y0 + (height - y0) / (z * 0.55 + 0.45);
        if z > 0.0 && y < height + 2.0 {
            line(&mut scene.passing, &[(0.0, y), (width, y)]);
        }
    }
    // El sol: el escudo cortado en franjas cada vez más finas, flotando sobre el horizonte.
    let k = RADIUS / 114.0;
    let center = y0 - RADIUS - 4.0;
    let side = shield_side();
    let stripe = |s: &mut String, a: f32, b: f32| {
        let mut ys = vec![a];
        ys.extend(side.iter().map(|&(_, y)| y * k).filter(|&y| y > a && y < b));
        ys.push(b);
        ys.sort_by(f32::total_cmp);
        let right = ys
            .iter()
            .map(|&y| (cx + half_width(&side, y / k) * k, center + y));
        let left = ys
            .iter()
            .rev()
            .map(|&y| (cx - half_width(&side, y / k) * k, center + y));
        line(s, &right.chain(left).collect::<Vec<_>>());
        s.push('Z');
    };
    stripe(&mut scene.sun, -RADIUS, -RADIUS * 0.12);
    let (mut y, mut gap) = (-RADIUS * 0.12, 2.0);
    while y + gap < RADIUS {
        let a = y + gap;
        let b = (a + 13.0 - gap).min(RADIUS);
        stripe(&mut scene.sun, a, b);
        y = b;
        gap += 1.2;
    }
}

/// El trozo de una línea quebrada entre dos distancias desde su comienzo.
fn stretch(points: &[Point], from: f32, to: f32) -> Vec<Point> {
    let mut out = Vec::new();
    let mut walked = 0.0;
    for pair in points.windows(2) {
        let ((x0, y0), (x1, y1)) = (pair[0], pair[1]);
        let length = (x1 - x0).hypot(y1 - y0);
        if length <= 0.0 {
            continue;
        }
        let (a, b) = ((from - walked) / length, (to - walked) / length);
        walked += length;
        if b <= 0.0 || a >= 1.0 {
            continue;
        }
        let at = |u: f32| (x0 + (x1 - x0) * u, y0 + (y1 - y0) * u);
        if out.is_empty() {
            out.push(at(a.max(0.0)));
        }
        out.push(at(b.min(1.0)));
    }
    out
}

/// Buses de una a cuatro pistas paralelas, con quiebros a 45 grados y sin cruzarse.
fn tracks(width: f32, height: f32) -> Vec<Vec<Point>> {
    const STEP: f32 = 14.0;
    let (cols, rows) = ((width / STEP) as i32 + 1, (height / STEP) as i32 + 1);
    let mut taken = vec![false; (cols * rows) as usize];
    let inside = |x: i32, y: i32| x >= 0 && y >= 0 && x < cols && y < rows;
    let mut out = Vec::new();
    for i in 0..(cols * rows / 14) as u32 {
        let start = (
            (random(i, 1) * cols as f32) as i32,
            (random(i, 2) * rows as f32) as i32,
        );
        let lying = random(i, 3) < 0.6;
        let way = if random(i, 4) < 0.5 { 1 } else { -1 };
        let lanes = between(i, 5, 1, 5) as i32;
        let mut new: Vec<Vec<(i32, i32)>> = Vec::new();
        for lane in 0..lanes {
            let (mut x, mut y) = start;
            if lying {
                y += lane;
            } else {
                x += lane;
            }
            let mut cells = vec![(x, y)];
            for part in 0..between(i, 6, 2, 5) {
                // Rectos y quiebros, alternados. El último recto se acorta en cada carril.
                let straight = part % 2 == 0;
                let n = between(i, 10 + part, 3, if straight { 13 } else { 6 }) as i32;
                let side = if straight {
                    0
                } else if random(i, 20 + part) < 0.5 {
                    1
                } else {
                    -1
                };
                let (dx, dy) = if lying { (way, side) } else { (side, way) };
                for _ in 0..n {
                    (x, y) = (x + dx, y + dy);
                    cells.push((x, y));
                }
            }
            cells.truncate(cells.len().saturating_sub(lane as usize));
            new.push(cells);
        }
        let free = new.iter().flatten().all(|&(x, y)| {
            !inside(x, y)
                || !(-1..=1).any(|dx| {
                    (-1..=1).any(|dy| {
                        inside(x + dx, y + dy) && taken[((y + dy) * cols + x + dx) as usize]
                    })
                })
        });
        if !free {
            continue;
        }
        for &(x, y) in new.iter().flatten().filter(|p| inside(p.0, p.1)) {
            taken[(y * cols + x) as usize] = true;
        }
        for cells in new.iter().filter(|c| c.len() > 3) {
            // Solo los vértices: los puntos en los que cambia la dirección.
            let corners = cells.iter().enumerate().filter(|(k, p)| {
                *k == 0 || *k == cells.len() - 1 || {
                    let (a, b) = (cells[k - 1], cells[k + 1]);
                    (p.0 - a.0, p.1 - a.1) != (b.0 - p.0, b.1 - p.1)
                }
            });
            out.push(
                corners
                    .map(|(_, p)| (p.0 as f32 * STEP, p.1 as f32 * STEP))
                    .collect(),
            );
        }
    }
    out
}

/// Pistas de un circuito, con pulsos que las recorren.
fn circuit(scene: &mut Scene) {
    const SPEED: f32 = 90.0;
    const TAIL: f32 = 54.0;
    for (i, track) in tracks(scene.width, scene.height).iter().enumerate() {
        line(&mut scene.lines, track);
        for &(x, y) in [track.first(), track.last()].into_iter().flatten() {
            ring(&mut scene.lines, x, y, 3.5);
        }
        let i = i as u32;
        let period = 5.0 + 9.0 * random(71, i);
        let at = (INSTANT / period + random(72, i)).fract() * period * SPEED;
        let part = stretch(track, at - TAIL, at);
        if part.len() > 1 {
            let into = if random(73, i) > 0.86 {
                &mut scene.blocked
            } else {
                &mut scene.passing
            };
            line(into, &part);
        }
    }
}

/// Lo que mide de ancho una columna de la lluvia.
pub const COLUMN_WIDTH: f32 = 20.0;

/// Columnas de letras que caen: nombres de WFP y valores en hexadecimal, no letras al azar.
fn rain(scene: &mut Scene) {
    const WORDS: [&str; 14] = [
        "ALE_AUTH_CONNECT_V4",
        "BLOCK",
        "PERMIT",
        "0xFFFE",
        "SUBLAYER",
        "443",
        "DROP",
        "FWPM_FILTER",
        "TCP",
        "UDP",
        "127.0.0.1",
        "RECV_ACCEPT_V6",
        "WEIGHT",
        "rewall>",
    ];
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let rows = (scene.height / 16.0).ceil() as u32 + 1;
    scene.rows = rows;
    for column in 0..(scene.width / COLUMN_WIDTH).ceil() as u32 {
        let mut letters: Vec<char> = Vec::new();
        let mut i = 0;
        while letters.len() < rows as usize {
            i += 1;
            if random(column, i) < 0.55 {
                let word = WORDS[between(column, 1000 + i, 0, WORDS.len() as u32) as usize];
                letters.extend(word.chars());
            } else {
                for k in 0..between(column, 2000 + i, 2, 9) {
                    let digit = between(column * 31 + k, 3000 + i, 0, 16) as usize;
                    letters.push(char::from(HEX[digit]));
                }
            }
            letters.push('·');
        }
        letters.truncate(rows as usize);
        let letters: Vec<String> = letters.into_iter().map(String::from).collect();
        let speed = 4.0 + 5.0 * random(column, 90);
        let phase = random(column, 91) * rows as f32 * 2.0;
        let tail = 12.0 + 16.0 * random(column, 92);
        // La cabeza, en filas, y todo lo demás en fracciones del alto.
        let total = rows as f32;
        let head = (INSTANT * speed + phase)
            .rem_euclid(total + tail + 6.0)
            .floor()
            / total;
        let tail = tail / total;
        let row = 1.0 / total;
        let fading = ((1.0 - (head - tail)) / tail).clamp(0.0, 1.0);
        let cover = 1.0 - 0.62 * fading;
        scene.drops.push(Drop {
            x: column as f32 * COLUMN_WIDTH,
            letters: letters.join("\n"),
            from: (head - tail).clamp(0.0, 1.0),
            body: (head - row).clamp(0.0, 1.0),
            to: head.clamp(0.0, 1.0),
            cover,
            head_cover: if head < 1.0 { 0.12 } else { cover },
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SIZES: [(f32, f32); 7] = [
        (0.0, 0.0),
        (1.0, 1.0),
        (720.0, 460.0),
        (1040.0, 760.0),
        (3840.0, 2160.0),
        (1.0e9, 1.0e9),
        (f32::NAN, -5.0),
    ];

    const DRAWN: [Background; 5] = [
        Background::Wall,
        Background::Radar,
        Background::Grid,
        Background::Circuit,
        Background::Rain,
    ];

    fn commands(scene: &Scene) -> Vec<&str> {
        let mut all = vec![
            scene.lines.as_str(),
            &scene.passing,
            &scene.blocked,
            &scene.sun,
        ];
        all.extend(scene.cells.iter().map(|cell| cell.commands.as_str()));
        all.extend(scene.wedges.iter().map(|wedge| wedge.commands.as_str()));
        all
    }

    #[test]
    fn a_cualquier_tamano_no_falla_y_no_crece_sin_fin() {
        for background in Background::ALL {
            for (width, height) in SIZES {
                let scene = scene(background, width, height);
                assert!(scene.width <= MAX_SIDE && scene.height <= MAX_SIDE);
                let size: usize = commands(&scene).iter().map(|c| c.len()).sum::<usize>()
                    + scene.drops.iter().map(|d| d.letters.len()).sum::<usize>();
                // Lo de una ventana de 8192 de lado, que no existe.
                assert!(size < 8_000_000, "{background:?} {width}x{height}: {size}");
                for text in commands(&scene) {
                    assert!(
                        !text.contains("NaN") && !text.contains("inf"),
                        "{background:?}"
                    );
                }
                for drop in &scene.drops {
                    for v in [drop.from, drop.body, drop.to, drop.cover, drop.head_cover] {
                        assert!((0.0..=1.0).contains(&v), "{v}");
                    }
                }
            }
        }
    }

    #[test]
    fn cada_uno_es_una_imagen_quieta_siempre_igual() {
        for background in Background::ALL {
            assert_eq!(
                scene(background, 1040.0, 760.0),
                scene(background, 1040.0, 760.0),
                "{background:?}"
            );
        }
    }

    #[test]
    fn los_dibujados_tienen_algo_y_los_lisos_nada() {
        for background in DRAWN {
            let scene = scene(background, 1040.0, 760.0);
            let something =
                commands(&scene).iter().any(|c| !c.is_empty()) || !scene.drops.is_empty();
            assert!(something, "{background:?}");
        }
        for background in [Background::Terminal, Background::System] {
            let scene = scene(background, 1040.0, 760.0);
            assert!(commands(&scene).iter().all(|c| c.is_empty()) && scene.drops.is_empty());
        }
    }

    #[test]
    fn las_celdas_del_muro_son_el_escudo_del_logo() {
        let scene = scene(Background::Wall, 1040.0, 760.0);
        assert!(!scene.cells.is_empty(), "hay celdas encendidas");
        // La punta de arriba del escudo y seis tramos curvos.
        let first = &scene.cells[0].commands;
        assert_eq!(first.matches('C').count(), SHIELD.len(), "{first}");
        assert!(first.ends_with('Z'));
        // Más alto que ancho, como el logo (188 x 228).
        let side = shield_side();
        let widest = side.iter().map(|p| p.0).fold(0.0, f32::max);
        let low = side.iter().map(|p| p.1).fold(0.0, f32::max);
        assert!(
            (widest - 94.0).abs() < 0.1 && (low - 114.0).abs() < 0.1,
            "{widest} {low}"
        );
        assert!((half_width(&side, 0.0) - 94.0).abs() < 0.1);
        assert!(half_width(&side, 113.9) < 1.0);
    }

    #[test]
    fn el_radar_tiene_el_barrido_y_la_rejilla_el_sol() {
        let radar = scene(Background::Radar, 1040.0, 760.0);
        assert_eq!(radar.wedges.len(), 12);
        assert!(!radar.blips.is_empty() && radar.center.is_some());
        let grid = scene(Background::Grid, 1040.0, 760.0);
        assert!(!grid.sun.is_empty() && grid.horizon > 0.0 && grid.horizon < 760.0);
    }

    #[test]
    fn si_el_dibujo_falla_queda_liso() {
        assert_eq!(or_plain(|| panic!("a propósito")), None);
        assert!(or_plain(|| scene(Background::Wall, 100.0, 100.0)).is_some());
    }
}
