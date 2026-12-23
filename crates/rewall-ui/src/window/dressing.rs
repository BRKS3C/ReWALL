//! Cómo se pinta la ventana (D25, D30, R39 y R44): colores, letras, barra de título, fondo y la página
//! «Apariencia». Lo que se elige está en [`rewall_ui::settings`]; la geometría, en [`rewall_ui::backgrounds`].

use std::panic::AssertUnwindSafe;

use raw_window_handle::{HasWindowHandle as _, RawWindowHandle};
use rewall_model::Lang;
use rewall_sys::ui::{self, Appearance, HighContrast, Rgb};
use rewall_ui::backgrounds::{self, Scene};
use rewall_ui::palette::{self, Color, Look, Palette, System};
use rewall_ui::settings::{self, Background, Settings, Theme};
use rewall_ui::texts::window as words;
use slint::{ComponentHandle as _, Model as _, ModelRc, VecModel};

use super::generated::{
    AppWindow, Blip, Cell, Choice, Colors, Column, Picture, Theme as Style, Thumbnail, Wedge,
};
use super::{UI, preview};

/// El tamaño para el que se calculan las miniaturas: el de la ventana de fábrica.
const THUMBNAIL: (f32, f32) = (1040.0, 760.0);
/// El de la lluvia, más pequeño: sus letras encogidas a la miniatura no llegarían a verse sin OpenGL.
const RAIN_THUMBNAIL: (f32, f32) = (416.0, 304.0);

/// Lo que ya se dibujó: otra vez con lo mismo no cambia nada.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(super) struct Drawn {
    background: Option<Background>,
    width: f32,
    height: f32,
}

fn color(Color(r, g, b, a): Color) -> slint::Color {
    slint::Color::from_argb_u8(a, r, g, b)
}

fn rgb([r, g, b]: Rgb) -> Color {
    Color(r, g, b, 255)
}

/// Cómo se ve con los ajustes y lo que dice Windows. En contraste alto, los colores del usuario y nada de
/// fondo: `background` es `None`.
struct Dressing {
    palette: Palette,
    background: Option<Background>,
    own: bool,
    terminal_font: bool,
}

fn dressing(appearance: &Appearance, settings: Settings) -> Dressing {
    if let Some(colors) = appearance.high_contrast {
        return Dressing {
            palette: Palette::high_contrast(System {
                window: rgb(colors.window),
                text: rgb(colors.text),
                highlight: rgb(colors.highlight),
                highlight_text: rgb(colors.highlight_text),
                link: rgb(colors.link),
            }),
            background: None,
            own: false,
            terminal_font: false,
        };
    }
    let Look {
        palette,
        background,
        own,
        terminal_font,
    } = palette::look(settings, appearance.dark);
    Dressing {
        palette,
        background: Some(background),
        own,
        terminal_font,
    }
}

/// Cómo pintarse ahora.
fn appearance() -> Appearance {
    let mut appearance = ui::appearance();
    if preview("contrast") {
        // Los de «Cielo nocturno» de Windows 11.
        appearance.high_contrast = Some(HighContrast {
            window: [0, 0, 0],
            text: [255, 255, 255],
            highlight: [0xD6, 0xB4, 0xFD],
            highlight_text: [0x2B, 0x2B, 0x2B],
            link: [0x80, 0x80, 0xFF],
        });
    }
    appearance
}

/// Los colores, las letras, la barra de título y el fondo de ahora.
pub(super) fn dress(window: &AppWindow) {
    let appearance = appearance();
    let (settings, hwnd, opengl) = UI.with_borrow(|ui| (ui.settings, ui.hwnd, ui.opengl));
    let Dressing {
        palette,
        background,
        own,
        terminal_font,
    } = dressing(&appearance, settings);
    let theme = window.global::<Style>();
    theme.set_dark(palette.dark);
    theme.set_background_0(color(palette.background[0]));
    theme.set_background_1(color(palette.background[1]));
    theme.set_background_2(color(palette.background[2]));
    theme.set_card(color(palette.card));
    theme.set_border(color(palette.border));
    theme.set_button_border(color(palette.button_border));
    theme.set_selected(color(palette.selected));
    theme.set_selected_text(color(palette.selected_text));
    theme.set_hover(color(palette.hover));
    theme.set_text(color(palette.text));
    theme.set_text_2(color(palette.text_2));
    theme.set_accent(color(palette.accent));
    theme.set_accent_text(color(palette.accent_text));
    theme.set_on_accent(color(palette.on_accent));
    theme.set_critical(color(palette.critical));
    theme.set_critical_card(color(palette.critical_card));
    theme.set_warning(color(palette.warning));
    theme.set_warning_card(color(palette.warning_card));
    theme.set_mono(appearance.mono.into());
    theme.set_sans(if terminal_font {
        appearance.mono.into()
    } else {
        appearance.text.into()
    });
    theme.set_icons(appearance.icons.into());
    theme.set_own(own);
    theme.set_terminal(terminal_font);
    let mut mica = false;
    if let Some(hwnd) = hwnd {
        let wanted = background == Some(Background::System) && opengl;
        mica = ui::set_mica(hwnd, wanted) && wanted;
        let Color(r, g, b, _) = palette.background[0];
        let Color(tr, tg, tb, _) = palette.text;
        let Color(br, bg, bb, _) = palette::blend(palette.border, palette.background[0]);
        // Con contraste alto, la de Windows; con Mica, la suya, que se ve entera.
        let colors = (appearance.high_contrast.is_none() && !mica).then_some([
            [r, g, b],
            [tr, tg, tb],
            [br, bg, bb],
        ]);
        ui::style_title_bar(hwnd, palette.dark, colors);
    }
    theme.set_mica(mica);
    UI.with_borrow_mut(|ui| ui.drawn = None);
    paint(window);
    window.set_no_background(background.is_none());
    if window.get_appearance() {
        fill_page(window);
    }
}

fn colors(palette: &Palette, mono: &str) -> Colors {
    Colors {
        base0: color(palette.background[0]),
        base1: color(palette.background[1]),
        base2: color(palette.background[2]),
        accent: color(palette.accent),
        glow: color(palette.glow),
        danger: color(palette.danger),
        mono: mono.into(),
    }
}

/// La geometría para Slint. Sin fondo, o si no se puede dibujar, liso.
fn picture(background: Option<Background>, width: f32, height: f32) -> Picture {
    let scene = background.and_then(|background| {
        backgrounds::or_plain(AssertUnwindSafe(|| {
            backgrounds::scene(background, width, height)
        }))
        .map(|scene| (background, scene))
    });
    let Some((background, scene)) = scene else {
        return Picture {
            kind: "liso".into(),
            width,
            height,
            ..Picture::default()
        };
    };
    let Scene {
        width,
        height,
        lines,
        passing,
        blocked,
        cells,
        blips,
        wedges,
        drops,
        rows,
        sun,
        horizon,
        center,
    } = scene;
    let (center_x, center_y) = center.unwrap_or_default();
    let cells: Vec<Cell> = cells
        .into_iter()
        .map(|cell| Cell {
            commands: cell.commands.into(),
            strength: cell.strength,
            blocked: cell.blocked,
        })
        .collect();
    let blips: Vec<Blip> = blips
        .into_iter()
        .map(|blip| Blip {
            x: blip.x,
            y: blip.y,
            strength: blip.strength,
            blocked: blip.blocked,
            label: blip.label.into(),
        })
        .collect();
    let wedges: Vec<Wedge> = wedges
        .into_iter()
        .map(|wedge| Wedge {
            commands: wedge.commands.into(),
            strength: wedge.strength,
        })
        .collect();
    let drops: Vec<Column> = drops
        .into_iter()
        .map(|drop| Column {
            x: drop.x,
            letters: drop.letters.into(),
            from: drop.from,
            body: drop.body,
            to: drop.to,
            cover: drop.cover,
            head_cover: drop.head_cover,
        })
        .collect();
    Picture {
        kind: background.name().into(),
        width,
        height,
        lines: lines.into(),
        passing: passing.into(),
        blocked: blocked.into(),
        sun: sun.into(),
        horizon,
        center_x,
        center_y,
        cells: ModelRc::new(VecModel::from(cells)),
        blips: ModelRc::new(VecModel::from(blips)),
        wedges: ModelRc::new(VecModel::from(wedges)),
        drops: ModelRc::new(VecModel::from(drops)),
        rows: i32::try_from(rows).unwrap_or(0),
    }
}

/// El fondo al tamaño de la ventana.
fn paint(window: &AppWindow) {
    let appearance = appearance();
    let settings = UI.with_borrow(|ui| ui.settings);
    let Dressing {
        palette,
        background,
        ..
    } = dressing(&appearance, settings);
    let size = window
        .window()
        .size()
        .to_logical(window.window().scale_factor());
    let drawn = Drawn {
        background,
        width: size.width,
        height: size.height,
    };
    if UI.with_borrow(|ui| ui.drawn) == Some(drawn) {
        return;
    }
    UI.with_borrow_mut(|ui| ui.drawn = Some(drawn));
    window.set_colors(colors(&palette, appearance.mono));
    window.set_picture(picture(background, size.width, size.height));
}

/// Las miniaturas y los temas de la página «Apariencia».
fn fill_page(window: &AppWindow) {
    let appearance = appearance();
    let (settings, lang) = UI.with_borrow(|ui| (ui.settings, ui.lang.unwrap_or(Lang::En)));
    let thumbnails: Vec<Thumbnail> = Background::ALL
        .into_iter()
        .map(|background| {
            let look = dressing(
                &appearance,
                Settings {
                    background,
                    ..settings
                },
            );
            let (width, height) = if background == Background::Rain {
                RAIN_THUMBNAIL
            } else {
                THUMBNAIL
            };
            Thumbnail {
                label: words::background(lang, background).into(),
                picture: picture(look.background, width, height),
                colors: colors(&look.palette, appearance.mono),
                selected: background == settings.background,
            }
        })
        .collect();
    if let Some(model) = refilled(&window.get_thumbnails(), thumbnails) {
        window.set_thumbnails(model);
    }
    let themes: Vec<Choice> = Theme::ALL
        .into_iter()
        .map(|theme| Choice {
            label: words::theme(lang, theme).into(),
            selected: theme == settings.theme,
        })
        .collect();
    if let Some(model) = refilled(&window.get_themes(), themes) {
        window.set_themes(model);
    }
}

/// Cambia las filas que ya hay, si son las mismas: rehacer el modelo crearía los elementos otra vez y el
/// teclado perdería el foco. Si no lo son, el modelo nuevo.
fn refilled<T: Clone + 'static>(old: &ModelRc<T>, items: Vec<T>) -> Option<ModelRc<T>> {
    match old.as_any().downcast_ref::<VecModel<T>>() {
        Some(model) if model.row_count() == items.len() => {
            for (i, item) in items.into_iter().enumerate() {
                model.set_row_data(i, item);
            }
            None
        }
        _ => Some(ModelRc::new(VecModel::from(items))),
    }
}

/// Aplica lo elegido al momento y lo guarda. Si no se puede guardar, lo dice.
fn choose(window: &AppWindow, change: impl FnOnce(&mut Settings)) {
    let (settings, folder) = UI.with_borrow_mut(|ui| {
        change(&mut ui.settings);
        (ui.settings, ui.folder.clone())
    });
    let saved = folder.is_some_and(|folder| settings::save(&folder, settings).is_ok());
    window.set_not_saved(!saved);
    dress(window);
}

/// El manejador de la ventana nativa.
pub(super) fn hwnd(window: &AppWindow) -> Option<isize> {
    let handle = window.window().window_handle();
    match handle.window_handle().ok()?.as_raw() {
        RawWindowHandle::Win32(win32) => Some(win32.hwnd.get()),
        _ => None,
    }
}

pub(super) fn connect(window: &AppWindow) {
    let weak = window.as_weak();
    window.on_show_appearance(move |shown| {
        if let Some(window) = weak.upgrade() {
            if shown {
                window.set_not_saved(false);
                fill_page(&window);
            }
            window.set_appearance(shown);
        }
    });
    let weak = window.as_weak();
    window.on_choose_background(move |index| {
        let chosen = usize::try_from(index)
            .ok()
            .and_then(|i| Background::ALL.get(i).copied());
        if let (Some(window), Some(background)) = (weak.upgrade(), chosen) {
            choose(&window, |settings| settings.background = background);
        }
    });
    let weak = window.as_weak();
    window.on_choose_theme(move |index| {
        let chosen = usize::try_from(index)
            .ok()
            .and_then(|i| Theme::ALL.get(i).copied());
        if let (Some(window), Some(theme)) = (weak.upgrade(), chosen) {
            choose(&window, |settings| settings.theme = theme);
        }
    });
    let weak = window.as_weak();
    window.on_resized(move || {
        if let Some(window) = weak.upgrade() {
            paint(&window);
        }
    });
}
