//! La ventana de solo lectura (D18): otro proceso de `rewall-ui.exe`, que termina al cerrarla. Lo que se ve
//! lo decide [`rewall_ui::browse`]; aquí solo se conecta con el pipe y con Slint.

use std::cell::RefCell;
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::thread;
use std::time::{Duration, Instant};

use raw_window_handle::{HasWindowHandle as _, RawWindowHandle};
use rewall_ipc::BlockId;
use rewall_model::{Lang, UtcTime};
use rewall_sys::pipe::Endpoint;
use rewall_sys::ui::{
    self, Appearance, HighContrast, HostEvent, Rgb, SingleInstance, WINDOW_CLASS, WindowHost,
    allow_service_to_identify, has_medium_integrity,
};
use rewall_ui::browse::{self, Browser, Screen};
use rewall_ui::link::{self, Timer};
use rewall_ui::live::Pipe;
use rewall_ui::palette::{Color, Palette, System};
use rewall_ui::single::{self, Claim};
use rewall_ui::state::Update;
use rewall_ui::texts::window as words;
use slint::{ComponentHandle as _, Model as _, ModelRc, SharedString, VecModel, Weak};

/// El código que genera Slint de `ui/window.slint`, que no es de ReWALL.
mod generated {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    slint::include_modules!();
}

use generated::{AppWindow, RowData, Section, Strings, Theme};

/// Lo que la ventana pide al hilo que habla con el servicio.
enum Command {
    Reload,
    Mute(BlockId, bool),
}

/// Lo que solo toca el hilo de la interfaz.
#[derive(Default)]
struct Ui {
    browser: Browser,
    lang: Option<Lang>,
    /// Los números de las filas que se ven: Slint solo da su posición.
    ids: Vec<BlockId>,
    /// El que se enseñaba: al cambiar, se deja a la vista.
    shown: Option<BlockId>,
    hwnd: Option<isize>,
}

thread_local!(static UI: RefCell<Ui> = RefCell::new(Ui::default()));

/// Cambia lo que recuerda la ventana y la vuelve a pintar.
fn update(window: &AppWindow, change: impl FnOnce(&mut Browser)) {
    let (screen, reveal) = UI.with_borrow_mut(|ui| {
        change(&mut ui.browser);
        let lang = ui.lang.unwrap_or(Lang::En);
        let screen = ui.browser.view(lang, &|time: UtcTime| {
            ui::local_time(time.0).unwrap_or_default()
        });
        ui.ids = screen.rows.iter().map(|row| row.id).collect();
        let shown = screen.detail.as_ref().map(|detail| detail.id);
        let reveal = shown != ui.shown;
        ui.shown = shown;
        (screen, reveal)
    });
    let search = UI.with_borrow(|ui| ui.browser.search_text().to_owned());
    if window.get_search() != search.as_str() {
        window.set_search(search.into());
    }
    render(window, screen);
    if reveal {
        window.invoke_reveal();
    }
}

fn strings(items: impl IntoIterator<Item = String>) -> ModelRc<SharedString> {
    let items: Vec<SharedString> = items.into_iter().map(Into::into).collect();
    ModelRc::new(VecModel::from(items))
}

fn render(window: &AppWindow, screen: Screen) {
    let lang = UI.with_borrow(|ui| ui.lang.unwrap_or(Lang::En));
    let rows: Vec<RowData> = screen
        .rows
        .into_iter()
        .map(|row| RowData {
            title: row.title.into(),
            exe: row.exe.into(),
            when: row.when.into(),
            count: row.count.into(),
            muted: row.muted,
            muted_label: words::muted(lang).into(),
            accessible: row.accessible.into(),
        })
        .collect();
    let model = window.get_rows();
    match model.as_any().downcast_ref::<VecModel<RowData>>() {
        // Se cambian las filas que ya hay: rehacer la lista la devolvería arriba.
        Some(model) if model.row_count() == rows.len() => {
            for (i, row) in rows.into_iter().enumerate() {
                if model.row_data(i).as_ref() != Some(&row) {
                    model.set_row_data(i, row);
                }
            }
        }
        _ => window.set_rows(ModelRc::new(VecModel::from(rows))),
    }
    window.set_selected(
        screen
            .selected
            .and_then(|i| i32::try_from(i).ok())
            .unwrap_or(-1),
    );
    window.set_subtitle(screen.subtitle.into());
    window.set_notice(screen.notice.unwrap_or_default().into());
    let (title, text) = screen
        .placeholder
        .map_or_else(Default::default, |p| (p.title, p.text));
    window.set_placeholder_title(title.into());
    window.set_placeholder_text(text.into());
    let Some(detail) = screen.detail else {
        window.set_has_detail(false);
        window.set_mute_label(SharedString::new());
        return;
    };
    window.set_has_detail(true);
    window.set_times(detail.times.into());
    window.set_mute_label(detail.mute.unwrap_or_default().into());
    window.set_details_label(detail.details_button.into());
    let explanation = detail.explanation;
    window.set_headline(explanation.headline.into());
    let sections: Vec<Section> = explanation
        .rows
        .into_iter()
        .map(|(label, lines)| Section {
            label: label.into(),
            lines: strings(lines),
        })
        .collect();
    window.set_sections(ModelRc::new(VecModel::from(sections)));
    let actions = explanation.actions.map_or_else(Vec::new, |actions| {
        let numbered = actions.numbered;
        let marked = actions.items.into_iter().enumerate().map(|(i, item)| {
            if numbered {
                format!("{}. {item}", i + 1)
            } else {
                item
            }
        });
        marked.collect()
    });
    window.set_actions(strings(actions));
    window.set_notes(strings(explanation.notes));
    let details = explanation.details.unwrap_or_default();
    window.set_details(details.trim_matches('\n').into());
}

fn color(Color(r, g, b, a): Color) -> slint::Color {
    slint::Color::from_argb_u8(a, r, g, b)
}

fn rgb([r, g, b]: Rgb) -> Color {
    Color(r, g, b, 255)
}

fn palette_of(appearance: &Appearance) -> Palette {
    match appearance.high_contrast {
        Some(colors) => Palette::high_contrast(System {
            window: rgb(colors.window),
            text: rgb(colors.text),
            highlight: rgb(colors.highlight),
            highlight_text: rgb(colors.highlight_text),
            link: rgb(colors.link),
        }),
        None if appearance.dark => Palette::DARK,
        None => Palette::LIGHT,
    }
}

/// Solo en la compilación de desarrollo, para mirar la ventana en inglés (`REWALL_PREVIEW=english`) o en
/// contraste alto (`contrast`) sin cambiar Windows. En la que se publica no existe.
fn preview(what: &str) -> bool {
    cfg!(debug_assertions) && std::env::var("REWALL_PREVIEW").is_ok_and(|list| list.contains(what))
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

/// Los colores y las letras de ahora, también en la barra de título.
fn dress(window: &AppWindow) {
    let appearance = appearance();
    let palette = palette_of(&appearance);
    let theme = window.global::<Theme>();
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
    theme.set_sans(appearance.text.into());
    theme.set_icons(appearance.icons.into());
    if let Some(hwnd) = UI.with_borrow(|ui| ui.hwnd) {
        let Color(r, g, b, _) = palette.background[0];
        let Color(tr, tg, tb, _) = palette.text;
        let Color(br, bg, bb, _) = rewall_ui::palette::blend(palette.border, palette.background[0]);
        // Con contraste alto, la de Windows.
        let colors =
            appearance
                .high_contrast
                .is_none()
                .then_some([[r, g, b], [tr, tg, tb], [br, bg, bb]]);
        ui::style_title_bar(hwnd, palette.dark, colors);
    }
}

fn translate(window: &AppWindow, lang: Lang) {
    let strings = window.global::<Strings>();
    strings.set_search(words::search(lang).into());
    strings.set_list(words::list(lang).into());
    strings.set_why(words::why(lang).into());
    strings.set_menu(words::menu(lang).into());
    strings.set_about(words::about(lang).into());
    strings.set_back(words::back(lang).into());
    strings.set_version(words::version(lang, env!("CARGO_PKG_VERSION")).into());
    strings.set_detail(words::detail(lang).into());
    window.set_actions_heading(words::actions_heading(lang).into());
    window.set_notes_heading(words::notes_heading(lang).into());
}

/// El reloj de verdad. Los hilos se acaban con el proceso: nadie les pide que paren.
struct Clock;

impl Timer for Clock {
    fn now(&self) -> Instant {
        Instant::now()
    }

    fn wait(&self, limit: Duration) -> bool {
        thread::sleep(limit);
        false
    }
}

/// Atiende lo que pide la ventana, fuera del hilo de la interfaz.
fn serve(commands: Receiver<Command>, window: Weak<AppWindow>, failed: Arc<AtomicBool>) {
    let service = Pipe::new(Endpoint::rewall());
    let mut read: Option<Instant> = None;
    while let Ok(first) = commands.recv() {
        // Los avisos pueden llegar sin parar: entre una lectura y otra pasa un rato. Silenciar no espera.
        if let (Command::Reload, Some(read)) = (&first, read) {
            thread::sleep(browse::pause(read.elapsed()));
        }
        // Varios avisos seguidos son una sola lectura.
        let mut reload = false;
        let mut mute_failed = false;
        for command in std::iter::once(first).chain(commands.try_iter()) {
            match command {
                Command::Reload => reload = true,
                Command::Mute(id, muted) => {
                    mute_failed |= service.set_muted(id, muted).is_err();
                    reload = true;
                }
            }
        }
        if !reload {
            continue;
        }
        let history = service.history();
        read = Some(Instant::now());
        failed.store(history.is_err(), Ordering::Relaxed);
        let shown = window.upgrade_in_event_loop(move |window| {
            update(&window, |browser| {
                browser.loaded(history);
                if mute_failed {
                    browser.mute_failed();
                }
            });
        });
        if shown.is_err() {
            return;
        }
    }
}

/// Lo que el servicio cuenta: si llega algo, se vuelve a leer; si se va, se dice.
fn heard(
    update_: Update,
    commands: &Sender<Command>,
    window: &Weak<AppWindow>,
    failed: &AtomicBool,
) {
    match update_ {
        Update::Lost(down) | Update::Unhealthy(down) => {
            failed.store(true, Ordering::Relaxed);
            let _ = window.upgrade_in_event_loop(move |window| {
                update(&window, |browser| browser.loaded(Err(down)));
            });
        }
        Update::Subscribed => {
            let _ = commands.send(Command::Reload);
        }
        // Cada medio minuto: solo hace falta leer si la última vez no se pudo.
        Update::Healthy if failed.load(Ordering::Relaxed) => {
            let _ = commands.send(Command::Reload);
        }
        Update::Healthy | Update::Blocks(_) | Update::Seen(_) => {}
    }
}

fn listen(commands: &Sender<Command>, window: &Weak<AppWindow>, failed: &Arc<AtomicBool>) {
    let (to, at, down) = (commands.clone(), window.clone(), Arc::clone(failed));
    let followed = thread::Builder::new()
        .name("service".to_owned())
        .spawn(move || {
            let service = Pipe::new(Endpoint::rewall());
            link::follow(
                &service,
                &Clock,
                &mut |update| heard(update, &to, &at, &down),
                &mut |_| {
                    let _ = to.send(Command::Reload);
                },
            );
        });
    let (to, at, down) = (commands.clone(), window.clone(), Arc::clone(failed));
    let checked = thread::Builder::new()
        .name("health".to_owned())
        .spawn(move || {
            let service = Pipe::new(Endpoint::rewall());
            link::check(&service, &Clock, &mut |update| {
                heard(update, &to, &at, &down)
            });
        });
    // Sin ellos, lo que se lee al abrir no se pone al día: no hay nada mejor que hacer.
    drop((followed, checked));
}

fn hwnd(window: &AppWindow) -> Option<isize> {
    let handle = window.window().window_handle();
    match handle.window_handle().ok()?.as_raw() {
        RawWindowHandle::Win32(win32) => Some(win32.hwnd.get()),
        _ => None,
    }
}

fn connect(window: &AppWindow, commands: &Sender<Command>) {
    let weak = window.as_weak();
    let on = move |change: fn(&mut Browser)| {
        if let Some(window) = weak.upgrade() {
            update(&window, change);
        }
    };
    window.on_toggle_details({
        let on = on.clone();
        move || on(Browser::toggle_details)
    });
    let weak = window.as_weak();
    window.on_searched(move |text| {
        if let Some(window) = weak.upgrade() {
            update(&window, |browser| browser.search(&text));
        }
    });
    let weak = window.as_weak();
    window.on_picked(move |row| {
        let id = UI.with_borrow(|ui| {
            usize::try_from(row)
                .ok()
                .and_then(|i| ui.ids.get(i))
                .copied()
        });
        if let (Some(window), Some(id)) = (weak.upgrade(), id) {
            update(&window, |browser| browser.select(id));
        }
    });
    let weak = window.as_weak();
    window.on_step(move |by| {
        if let Some(window) = weak.upgrade() {
            update(&window, |browser| browser.step(by));
        }
    });
    let commands = commands.clone();
    window.on_mute(move || {
        if let Some((id, muted)) = UI.with_borrow(|ui| ui.browser.mute_change()) {
            let _ = commands.send(Command::Mute(id, muted));
        }
    });
    let weak = window.as_weak();
    window.on_show_about(move |about| {
        if let Some(window) = weak.upgrade() {
            window.set_about(about);
        }
    });
}

/// La ventana oculta por la que otro `rewall-ui` pide que se enseñe un bloqueo, y Windows avisa de los
/// cambios de tema.
fn host(window: &AppWindow) -> Option<WindowHost> {
    let weak = window.as_weak();
    WindowHost::create(WINDOW_CLASS, move |event| {
        let weak = weak.clone();
        // Fuera de la función de ventana, para no entrar en Slint a media faena suya.
        let _ = slint::invoke_from_event_loop(move || {
            let Some(window) = weak.upgrade() else { return };
            match event {
                HostEvent::Appearance => dress(&window),
                HostEvent::Open(id) => {
                    window.set_about(false);
                    update(&window, |browser| browser.open(id.map(BlockId)));
                    if let Some(hwnd) = UI.with_borrow(|ui| ui.hwnd) {
                        ui::bring_to_front(hwnd);
                    }
                }
            }
        });
    })
    .ok()
}

fn show(wanted: Option<BlockId>) -> Result<(), slint::PlatformError> {
    let lang = if preview("english") {
        Lang::En
    } else {
        rewall_sys::ui_lang()
    };
    UI.with_borrow_mut(|ui| {
        ui.browser = Browser::new(wanted);
        ui.lang = Some(lang);
    });
    let window = AppWindow::new()?;
    translate(&window, lang);
    dress(&window);
    update(&window, |_| {});
    let (commands, received) = channel();
    connect(&window, &commands);
    let failed = Arc::new(AtomicBool::new(false));
    let weak = window.as_weak();
    let serving = Arc::clone(&failed);
    thread::Builder::new()
        .name("pipe".to_owned())
        .spawn(move || serve(received, weak, serving))
        .map_err(|e| slint::PlatformError::Other(e.to_string()))?;
    let _ = commands.send(Command::Reload);
    listen(&commands, &window.as_weak(), &failed);
    let _host = host(&window);
    window.show()?;
    // Slint crea la ventana de Windows ya dentro del bucle de eventos: se espera a que exista.
    let waiting = std::rc::Rc::new(slint::Timer::default());
    let (timer, weak) = (std::rc::Rc::clone(&waiting), window.as_weak());
    waiting.start(
        slint::TimerMode::Repeated,
        Duration::from_millis(5),
        move || {
            let Some(window) = weak.upgrade() else { return };
            if let Some(hwnd) = hwnd(&window) {
                UI.with_borrow_mut(|ui| ui.hwnd = Some(hwnd));
                dress(&window);
                ui::fit_to_screen(hwnd);
                ui::bring_to_front(hwnd);
                window.invoke_reveal();
                timer.stop();
            }
        },
    );
    slint::run_event_loop()
}

pub(crate) fn run(wanted: Option<BlockId>) -> ExitCode {
    // Como la bandeja: un proceso aislado no puede hablar con el servicio.
    if !has_medium_integrity() {
        return ExitCode::FAILURE;
    }
    // Si ya hay una, se le pide que enseñe ese bloqueo.
    let claim = single::claim(
        || SingleInstance::acquire("ReWALL-Window"),
        || ui::ask_window(WINDOW_CLASS, wanted.map(|id| id.0)),
        || thread::sleep(Duration::from_millis(50)),
    );
    let _instance = match claim {
        Claim::Open(instance) => instance,
        Claim::Asked => return ExitCode::SUCCESS,
    };
    // Si falla, el servicio puede no atenderla y la ventana lo dirá.
    let _ = allow_service_to_identify();
    match show(wanted) {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => ExitCode::FAILURE,
    }
}
