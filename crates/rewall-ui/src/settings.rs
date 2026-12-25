//! Los ajustes de apariencia de cada usuario (R44, D25): el fondo y el tema, en un archivo de su perfil.
//!
//! Cualquier programa de su cuenta puede escribir en él (N2): se valida al leerlo, solo admite nombres de una
//! lista fija, nunca una ruta, y lo que no se entienda se queda como viene de fábrica. Se lee sin seguir
//! enlaces y sin tocar la red, con un tope de tamaño.

use std::io;
use std::path::Path;

use rewall_model::identity::{SETTINGS_FILE, SETTINGS_NEW_FILE};
use rewall_sys::ProfileFolder;
use serde::{Deserialize, Serialize};

/// La versión del formato. Con una posterior no se adivina nada.
pub const VERSION: u64 = 1;

/// El archivo no llega ni a la décima parte: más es que no es nuestro.
pub const MAX_BYTES: u64 = 4096;

/// Los fondos de la ventana (D25).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Background {
    /// El de fábrica.
    #[default]
    Wall,
    Radar,
    Grid,
    Circuit,
    Rain,
    Terminal,
    /// El de Windows: Mica o liso.
    System,
}

impl Background {
    pub const ALL: [Self; 7] = [
        Self::Wall,
        Self::Radar,
        Self::Grid,
        Self::Circuit,
        Self::Rain,
        Self::Terminal,
        Self::System,
    ];

    /// Con el que se guarda. **No cambia**: lo lee un archivo que ya puede existir.
    pub fn name(self) -> &'static str {
        match self {
            Self::Wall => "muro",
            Self::Radar => "radar",
            Self::Grid => "rejilla",
            Self::Circuit => "circuito",
            Self::Rain => "lluvia",
            Self::Terminal => "terminal",
            Self::System => "sistema",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|one| one.name() == name)
    }
}

/// El tema de la ventana.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Theme {
    /// Claro u oscuro, como Windows. El de fábrica.
    #[default]
    System,
    Light,
    Dark,
    /// Terminal de fósforo verde: todo en letra de máquina, siempre oscuro.
    Hacker,
}

impl Theme {
    pub const ALL: [Self; 4] = [Self::System, Self::Light, Self::Dark, Self::Hacker];

    /// Con el que se guarda. **No cambia**.
    pub fn name(self) -> &'static str {
        match self {
            Self::System => "sistema",
            Self::Light => "claro",
            Self::Dark => "oscuro",
            Self::Hacker => "hacker",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|one| one.name() == name)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Settings {
    pub background: Background,
    pub theme: Theme,
}

#[derive(Serialize, Deserialize)]
struct Raw {
    version: u64,
    #[serde(default)]
    background: Option<String>,
    #[serde(default)]
    theme: Option<String>,
}

/// Lo que dice el contenido de un archivo de ajustes. Lo que no se entienda, de fábrica.
pub fn parse(bytes: &[u8]) -> Settings {
    if u64::try_from(bytes.len()).map_or(true, |len| len > MAX_BYTES) {
        return Settings::default();
    }
    match serde_json::from_slice::<Raw>(bytes) {
        Ok(raw) if raw.version == VERSION => Settings {
            background: raw
                .background
                .as_deref()
                .and_then(Background::from_name)
                .unwrap_or_default(),
            theme: raw
                .theme
                .as_deref()
                .and_then(Theme::from_name)
                .unwrap_or_default(),
        },
        _ => Settings::default(),
    }
}

pub fn render(settings: Settings) -> String {
    let raw = Raw {
        version: VERSION,
        background: Some(settings.background.name().to_owned()),
        theme: Some(settings.theme.name().to_owned()),
    };
    // Dos textos fijos y un número: no puede fallar.
    serde_json::to_string(&raw).unwrap_or_default()
}

/// Los ajustes guardados en `folder`. Sin archivo, o si no se puede leer por lo que sea, los de fábrica.
pub fn load(folder: &Path) -> Settings {
    rewall_sys::read_local_file(&folder.join(SETTINGS_FILE), MAX_BYTES)
        .map(|bytes| parse(&bytes))
        .unwrap_or_default()
}

/// Guarda los ajustes en `folder`, que se crea si falta. Entero o nada. No sigue ningún enlace, tampoco uno
/// puesto mientras se guarda: la ventana puede estar elevada y la carpeta es de cualquier programa de la cuenta.
pub fn save(folder: &Path, settings: Settings) -> io::Result<()> {
    save_after(folder, settings, || {})
}

/// `opened` es solo para los tests: se llama con la carpeta ya abierta, antes de escribir en ella.
fn save_after(folder: &Path, settings: Settings, opened: impl FnOnce()) -> io::Result<()> {
    let folder = ProfileFolder::open_or_create(folder)?;
    opened();
    folder.replace_file(
        SETTINGS_FILE,
        SETTINGS_NEW_FILE,
        render(settings).as_bytes(),
    )
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;
    use std::process::Command;

    use rewall_sys::test_support::{Link, link_in_place};

    use super::*;

    struct Temp(PathBuf);

    impl Temp {
        fn new(tag: &str) -> Self {
            let path =
                std::env::temp_dir().join(format!("ReWALL-ajustes-{tag}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir(&path).expect("se crea");
            Self(path)
        }

        fn folder(&self) -> PathBuf {
            self.0.join("ReWALL")
        }

        fn write(&self, content: &[u8]) {
            fs::create_dir_all(self.folder()).unwrap();
            fs::write(self.folder().join(SETTINGS_FILE), content).unwrap();
        }
    }

    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    const CHOSEN: Settings = Settings {
        background: Background::Radar,
        theme: Theme::Hacker,
    };

    #[test]
    fn de_fabrica_es_el_muro_y_el_tema_de_windows() {
        assert_eq!(Settings::default().background, Background::Wall);
        assert_eq!(Settings::default().theme, Theme::System);
    }

    #[test]
    fn lo_que_se_guarda_se_lee_igual_para_cada_fondo_y_tema() {
        let temp = Temp::new("ida-y-vuelta");
        for background in Background::ALL {
            for theme in Theme::ALL {
                let settings = Settings { background, theme };
                assert_eq!(parse(render(settings).as_bytes()), settings);
                save(&temp.folder(), settings).expect("se guarda");
                assert_eq!(load(&temp.folder()), settings);
            }
        }
        // Solo queda el archivo: nada a medias.
        let names: Vec<_> = fs::read_dir(temp.folder())
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(names, [SETTINGS_FILE]);
    }

    #[test]
    fn sin_archivo_o_sin_carpeta_los_de_fabrica() {
        let temp = Temp::new("sin-nada");
        assert_eq!(load(&temp.folder()), Settings::default());
        fs::create_dir(temp.folder()).unwrap();
        assert_eq!(load(&temp.folder()), Settings::default());
    }

    #[test]
    fn un_nombre_que_no_esta_en_la_lista_se_queda_de_fabrica() {
        let of = |json: &str| parse(json.as_bytes());
        for bad in [
            "Muro",
            "muro ",
            "",
            "..",
            r"C:\x.png",
            r"\\192.0.2.1\x",
            "http://x",
        ] {
            let json = format!(
                r#"{{"version":1,"background":{},"theme":"hacker"}}"#,
                serde_json::to_string(bad).unwrap()
            );
            assert_eq!(
                of(&json),
                Settings {
                    background: Background::default(),
                    theme: Theme::Hacker
                },
                "{bad:?}"
            );
        }
        assert_eq!(
            of(r#"{"version":1,"background":"radar","theme":"arcoíris"}"#),
            Settings {
                background: Background::Radar,
                theme: Theme::default()
            }
        );
        // Un valor que falta, o de más, no estropea el resto.
        assert_eq!(
            of(r#"{"version":1,"background":"radar","color":"rojo"}"#).background,
            Background::Radar
        );
        assert_eq!(of(r#"{"version":1}"#), Settings::default());
    }

    #[test]
    fn lo_malformado_o_de_otro_tipo_se_queda_de_fabrica() {
        for bad in [
            "",
            "{",
            "null",
            "[]",
            "1",
            r#""radar""#,
            r#"{"background":"radar"}"#,
            r#"{"version":"1","background":"radar"}"#,
            r#"{"version":1,"background":5}"#,
            r#"{"version":1,"background":"radar","background":"muro"}"#,
            r#"{"version":1,"background":"radar"}x"#,
        ] {
            assert_eq!(parse(bad.as_bytes()), Settings::default(), "{bad}");
        }
        assert_eq!(parse(&[0xFF, 0xFE, 0, 1]), Settings::default());
        let deep = format!("{}{}", "[".repeat(2000), "]".repeat(2000));
        assert_eq!(parse(deep.as_bytes()), Settings::default());
    }

    #[test]
    fn de_una_version_posterior_no_se_adivina_nada() {
        for version in ["0", "2", "18446744073709551615"] {
            let json = format!(r#"{{"version":{version},"background":"radar","theme":"hacker"}}"#);
            assert_eq!(parse(json.as_bytes()), Settings::default(), "{version}");
        }
    }

    #[test]
    fn uno_enorme_no_se_lee() {
        let temp = Temp::new("enorme");
        let mut big = render(CHOSEN).into_bytes();
        big.resize(usize::try_from(MAX_BYTES).unwrap() + 1, b' ');
        temp.write(&big);
        assert_eq!(load(&temp.folder()), Settings::default());
        assert_eq!(parse(&big), Settings::default());
        big.pop();
        temp.write(&big);
        assert_eq!(load(&temp.folder()), CHOSEN, "en el tope justo, sí");
    }

    fn junction(link: &Path, target: &Path) {
        let done = Command::new("cmd")
            .args(["/c", "mklink", "/J"])
            .args([link, target])
            .output()
            .expect("se ejecuta mklink");
        assert!(done.status.success(), "no se crea el enlace");
    }

    #[test]
    fn a_traves_de_un_enlace_ni_se_lee_ni_se_escribe() {
        let temp = Temp::new("enlace");
        let elsewhere = temp.0.join("otro");
        fs::create_dir(&elsewhere).unwrap();
        fs::write(elsewhere.join(SETTINGS_FILE), render(CHOSEN)).unwrap();
        junction(&temp.folder(), &elsewhere);
        assert_eq!(load(&temp.folder()), Settings::default());
        assert!(save(&temp.folder(), Settings::default()).is_err());
        assert_eq!(
            fs::read(elsewhere.join(SETTINGS_FILE)).unwrap(),
            render(CHOSEN).into_bytes(),
            "no se toca"
        );
        fs::remove_dir(temp.folder()).unwrap();
    }

    #[test]
    fn un_enlace_en_una_carpeta_de_arriba_tampoco_se_sigue() {
        let temp = Temp::new("enlace-arriba");
        let elsewhere = temp.0.join("otro").join("ReWALL");
        fs::create_dir_all(&elsewhere).unwrap();
        junction(&temp.0.join("arriba"), &temp.0.join("otro"));
        assert!(save(&temp.0.join("arriba").join("ReWALL"), CHOSEN).is_err());
        assert_eq!(fs::read_dir(&elsewhere).unwrap().count(), 0, "no se toca");
        fs::remove_dir(temp.0.join("arriba")).unwrap();
    }

    /// Una carpeta ajena con archivos que se llaman como los nuestros, y la comprobación de que siguen igual.
    fn foreign(temp: &Temp) -> (PathBuf, impl Fn() + use<>) {
        let elsewhere = temp.0.join("ajena");
        fs::create_dir(&elsewhere).unwrap();
        for name in [SETTINGS_FILE, SETTINGS_NEW_FILE] {
            fs::write(elsewhere.join(name), "ajeno").unwrap();
        }
        let at = elsewhere.clone();
        (elsewhere, move || {
            for name in [SETTINGS_FILE, SETTINGS_NEW_FILE] {
                assert_eq!(
                    fs::read(at.join(name)).ok().as_deref(),
                    Some(&b"ajeno"[..]),
                    "{name}: no se toca"
                );
            }
        })
    }

    #[test]
    fn si_la_carpeta_se_cambia_por_un_enlace_a_media_escritura_no_se_toca_fuera() {
        let temp = Temp::new("cambiada");
        temp.write(render(CHOSEN).as_bytes());
        let (elsewhere, untouched) = foreign(&temp);
        let _ = save_after(&temp.folder(), Settings::default(), || {
            // Con la carpeta abierta como se debe, ni se deja cambiar de nombre.
            if fs::rename(temp.folder(), temp.0.join("apartada")).is_ok() {
                junction(&temp.folder(), &elsewhere);
            }
        });
        untouched();
        let _ = fs::remove_dir(temp.folder());
    }

    #[test]
    fn si_la_carpeta_vacia_se_convierte_en_enlace_a_media_escritura_no_se_toca_fuera() {
        let temp = Temp::new("convertida");
        fs::create_dir(temp.folder()).unwrap();
        let (elsewhere, untouched) = foreign(&temp);
        let saved = save_after(&temp.folder(), CHOSEN, || {
            link_in_place(&temp.folder(), Link::Junction(&elsewhere));
        });
        untouched();
        assert!(saved.is_err(), "no se ha podido guardar, y se dice");
        fs::remove_dir(temp.folder()).unwrap();
    }

    #[test]
    fn una_ruta_de_red_no_se_abre() {
        assert_eq!(
            load(Path::new(r"\\192.0.2.1\recurso\ReWALL")),
            Settings::default()
        );
    }
}
