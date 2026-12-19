//! `LiveProbe` (`rewall-sys`) contra el sistema real, sin administrador (prompt 09).
//!
//! Lo que es igual en cualquier Windows 10 22H2 u 11 se comprueba tal cual: el servicio `BFE`
//! existe y arranca solo, un servicio inventado no existe, hay programas instalados y una ruta
//! de red da `ProbeError` sin tocar la red. Lo que depende de **este PC** lo dice el nombre del
//! test y su mensaje: amwall se desinstaló aquí el 2026-12-18.

use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use std::time::{Duration, Instant};

use rewall_diag::{Evidence, InstallState, OwnerCategory, ProductKind, explain_event, render_text};
use rewall_model::{
    Direction, Key, KnownFolder, NetEvent, NetEventKind, ServiceState, StartType, SystemProbe,
    UtcTime, WfpSnapshot, wellknown,
};
use rewall_sys::LiveProbe;

const FIXTURE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/fixtures/wfp/2026-12-18-amwall/state.xml"
);

static SNAP: LazyLock<WfpSnapshot> =
    LazyLock::new(|| rewall_netsh::read_state_file(FIXTURE).expect("el fixture se lee"));

fn windows_dir() -> PathBuf {
    PathBuf::from(std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into()))
}

#[test]
fn bfe_existe_y_arranca_solo() {
    // BFE (Base Filtering Engine) es el servicio de WFP: en cualquier Windows arranca solo y
    // está en marcha.
    assert_eq!(
        LiveProbe.service_state("BFE"),
        Ok(ServiceState::Present {
            start_type: StartType::Automatic,
            running: true,
        })
    );
    // Los nombres de servicio no distinguen mayúsculas.
    assert!(matches!(
        LiveProbe.service_state("bfe"),
        Ok(ServiceState::Present { .. })
    ));
}

#[test]
fn un_servicio_inventado_no_existe() {
    assert_eq!(
        LiveProbe.service_state("ReWALL-servicio-inventado-7f3a"),
        Ok(ServiceState::Missing)
    );
}

#[test]
fn un_nombre_de_servicio_no_valido_no_es_no_existe() {
    // Que no se pueda consultar no es lo mismo que "no existe" (sería una prueba de que su
    // dueño se desinstaló).
    for name in ["", "a/b", &"s".repeat(300)] {
        assert!(LiveProbe.service_state(name).is_err(), "{name:?}");
    }
}

#[test]
fn hay_entradas_de_desinstalacion() {
    let entries = LiveProbe
        .uninstall_entries()
        .expect("se leen los programas instalados");
    assert!(!entries.is_empty(), "no hay ningún programa instalado");
    for e in &entries {
        assert!(!e.display_name.trim().is_empty(), "{e:?}");
        assert!(!e.key_name.is_empty(), "{e:?}");
        assert!(e.display_name.chars().count() <= 1024);
    }
}

#[test]
fn file_exists_en_unidades_locales() {
    let windows = windows_dir();
    assert_eq!(LiveProbe.file_exists(&windows), Ok(true));
    assert_eq!(
        LiveProbe.file_exists(&windows.join(r"System32\cmd.exe")),
        Ok(true)
    );
    assert_eq!(
        LiveProbe.file_exists(&windows.join("rewall-no-existe.exe")),
        Ok(false)
    );
    // Una carpeta que no existe por el camino: tampoco existe.
    assert_eq!(
        LiveProbe.file_exists(&windows.join(r"rewall-no-existe\x.exe")),
        Ok(false)
    );
}

#[test]
fn una_ruta_de_red_da_error_sin_tocar_la_red() {
    // 192.0.2.1 es de documentación (TEST-NET-1): nadie responde. Si se intentara abrir, SMB
    // tardaría muchos segundos en rendirse; sin consultarla, el error es inmediato.
    for path in [
        r"\\192.0.2.1\recurso\programa.exe",
        r"\\?\UNC\192.0.2.1\recurso\programa.exe",
        "//192.0.2.1/recurso/programa.exe",
    ] {
        let start = Instant::now();
        let result = LiveProbe.file_exists(Path::new(path));
        let elapsed = start.elapsed();
        let err = result.expect_err(path);
        assert!(err.reason.contains("rutas de red"), "{path}: {err}");
        assert!(elapsed < Duration::from_secs(1), "{path}: {elapsed:?}");
    }
}

#[test]
fn una_letra_de_unidad_que_no_existe_no_es_no_existe() {
    // La primera letra libre: no se sabe qué habría en ella.
    let free = (b'D'..=b'Z')
        .map(char::from)
        .find(|l| !Path::new(&format!(r"{l}:\")).exists());
    if let Some(letter) = free {
        let path = format!(r"{letter}:\rewall\x.exe");
        let err = LiveProbe.file_exists(Path::new(&path)).expect_err(&path);
        assert!(err.reason.contains("no existe"), "{err}");
    }
}

#[test]
fn las_carpetas_de_programas() {
    let program_files = LiveProbe
        .known_folder(KnownFolder::ProgramFiles)
        .expect("se lee ProgramFilesDir")
        .expect("hay Program Files");
    assert_eq!(LiveProbe.file_exists(&program_files), Ok(true));
    // La de 64 bits, aunque haya una de 32.
    assert!(
        !program_files.to_string_lossy().contains("(x86)"),
        "{}",
        program_files.display()
    );
    let expected = std::env::var_os("ProgramW6432").or_else(|| std::env::var_os("ProgramFiles"));
    if let Some(expected) = expected {
        assert!(program_files.as_os_str().eq_ignore_ascii_case(&expected));
    }
    if cfg!(target_pointer_width = "64") {
        let x86 = LiveProbe
            .known_folder(KnownFolder::ProgramFilesX86)
            .expect("se lee ProgramFilesDir (x86)")
            .expect("en 64 bits hay Program Files (x86)");
        assert!(x86.to_string_lossy().contains("(x86)"), "{}", x86.display());
    }
}

#[test]
fn este_pc_la_ruta_nt_de_cmd_exe_se_traduce() {
    // Depende de ESTE PC: C: es \Device\HarddiskVolume2 (como en el fixture). La ruta sale en
    // minúsculas, como la da WFP: sus mayúsculas reales llegan en el prompt 10.
    let dos = LiveProbe
        .nt_to_dos_path(r"\device\harddiskvolume2\windows\system32\cmd.exe")
        .expect("se leen las unidades")
        .expect("en este PC, harddiskvolume2 es C:");
    assert!(
        dos.as_os_str()
            .eq_ignore_ascii_case(r"C:\Windows\System32\cmd.exe"),
        "{}",
        dos.display()
    );
    // Lo que no es una ruta no se traduce (y no se inventa una).
    assert_eq!(LiveProbe.nt_to_dos_path("System"), Ok(None));
    assert_eq!(LiveProbe.nt_to_dos_path(""), Ok(None));
}

#[test]
fn este_pc_amwall_sale_como_no_instalado() {
    // Depende de ESTE PC: amwall se desinstaló aquí el 2026-12-18 (sin servicio, sin su carpeta
    // en Program Files y sin entrada en "Programas instalados"). En otro equipo con amwall
    // instalado, este test fallaría con razón.
    let event = NetEvent {
        time: UtcTime::from_unix_seconds(1_797_613_014),
        kind: NetEventKind::ClassifyDrop {
            filter_id: 90255,
            layer_id: SNAP
                .layer(&Key::Guid(wellknown::FWPM_LAYER_ALE_AUTH_CONNECT_V4))
                .expect("capa")
                .layer_id,
            direction: Direction::Outbound,
            is_loopback: false,
            reauth_reason: 0,
            original_profile: 0,
            current_profile: 0,
        },
        ip_protocol: Some(6),
        local_addr: None,
        remote_addr: Some("192.0.2.1".parse().expect("IP válida")),
        local_port: None,
        remote_port: Some(443),
        app_id: Some(r"\device\harddiskvolume2\program files\java\jdk-21\bin\java.exe".into()),
        user_sid: None,
        package_sid: None,
    };
    let d = explain_event(&SNAP, &event, &LiveProbe);
    let owner = d.owner.as_ref().expect("dueño");
    assert_eq!(owner.name, "amwall");
    assert_eq!(owner.category, OwnerCategory::ThirdParty);
    assert_eq!(owner.kind, Some(ProductKind::Firewall));
    assert_eq!(
        owner.state,
        InstallState::NotInstalled,
        "en este PC amwall está desinstalado desde el 2026-12-18; pruebas: {:?}",
        owner.evidence
    );
    assert!(
        owner.evidence.contains(&Evidence::NoUninstallEntry),
        "en este PC amwall no aparece en Programas instalados: {:?}",
        owner.evidence
    );
    // C:\Program Files\amwall\amwall.exe, ni él ni su carpeta. Es la misma ruta venga de su
    // propio «Allow amwall.exe» (`Program`, desde que LiveProbe traduce rutas NT) o de la tabla
    // (`KnownProgram`).
    assert!(
        owner.evidence.iter().any(|e| matches!(
            e,
            Evidence::Program {
                exists: Some(false),
                folder_exists: Some(false),
                ..
            } | Evidence::KnownProgram {
                exists: Some(false),
                folder_exists: Some(false),
                ..
            }
        )),
        "en este PC no está C:\\Program Files\\amwall: {:?}",
        owner.evidence
    );
    assert!(render_text(&d).contains("NO está instalado"));
}
