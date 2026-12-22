//! `LiveProbe` (`rewall-sys`) contra el sistema real, sin administrador (prompts 09 y 10).
//!
//! Lo que es igual en cualquier Windows 10 22H2 u 11 se comprueba tal cual: el servicio `BFE`
//! existe y arranca solo, un servicio inventado no existe, hay programas instalados, una ruta
//! de red da `ProbeError` sin tocar la red, `cmd.exe` tiene descripción y firma de catálogo de
//! Microsoft y un ejecutable compilado por el workspace no tiene firma. Lo que depende de **este PC** lo dice el nombre del
//! test y su mensaje: amwall se desinstaló aquí el 2026-12-18.

use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use std::time::{Duration, Instant};

use rewall_diag::{
    Evidence, IdentityStatus, InstallState, OwnerCategory, ProductKind, Query, explain_event,
    explain_program, render_text,
};
use rewall_model::{
    Direction, Key, KnownFolder, Lang, NetEvent, NetEventKind, ServiceState, Signature,
    SignatureSource, StartType, SystemProbe, UtcTime, WfpSnapshot, wellknown,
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
        assert!(
            err.reason.to_string().contains("rutas de red"),
            "{path}: {err}"
        );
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
        assert!(err.reason.to_string().contains("no existe"), "{err}");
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
    assert_eq!(owner.name.text(Lang::Es), "amwall");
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
    assert!(render_text(&d, Lang::Es).contains("NO está instalado"));
}

// --- Identidad del programa (prompt 10) ----------------------------------------------------

/// `cmd.exe` con sus mayúsculas reales, donde lo instala Windows.
const CMD: &str = r"C:\Windows\System32\cmd.exe";

#[test]
fn este_pc_la_ruta_nt_de_cmd_exe_sale_con_sus_mayusculas_reales() {
    // Depende de ESTE PC: C: es \Device\HarddiskVolume2. WFP da la ruta en minúsculas; como
    // el archivo existe, sale con sus mayúsculas reales.
    let dos = LiveProbe
        .nt_to_dos_path(r"\device\harddiskvolume2\windows\system32\cmd.exe")
        .expect("se leen las unidades")
        .expect("en este PC, harddiskvolume2 es C:");
    assert_eq!(dos, PathBuf::from(CMD));
}

#[test]
fn ida_y_vuelta_normal_nt_normal_con_las_mayusculas_reales() {
    let nt = LiveProbe
        .dos_to_nt_path(Path::new(r"C:\WINDOWS\system32\CMD.exe"))
        .expect("FwpmGetAppIdFromFileName0 sin administrador");
    assert!(nt.starts_with(r"\device\"), "{nt}");
    assert!(nt.ends_with(r"\windows\system32\cmd.exe"), "{nt}");
    let back = LiveProbe
        .nt_to_dos_path(&nt)
        .expect("se leen las unidades")
        .expect("C: tiene letra de unidad");
    assert_eq!(back, PathBuf::from(CMD));
}

#[test]
fn cmd_exe_tiene_descripcion_y_firma_de_catalogo_de_microsoft() {
    let identity = LiveProbe
        .program_identity(Path::new(CMD))
        .expect("se lee la identidad")
        .expect("cmd.exe existe");
    let version = identity.version.expect("cmd.exe tiene recurso de versión");
    let description = version.description.expect("cmd.exe tiene descripción");
    assert!(!description.trim().is_empty());
    assert!(
        version
            .company
            .as_deref()
            .is_some_and(|c| c.contains("Microsoft")),
        "{:?}",
        version.company
    );
    // La versión real (10.0.…), no la que Windows da a los procesos sin manifiesto (6.2.…).
    let number = version.version.expect("cmd.exe tiene versión");
    assert!(number.starts_with("10.0."), "{number}");
    // cmd.exe no lleva firma dentro: está en un catálogo de Windows firmado por Microsoft.
    match identity.signature {
        Signature::Valid {
            signer: Some(signer),
            source: SignatureSource::Catalog,
        } => assert!(signer.contains("Microsoft"), "{signer}"),
        other => panic!("cmd.exe debería tener firma de catálogo de Microsoft: {other:?}"),
    }
}

#[test]
fn un_ejecutable_compilado_por_el_workspace_no_tiene_firma() {
    // Este mismo binario de tests: lo acaba de compilar cargo y nadie lo ha firmado.
    let exe = std::env::current_exe().expect("ruta del binario de tests");
    let identity = LiveProbe
        .program_identity(&exe)
        .expect("se lee la identidad")
        .expect("el binario existe");
    assert_eq!(
        identity.signature,
        Signature::Unsigned {
            catalog_checked: true
        },
        "{}",
        exe.display()
    );
}

#[test]
fn la_identidad_de_un_archivo_que_no_existe_es_que_no_existe() {
    assert_eq!(
        LiveProbe.program_identity(&windows_dir().join("rewall-no-existe.exe")),
        Ok(None)
    );
    // Una carpeta no es un programa: no se sabe, no "no existe".
    assert!(LiveProbe.program_identity(&windows_dir()).is_err());
}

#[test]
fn una_ruta_de_red_de_wfp_se_traduce_y_su_identidad_no_se_sabe_sin_tocar_la_red() {
    for (nt, dos) in [
        (r"\device\mup\servidor\x.exe", r"\\servidor\x.exe"),
        (
            r"\device\mup\192.0.2.1\recurso\x.exe",
            r"\\192.0.2.1\recurso\x.exe",
        ),
    ] {
        // Sin tocar la red: resolver «servidor» o conectar con 192.0.2.1 (TEST-NET-1, nadie
        // responde) tardaría segundos; sin consultarlas, todo es inmediato.
        let start = Instant::now();
        let path = LiveProbe
            .nt_to_dos_path(nt)
            .expect("se traduce como texto")
            .expect("es una ruta de red");
        assert_eq!(path, PathBuf::from(dos));
        let err = LiveProbe.program_identity(&path).expect_err(dos);
        assert!(
            err.reason.to_string().contains("rutas de red"),
            "{dos}: {err}"
        );
        assert!(LiveProbe.dos_to_nt_path(&path).is_err(), "{dos}");

        // El diagnóstico lo dice: la ruta y que no se sabe quién lo hizo ni quién lo firma.
        let d = explain_program(&SNAP, &Query::outbound_tcp(nt), &LiveProbe);
        assert_eq!(d.program.path.as_deref(), Some(dos));
        assert!(
            matches!(&d.program.identity, Some(IdentityStatus::Unknown { reason }) if reason.to_string().contains("rutas de red")),
            "{:?}",
            d.program.identity
        );
        let text = render_text(&d, Lang::Es);
        assert!(
            text.contains("No se sabe quién lo hizo ni quién lo firma"),
            "{text}"
        );
        let elapsed = start.elapsed();
        assert!(elapsed < Duration::from_secs(1), "{nt}: {elapsed:?}");
    }
}

// --- Enlaces y nombres de dispositivo (prompt 10b) -----------------------------------------
//
// El `appId` de un evento es la ruta del proceso, y la carpeta donde está la puede controlar
// el usuario. Si ReWALL siguiera un enlace de esa ruta, con el Modo de desarrollador bastaría un
// enlace simbólico a `\\atacante\recurso` para que se autenticara ante él. Aquí se prueba con
// *junctions* (`mklink /J`, que no pide privilegios), que llevan a otra carpeta local: lo que se
// comprueba es que no se siguen. El enlace simbólico a la red, que necesita el Modo de
// desarrollador o administrador, se prueba en los tests de administrador (prompt 11).

/// Una carpeta temporal con `destino\Programa.EXE` (una copia de `cmd.exe`, para que tenga
/// identidad), `Enlace` (un *junction* a `destino`) y `COM1.exe` (otra copia). Se borra al
/// soltarla; `remove_dir_all` borra el *junction*, no lo que hay detrás.
struct LinkTree {
    root: PathBuf,
}

impl LinkTree {
    fn new(tag: &str) -> Self {
        let root = std::env::temp_dir().join(format!("ReWALL-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let target = root.join("destino");
        std::fs::create_dir_all(&target).expect("se crea la carpeta temporal");
        std::fs::copy(CMD, target.join("Programa.EXE")).expect("se copia cmd.exe");
        let link = root.join("Enlace");
        let status = std::process::Command::new("cmd")
            .arg("/c")
            .arg("mklink")
            .arg("/J")
            .arg(&link)
            .arg(&target)
            .stdout(std::process::Stdio::null())
            .status()
            .expect("se ejecuta mklink");
        assert!(status.success(), "mklink /J no pide privilegios");
        // Con `\\?\`, Win32 no interpreta COM1 como el puerto serie al crearlo.
        let verbatim = format!(r"\\?\{}", root.join("COM1.exe").display());
        std::fs::copy(CMD, verbatim).expect("se crea COM1.exe");
        Self { root }
    }

    /// `destino\Programa.EXE` a través del *junction*.
    fn through_link(&self) -> PathBuf {
        self.root.join(r"Enlace\Programa.EXE")
    }

    /// La ruta NT (como la da WFP) de algo de la carpeta temporal, a partir de la del archivo
    /// real, que no pasa por ningún enlace.
    fn nt(&self, relative: &str) -> String {
        let real = LiveProbe
            .dos_to_nt_path(&self.root.join(r"destino\Programa.EXE"))
            .expect("el archivo real tiene ruta NT");
        let suffix = r"\destino\programa.exe";
        assert!(real.ends_with(suffix), "{real}");
        format!(
            r"{}\{}",
            &real[..real.len() - suffix.len()],
            relative.to_lowercase()
        )
    }
}

impl Drop for LinkTree {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

/// El motivo de un `ProbeError` dice que hay un enlace y que no se sigue.
fn says_link(reason: &str) -> bool {
    reason.contains("enlace")
}

#[test]
fn la_identidad_no_sigue_un_enlace_en_medio_de_la_ruta() {
    let tree = LinkTree::new("enlace-medio");
    let err = LiveProbe
        .program_identity(&tree.through_link())
        .expect_err("el enlace no se sigue: no se sabe");
    assert!(says_link(&err.reason.to_string()), "{err}");
    // El archivo real sí tiene identidad: lo que falla es el camino.
    let real = LiveProbe
        .program_identity(&tree.root.join(r"destino\Programa.EXE"))
        .expect("se lee la identidad")
        .expect("existe");
    assert!(real.version.is_some());
}

#[test]
fn la_identidad_no_sigue_un_enlace_al_final_de_la_ruta() {
    let tree = LinkTree::new("enlace-final");
    let err = LiveProbe
        .program_identity(&tree.root.join("Enlace"))
        .expect_err("el enlace no se sigue: no se sabe");
    assert!(says_link(&err.reason.to_string()), "{err}");
}

#[test]
fn file_exists_no_sigue_enlaces() {
    let tree = LinkTree::new("enlace-existe");
    for path in [tree.through_link(), tree.root.join("Enlace")] {
        let err = LiveProbe
            .file_exists(&path)
            .expect_err("el enlace no se sigue: no se sabe");
        assert!(
            says_link(&err.reason.to_string()),
            "{}: {err}",
            path.display()
        );
    }
    // Sin enlaces por medio, como siempre.
    assert_eq!(
        LiveProbe.file_exists(&tree.root.join(r"destino\Programa.EXE")),
        Ok(true)
    );
    assert_eq!(
        LiveProbe.file_exists(&tree.root.join(r"destino\no-existe.exe")),
        Ok(false)
    );
}

#[test]
fn la_ruta_nt_a_traves_de_un_enlace_se_queda_como_la_da_wfp() {
    let tree = LinkTree::new("enlace-nt");
    for relative in [r"Enlace\Programa.EXE", "Enlace"] {
        let nt = tree.nt(relative);
        let dos = LiveProbe
            .nt_to_dos_path(&nt)
            .expect("se leen las unidades")
            .expect("la carpeta temporal tiene letra de unidad");
        // Es la misma ruta, pero sin mayúsculas reales: para leerlas habría que abrirla a
        // través del enlace.
        let text = dos.to_string_lossy();
        assert_eq!(
            text.to_lowercase(),
            tree.root.join(relative).to_string_lossy().to_lowercase()
        );
        assert!(
            text.ends_with(&relative.to_lowercase()),
            "{relative}: {text}"
        );
    }
}

#[test]
fn la_ruta_nt_de_wfp_no_se_calcula_a_traves_de_un_enlace() {
    let tree = LinkTree::new("enlace-appid");
    let err = LiveProbe
        .dos_to_nt_path(&tree.through_link())
        .expect_err("el enlace no se sigue: no se sabe");
    assert!(says_link(&err.reason.to_string()), "{err}");
}

#[test]
fn un_programa_llamado_com1_exe_es_el_archivo_y_no_el_puerto_serie() {
    let tree = LinkTree::new("com1");
    let path = tree.root.join("COM1.exe");
    let identity = LiveProbe
        .program_identity(&path)
        .expect("se lee la identidad del archivo")
        .expect("COM1.exe existe");
    let version = identity.version.expect("es una copia de cmd.exe");
    assert!(
        version
            .version
            .as_deref()
            .is_some_and(|v| v.starts_with("10.0.")),
        "{version:?}"
    );
    assert_eq!(LiveProbe.file_exists(&path), Ok(true));
}

#[test]
fn un_programa_comprimido_con_wof_se_lee() {
    // `compact /exe` comprime con WOF, como hace Windows con sus archivos en CompactOS: es un
    // punto de reanálisis que WOF esconde, y tiene que leerse como cualquier otro archivo.
    let tree = LinkTree::new("wof");
    let path = tree.root.join(r"destino\Programa.EXE");
    let status = std::process::Command::new("compact")
        .arg("/c")
        .arg("/exe:xpress4k")
        .arg(&path)
        .stdout(std::process::Stdio::null())
        .status()
        .expect("se ejecuta compact");
    assert!(status.success(), "compact /exe no pide privilegios");
    let identity = LiveProbe
        .program_identity(&path)
        .expect("se lee la identidad")
        .expect("existe");
    let version = identity.version.expect("es una copia de cmd.exe");
    assert!(
        version
            .version
            .as_deref()
            .is_some_and(|v| v.starts_with("10.0.")),
        "{version:?}"
    );
    assert!(
        matches!(
            identity.signature,
            Signature::Valid {
                source: SignatureSource::Catalog,
                ..
            }
        ),
        "{:?}",
        identity.signature
    );
}

#[test]
fn un_archivo_que_no_esta_en_el_disco_no_se_abre() {
    // FILE_ATTRIBUTE_OFFLINE (`attrib +O`, sin privilegios): sus datos están en otro sitio y
    // leerlo los traería. Como un archivo de OneDrive que no se ha descargado.
    let tree = LinkTree::new("fuera-de-linea");
    let path = tree.root.join(r"destino\Programa.EXE");
    let status = std::process::Command::new("attrib")
        .arg("+O")
        .arg(&path)
        .stdout(std::process::Stdio::null())
        .status()
        .expect("se ejecuta attrib");
    assert!(status.success());
    let err = LiveProbe
        .program_identity(&path)
        .expect_err("no está entero en el disco: no se sabe");
    assert!(
        err.reason
            .to_string()
            .contains("no está entero en el disco"),
        "{err}"
    );
    assert!(LiveProbe.file_exists(&path).is_err());
}
