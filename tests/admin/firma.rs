//! Firmas digitales con certificados de prueba (prompt 14c5): de qué raíz se fía ReWALL y cuándo
//! un `.mui` es del mismo firmante que su programa.
//!
//! `certificados-de-prueba.ps1` crea los certificados (dos raíces, dos CA intermedias y varios
//! firmantes), firma las copias de `cmd.exe` y de su `.mui` que deja aquí el test, borra las
//! claves y solo entonces confía en las raíces: R1 y R2 en el almacén de la máquina y U solo en
//! el del usuario. Al soltar [`TestSignatures`] lo quita todo, y `run-admin-tests.ps1` comprueba
//! después que no queda ningún certificado de prueba. Nada de esto va al repositorio.
//!
//! - **`.mui`** (hallazgo `F-f76bfb6207`): antes bastaba con que el firmante del `.mui` tuviera
//!   el mismo nombre simple que el del programa. Ahora tiene que tener el mismo nombre completo
//!   (DN) y la misma raíz. No puede ser el mismo certificado: Microsoft firma cada programa y su
//!   `.mui` con certificados y claves distintos, a veces de CA intermedias distintas (PCA 2011 y
//!   PCA 2026), siempre con el mismo DN y la misma raíz (comprobado con 363 pares de System32).
//! - **Raíces del usuario** (hallazgo `F-49de038701`): una firma cuya raíz solo está en el almacén
//!   del usuario no es válida, aunque Windows la aceptara.
//! - **Caducidad** (hallazgo `X-b6b8fb1f95`): un certificado caducado y sin sello de tiempo no
//!   vale, aunque los ajustes de WinTrust del usuario digan que se ignore. Sin certificados de
//!   prueba: se quita el sello a una copia de un programa de Windows. Cambia `State` en `HKCU`
//!   un momento y lo deja como estaba.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use rewall_model::{Signature, SignatureSource, SystemProbe};
use rewall_sys::LiveProbe;

use crate::{TempDir, require_admin};

/// El script que crea y quita los certificados de prueba.
const SCRIPT: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    r"\admin\certificados-de-prueba.ps1"
);

/// Lo más que puede tardar el script (crear nueve certificados y firmar unos archivos).
const SCRIPT_LIMIT: Duration = Duration::from_secs(300);

/// La descripción de `cmd.exe` sin traducir, la de su propio recurso de versión.
const OWN: &str = "Windows Command Processor";

/// El nombre simple de los firmantes A, A2, B y C.
const SIGNER: &str = "ReWALL prueba firmante";

/// Lanza el script con `action` (y la carpeta, si la hay). Devuelve si salió con 0 y su salida.
/// La salida va a un archivo, no a una tubería: así el script nunca se bloquea escribiendo.
fn run_script(action: &str, dir: Option<&Path>) -> (bool, String) {
    let log = std::env::temp_dir().join(format!(
        "ReWALL-certificados-{action}-{}.log",
        std::process::id()
    ));
    let out = std::fs::File::create(&log).expect("se crea el registro del script");
    let err = out.try_clone().expect("se duplica el registro del script");
    let mut command = Command::new("powershell");
    command.args([
        "-NoProfile",
        "-NonInteractive",
        "-ExecutionPolicy",
        "Bypass",
        "-File",
        SCRIPT,
        "-Action",
        action,
    ]);
    if let Some(dir) = dir {
        command.arg("-Dir").arg(dir);
    }
    let mut child = command
        .stdin(Stdio::null())
        .stdout(out)
        .stderr(err)
        .spawn()
        .expect("se lanza PowerShell");
    let start = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait().expect("se espera a PowerShell") {
            break status;
        }
        if start.elapsed() > SCRIPT_LIMIT {
            let _ = child.kill();
            let _ = child.wait();
            let text = std::fs::read_to_string(&log).unwrap_or_default();
            let _ = std::fs::remove_file(&log);
            panic!("el script de certificados ({action}) tardó más de {SCRIPT_LIMIT:?}: {text}");
        }
        std::thread::sleep(Duration::from_millis(100));
    };
    let text = std::fs::read_to_string(&log).unwrap_or_default();
    let _ = std::fs::remove_file(&log);
    (status.success(), text)
}

fn system32() -> PathBuf {
    let windows = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    PathBuf::from(windows).join("System32")
}

/// Las carpetas de idioma de System32 que tienen el `.mui` de `cmd.exe` (`es-ES`, `en-US`…). El
/// `.mui` se copia en todas: ReWALL busca el del idioma de la interfaz.
fn languages() -> Vec<String> {
    let languages: Vec<String> = std::fs::read_dir(system32())
        .expect("se lee System32")
        .filter_map(Result::ok)
        .filter(|entry| entry.path().join("cmd.exe.mui").is_file())
        .filter_map(|entry| entry.file_name().into_string().ok())
        .filter(|name| name.contains('-'))
        .collect();
    assert!(!languages.is_empty(), "cmd.exe tiene algún .mui");
    languages
}

/// Las copias firmadas de una prueba:
///
/// | Carpeta | `Programa.EXE` | `<idioma>\Programa.EXE.mui` |
/// | --- | --- | --- |
/// | `misma-raiz` | A | A2: el mismo DN y la misma raíz, otra clave y otra CA intermedia |
/// | `otro-nombre` | A | B: el mismo nombre simple, otro DN (otra organización), la misma CA |
/// | `otra-raiz` | A | C: el mismo DN, otra raíz |
/// | `usuario` | U: su raíz solo está en el almacén del usuario | — |
struct TestSignatures {
    dir: TempDir,
}

const CASES: [(&str, &str); 3] = [
    ("misma-raiz", "A2"),
    ("otro-nombre", "B"),
    ("otra-raiz", "C"),
];

impl TestSignatures {
    fn new(tag: &str) -> Self {
        let dir = TempDir::new(tag);
        let cmd = system32().join("cmd.exe");
        let mut manifest = String::new();
        let mut sign = |signer: &str, path: &Path| {
            manifest.push_str(&format!("{signer}\t{}\r\n", path.display()));
        };
        for (case, mui_signer) in CASES {
            let program = dir.path().join(case).join("Programa.EXE");
            std::fs::create_dir_all(dir.path().join(case)).expect("se crea la carpeta");
            std::fs::copy(&cmd, &program).expect("se copia cmd.exe");
            sign("A", &program);
            for language in languages() {
                let folder = dir.path().join(case).join(&language);
                std::fs::create_dir_all(&folder).expect("se crea la carpeta del idioma");
                let mui = folder.join("Programa.EXE.mui");
                std::fs::copy(system32().join(&language).join("cmd.exe.mui"), &mui)
                    .expect("se copia el .mui");
                sign(mui_signer, &mui);
            }
        }
        let user = dir.path().join("usuario").join("Programa.EXE");
        std::fs::create_dir_all(dir.path().join("usuario")).expect("se crea la carpeta");
        std::fs::copy(&cmd, &user).expect("se copia cmd.exe");
        sign("U", &user);
        std::fs::write(dir.path().join("firmar.txt"), manifest).expect("se escribe firmar.txt");
        // Desde aquí, `Drop` quita los certificados aunque el script falle a medias.
        let signatures = Self { dir };
        let (ok, out) = run_script("Crear", Some(signatures.dir.path()));
        assert!(ok, "no se crearon los certificados de prueba: {out}");
        signatures
    }

    fn program(&self, case: &str) -> PathBuf {
        self.dir.path().join(case).join("Programa.EXE")
    }

    /// Los `.mui` de una prueba, uno por idioma.
    fn mui(&self, case: &str) -> Vec<PathBuf> {
        languages()
            .into_iter()
            .map(|language| {
                self.dir
                    .path()
                    .join(case)
                    .join(language)
                    .join("Programa.EXE.mui")
            })
            .collect()
    }
}

impl Drop for TestSignatures {
    fn drop(&mut self) {
        let (ok, out) = run_script("Quitar", Some(self.dir.path()));
        println!("certificados de prueba: {}", out.trim());
        if !ok && !std::thread::panicking() {
            panic!("no se quitaron los certificados de prueba: {out}");
        }
    }
}

fn signature(path: &Path) -> Signature {
    LiveProbe
        .program_identity(path)
        .expect("se lee la identidad")
        .expect("existe")
        .signature
}

fn description(path: &Path) -> Option<String> {
    LiveProbe
        .program_identity(path)
        .expect("se lee la identidad")
        .expect("existe")
        .version
        .and_then(|v| v.description)
}

/// La descripción traducida de `cmd.exe`, la que sale con su `.mui` de Windows.
fn translated() -> Option<String> {
    let translated = description(&system32().join("cmd.exe"));
    assert_ne!(
        translated.as_deref(),
        Some(OWN),
        "cmd.exe sale sin traducir en este Windows: los tests del .mui no probarían nada"
    );
    translated
}

/// Firma válida e incrustada de `signer`.
fn assert_valid(what: &str, path: &Path, signer: &str) {
    match signature(path) {
        Signature::Valid {
            signer: Some(got),
            source: SignatureSource::Embedded,
        } => assert_eq!(got, signer, "{what}"),
        other => panic!("{what} tiene firma válida de {signer}: {other:?}"),
    }
}

/// El `.mui` tiene firma válida por sí mismo: si no se usa, es por quién lo firma.
fn assert_mui_valid(signatures: &TestSignatures, case: &str) {
    for mui in signatures.mui(case) {
        assert_valid(case, &mui, SIGNER);
    }
}

#[test]
fn un_mui_de_otro_certificado_con_el_mismo_nombre_completo_y_la_misma_raiz_se_usa() {
    require_admin();
    let signatures = TestSignatures::new("firma-misma-raiz");
    assert_mui_valid(&signatures, "misma-raiz");
    assert_eq!(description(&signatures.program("misma-raiz")), translated());
}

#[test]
fn un_mui_de_otro_firmante_con_el_mismo_nombre_simple_no_se_usa() {
    require_admin();
    let signatures = TestSignatures::new("firma-otro-nombre");
    assert_mui_valid(&signatures, "otro-nombre");
    assert_eq!(
        description(&signatures.program("otro-nombre")).as_deref(),
        Some(OWN)
    );
}

#[test]
fn un_mui_con_el_mismo_nombre_y_otra_raiz_no_se_usa() {
    require_admin();
    let signatures = TestSignatures::new("firma-otra-raiz");
    assert_mui_valid(&signatures, "otra-raiz");
    assert_eq!(
        description(&signatures.program("otra-raiz")).as_deref(),
        Some(OWN)
    );
}

#[test]
fn una_firma_cuya_raiz_es_del_equipo_es_valida() {
    require_admin();
    let signatures = TestSignatures::new("firma-maquina");
    assert_valid("A", &signatures.program("misma-raiz"), SIGNER);
}

#[test]
fn una_firma_cuya_raiz_solo_es_del_usuario_no_es_valida() {
    require_admin();
    let signatures = TestSignatures::new("firma-usuario");
    match signature(&signatures.program("usuario")) {
        Signature::Invalid {
            signer: Some(signer),
            source: SignatureSource::Embedded,
            ..
        } => assert_eq!(signer, "ReWALL prueba usuario"),
        other => panic!("la raíz de U solo está en el almacén del usuario: {other:?}"),
    }
}

#[test]
fn los_certificados_de_prueba_se_quitan_al_acabar() {
    require_admin();
    let signatures = TestSignatures::new("firma-restos");
    let (ok, out) = run_script("Comprobar", None);
    assert!(
        !ok,
        "con la prueba en marcha hay certificados de prueba: {out}"
    );
    drop(signatures);
    let (ok, out) = run_script("Comprobar", None);
    assert!(ok, "al acabar no queda ninguno: {out}");
}

/// Donde WinTrust guarda, por usuario, qué comprobaciones de firma se saltan.
const TRUST_STATE: &str =
    r"HKCU\Software\Microsoft\Windows\CurrentVersion\WinTrust\Trust Providers\Software Publishing";

/// Los ajustes de WinTrust del usuario ignorando la caducidad, hasta soltarlo.
struct IgnoreExpiry {
    before: Option<String>,
}

impl IgnoreExpiry {
    fn new() -> Self {
        let before = trust_state();
        // Los valores por defecto (0x23C00) con `WTPF_IGNOREEXPIRATION` (0x100).
        let guard = Self { before };
        set_trust_state("0x23d00");
        guard
    }
}

impl Drop for IgnoreExpiry {
    fn drop(&mut self) {
        match &self.before {
            Some(value) => set_trust_state(value),
            None => {
                reg(&["delete", TRUST_STATE, "/v", "State", "/f"]);
            }
        }
        if trust_state() != self.before && !std::thread::panicking() {
            panic!(
                "no se restauró State en {TRUST_STATE}: era {:?}",
                self.before
            );
        }
    }
}

fn reg(args: &[&str]) -> std::process::Output {
    Command::new("reg")
        .args(args)
        .output()
        .expect("se ejecuta reg.exe")
}

/// El valor `State` (`0x23c00`), si lo hay.
fn trust_state() -> Option<String> {
    let output = reg(&["query", TRUST_STATE, "/v", "State"]);
    let text = String::from_utf8_lossy(&output.stdout);
    text.split_whitespace()
        .find(|word| word.starts_with("0x"))
        .map(str::to_owned)
}

fn set_trust_state(value: &str) {
    let done = reg(&[
        "add",
        TRUST_STATE,
        "/v",
        "State",
        "/t",
        "REG_DWORD",
        "/d",
        value,
        "/f",
    ]);
    assert!(done.status.success(), "{done:?}");
}

/// Deja sin reconocer el sello de tiempo de la firma incrustada: cambia el identificador de sus
/// atributos en la tabla de certificados del PE, que la firma no cubre.
fn strip_timestamp(path: &Path) {
    let mut bytes = std::fs::read(path).expect("se lee la copia");
    let word = |bytes: &[u8], at: usize| {
        u32::from_le_bytes(bytes[at..at + 4].try_into().expect("4 bytes")) as usize
    };
    let optional = word(&bytes, 0x3C) + 24;
    let directories = optional + if bytes[optional + 1] == 2 { 112 } else { 96 };
    let (start, size) = (
        word(&bytes, directories + 32),
        word(&bytes, directories + 36),
    );
    // Sello RFC 3161 (1.3.6.1.4.1.311.3.3.1) y contrafirma clásica (1.2.840.113549.1.9.6).
    let oids: [&[u8]; 2] = [
        &[
            0x06, 0x0A, 0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x03, 0x03, 0x01,
        ],
        &[
            0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x06,
        ],
    ];
    for oid in oids {
        for at in start..(start + size).saturating_sub(oid.len()) {
            if bytes[at..].starts_with(oid) {
                bytes[at + oid.len() - 1] = 0x7F;
            }
        }
    }
    std::fs::write(path, bytes).expect("se escribe la copia");
}

/// `CERT_E_EXPIRED`: lo que dice Windows de un certificado caducado.
fn is_expired(signature: &Signature) -> bool {
    matches!(signature, Signature::Invalid { reason, .. } if reason.to_string().contains("0x800B0101"))
}

/// Una copia, sin sello de tiempo, de un programa de System32 cuyo certificado ya caducó.
fn expired_without_timestamp(dir: &Path) -> PathBuf {
    let mut programs: Vec<PathBuf> = std::fs::read_dir(system32())
        .expect("se lee System32")
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| {
            path.extension()
                .is_some_and(|e| e.eq_ignore_ascii_case("exe"))
        })
        .collect();
    programs.sort();
    // MpSigStub (de Defender) suele llevar uno caducado: primero.
    programs.sort_by_key(|path| !path.ends_with("MpSigStub.exe"));
    let copy = dir.join("x.exe");
    for program in programs {
        if std::fs::metadata(&program).map_or(true, |m| m.len() > 16 << 20)
            || std::fs::copy(&program, &copy).is_err()
        {
            continue;
        }
        strip_timestamp(&copy);
        if is_expired(&signature(&copy)) {
            return copy;
        }
    }
    panic!("no hay en System32 ningún programa con un certificado caducado");
}

#[test]
fn un_certificado_caducado_no_vale_aunque_el_usuario_ignore_la_caducidad() {
    require_admin();
    let dir = TempDir::new("caducado");
    let copy = expired_without_timestamp(dir.path());
    let ignore = IgnoreExpiry::new();
    // Windows, con esos ajustes, la da por buena.
    let script = format!(
        "(Get-AuthenticodeSignature -LiteralPath '{}').Status",
        copy.display()
    );
    let windows = Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .output()
        .expect("se lanza PowerShell");
    let with_ignore = signature(&copy);
    drop(ignore);
    assert_eq!(
        String::from_utf8_lossy(&windows.stdout).trim(),
        "Valid",
        "los ajustes no hacen efecto: el test no prueba nada"
    );
    assert!(is_expired(&with_ignore), "{with_ignore:?}");
}
