//! Los scripts que se ejecutan como administrador (`tests/admin/`, `scripts/claude-admin/`), probados
//! sin elevar en carpetas de `%TEMP%`. Otra cuenta local se imita dando permisos al grupo Usuarios.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU32, Ordering};

/// El grupo Usuarios, por su SID: cualquier cuenta local.
const USERS: &str = "*S-1-5-32-545";

/// Una carpeta nueva de `%TEMP%` que se borra al soltarla.
struct Folder(PathBuf);

impl Folder {
    fn new(name: &str) -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let next = NEXT.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "ReWALL-test-scripts-{name}-{}-{next}",
            std::process::id()
        ));
        std::fs::create_dir_all(&path).expect("carpeta de %TEMP%");
        Self(path)
    }

    fn dir(&self, relative: &str) -> PathBuf {
        let path = self.0.join(relative);
        std::fs::create_dir_all(&path).expect("subcarpeta");
        path
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        // No sigue enlaces ni junctions.
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("la raíz del repositorio")
        .to_path_buf()
}

fn powershell() -> Command {
    let root = std::env::var("SystemRoot").expect("SystemRoot");
    let mut command = Command::new(format!(
        r"{root}\System32\WindowsPowerShell\v1.0\powershell.exe"
    ));
    command.args([
        "-NoProfile",
        "-NonInteractive",
        "-ExecutionPolicy",
        "Bypass",
    ]);
    command
}

fn text(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

/// Da a `sid` los permisos `rights` (sintaxis de icacls) sobre `path`.
fn grant(path: &Path, sid: &str, rights: &str) {
    let output = Command::new("icacls")
        .arg(path)
        .arg("/grant")
        .arg(format!("{sid}:{rights}"))
        .output()
        .expect("icacls");
    assert!(output.status.success(), "{}", text(&output));
}

/// Lo que `comprobar-carpetas-cargo.ps1` dice de `repo`, mirando hacia arriba solo hasta `stop_at`.
fn check(repo: &Path, stop_at: &Path, extra: &[&str]) -> Output {
    powershell()
        .arg("-File")
        .arg(self::repo().join(r"tests\admin\comprobar-carpetas-cargo.ps1"))
        .arg("-Path")
        .arg(repo)
        .arg("-StopAt")
        .arg(stop_at)
        .args(extra)
        .output()
        .expect("powershell")
}

#[track_caller]
fn assert_refused(output: &Output, about: &str) {
    let text = text(output);
    assert_eq!(output.status.code(), Some(1), "{text}");
    assert!(text.contains("INSEGURO:"), "{text}");
    assert!(text.contains(about), "no nombra {about}: {text}");
}

/// X-543924027b: con un `.cargo` de una carpeta superior en el que otra cuenta puede escribir, el
/// script de los tests de administrador no llega a lanzar cargo.
#[test]
fn regresion_no_lanza_cargo_como_administrador_con_configuracion_ajena_por_encima() {
    let folder = Folder::new("cargo");
    let tests_admin = folder.dir(r"padre\repo\tests\admin");
    for entry in std::fs::read_dir(repo().join(r"tests\admin")).expect("tests/admin") {
        let path = entry.expect("entrada").path();
        if path.extension().is_some_and(|extension| extension == "ps1") {
            std::fs::copy(&path, tests_admin.join(path.file_name().expect("nombre")))
                .expect("copia del script");
        }
    }
    let config = folder.dir(r"padre\.cargo");
    std::fs::write(config.join("config.toml"), "[build]\nrustc-wrapper = 'x'\n").expect("config");
    grant(&config, USERS, "(OI)(CI)M");

    // Un cargo de mentira, el primero del PATH: apunta que lo han llamado.
    let bin = folder.dir("bin");
    let called = folder.0.join("cargo-llamado");
    std::fs::write(
        bin.join("cargo.cmd"),
        format!("@echo llamado > \"{}\"\r\n", called.display()),
    )
    .expect("cargo de mentira");
    let mut path = OsString::from(bin);
    path.push(";");
    path.push(std::env::var_os("PATH").expect("PATH"));

    let output = powershell()
        .arg("-File")
        .arg(tests_admin.join("run-admin-tests.ps1"))
        .env("PATH", path)
        .output()
        .expect("powershell");

    assert!(!called.exists(), "ha lanzado cargo: {}", text(&output));
    assert_refused(&output, r"padre\.cargo");
}

#[test]
fn unas_carpetas_que_solo_escribe_el_usuario_se_aceptan() {
    let folder = Folder::new("limpia");
    let repo = folder.dir(r"a\repo");
    folder.dir(r"a\.cargo");

    let output = check(&repo, &folder.0, &[]);

    assert_eq!(output.status.code(), Some(0), "{}", text(&output));
}

#[test]
fn otra_cuenta_que_puede_crear_archivos_por_encima_se_rechaza() {
    let folder = Folder::new("archivos");
    let parent = folder.dir("padre");
    let repo = folder.dir(r"padre\repo");
    grant(&parent, USERS, "(WD)");

    assert_refused(&check(&repo, &folder.0, &[]), "padre");
}

/// Como `C:\`, que deja crear carpetas a cualquier cuenta: el `.cargo` que falta se crea antes,
/// protegido, para que nadie más pueda crearlo.
#[test]
fn donde_otra_cuenta_puede_crear_carpetas_se_crea_un_cargo_protegido() {
    let folder = Folder::new("crear");
    let parent = folder.dir("padre");
    let repo = folder.dir(r"padre\repo");
    grant(&parent, USERS, "(AD)");

    let output = check(&repo, &folder.0, &[]);

    assert_eq!(output.status.code(), Some(0), "{}", text(&output));
    let cargo = parent.join(".cargo");
    assert!(cargo.is_dir(), "{}", text(&output));
    let acl = powershell()
        .arg("-Command")
        .arg(
            "$a = Get-Acl -LiteralPath $env:CARPETA; $a.AreAccessRulesProtected; \
             $a.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]) | \
             ForEach-Object { '{0} {1}' -f $_.IdentityReference.Value, [int]$_.FileSystemRights }",
        )
        .env("CARPETA", &cargo)
        .output()
        .expect("powershell");
    let lines: Vec<String> = String::from_utf8_lossy(&acl.stdout)
        .lines()
        .map(str::to_owned)
        .collect();
    assert_eq!(lines.first().map(String::as_str), Some("True"), "{lines:?}");
    let mut accounts: Vec<&str> = lines[1..]
        .iter()
        .filter_map(|line| line.split(' ').next())
        .collect();
    accounts.sort_unstable();
    accounts.dedup();
    assert_eq!(
        accounts,
        ["S-1-5-18", "S-1-5-32-544", "S-1-5-32-545"],
        "{lines:?}"
    );
    // Usuarios, solo leer y ejecutar (0x1200a9).
    assert!(
        lines.contains(&"S-1-5-32-545 1179817".to_owned()),
        "{lines:?}"
    );
}

#[test]
fn un_config_toml_que_otra_cuenta_puede_cambiar_se_rechaza() {
    let folder = Folder::new("config");
    let repo = folder.dir(r"padre\repo");
    let config = folder.dir(r"padre\.cargo").join("config.toml");
    std::fs::write(&config, "").expect("config");
    grant(&config, USERS, "(M)");

    assert_refused(&check(&repo, &folder.0, &[]), "config.toml");
}

/// rustup obedece igual `rust-toolchain.toml`, que puede señalar un cargo cualquiera.
#[test]
fn un_rust_toolchain_que_otra_cuenta_puede_cambiar_se_rechaza() {
    let folder = Folder::new("toolchain");
    let repo = folder.dir(r"padre\repo");
    let toolchain = folder.0.join(r"padre\rust-toolchain.toml");
    std::fs::write(&toolchain, "").expect("rust-toolchain.toml");
    grant(&toolchain, USERS, "(M)");

    assert_refused(&check(&repo, &folder.0, &[]), "rust-toolchain.toml");
}

#[test]
fn un_cargo_que_es_un_enlace_se_rechaza() {
    let folder = Folder::new("enlace");
    let repo = folder.dir(r"padre\repo");
    let target = folder.dir("destino");
    let link = folder.0.join(r"padre\.cargo");
    let made = Command::new("cmd")
        .args(["/c", "mklink", "/J"])
        .args([&link, &target])
        .output()
        .expect("mklink");
    assert!(made.status.success(), "{}", text(&made));

    assert_refused(&check(&repo, &folder.0, &[]), ".cargo");
}

/// El dueño puede volver a darse permisos: no basta con que hoy nadie más pueda escribir.
#[test]
fn una_carpeta_de_otra_cuenta_se_rechaza() {
    let folder = Folder::new("dueno");
    let repo = folder.dir("repo");

    // Como si el usuario fuera otro: la carpeta, que es del que lanza el test, ya es ajena.
    let output = check(&repo, &folder.0, &["-UserSid", "S-1-5-21-1-2-3-1001"]);

    assert_refused(&output, "dueno");
}

/// El ejecutor de administrador (`runner.ps1`) en una carpeta de prueba, con una petición para un
/// script que solo apunta que se ha ejecutado.
struct Job {
    folder: Folder,
}

impl Job {
    fn new() -> Self {
        let folder = Folder::new("runner");
        let exec = folder.dir("exec");
        std::fs::copy(
            repo().join(r"scripts\claude-admin\runner.ps1"),
            exec.join("runner.ps1"),
        )
        .expect("copia del ejecutor");
        let jobs = folder.dir("jobs");
        std::fs::write(exec.join("allowed-roots.txt"), jobs.display().to_string())
            .expect("allowed-roots.txt");
        std::fs::write(exec.join("audit.log"), "").expect("audit.log");
        let script = jobs.join("trabajo.ps1");
        std::fs::write(
            &script,
            format!(
                "Set-Content -LiteralPath '{}' -Value 'si'\r\n",
                folder.0.join("ejecutado").display()
            ),
        )
        .expect("el trabajo");
        let base = folder.dir(r"local\ClaudeAdmin");
        std::fs::write(
            base.join("request.txt"),
            format!("prueba-1\r\n{}\r\n", script.display()),
        )
        .expect("la petición");
        Self { folder }
    }

    fn run(&self) -> Output {
        powershell()
            .arg("-File")
            .arg(self.folder.0.join(r"exec\runner.ps1"))
            .env("LOCALAPPDATA", self.folder.0.join("local"))
            .output()
            .expect("powershell")
    }

    fn ran(&self) -> bool {
        self.folder.0.join("ejecutado").exists()
    }

    fn audit(&self) -> PathBuf {
        self.folder.0.join(r"exec\audit.log")
    }
}

#[test]
fn el_ejecutor_anota_el_trabajo_y_lo_ejecuta() {
    let job = Job::new();

    let output = job.run();

    assert!(job.ran(), "{}", text(&output));
    let audit = std::fs::read_to_string(job.audit()).expect("audit.log");
    assert!(audit.contains("INICIO prueba-1"), "{audit}");
    assert!(audit.contains("FIN prueba-1 codigo 0"), "{audit}");
}

/// F-ee89dbc977: quien tenga `audit.log` abierto sin compartir la escritura no consigue que un
/// trabajo se ejecute sin quedar anotado.
#[test]
fn regresion_sin_poder_anotarlo_el_ejecutor_no_ejecuta_nada() {
    use std::os::windows::fs::OpenOptionsExt as _;

    let job = Job::new();
    // FILE_SHARE_READ: los demás pueden leerlo, no escribirlo.
    let held = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(1)
        .open(job.audit())
        .expect("audit.log abierto");

    let output = job.run();
    drop(held);

    assert!(!job.ran(), "se ha ejecutado: {}", text(&output));
    let done = job
        .folder
        .0
        .join(r"local\ClaudeAdmin\results\prueba-1.done");
    assert_eq!(
        std::fs::read_to_string(done).expect(".done").trim(),
        "RECHAZADO"
    );
}

/// Lanza `install.ps1` sin tarea, en una carpeta de prueba, con `root` como repositorio. Devuelve
/// su salida, el log y si ha llegado a crear la carpeta de instalación.
fn install(folder: &Folder, root: &Path) -> (Output, String, bool) {
    let source = repo().join(r"scripts\claude-admin");
    let installed = folder.0.join("instalado");
    let log = folder.0.join("install.log");
    let output = powershell()
        .arg("-File")
        .arg(source.join("install.ps1"))
        .arg("-SourceDir")
        .arg(&source)
        .arg("-RepoRoots")
        .arg(root)
        .arg("-LogFile")
        .arg(&log)
        .arg("-InstallDir")
        .arg(&installed)
        .arg("-NoTask")
        .env("LOCALAPPDATA", folder.dir("local"))
        .output()
        .expect("powershell");
    let log = String::from_utf8_lossy(&std::fs::read(log).unwrap_or_default()).into_owned();
    let created = installed.exists();
    (output, log, created)
}

#[track_caller]
fn assert_root_refused(folder: &Folder, root: &Path, about: &str) {
    let (output, log, created) = install(folder, root);
    let text = format!("{}\n{log}", text(&output));
    assert_eq!(output.status.code(), Some(1), "{text}");
    assert!(text.contains("INSEGURO:"), "{text}");
    assert!(text.contains(about), "no nombra {about}: {text}");
    assert!(!created, "ha creado la carpeta de instalación: {text}");
}

/// F-f90ef1d926: no se autorizan scripts de una carpeta en la que puede escribir otra cuenta.
#[test]
fn regresion_no_se_autoriza_una_raiz_que_otra_cuenta_puede_escribir() {
    let folder = Folder::new("raiz");
    let tests_admin = folder.dir(r"repo\tests\admin");
    grant(&tests_admin, USERS, "(OI)(CI)M");

    assert_root_refused(&folder, &folder.0.join("repo"), r"tests\admin");
}

#[test]
fn regresion_no_se_autoriza_una_raiz_cuya_carpeta_superior_puede_cambiar_otra_cuenta() {
    let folder = Folder::new("superior");
    let shared = folder.dir("compartida");
    folder.dir(r"compartida\repo\tests\admin");
    // Solo la de arriba, sin heredarlo: con eso puede borrar lo de dentro y poner lo suyo.
    grant(&shared, USERS, "(DC)");

    assert_root_refused(&folder, &shared.join("repo"), "compartida");
}

/// La raíz aún no existe y otra cuenta puede crearla: la tendría para ella.
#[test]
fn regresion_no_se_autoriza_una_raiz_que_otra_cuenta_puede_crear() {
    let folder = Folder::new("sin-crear");
    let shared = folder.dir("compartida");
    grant(&shared, USERS, "(AD)");

    assert_root_refused(&folder, &shared.join("repo"), "compartida");
}

/// Una regla de solo herencia no deja escribir en la carpeta, pero sí en lo que se cree dentro: un
/// script nuevo nacería modificable por otra cuenta.
#[test]
fn regresion_no_se_autoriza_una_raiz_cuyos_archivos_nuevos_podra_cambiar_otra_cuenta() {
    let folder = Folder::new("heredan");
    let tests_admin = folder.dir(r"repo\tests\admin");
    grant(&tests_admin, USERS, "(OI)(CI)(IO)(M)");

    assert_root_refused(&folder, &folder.0.join("repo"), r"tests\admin");
}

#[test]
fn un_repositorio_cuyos_archivos_nuevos_podra_cambiar_otra_cuenta_se_rechaza() {
    let folder = Folder::new("heredan-repo");
    let repo = folder.dir(r"padre\repo");
    grant(&repo, USERS, "(OI)(CI)(IO)(M)");

    assert_refused(&check(&repo, &folder.0, &[]), "repo");
}
