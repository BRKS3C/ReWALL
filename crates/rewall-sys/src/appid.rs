//! Rutas normales a rutas NT de WFP (`C:\…` → `\device\harddiskvolume2\…`): es lo que espera la
//! condición `FWPM_CONDITION_ALE_APP_ID` de un filtro y lo que trae el `appId` de un evento. La
//! contraria está en `paths.rs`.
//!
//! - El archivo se abre sin seguir enlaces ([`LocalPath::open_no_follow`]): si la ruta pasa por
//!   uno, no se sabe. Con una ruta de red, `ProbeError` sin abrirla.
//! - La ruta NT sale **del handle** (`GetFinalPathNameByHandleW` con `VOLUME_NAME_NT`), con las
//!   letras ASCII en minúsculas, como la da WFP. No se usa `FwpmGetAppIdFromFileName0`, que da lo
//!   mismo pero abre otra vez la ruta por su nombre y sigue los enlaces: entre la comprobación y
//!   esa apertura, el dueño del archivo podría convertirlo en un enlace a la red (revisión de
//!   seguridad del prompt 10b). Un test comprueba que los dos dan la misma ruta.
//! - No necesita administrador. El archivo tiene que existir.

use std::path::Path;

use rewall_model::{ProbeError, ProbeReason, ProbeSubject};
use windows::Win32::Storage::FileSystem::{FILE_READ_ATTRIBUTES, VOLUME_NAME_NT};

use crate::files::{LocalPath, Want, final_path_name, probe_error};
use crate::short;

/// Las rutas NT de un volumen empiezan así (sin distinguir mayúsculas).
const DEVICE_PREFIX: &str = r"\device\";

/// La ruta NT, con las letras ASCII en minúsculas, de un archivo que existe en una unidad local.
pub(crate) fn dos_to_nt_path(path: &Path) -> Result<String, ProbeError> {
    let what = ProbeSubject::NtPath {
        path: short(&path.to_string_lossy()),
    };
    let local = LocalPath::new(path, &what)?;
    let opened = local
        .open_no_follow(FILE_READ_ATTRIBUTES, Want::Any)
        .map_err(|error| probe_error(what.clone(), error))?;
    // WFP solo pasa a minúsculas las letras ASCII: la `Ñ` se queda (comprobado en Windows 11).
    let nt = final_path_name(opened.file(), VOLUME_NAME_NT)
        .map(|nt| nt.to_ascii_lowercase())
        .filter(|nt| nt.starts_with(DEVICE_PREFIX))
        .ok_or(ProbeError {
            what,
            reason: ProbeReason::NoNtPath,
        })?;
    Ok(nt)
}

#[cfg(test)]
mod tests {
    use windows::Win32::NetworkManagement::WindowsFilteringPlatform::{
        FWP_BYTE_BLOB, FwpmFreeMemory0, FwpmGetAppIdFromFileName0,
    };

    use super::*;
    use crate::MAX_NT_PATH;
    use crate::files::tests::TempTree;

    /// El `FWP_BYTE_BLOB` que devuelve `FwpmGetAppIdFromFileName0`; se libera al soltarlo.
    struct AppIdBlob(*mut FWP_BYTE_BLOB);

    impl Drop for AppIdBlob {
        fn drop(&mut self) {
            if !self.0.is_null() {
                let mut memory = self.0.cast::<core::ffi::c_void>();
                // SAFETY: el puntero lo reservó WFP en FwpmGetAppIdFromFileName0 y solo se
                // libera aquí, una vez; FwpmFreeMemory0 lo pone a nulo.
                unsafe { FwpmFreeMemory0(&mut memory) };
            }
        }
    }

    /// La ruta NT que da WFP para una ruta local de los tests (que no pasa por enlaces), con
    /// `FwpmGetAppIdFromFileName0`: UTF-16 con ceros al final.
    fn wfp_app_id(path: &Path) -> String {
        let local = LocalPath::new(path, &ProbeSubject::AnyExists).expect("ruta local");
        let mut raw: *mut FWP_BYTE_BLOB = std::ptr::null_mut();
        // SAFETY: la ruta termina en cero y vive durante la llamada; `raw` es nuestro y WFP
        // deja en él un blob suyo, que pasa enseguida a `AppIdBlob` para liberarlo.
        let code = unsafe { FwpmGetAppIdFromFileName0(local.as_pcwstr(), &mut raw) };
        let blob = AppIdBlob(raw);
        assert_eq!(
            code, 0,
            "FwpmGetAppIdFromFileName0 no necesita administrador"
        );
        assert!(!blob.0.is_null());
        // SAFETY: el puntero no es nulo y apunta al blob que reservó WFP, que vive hasta que se
        // suelte `blob`.
        let data = unsafe { &*blob.0 };
        let size = usize::try_from(data.size).unwrap();
        assert!(!data.data.is_null() && size > 0 && size <= (MAX_NT_PATH + 1) * 2);
        // SAFETY: WFP garantiza que `data` apunta a `size` bytes suyos, que viven hasta que se
        // suelte `blob`; se copian antes.
        let bytes = unsafe { std::slice::from_raw_parts(data.data, size) }.to_vec();
        let mut units: Vec<u16> = bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u16::from_le_bytes(*pair))
            .collect();
        while units.last() == Some(&0) {
            units.pop();
        }
        String::from_utf16(&units).unwrap()
    }

    #[test]
    fn la_ruta_nt_del_handle_es_la_que_da_wfp() {
        let windows = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        let cmd = Path::new(&windows).join(r"System32\cmd.exe");
        let tree = TempTree::new("ruta-nt");
        // Solo archivos: FwpmGetAppIdFromFileName0 no abre carpetas (acceso denegado), y los
        // appId de WFP son siempre programas.
        for path in [cmd.as_path(), tree.file.as_path()] {
            assert_eq!(
                dos_to_nt_path(path).expect("se abre sin seguir enlaces"),
                wfp_app_id(path),
                "{}",
                path.display()
            );
        }
        // Con la Ñ de la carpeta temporal tal cual, como la deja WFP.
        assert!(
            dos_to_nt_path(&tree.file)
                .unwrap()
                .ends_with(r"\carpeta Ñandú\programa.exe")
        );
    }

    #[test]
    fn una_ruta_de_red_no_se_abre() {
        for path in [r"\\192.0.2.1\recurso\x.exe", r"\\?\UNC\192.0.2.1\r\x.exe"] {
            let err = dos_to_nt_path(Path::new(path)).unwrap_err();
            assert!(
                err.reason.to_string().contains("rutas de red"),
                "{path}: {err}"
            );
        }
    }
}
