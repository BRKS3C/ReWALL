//! Identidad fija de ReWALL en WFP (`CLAUDE.md`, "Seguridad"). **No cambia nunca**: de estos
//! GUID depende poder borrar todo lo de ReWALL.

use crate::Guid;

/// Proveedor de ReWALL: todo objeto de WFP de ReWALL cuelga de él.
pub const REWALL_PROVIDER: Guid = Guid::from_u128(0xf8e9033f_19be_4a90_8429_34183a59d599);

/// Subcapa de ReWALL.
pub const REWALL_SUBLAYER: Guid = Guid::from_u128(0x352516a2_27b9_4e09_9d28_1d51f897830e);

/// Peso de la subcapa de ReWALL (decisión D4 de `PLANS.md`): el máximo, por encima de todo lo
/// visto (Windows llega a `0xC000`; amwall usaba `0xFFFE`). Quien use también `0xFFFF`
/// empata, y el orden entre los dos no está definido.
pub const REWALL_SUBLAYER_WEIGHT: u16 = 0xFFFF;

/// El AUMID con el que Windows conoce los avisos de ReWALL (sin empaquetar, registrado en el registro).
/// **No cambia**: de él dependen los avisos que haya y las preferencias del usuario sobre ellos.
pub const TOAST_AUMID: &str = "ReWALL";

/// El CLSID del activador COM de los avisos, el que recibe los clics (`rewall_sys::ui`).
pub const TOAST_ACTIVATOR: Guid = Guid::from_u128(0xd80aeb1e_7237_4f8e_ac4a_0cd71cd66a6f);

/// La carpeta de instalación, dentro de `%ProgramFiles%`.
pub const INSTALL_FOLDER: &str = "ReWALL";

/// La carpeta, dentro de `AppData\Local` de cada usuario, con sus ajustes de apariencia, y el archivo.
/// Desinstalar los quita.
pub const SETTINGS_FOLDER: &str = "ReWALL";
pub const SETTINGS_FILE: &str = "settings.json";
/// Un archivo a medio escribir de los ajustes.
pub const SETTINGS_NEW_FILE: &str = "settings.tmp";

/// Proveedor de los tests: nunca puede tocar una instalación real de ReWALL.
pub const TEST_PROVIDER: Guid = Guid::from_u128(0x3d4d005d_b15a_424e_adae_662b52d73c33);

/// Subcapa de los tests.
pub const TEST_SUBLAYER: Guid = Guid::from_u128(0xeb208613_0b6b_4415_b97c_e7deb022a719);

#[cfg(test)]
mod tests {
    use super::*;

    /// Los GUID tienen que coincidir con la tabla de `CLAUDE.md`.
    #[test]
    fn guids_match_claude_md() {
        assert_eq!(
            REWALL_PROVIDER.to_string(),
            "{f8e9033f-19be-4a90-8429-34183a59d599}"
        );
        assert_eq!(
            REWALL_SUBLAYER.to_string(),
            "{352516a2-27b9-4e09-9d28-1d51f897830e}"
        );
        assert_eq!(
            TEST_PROVIDER.to_string(),
            "{3d4d005d-b15a-424e-adae-662b52d73c33}"
        );
        assert_eq!(
            TEST_SUBLAYER.to_string(),
            "{eb208613-0b6b-4415-b97c-e7deb022a719}"
        );
        assert_eq!(REWALL_SUBLAYER_WEIGHT, u16::MAX);
    }
}
