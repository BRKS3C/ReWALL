//! Quién puede abrir el pipe.

/// Lo que puede hacer un usuario con el pipe, y lo que pide el cliente al abrirlo: leer y escribir
/// (`FILE_GENERIC_READ | FILE_GENERIC_WRITE`) **sin** `FILE_CREATE_PIPE_INSTANCE` (`0x4`).
///
/// Es el mismo bit que `FILE_APPEND_DATA`, y por eso `GENERIC_WRITE` lo lleva: quien lo tuviera podría
/// crear instancias del pipe y hacerse pasar por el servicio ante otros clientes.
pub(super) const CLIENT_ACCESS: u32 = 0x0012_019B;

/// La ACL del pipe, en SDDL. `P`: no hereda nada.
///
/// 1. La red (`NU`), denegada, también a un administrador.
/// 2. SYSTEM (`SY`) y Administradores (`BA`), control total.
/// 3. Usuarios interactivos (`IU`: los que han iniciado sesión en el PC, también por Escritorio
///    remoto), [`CLIENT_ACCESS`].
///
/// `account` es solo para los tests sin administrador: el SID del usuario, que también tiene control
/// total, porque el servidor es él.
pub(super) fn sddl(account: Option<&str>) -> String {
    let mut text = format!("D:P(D;;FA;;;NU)(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x{CLIENT_ACCESS:x};;;IU)");
    if let Some(sid) = account {
        text.push_str(&format!("(A;;FA;;;{sid})"));
    }
    text
}
