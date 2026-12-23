//! Lo justo para leer un PE de 64 bits en los tests de los programas de ReWALL (`#[path]`): sus directorios de
//! datos y las DLL que importa.

#![allow(dead_code, clippy::unwrap_used)]

use std::path::Path;

pub fn u16_at(bytes: &[u8], at: usize) -> usize {
    usize::from(u16::from_le_bytes([bytes[at], bytes[at + 1]]))
}

pub fn u32_at(bytes: &[u8], at: usize) -> usize {
    u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]]) as usize
}

/// Lo justo de un PE de 64 bits: dónde está cada directorio de datos en el archivo.
pub struct Pe {
    pub bytes: Vec<u8>,
    optional: usize,
    sections: Vec<(usize, usize, usize)>,
}

impl Pe {
    pub fn read(path: &Path) -> Self {
        let bytes = std::fs::read(path).unwrap();
        let header = u32_at(&bytes, 0x3C);
        assert_eq!(&bytes[header..header + 4], b"PE\0\0");
        let count = u16_at(&bytes, header + 6);
        let optional = header + 24;
        assert_eq!(u16_at(&bytes, optional), 0x20B, "de 64 bits");
        let table = optional + u16_at(&bytes, header + 20);
        let sections = (0..count)
            .map(|index| {
                let at = table + index * 40;
                (
                    u32_at(&bytes, at + 12),
                    u32_at(&bytes, at + 8).max(u32_at(&bytes, at + 16)),
                    u32_at(&bytes, at + 20),
                )
            })
            .collect();
        Self {
            bytes,
            optional,
            sections,
        }
    }

    pub fn offset(&self, address: usize) -> usize {
        let (start, _, file) = self
            .sections
            .iter()
            .find(|(start, size, _)| address >= *start && address < start + size)
            .unwrap();
        file + address - start
    }

    /// Dónde empieza el directorio `index` y lo que mide.
    pub fn directory(&self, index: usize) -> Option<(usize, usize)> {
        let at = self.optional + 112 + index * 8;
        let address = u32_at(&self.bytes, at);
        (address != 0).then(|| (self.offset(address), u32_at(&self.bytes, at + 4)))
    }

    /// Los nombres de las DLL que importa al arrancar.
    pub fn imports(&self) -> Vec<String> {
        let (mut at, _) = self.directory(1).unwrap();
        let mut names = Vec::new();
        while u32_at(&self.bytes, at + 12) != 0 {
            let start = self.offset(u32_at(&self.bytes, at + 12));
            let length = self.bytes[start..].iter().position(|&b| b == 0).unwrap();
            let name = String::from_utf8(self.bytes[start..start + length].to_vec()).unwrap();
            names.push(name);
            at += 20;
        }
        names
    }

    /// Las DLL importadas que no trae Windows: las del redistribuible de Visual C++, que hay que instalar aparte.
    pub fn redistributables(&self) -> Vec<String> {
        const PREFIXES: [&str; 4] = ["vcruntime", "msvcp", "msvcr", "concrt"];
        self.imports()
            .into_iter()
            .filter(|name| {
                let name = name.to_ascii_lowercase();
                PREFIXES.iter().any(|prefix| name.starts_with(prefix))
            })
            .collect()
    }
}
