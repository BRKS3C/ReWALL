"""Genera crates/rewall-model/src/wellknown.rs con los DEFINE_GUID de fwpmu.h.

Uso (desde la raíz del repositorio, y después `cargo fmt --all`):

    python scripts/gen-wellknown.py "C:/Program Files (x86)/Windows Kits/10/Include/10.0.26100.0/um/fwpmu.h"
"""

import re
import sys

OUT = "crates/rewall-model/src/wellknown.rs"


def main(header_path: str) -> None:
    header = open(header_path, encoding="latin-1").read()
    sdk = re.search(r"Include[/\\]([0-9.]+)[/\\]", header_path)
    sdk = sdk.group(1) if sdk else "?"
    entries = []
    for name, body in re.findall(r"DEFINE_GUID\(\s*(\w+)\s*,([^)]*)\)", header):
        parts = [int(x.strip(), 16) for x in body.split(",") if x.strip()]
        value = (parts[0] << 96) | (parts[1] << 80) | (parts[2] << 64)
        for i, byte in enumerate(parts[3:]):
            value |= byte << (8 * (7 - i))
        entries.append((name, value))
    if len({v for _, v in entries}) != len(entries):
        sys.exit("hay GUID repetidos: revisa la tabla BY_GUID")

    lines = [
        "//! GUID conocidos de WFP: capas, subcapas, campos de condición, proveedores y callouts.",
        "//!",
        f"//! **Generado** por `scripts/gen-wellknown.py` con todos los `DEFINE_GUID` de `fwpmu.h`",
        f"//! (Windows SDK {sdk}, {len(entries)} entradas, sin GUID repetidos). Sirve para traducir",
        "//! los nombres que escribe `netsh wfp` a GUID y al revés. No se edita a mano.",
        "",
        "use crate::Guid;",
        "",
    ]
    lines += [f"pub const {n}: Guid = Guid::from_u128(0x{v:032x});" for n, v in entries]
    lines += ["", "/// Todas las entradas, ordenadas por nombre (para buscar con `binary_search`).",
              "pub(crate) const BY_NAME: &[(&str, Guid)] = &["]
    lines += [f'    ("{n}", {n}),' for n, _ in sorted(entries)]
    lines += ["];", "", "/// Todas las entradas, ordenadas por GUID (para buscar con `binary_search`).",
              "pub(crate) const BY_GUID: &[(Guid, &str)] = &["]
    lines += [f'    ({n}, "{n}"),' for n, _ in sorted(entries, key=lambda e: e[1])]
    lines += ["];"]
    with open(OUT, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(lines) + "\n")
    print(f"{OUT}: {len(entries)} entradas")


if __name__ == "__main__":
    main(sys.argv[1])
