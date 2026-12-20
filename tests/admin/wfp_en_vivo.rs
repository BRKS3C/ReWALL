//! La WFP real leída con `rewall_sys::wfp`, sola y frente a `netsh wfp show state` leído con
//! `rewall-netsh`: las dos fuentes tienen que dar el mismo `WfpSnapshot`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Debug;
use std::process::{Command, Stdio};
use std::time::Instant;

use rewall_model::{Filter, Key, LayerInfo, Provider, SubLayer, WfpSnapshot, flags, layer};
use rewall_sys::wfp::{self, Engine};

use crate::{TempDir, require_admin};

/// Falla si algún valor se repite.
fn assert_unique<T: Ord + Debug>(what: &str, values: impl IntoIterator<Item = T>) {
    let mut seen = BTreeSet::new();
    for value in values {
        assert!(seen.insert(value), "{what} repetido");
    }
}

fn counts(snapshot: &WfpSnapshot) -> String {
    format!(
        "{} proveedores, {} subcapas, {} capas y {} filtros",
        snapshot.providers().len(),
        snapshot.sublayers().len(),
        snapshot.layers().len(),
        snapshot.filters().len()
    )
}

#[test]
fn snapshot_trae_proveedores_subcapas_capas_y_filtros_coherentes() {
    require_admin();
    let start = Instant::now();
    let snapshot = wfp::snapshot().expect("como administrador se lee WFP");
    println!(
        "snapshot() (perfil de test): {} en {:?}",
        counts(&snapshot),
        start.elapsed()
    );

    assert!(!snapshot.providers().is_empty(), "no hay proveedores");
    assert!(!snapshot.sublayers().is_empty(), "no hay subcapas");
    assert!(!snapshot.filters().is_empty(), "no hay filtros");

    // Las capas de la tabla de ReWALL existen con su clave; claves e ids no se repiten.
    for known in layer::LAYERS {
        assert!(
            snapshot.layer(&Key::Guid(known.key)).is_some(),
            "falta la capa {}",
            known.name
        );
    }
    assert_unique("layerId", snapshot.layers().iter().map(|l| l.layer_id));
    assert_unique("clave de capa", snapshot.layers().iter().map(|l| &l.key));
    assert_unique(
        "clave de proveedor",
        snapshot.providers().iter().map(|p| &p.key),
    );
    assert_unique(
        "clave de subcapa",
        snapshot.sublayers().iter().map(|s| &s.key),
    );
    assert_unique("filterId", snapshot.filters().iter().map(|f| f.filter_id));
    assert_unique("clave de filtro", snapshot.filters().iter().map(|f| &f.key));

    // La foto es coherente (se lee en una transacción): cada filtro está en una capa y una
    // subcapa que existen, y su proveedor, si lo tiene, también; igual con las subcapas.
    for f in snapshot.filters() {
        let id = f.filter_id;
        assert!(snapshot.layer(&f.layer_key).is_some(), "filtro {id}: capa");
        assert!(
            snapshot.sublayer(&f.sublayer_key).is_some(),
            "filtro {id}: subcapa"
        );
        if let Some(provider) = &f.provider_key {
            assert!(
                snapshot.provider(provider).is_some(),
                "filtro {id}: proveedor"
            );
        }
        assert_eq!(snapshot.filter_by_id(id).map(|x| &x.key), Some(&f.key));
    }
    for s in snapshot.sublayers() {
        if let Some(provider) = &s.provider_key {
            assert!(
                snapshot.provider(provider).is_some(),
                "subcapa {:?}: proveedor",
                s.key
            );
        }
    }
}

#[test]
fn filter_by_id_de_un_id_que_no_existe_da_no_encontrado() {
    require_admin();
    let engine = Engine::open().expect("se abre el motor");
    let snapshot = engine.snapshot().expect("como administrador se lee WFP");
    let max = snapshot
        .filters()
        .iter()
        .map(|f| f.filter_id)
        .max()
        .expect("hay filtros");
    // Los ids crecen de uno en uno: este no lo va a tener nadie mientras dura el test.
    for missing in [max + 1_000_000, u64::MAX] {
        assert_eq!(engine.filter_by_id(missing), Ok(None), "filterId {missing}");
    }
    // Uno que existe se lee igual que en la foto. Mejor uno persistente: no cambia entre medias.
    let known = snapshot
        .filters()
        .iter()
        .find(|f| f.is_persistent())
        .or_else(|| snapshot.filters().first())
        .expect("hay filtros");
    let read = engine
        .filter_by_id(known.filter_id)
        .expect("se lee")
        .expect("existe");
    assert_eq!(&read, known);
}

// --- Coherencia con netsh -------------------------------------------------------------------

/// Diferencias entre la versión de netsh y la de la API de un objeto: (campo, detalle).
struct Diff(Vec<(&'static str, String)>);

impl Diff {
    fn new() -> Self {
        Self(Vec::new())
    }

    fn field<T: PartialEq + Debug>(mut self, name: &'static str, netsh: &T, api: &T) -> Self {
        if netsh != api {
            self.0
                .push((name, format!("netsh {netsh:?} / API {api:?}")));
        }
        self
    }

    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

fn provider_diff(n: &Provider, a: &Provider) -> Diff {
    Diff::new()
        .field("nombre", &n.name, &a.name)
        .field("flags", &n.flags, &a.flags)
}

fn sublayer_diff(n: &SubLayer, a: &SubLayer) -> Diff {
    Diff::new()
        .field("nombre", &n.name, &a.name)
        .field("peso", &n.weight, &a.weight)
        .field("flags", &n.flags, &a.flags)
        .field("proveedor", &n.provider_key, &a.provider_key)
}

fn layer_diff(n: &LayerInfo, a: &LayerInfo) -> Diff {
    Diff::new()
        .field("layerId", &n.layer_id, &a.layer_id)
        .field("nombre", &n.name, &a.name)
}

fn filter_diff(n: &Filter, a: &Filter) -> Diff {
    Diff::new()
        .field("filterId", &n.filter_id, &a.filter_id)
        .field("nombre", &n.name, &a.name)
        .field("peso", &n.weight, &a.weight)
        .field("peso efectivo", &n.effective_weight, &a.effective_weight)
        .field("flags", &n.flags, &a.flags)
        .field("condiciones", &n.conditions.len(), &a.conditions.len())
        .field("valores de las condiciones", &n.conditions, &a.conditions)
        .field("capa", &n.layer_key, &a.layer_key)
        .field("subcapa", &n.sublayer_key, &a.sublayer_key)
        .field("proveedor", &n.provider_key, &a.provider_key)
        .field("acción", &n.action, &a.action)
}

/// Resultado de comparar netsh con las dos fotos de la API.
#[derive(Default)]
struct Comparison {
    /// Diferencias agrupadas por tipo (`filtro: flags`), con la clave y el detalle de cada una.
    errors: BTreeMap<String, Vec<String>>,
    summary: Vec<String>,
}

impl Comparison {
    fn error(&mut self, kind: String, detail: String) {
        self.errors.entry(kind).or_default().push(detail);
    }

    /// Cada tipo de diferencia, cuántas hay y hasta tres ejemplos.
    fn report(&self) -> String {
        let mut out = Vec::new();
        for (kind, details) in &self.errors {
            out.push(format!("{kind}: {}", details.len()));
            out.extend(details.iter().take(3).map(|d| format!("    {d}")));
        }
        out.join("\n")
    }
    /// Los objetos de una lista por su clave; una clave repetida es un error.
    fn index<'a, T, K: Ord + Debug>(
        &mut self,
        what: &str,
        source: &str,
        list: &'a [T],
        key: &impl Fn(&T) -> K,
    ) -> BTreeMap<K, &'a T> {
        let mut map = BTreeMap::new();
        for item in list {
            if map.insert(key(item), item).is_some() {
                self.error(
                    format!("{what}: repetido en {source}"),
                    format!("{:?}", key(item)),
                );
            }
        }
        map
    }

    /// Compara una lista de objetos (por su clave) de netsh con la de la foto de antes y la de
    /// después de ejecutarlo.
    ///
    /// - Lo que está igual en las dos fotos no cambió mientras netsh escribía: netsh tiene que
    ///   tenerlo y dar lo mismo en todos los campos de `diff`.
    /// - Lo que cambió entre las dos fotos (apareció, desapareció o se rehízo) se tolera solo si
    ///   es dinámico (`fixed` dice si no lo es: persistente, de arranque o una capa). Si netsh lo
    ///   tiene, tiene que coincidir con alguna de las dos fotos.
    #[allow(clippy::too_many_arguments)]
    fn compare<T, K: Ord + Debug>(
        &mut self,
        what: &str,
        netsh: &[T],
        before: &[T],
        after: &[T],
        key: impl Fn(&T) -> K,
        diff: impl Fn(&T, &T) -> Diff,
        fixed: impl Fn(&T) -> bool,
    ) {
        let n = self.index(what, "netsh", netsh, &key);
        let b = self.index(what, "la foto de antes", before, &key);
        let a = self.index(what, "la foto de después", after, &key);
        let keys: BTreeSet<&K> = n.keys().chain(b.keys()).chain(a.keys()).collect();
        let (mut stable, mut changed) = (0, 0);
        for k in keys {
            let (x, y, z) = (n.get(k), b.get(k), a.get(k));
            match (x, y, z) {
                (x, Some(y), Some(z)) if diff(y, z).is_empty() => {
                    stable += 1;
                    match x {
                        None => self.error(
                            format!("{what}: en las dos fotos de la API y no en netsh"),
                            format!("{k:?}"),
                        ),
                        Some(x) => {
                            for (field, detail) in diff(x, y).0 {
                                self.error(
                                    format!("{what}: {field} distinto"),
                                    format!("{k:?}: {detail}"),
                                );
                            }
                        }
                    }
                }
                _ => {
                    changed += 1;
                    let versions: Vec<&T> = [y, z].into_iter().flatten().copied().collect();
                    if versions.iter().chain(x).any(|v| fixed(v)) {
                        self.error(
                            format!("{what}: no es dinámico y cambió mientras se ejecutaba netsh"),
                            format!(
                                "{k:?} (netsh {}, antes {}, después {})",
                                x.is_some(),
                                y.is_some(),
                                z.is_some()
                            ),
                        );
                    }
                    if let Some(x) = x
                        && !versions.is_empty()
                        && !versions.iter().any(|v| diff(x, v).is_empty())
                    {
                        let detail = diff(x, versions[0])
                            .0
                            .into_iter()
                            .map(|(field, detail)| format!("{field}: {detail}"))
                            .collect::<Vec<_>>()
                            .join("; ");
                        self.error(
                            format!("{what}: netsh no coincide con ninguna de las dos fotos"),
                            format!("{k:?}: {detail}"),
                        );
                    }
                }
            }
        }
        if stable == 0 {
            self.error(
                format!("{what}: ninguno estable con el que comparar"),
                String::new(),
            );
        }
        self.summary.push(format!(
            "{what}: netsh {}, API {} y {}; {stable} estables comparados, {changed} dinámicos \
             cambiaron entre medias",
            netsh.len(),
            before.len(),
            after.len()
        ));
    }
}

#[test]
fn snapshot_coincide_con_netsh_wfp_show_state() {
    require_admin();
    // Fuera del repositorio: la copia lleva rutas, SID y el nombre del equipo.
    let dir = TempDir::new("netsh");
    let before = wfp::snapshot().expect("como administrador se lee WFP");
    let status = Command::new("netsh")
        .args(["wfp", "show", "state", "file=wfpstate.xml"])
        .current_dir(dir.path())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("se ejecuta netsh");
    let after = wfp::snapshot().expect("como administrador se lee WFP");
    assert!(status.success(), "netsh wfp show state falló: {status}");
    let netsh = rewall_netsh::read_state_file(dir.path().join("wfpstate.xml"))
        .expect("rewall-netsh lee la copia de netsh");

    let mut c = Comparison::default();
    c.compare(
        "proveedor",
        netsh.providers(),
        before.providers(),
        after.providers(),
        |p| p.key.clone(),
        provider_diff,
        |p| p.flags.contains(flags::provider::PERSISTENT),
    );
    c.compare(
        "subcapa",
        netsh.sublayers(),
        before.sublayers(),
        after.sublayers(),
        |s| s.key.clone(),
        sublayer_diff,
        |s| s.flags.contains(flags::sublayer::PERSISTENT),
    );
    c.compare(
        "capa",
        netsh.layers(),
        before.layers(),
        after.layers(),
        |l| l.key.clone(),
        layer_diff,
        // Las capas son del sistema: no cambian nunca.
        |_| true,
    );
    c.compare(
        "filtro",
        netsh.filters(),
        before.filters(),
        after.filters(),
        |f| f.key.clone(),
        filter_diff,
        |f| f.is_persistent() || f.is_boot_time(),
    );
    for line in &c.summary {
        println!("{line}");
    }
    assert!(
        c.errors.is_empty(),
        "{} diferencias entre netsh y la API, por tipo:\n{}",
        c.errors.values().map(Vec::len).sum::<usize>(),
        c.report()
    );
}
