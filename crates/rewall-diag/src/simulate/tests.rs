//! Tests del simulador con fotos pequeñas. Lo que esperan sale de `SKILLS.md` ("Cómo decide
//! WFP", "Permitir y bloquear, blandos y duros; vetos" y el punto 6 de "Desbloquear") y de
//! `PLANS.md` ("Simulador de arbitraje"), no del código.

use rewall_model::flags::filter::{BOOTTIME, CLEAR_ACTION_RIGHT, DISABLED, PERSISTENT};
use rewall_model::{
    ActionType, Condition, ConditionValue, Filter, FilterAction, Flags, Guid, Key, LayerInfo,
    MatchType, RequestedWeight, SnapshotParts, SubLayer, WfpSnapshot, wellknown as wk,
};

use rewall_model::work;

use super::{Decision, Reach, State, apply, combine, simulate_layer, transitions};
use crate::diagnosis::{ExceptionReason, LayerSimulation, SubLayerDecision, Verdict};
use crate::query::Query;

const HIGH: Guid = Guid::from_u128(0x51a0_0000_0000_4000_8000_0000_0000_0001);
const LOW: Guid = Guid::from_u128(0x51a0_0000_0000_4000_8000_0000_0000_0002);
const MIDDLE: Guid = Guid::from_u128(0x51a0_0000_0000_4000_8000_0000_0000_0003);
const CALLOUT: Guid = Guid::from_u128(0x51a0_0000_0000_4000_8000_0000_0000_0004);

const JAVA: &str = r"\device\harddiskvolume2\program files\java\jdk-21\bin\java.exe";
const CURL: &str = r"\device\harddiskvolume2\windows\system32\curl.exe";

fn sublayer(key: Guid, weight: u16) -> SubLayer {
    SubLayer {
        key: Key::Guid(key),
        name: format!("subcapa {weight:#06X}"),
        description: String::new(),
        flags: Flags::default(),
        provider_key: None,
        weight,
    }
}

/// Un filtro sin condiciones en `ALE_AUTH_CONNECT_V4`, de rango `range`.
fn filter(id: u64, action: ActionType, flags: u32, sub: Guid, range: u8) -> Filter {
    Filter {
        filter_id: id,
        key: Key::Guid(Guid::from_u128(u128::from(id))),
        name: format!("filtro {id}"),
        description: String::new(),
        flags: Flags::new(flags),
        provider_key: None,
        layer_key: Key::Guid(wk::FWPM_LAYER_ALE_AUTH_CONNECT_V4),
        sublayer_key: Key::Guid(sub),
        weight: RequestedWeight::Range(range),
        effective_weight: u64::from(range) << 60,
        action: FilterAction {
            callout_key: action.is_callout().then_some(Key::Guid(CALLOUT)),
            action_type: action,
        },
        conditions: Vec::new(),
    }
}

fn with(mut f: Filter, condition: Condition) -> Filter {
    f.conditions.push(condition);
    f
}

fn utf16z(text: &str) -> Vec<u8> {
    let mut b: Vec<u8> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
    b.extend_from_slice(&[0, 0]);
    b
}

fn app(path: &str) -> Condition {
    Condition {
        field: Key::Guid(wk::FWPM_CONDITION_ALE_APP_ID),
        match_type: MatchType::Equal,
        value: ConditionValue::Blob(utf16z(path)),
    }
}

fn remote_port(port: u16) -> Condition {
    Condition {
        field: Key::Guid(wk::FWPM_CONDITION_IP_REMOTE_PORT),
        match_type: MatchType::Equal,
        value: ConditionValue::U16(port),
    }
}

fn snapshot(sublayers: Vec<SubLayer>, filters: Vec<Filter>) -> WfpSnapshot {
    WfpSnapshot::new(SnapshotParts {
        providers: Vec::new(),
        sublayers,
        layers: vec![LayerInfo {
            key: Key::Guid(wk::FWPM_LAYER_ALE_AUTH_CONNECT_V4),
            layer_id: 48,
            name: "ALE Connect v4 Layer".into(),
        }],
        filters,
    })
}

fn simulate(snap: &WfpSnapshot, query: &Query) -> LayerSimulation {
    simulate_layer(snap, &Key::Guid(wk::FWPM_LAYER_ALE_AUTH_CONNECT_V4), query)
}

fn java() -> Query {
    Query::outbound_tcp(JAVA)
}

fn decided_by(sim: &LayerSimulation) -> Option<u64> {
    sim.decided_by.as_ref().map(|f| f.filter_id)
}

// ---------------------------------------------------------------------------------------------
// Los tres casos de "Desbloquear", punto 6 (el test de administrador de la fase 3 comprobará
// que WFP hace lo mismo)
// ---------------------------------------------------------------------------------------------

#[test]
fn bloqueo_duro_abajo_y_permitir_duro_arriba_permite() {
    let snap = snapshot(
        vec![sublayer(HIGH, 0xFFFF), sublayer(LOW, 0x1000)],
        vec![
            filter(1, ActionType::Block, 0, LOW, 15),
            filter(2, ActionType::Permit, CLEAR_ACTION_RIGHT, HIGH, 0),
        ],
    );
    let sim = simulate(&snap, &java());
    assert_eq!(sim.verdict, Verdict::Permitted);
    assert_eq!(decided_by(&sim), Some(2));
    assert_eq!(sim.sublayers.len(), 2);
    assert_eq!(sim.sublayers[0].weight, Some(0xFFFF));
    assert_eq!(
        sim.sublayers[0].decision,
        SubLayerDecision::Permit { hard: true }
    );
    assert_eq!(
        sim.sublayers[1].decision,
        SubLayerDecision::Block { hard: true }
    );
    assert!(sim.exceptions.is_empty());
}

#[test]
fn bloqueo_duro_arriba_y_permitir_duro_abajo_bloquea() {
    let snap = snapshot(
        vec![sublayer(HIGH, 0xFFFF), sublayer(LOW, 0x1000)],
        vec![
            filter(1, ActionType::Block, 0, HIGH, 0),
            filter(2, ActionType::Permit, CLEAR_ACTION_RIGHT, LOW, 15),
        ],
    );
    let sim = simulate(&snap, &java());
    assert_eq!(sim.verdict, Verdict::Blocked);
    assert_eq!(decided_by(&sim), Some(1));
}

#[test]
fn permitir_blando_arriba_y_bloqueo_abajo_bloquea() {
    let snap = snapshot(
        vec![sublayer(HIGH, 0xFFFF), sublayer(LOW, 0x1000)],
        vec![
            filter(1, ActionType::Permit, PERSISTENT, HIGH, 15),
            filter(2, ActionType::Block, 0, LOW, 0),
        ],
    );
    let sim = simulate(&snap, &java());
    assert_eq!(sim.verdict, Verdict::Blocked);
    assert_eq!(decided_by(&sim), Some(2));
    assert_eq!(
        sim.sublayers[0].decision,
        SubLayerDecision::Permit { hard: false }
    );
}

// ---------------------------------------------------------------------------------------------
// Orden de subcapas y filtros
// ---------------------------------------------------------------------------------------------

#[test]
fn sin_coincidencias_la_capa_permite() {
    let snap = snapshot(
        vec![sublayer(HIGH, 0xFFFF)],
        vec![with(filter(1, ActionType::Block, 0, HIGH, 8), app(CURL))],
    );
    let sim = simulate(&snap, &java());
    assert_eq!(sim.verdict, Verdict::Permitted);
    assert_eq!(sim.decided_by, None);
    assert_eq!(sim.sublayers[0].decision, SubLayerDecision::NoMatch);
    // Sin ningún filtro en la capa, igual.
    let empty = simulate(&snapshot(vec![], vec![]), &java());
    assert_eq!(empty.verdict, Verdict::Permitted);
    assert!(empty.sublayers.is_empty());
}

#[test]
fn las_subcapas_van_de_mas_a_menos_peso_aunque_lleguen_desordenadas() {
    // La de menos peso aparece primero en la foto.
    let snap = snapshot(
        vec![
            sublayer(LOW, 2),
            sublayer(HIGH, 0xC000),
            sublayer(MIDDLE, 7),
        ],
        vec![
            filter(1, ActionType::Permit, 0, LOW, 15),
            filter(2, ActionType::Block, 0, HIGH, 0),
            filter(3, ActionType::Permit, 0, MIDDLE, 15),
        ],
    );
    let sim = simulate(&snap, &java());
    let weights: Vec<_> = sim.sublayers.iter().map(|s| s.weight).collect();
    assert_eq!(weights, [Some(0xC000), Some(7), Some(2)]);
    assert_eq!(sim.verdict, Verdict::Blocked);
    assert_eq!(decided_by(&sim), Some(2));
}

#[test]
fn dentro_de_la_subcapa_decide_el_de_mas_peso_que_coincide() {
    // Como "Allow curl.exe" (rango 9) frente al catch-all (rango 8) de amwall.
    let snap = snapshot(
        vec![sublayer(HIGH, 0xFFFE)],
        vec![
            filter(
                10,
                ActionType::Block,
                PERSISTENT | CLEAR_ACTION_RIGHT,
                HIGH,
                8,
            ),
            with(
                filter(11, ActionType::Permit, PERSISTENT, HIGH, 9),
                app(CURL),
            ),
            with(
                filter(12, ActionType::Permit, PERSISTENT, HIGH, 9),
                app(r"\device\x\node.exe"),
            ),
        ],
    );
    let curl = simulate(&snap, &Query::outbound_tcp(CURL));
    assert_eq!(curl.verdict, Verdict::Permitted);
    assert_eq!(decided_by(&curl), Some(11));
    // El catch-all coincidía y habría bloqueado: el permiso le gana por peso.
    assert_eq!(curl.overridden_count, 1);
    assert_eq!(curl.overridden[0].filter_id, 10);

    let java = simulate(&snap, &java());
    assert_eq!(java.verdict, Verdict::Blocked);
    assert_eq!(decided_by(&java), Some(10));
    assert_eq!(java.overridden_count, 0);
}

#[test]
fn los_filtros_desactivados_de_arranque_o_de_otra_capa_no_cuentan() {
    let mut other_layer = filter(4, ActionType::Block, 0, HIGH, 15);
    other_layer.layer_key = Key::Guid(wk::FWPM_LAYER_ALE_AUTH_CONNECT_V6);
    let snap = snapshot(
        vec![sublayer(HIGH, 0xFFFF)],
        vec![
            filter(1, ActionType::Block, DISABLED, HIGH, 15),
            filter(2, ActionType::Block, BOOTTIME, HIGH, 14),
            other_layer,
            filter(3, ActionType::Permit, 0, HIGH, 0),
        ],
    );
    let sim = simulate(&snap, &java());
    assert_eq!(sim.verdict, Verdict::Permitted);
    assert_eq!(decided_by(&sim), Some(3));
}

#[test]
fn una_subcapa_que_no_esta_en_la_foto_va_al_final() {
    let snap = snapshot(
        vec![sublayer(LOW, 1)],
        vec![
            filter(1, ActionType::Block, 0, HIGH, 15),
            filter(2, ActionType::Permit, CLEAR_ACTION_RIGHT, LOW, 0),
        ],
    );
    let sim = simulate(&snap, &java());
    assert_eq!(sim.sublayers[0].weight, Some(1));
    assert_eq!(sim.sublayers[1].weight, None);
    assert_eq!(sim.sublayers[1].name, Key::Guid(HIGH).to_string());
    assert_eq!(sim.verdict, Verdict::Permitted);
}

// ---------------------------------------------------------------------------------------------
// Callouts
// ---------------------------------------------------------------------------------------------

#[test]
fn un_callout_terminante_deja_la_decision_al_driver() {
    let snap = snapshot(
        vec![sublayer(HIGH, 0xFFFF), sublayer(LOW, 1)],
        vec![
            filter(1, ActionType::CalloutTerminating, 0, HIGH, 15),
            filter(2, ActionType::Block, 0, HIGH, 0),
        ],
    );
    let sim = simulate(&snap, &java());
    assert_eq!(sim.verdict, Verdict::Depends);
    assert_eq!(decided_by(&sim), Some(1));
    assert_eq!(sim.sublayers[0].decision, SubLayerDecision::Driver);
}

#[test]
fn un_callout_no_cambia_un_bloqueo_duro_de_mas_peso() {
    let snap = snapshot(
        vec![sublayer(HIGH, 0xFFFF), sublayer(LOW, 1)],
        vec![
            filter(1, ActionType::Block, 0, HIGH, 0),
            filter(2, ActionType::CalloutTerminating, 0, LOW, 15),
        ],
    );
    let sim = simulate(&snap, &java());
    assert_eq!(sim.verdict, Verdict::Blocked);
    assert_eq!(decided_by(&sim), Some(1));
}

#[test]
fn un_callout_puede_vetar_un_permiso_duro() {
    let snap = snapshot(
        vec![sublayer(HIGH, 0xFFFF), sublayer(LOW, 1)],
        vec![
            filter(1, ActionType::Permit, CLEAR_ACTION_RIGHT, HIGH, 0),
            filter(2, ActionType::CalloutTerminating, 0, LOW, 15),
        ],
    );
    let sim = simulate(&snap, &java());
    assert_eq!(sim.verdict, Verdict::Depends);
    assert_eq!(decided_by(&sim), Some(2), "el veto lo decidiría el driver");
}

#[test]
fn tras_un_callout_un_bloqueo_de_filtro_no_basta_porque_el_driver_puede_permitir_duro() {
    let snap = snapshot(
        vec![sublayer(HIGH, 0xFFFF), sublayer(LOW, 1)],
        vec![
            filter(1, ActionType::CalloutTerminating, 0, HIGH, 0),
            filter(2, ActionType::Block, 0, LOW, 0),
        ],
    );
    assert_eq!(simulate(&snap, &java()).verdict, Verdict::Depends);
}

#[test]
fn un_callout_de_inspeccion_no_decide() {
    let snap = snapshot(
        vec![sublayer(HIGH, 0xFFFF)],
        vec![
            filter(1, ActionType::CalloutInspection, 0, HIGH, 15),
            filter(2, ActionType::Continue, 0, HIGH, 14),
            filter(3, ActionType::Block, 0, HIGH, 0),
        ],
    );
    let sim = simulate(&snap, &java());
    assert_eq!(sim.verdict, Verdict::Blocked);
    assert_eq!(decided_by(&sim), Some(3));
    assert!(sim.exceptions.is_empty());
}

#[test]
fn un_callout_que_puede_seguir_no_decide_el_caso_general_pero_es_una_excepcion() {
    let snap = snapshot(
        vec![sublayer(HIGH, 0xFFFF)],
        vec![
            filter(1, ActionType::CalloutUnknown, 0, HIGH, 15),
            filter(2, ActionType::Block, 0, HIGH, 0),
        ],
    );
    let sim = simulate(&snap, &java());
    assert_eq!(sim.verdict, Verdict::Blocked);
    assert_eq!(decided_by(&sim), Some(2));
    assert_eq!(sim.sublayers[0].doubtful_before, 1);
    assert_eq!(sim.exceptions.len(), 1);
    assert_eq!(sim.exceptions[0].reason, ExceptionReason::Driver);
    assert_eq!(sim.exceptions[0].verdict, Verdict::Depends);
}

// ---------------------------------------------------------------------------------------------
// Empates de peso
// ---------------------------------------------------------------------------------------------

#[test]
fn callout_empatado_con_un_bloqueo_decide_el_bloqueo_y_el_callout_es_excepcion() {
    // El caso de amwall: 90253 (callout TCP templates) y 90255 (catch-all), mismo peso.
    let snap = snapshot(
        vec![sublayer(HIGH, 0xFFFE)],
        vec![
            filter(
                90253,
                ActionType::CalloutTerminating,
                CLEAR_ACTION_RIGHT,
                HIGH,
                8,
            ),
            filter(90255, ActionType::Block, CLEAR_ACTION_RIGHT, HIGH, 8),
        ],
    );
    let sim = simulate(&snap, &java());
    assert_eq!(sim.verdict, Verdict::Blocked);
    assert_eq!(decided_by(&sim), Some(90255));
    assert_eq!(sim.sublayers[0].doubtful_before, 1);
    let ex = &sim.exceptions;
    assert_eq!(ex.len(), 1);
    assert_eq!(ex[0].reason, ExceptionReason::SameWeight);
    assert_eq!(ex[0].verdict, Verdict::Depends);
    assert_eq!(ex[0].examples[0].filter_id, 90253);
}

#[test]
fn permitir_y_bloquear_empatados_dejan_la_subcapa_sin_decidir() {
    let snap = snapshot(
        vec![sublayer(HIGH, 0xFFFF)],
        vec![
            filter(1, ActionType::Permit, 0, HIGH, 8),
            filter(2, ActionType::Block, 0, HIGH, 8),
        ],
    );
    let sim = simulate(&snap, &java());
    assert_eq!(sim.sublayers[0].decision, SubLayerDecision::Depends);
    assert_eq!(sim.verdict, Verdict::Depends);
    assert_eq!(decided_by(&sim), Some(1));
}

#[test]
fn empatados_que_hacen_lo_mismo_deciden_sin_duda() {
    let snap = snapshot(
        vec![sublayer(HIGH, 0xFFFF)],
        vec![
            filter(2, ActionType::Block, 0, HIGH, 8),
            filter(1, ActionType::Block, CLEAR_ACTION_RIGHT, HIGH, 8),
        ],
    );
    let sim = simulate(&snap, &java());
    assert_eq!(sim.verdict, Verdict::Blocked);
    // A igual peso, el orden estable es por filterId.
    assert_eq!(decided_by(&sim), Some(1));
    assert_eq!(sim.sublayers[0].doubtful_before, 0);
}

// ---------------------------------------------------------------------------------------------
// Filtros dudosos (Depende) y excepciones
// ---------------------------------------------------------------------------------------------

#[test]
fn un_filtro_dudoso_antes_no_decide_el_caso_general_pero_es_una_excepcion() {
    // Un permiso para el puerto 5357, con el puerto sin saber, antes del bloqueo general.
    let snap = snapshot(
        vec![sublayer(HIGH, 0xFFFE)],
        vec![
            with(
                filter(1, ActionType::Permit, 0, HIGH, 10),
                remote_port(5357),
            ),
            filter(2, ActionType::Block, 0, HIGH, 8),
        ],
    );
    let sim = simulate(&snap, &java());
    assert_eq!(sim.verdict, Verdict::Blocked);
    assert_eq!(decided_by(&sim), Some(2));
    assert_eq!(sim.sublayers[0].doubtful_before, 1);
    assert_eq!(sim.exceptions.len(), 1);
    let ex = &sim.exceptions[0];
    assert_eq!(
        ex.reason,
        ExceptionReason::Unknown {
            fields: vec!["IP_REMOTE_PORT".into()]
        }
    );
    assert_eq!(ex.verdict, Verdict::Permitted);
    assert_eq!(ex.count, 1);

    // Con el puerto en la consulta ya no hay duda.
    let to_443 = Query {
        remote_port: Some(443),
        ..java()
    };
    let sim = simulate(&snap, &to_443);
    assert_eq!(sim.verdict, Verdict::Blocked);
    assert!(sim.exceptions.is_empty());
    let to_5357 = Query {
        remote_port: Some(5357),
        ..java()
    };
    let sim = simulate(&snap, &to_5357);
    assert_eq!(sim.verdict, Verdict::Permitted);
    assert_eq!(decided_by(&sim), Some(1));
}

#[test]
fn un_dudoso_que_no_cambia_el_veredicto_no_es_excepcion() {
    // Un bloqueo para un puerto antes de otro bloqueo general: bloquea igual.
    let snap = snapshot(
        vec![sublayer(HIGH, 0xFFFE), sublayer(LOW, 1)],
        vec![
            with(filter(1, ActionType::Block, 0, HIGH, 13), remote_port(25)),
            filter(2, ActionType::Block, 0, HIGH, 8),
            with(filter(3, ActionType::Permit, 0, LOW, 8), remote_port(80)),
        ],
    );
    let sim = simulate(&snap, &java());
    assert_eq!(sim.verdict, Verdict::Blocked);
    assert!(sim.exceptions.is_empty());
}

#[test]
fn las_excepciones_se_agrupan_por_motivo_y_resultado() {
    let snap = snapshot(
        vec![sublayer(HIGH, 0xFFFE), sublayer(LOW, 3)],
        vec![
            with(filter(1, ActionType::Block, 0, HIGH, 13), remote_port(25)),
            with(filter(2, ActionType::Block, 0, HIGH, 13), remote_port(26)),
            with(filter(3, ActionType::Block, 0, HIGH, 13), remote_port(27)),
            with(filter(4, ActionType::Block, 0, HIGH, 13), remote_port(28)),
            with(filter(5, ActionType::Permit, 0, HIGH, 9), app(CURL)),
            filter(6, ActionType::Block, 0, HIGH, 8),
            // Un bloqueo de otra subcapa que depende del usuario: anularía el permiso blando.
            with(
                filter(7, ActionType::Block, 0, LOW, 0),
                Condition {
                    field: Key::Guid(wk::FWPM_CONDITION_ALE_USER_ID),
                    match_type: MatchType::Equal,
                    value: ConditionValue::SecurityDescriptor("D:(A;;CC;;;S-1-5-80-1)".into()),
                },
            ),
        ],
    );
    let sim = simulate(&snap, &Query::outbound_tcp(CURL));
    assert_eq!(sim.verdict, Verdict::Permitted);
    assert_eq!(decided_by(&sim), Some(5));
    assert_eq!(sim.exceptions.len(), 2);
    let ports = &sim.exceptions[0];
    assert_eq!(ports.verdict, Verdict::Blocked);
    assert_eq!(ports.count, 4);
    assert_eq!(ports.examples.len(), 3);
    assert_eq!(ports.examples[0].filter_id, 1);
    let user = &sim.exceptions[1];
    assert_eq!(
        user.reason,
        ExceptionReason::Unknown {
            fields: vec!["ALE_USER_ID".into()]
        }
    );
    assert_eq!(user.examples[0].filter_id, 7);
}

#[test]
fn un_permiso_blando_de_menos_peso_no_cambia_quien_da_paso_pero_uno_duro_si() {
    // Como curl: "Allow curl.exe" gana al catch-all en su subcapa y luego el Firewall de
    // Windows también permite ("Default Outbound"), en blando.
    let build = |low_flags| {
        snapshot(
            vec![sublayer(HIGH, 0xFFFE), sublayer(LOW, 2)],
            vec![
                filter(1, ActionType::Block, CLEAR_ACTION_RIGHT, HIGH, 8),
                with(
                    filter(2, ActionType::Permit, PERSISTENT, HIGH, 9),
                    app(CURL),
                ),
                filter(3, ActionType::Permit, low_flags, LOW, 3),
            ],
        )
    };
    let curl = Query::outbound_tcp(CURL);
    let soft = simulate(&build(0), &curl);
    assert_eq!(soft.verdict, Verdict::Permitted);
    assert_eq!(decided_by(&soft), Some(2));
    assert_eq!(soft.overridden[0].filter_id, 1);
    // Un permiso duro debajo es el que impide que lo bloquee una subcapa de menos peso.
    let hard = simulate(&build(CLEAR_ACTION_RIGHT), &curl);
    assert_eq!(hard.verdict, Verdict::Permitted);
    assert_eq!(decided_by(&hard), Some(3));
}

#[test]
fn miles_de_filtros_dudosos_no_disparan_el_tiempo() {
    // Revisión de seguridad: una foto enorme (otro programa con permiso en WFP puede crear miles
    // de filtros) no puede hacer que probar cada dudoso recorra otra vez todos los filtros.
    let mut filters: Vec<Filter> = (0..20_000u16)
        .map(|i| {
            with(
                filter(u64::from(i) + 10, ActionType::Permit, 0, HIGH, 10),
                remote_port(i + 1),
            )
        })
        .collect();
    filters.push(filter(1, ActionType::Block, 0, HIGH, 8));
    let snap = snapshot(vec![sublayer(HIGH, 0xFFFE), sublayer(LOW, 1)], filters);
    let start = std::time::Instant::now();
    let sim = simulate(&snap, &java());
    let elapsed = start.elapsed();
    assert!(elapsed < std::time::Duration::from_secs(2), "{elapsed:?}");
    assert_eq!(sim.verdict, Verdict::Blocked);
    assert_eq!(sim.exceptions.len(), 1);
    assert_eq!(sim.exceptions[0].count, 20_000);
    assert_eq!(sim.exceptions[0].examples.len(), 3);
}

// ---------------------------------------------------------------------------------------------
// Coste (auditoría de la fase 1, F-32c312c333): una foto con miles de subcapas o de dudosos no
// dispara el trabajo del simulador (W5). Se mide en estados y en pasos, no en tiempo.
// ---------------------------------------------------------------------------------------------

#[test]
fn los_estados_posibles_de_la_capa_no_crecen_con_las_subcapas() {
    // Cada subcapa con un callout terminante sumaba estados (2k+2 tras k subcapas). Para el
    // veredicto y para quién lo decide solo cuentan la acción y su derecho: nunca hay más de 5
    // (ninguna coincidencia y las cuatro combinaciones de permitir o bloquear, blando o duro).
    let mut states = vec![None];
    for by in 0..1_000 {
        states = apply(&states, &Decision::Driver { by });
        assert!(
            states.len() <= 5,
            "tras {} subcapas hay {} estados",
            by + 1,
            states.len()
        );
    }
}

#[test]
fn miles_de_subcapas_con_callouts_no_disparan_el_trabajo() {
    // Cada subcapa tiene un callout terminante que decide y otro, del mismo peso, que puede
    // seguir: un dudoso que se prueba como excepción. Antes, cada prueba volvía a combinar todas
    // las subcapas con unos estados que crecían con ellas (millones de pasos con 2000).
    const SUBLAYERS: u16 = 2_000;
    let mut sublayers = Vec::new();
    let mut filters = Vec::new();
    for i in 0..SUBLAYERS {
        let key = Guid::from_u128(0x5c00_0000_0000_4000_8000_0000_0000_0000 | u128::from(i));
        sublayers.push(sublayer(key, SUBLAYERS - i));
        let id = 2 * u64::from(i);
        filters.push(filter(id + 1, ActionType::CalloutTerminating, 0, key, 10));
        filters.push(filter(id + 2, ActionType::CalloutUnknown, 0, key, 10));
    }
    let snap = snapshot(sublayers, filters);
    // Unos pocos pasos por filtro, con margen.
    let budget = 40 * u64::from(SUBLAYERS);
    let (sim, used) = work::with_budget(budget, || simulate(&snap, &java()));
    assert!(used <= budget, "{used} pasos");
    assert_eq!(sim.sublayers.len(), usize::from(SUBLAYERS));
    // El primer driver deja la capa sin decidir, y ninguna excepción lo cambia.
    assert_eq!(sim.verdict, Verdict::Depends);
    assert_eq!(decided_by(&sim), Some(1));
    assert!(sim.exceptions.is_empty());
}

/// El veredicto de unos estados, como lo calculaba el simulador antes del arreglo.
fn reference_verdict(states: &[Option<State>]) -> Verdict {
    let permits = states.iter().filter(|s| s.is_none_or(|s| s.permit)).count();
    match permits {
        0 => Verdict::Blocked,
        n if n == states.len() => Verdict::Permitted,
        _ => Verdict::Depends,
    }
}

/// El combinador de antes del arreglo, que guardaba cada estado con quien lo puso: el modelo
/// de referencia para comprobar que guardar uno por acción y derecho no cambia lo que decide
/// el simulador ni qué filtro lo decide.
fn reference_combine(decisions: &[&Decision]) -> (Verdict, Option<usize>) {
    let mut states: Vec<Option<State>> = vec![None];
    let mut pending = None;
    for decision in decisions {
        let before = reference_verdict(&states);
        let mut next: Vec<Option<State>> = Vec::new();
        for &state in &states {
            for n in transitions(state, decision) {
                if !next.contains(&n) {
                    next.push(n);
                }
            }
        }
        states = next;
        let after = reference_verdict(&states);
        if after == Verdict::Depends {
            if before != Verdict::Depends {
                pending = decision.by();
            }
        } else {
            pending = None;
        }
    }
    let verdict = reference_verdict(&states);
    let decided_by = match verdict {
        Verdict::Depends => pending,
        _ => states.first().copied().flatten().map(|s| s.by),
    };
    (verdict, decided_by)
}

/// Todas las salidas posibles de una subcapa, con `by` distintos para ver quién decide.
fn every_decision(by: usize) -> Vec<Decision> {
    let filter = |permit, hard| Decision::Filter { permit, hard, by };
    vec![
        Decision::NoMatch,
        filter(true, false),
        filter(true, true),
        filter(false, true),
        Decision::Driver { by },
        Decision::Tie(vec![(true, false, by), (false, true, by + 100)]),
        Decision::Tie(vec![(true, true, by), (false, true, by + 100)]),
        Decision::Tie(vec![(true, false, by), (true, true, by + 100)]),
        Decision::Tie(vec![
            (true, false, by),
            (true, true, by + 100),
            (false, true, by + 200),
        ]),
    ]
}

#[test]
fn el_arreglo_no_cambia_lo_que_decide_el_simulador_ni_quien_lo_decide() {
    // Todas las secuencias de hasta 4 subcapas, y en cada una todas las excepciones posibles
    // (cualquier subcapa forzada a permitir, bloquear o dejarlo al driver).
    let forced = [
        Decision::Filter {
            permit: true,
            hard: false,
            by: 999,
        },
        Decision::Filter {
            permit: true,
            hard: true,
            by: 999,
        },
        Decision::Filter {
            permit: false,
            hard: true,
            by: 999,
        },
        Decision::Driver { by: 999 },
    ];
    let mut sequences: Vec<Vec<Decision>> = vec![Vec::new()];
    let mut checked = 0usize;
    for len in 0..=4 {
        for seq in &sequences {
            let list: Vec<&Decision> = seq.iter().collect();
            assert_eq!(
                combine(list.iter().copied()),
                reference_combine(&list),
                "{seq:?}"
            );
            let reach = Reach::new(&list);
            for g in 0..list.len() {
                for f in &forced {
                    let mut changed = list.clone();
                    changed[g] = f;
                    assert_eq!(
                        reach.verdict_with(g, f),
                        reference_combine(&changed).0,
                        "{seq:?}, la subcapa {g} forzada a {f:?}"
                    );
                }
            }
            checked += 1;
        }
        if len < 4 {
            sequences = sequences
                .iter()
                .flat_map(|seq| {
                    every_decision(seq.len()).into_iter().map(move |d| {
                        let mut next = seq.clone();
                        next.push(d);
                        next
                    })
                })
                .collect();
        }
    }
    assert!(checked > 6_000, "{checked}");
}

/// Auditoría de la fase 2, `F-c6a9de500f`: cada combinación distinta de datos que no se saben
/// creaba un grupo, y cada grupo copiaba el nombre (o la clave) de la subcapa, sin tope de
/// grupos.
#[test]
fn los_grupos_de_excepciones_tienen_tope_y_no_copian_claves_enormes() {
    const MANY: u64 = 200;
    let key = Key::Unknown("s".repeat(1 << 16));
    let filters = (0..MANY)
        .map(|i| {
            let mut f = filter(i + 1, ActionType::Block, 0, HIGH, 8);
            f.sublayer_key = key.clone();
            with(
                f,
                Condition {
                    field: Key::Unknown(format!("campo {i}")),
                    match_type: MatchType::Equal,
                    value: ConditionValue::U16(1),
                },
            )
        })
        .collect();
    let sim = simulate(&snapshot(Vec::new(), filters), &java());
    assert!(
        sim.exceptions.len() <= 36,
        "{} grupos",
        sim.exceptions.len()
    );
    assert_eq!(sim.exceptions.iter().map(|e| e.count).sum::<usize>(), 200);
    for example in sim.exceptions.iter().flat_map(|e| &e.examples) {
        assert!(example.sublayer.chars().count() <= 513);
    }
    assert!(sim.sublayers.iter().all(|s| s.name.chars().count() <= 513));
}
