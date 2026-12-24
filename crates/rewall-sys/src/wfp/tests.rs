//! Tests del módulo `wfp` que no necesitan administrador: las constantes del modelo frente a las
//! del crate `windows`, la conversión de estructuras de WFP hechas a mano y los errores. Leer la
//! WFP real se prueba en `tests/admin/` (crate `rewall-tests`, feature `admin-tests`).

use std::net::{Ipv4Addr, Ipv6Addr};
use std::ptr::null_mut;

use rewall_model::flags::{filter, provider, sublayer};
use rewall_model::{
    ActionType, ConditionValue, Direction, Guid, Key, MatchType, NetEvent, NetEventKind, Provider,
    RequestedWeight, action, known_name, layer, wellknown as wk,
};
use windows::Win32::Foundation::{HLOCAL, LocalFree};
use windows::Win32::NetworkManagement::WindowsFilteringPlatform as api;
use windows::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FWP_BYTE_ARRAY6, FWP_BYTE_ARRAY16, FWP_BYTE_BLOB, FWP_CONDITION_VALUE0, FWP_CONDITION_VALUE0_0,
    FWP_DATA_TYPE, FWP_RANGE0, FWP_V4_ADDR_AND_MASK, FWP_V6_ADDR_AND_MASK, FWP_VALUE0,
    FWP_VALUE0_0, FWPM_ACTION0, FWPM_ACTION0_0, FWPM_DISPLAY_DATA0, FWPM_FILTER_CONDITION0,
    FWPM_FILTER_FLAGS, FWPM_FILTER0, FWPM_LAYER0, FWPM_PROVIDER0, FWPM_SUBLAYER0,
};
use windows::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows::Win32::Security::{GetSecurityDescriptorLength, PSECURITY_DESCRIPTOR, SID};
use windows::core::{GUID, PCWSTR, PWSTR};

use super::convert::{Budget, OverBudget};
use super::{Engine, MAX_SNAPSHOT_BYTES, WfpError, convert, is_elevated};

// --- Constantes del modelo frente a las del crate `windows` ---------------------------------

/// Comprueba que cada GUID de `rewall_model::wellknown` (generado de `fwpmu.h`) es el mismo que
/// el del crate `windows`, y que la tabla de nombres lo traduce de vuelta. Devuelve los nombres.
macro_rules! same_guids {
    ($($name:ident),* $(,)?) => {{
        let mut names: Vec<&str> = Vec::new();
        $(
            assert_eq!(wk::$name, convert::guid(&api::$name), stringify!($name));
            assert_eq!(known_name(wk::$name), Some(stringify!($name)));
            names.push(stringify!($name));
        )*
        names
    }};
}

/// Los GUID conocidos (capas, subcapas, campos de condición, proveedores, callouts…) coinciden
/// con los del crate `windows` 0.101. Son todos los de `wellknown` menos
/// `FWPM_CONDITION_ALE_PACKAGE_FAMILY_NAME` y `FWPM_CONDITION_RPC_OPNUM`, que ese crate no trae.
#[test]
fn los_guid_conocidos_coinciden_con_los_del_crate_windows() {
    let names = same_guids![
        FWPM_LAYER_INBOUND_IPPACKET_V4,
        FWPM_LAYER_INBOUND_IPPACKET_V4_DISCARD,
        FWPM_LAYER_INBOUND_IPPACKET_V6,
        FWPM_LAYER_INBOUND_IPPACKET_V6_DISCARD,
        FWPM_LAYER_OUTBOUND_IPPACKET_V4,
        FWPM_LAYER_OUTBOUND_IPPACKET_V4_DISCARD,
        FWPM_LAYER_OUTBOUND_IPPACKET_V6,
        FWPM_LAYER_OUTBOUND_IPPACKET_V6_DISCARD,
        FWPM_LAYER_IPFORWARD_V4,
        FWPM_LAYER_IPFORWARD_V4_DISCARD,
        FWPM_LAYER_IPFORWARD_V6,
        FWPM_LAYER_IPFORWARD_V6_DISCARD,
        FWPM_LAYER_INBOUND_TRANSPORT_V4,
        FWPM_LAYER_INBOUND_TRANSPORT_V4_DISCARD,
        FWPM_LAYER_INBOUND_TRANSPORT_V6,
        FWPM_LAYER_INBOUND_TRANSPORT_V6_DISCARD,
        FWPM_LAYER_OUTBOUND_TRANSPORT_V4,
        FWPM_LAYER_OUTBOUND_TRANSPORT_V4_DISCARD,
        FWPM_LAYER_OUTBOUND_TRANSPORT_V6,
        FWPM_LAYER_OUTBOUND_TRANSPORT_V6_DISCARD,
        FWPM_LAYER_STREAM_V4,
        FWPM_LAYER_STREAM_V4_DISCARD,
        FWPM_LAYER_STREAM_V6,
        FWPM_LAYER_STREAM_V6_DISCARD,
        FWPM_LAYER_DATAGRAM_DATA_V4,
        FWPM_LAYER_DATAGRAM_DATA_V4_DISCARD,
        FWPM_LAYER_DATAGRAM_DATA_V6,
        FWPM_LAYER_DATAGRAM_DATA_V6_DISCARD,
        FWPM_LAYER_INBOUND_ICMP_ERROR_V4,
        FWPM_LAYER_INBOUND_ICMP_ERROR_V4_DISCARD,
        FWPM_LAYER_INBOUND_ICMP_ERROR_V6,
        FWPM_LAYER_INBOUND_ICMP_ERROR_V6_DISCARD,
        FWPM_LAYER_OUTBOUND_ICMP_ERROR_V4,
        FWPM_LAYER_OUTBOUND_ICMP_ERROR_V4_DISCARD,
        FWPM_LAYER_OUTBOUND_ICMP_ERROR_V6,
        FWPM_LAYER_OUTBOUND_ICMP_ERROR_V6_DISCARD,
        FWPM_LAYER_ALE_RESOURCE_ASSIGNMENT_V4,
        FWPM_LAYER_ALE_RESOURCE_ASSIGNMENT_V4_DISCARD,
        FWPM_LAYER_ALE_RESOURCE_ASSIGNMENT_V6,
        FWPM_LAYER_ALE_RESOURCE_ASSIGNMENT_V6_DISCARD,
        FWPM_LAYER_ALE_AUTH_LISTEN_V4,
        FWPM_LAYER_ALE_AUTH_LISTEN_V4_DISCARD,
        FWPM_LAYER_ALE_AUTH_LISTEN_V6,
        FWPM_LAYER_ALE_AUTH_LISTEN_V6_DISCARD,
        FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
        FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4_DISCARD,
        FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
        FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6_DISCARD,
        FWPM_LAYER_ALE_AUTH_CONNECT_V4,
        FWPM_LAYER_ALE_AUTH_CONNECT_V4_DISCARD,
        FWPM_LAYER_ALE_AUTH_CONNECT_V6,
        FWPM_LAYER_ALE_AUTH_CONNECT_V6_DISCARD,
        FWPM_LAYER_ALE_FLOW_ESTABLISHED_V4,
        FWPM_LAYER_ALE_FLOW_ESTABLISHED_V4_DISCARD,
        FWPM_LAYER_ALE_FLOW_ESTABLISHED_V6,
        FWPM_LAYER_ALE_FLOW_ESTABLISHED_V6_DISCARD,
        FWPM_LAYER_INBOUND_MAC_FRAME_ETHERNET,
        FWPM_LAYER_OUTBOUND_MAC_FRAME_ETHERNET,
        FWPM_LAYER_INBOUND_MAC_FRAME_NATIVE,
        FWPM_LAYER_OUTBOUND_MAC_FRAME_NATIVE,
        FWPM_LAYER_INGRESS_VSWITCH_ETHERNET,
        FWPM_LAYER_EGRESS_VSWITCH_ETHERNET,
        FWPM_LAYER_INGRESS_VSWITCH_TRANSPORT_V4,
        FWPM_LAYER_INGRESS_VSWITCH_TRANSPORT_V6,
        FWPM_LAYER_EGRESS_VSWITCH_TRANSPORT_V4,
        FWPM_LAYER_EGRESS_VSWITCH_TRANSPORT_V6,
        FWPM_LAYER_INBOUND_TRANSPORT_FAST,
        FWPM_LAYER_OUTBOUND_TRANSPORT_FAST,
        FWPM_LAYER_INBOUND_MAC_FRAME_NATIVE_FAST,
        FWPM_LAYER_OUTBOUND_MAC_FRAME_NATIVE_FAST,
        FWPM_LAYER_IPSEC_KM_DEMUX_V4,
        FWPM_LAYER_IPSEC_KM_DEMUX_V6,
        FWPM_LAYER_IPSEC_V4,
        FWPM_LAYER_IPSEC_V6,
        FWPM_LAYER_IKEEXT_V4,
        FWPM_LAYER_IKEEXT_V6,
        FWPM_LAYER_RPC_UM,
        FWPM_LAYER_RPC_EPMAP,
        FWPM_LAYER_RPC_EP_ADD,
        FWPM_LAYER_RPC_PROXY_CONN,
        FWPM_LAYER_RPC_PROXY_IF,
        FWPM_LAYER_KM_AUTHORIZATION,
        FWPM_LAYER_NAME_RESOLUTION_CACHE_V4,
        FWPM_LAYER_NAME_RESOLUTION_CACHE_V6,
        FWPM_LAYER_ALE_RESOURCE_RELEASE_V4,
        FWPM_LAYER_ALE_RESOURCE_RELEASE_V6,
        FWPM_LAYER_ALE_ENDPOINT_CLOSURE_V4,
        FWPM_LAYER_ALE_ENDPOINT_CLOSURE_V6,
        FWPM_LAYER_ALE_CONNECT_REDIRECT_V4,
        FWPM_LAYER_ALE_CONNECT_REDIRECT_V6,
        FWPM_LAYER_ALE_BIND_REDIRECT_V4,
        FWPM_LAYER_ALE_BIND_REDIRECT_V6,
        FWPM_LAYER_STREAM_PACKET_V4,
        FWPM_LAYER_STREAM_PACKET_V6,
        FWPM_LAYER_INBOUND_RESERVED2,
        FWPM_LAYER_OUTBOUND_NETWORK_CONNECTION_POLICY_V4,
        FWPM_LAYER_OUTBOUND_NETWORK_CONNECTION_POLICY_V6,
        FWPM_SUBLAYER_RPC_AUDIT,
        FWPM_SUBLAYER_IPSEC_TUNNEL,
        FWPM_SUBLAYER_UNIVERSAL,
        FWPM_SUBLAYER_LIPS,
        FWPM_SUBLAYER_SECURE_SOCKET,
        FWPM_SUBLAYER_TCP_CHIMNEY_OFFLOAD,
        FWPM_SUBLAYER_INSPECTION,
        FWPM_SUBLAYER_TEREDO,
        FWPM_SUBLAYER_IPSEC_FORWARD_OUTBOUND_TUNNEL,
        FWPM_SUBLAYER_IPSEC_DOSP,
        FWPM_SUBLAYER_TCP_TEMPLATES,
        FWPM_SUBLAYER_IPSEC_SECURITY_REALM,
        FWPM_SUBLAYER_MPSSVC_WSH,
        FWPM_SUBLAYER_MPSSVC_WF,
        FWPM_SUBLAYER_MPSSVC_QUARANTINE,
        FWPM_SUBLAYER_MPSSVC_EDP,
        FWPM_SUBLAYER_MPSSVC_TENANT_RESTRICTIONS,
        FWPM_SUBLAYER_MPSSVC_APP_ISOLATION,
        FWPM_CONDITION_INTERFACE_MAC_ADDRESS,
        FWPM_CONDITION_MAC_LOCAL_ADDRESS,
        FWPM_CONDITION_MAC_REMOTE_ADDRESS,
        FWPM_CONDITION_ETHER_TYPE,
        FWPM_CONDITION_VLAN_ID,
        FWPM_CONDITION_VSWITCH_TENANT_NETWORK_ID,
        FWPM_CONDITION_NDIS_PORT,
        FWPM_CONDITION_NDIS_MEDIA_TYPE,
        FWPM_CONDITION_NDIS_PHYSICAL_MEDIA_TYPE,
        FWPM_CONDITION_L2_FLAGS,
        FWPM_CONDITION_MAC_LOCAL_ADDRESS_TYPE,
        FWPM_CONDITION_MAC_REMOTE_ADDRESS_TYPE,
        FWPM_CONDITION_ALE_PACKAGE_ID,
        FWPM_CONDITION_MAC_SOURCE_ADDRESS,
        FWPM_CONDITION_MAC_DESTINATION_ADDRESS,
        FWPM_CONDITION_MAC_SOURCE_ADDRESS_TYPE,
        FWPM_CONDITION_MAC_DESTINATION_ADDRESS_TYPE,
        FWPM_CONDITION_IP_SOURCE_PORT,
        FWPM_CONDITION_IP_DESTINATION_PORT,
        FWPM_CONDITION_VSWITCH_ID,
        FWPM_CONDITION_VSWITCH_NETWORK_TYPE,
        FWPM_CONDITION_VSWITCH_SOURCE_INTERFACE_ID,
        FWPM_CONDITION_VSWITCH_DESTINATION_INTERFACE_ID,
        FWPM_CONDITION_VSWITCH_SOURCE_VM_ID,
        FWPM_CONDITION_VSWITCH_DESTINATION_VM_ID,
        FWPM_CONDITION_VSWITCH_SOURCE_INTERFACE_TYPE,
        FWPM_CONDITION_VSWITCH_DESTINATION_INTERFACE_TYPE,
        FWPM_CONDITION_ALE_SECURITY_ATTRIBUTE_FQBN_VALUE,
        FWPM_CONDITION_IPSEC_SECURITY_REALM_ID,
        FWPM_CONDITION_ALE_EFFECTIVE_NAME,
        FWPM_CONDITION_IP_LOCAL_ADDRESS,
        FWPM_CONDITION_IP_REMOTE_ADDRESS,
        FWPM_CONDITION_IP_SOURCE_ADDRESS,
        FWPM_CONDITION_IP_DESTINATION_ADDRESS,
        FWPM_CONDITION_IP_LOCAL_ADDRESS_TYPE,
        FWPM_CONDITION_IP_DESTINATION_ADDRESS_TYPE,
        FWPM_CONDITION_IP_NEXTHOP_ADDRESS,
        FWPM_CONDITION_IP_LOCAL_INTERFACE,
        FWPM_CONDITION_IP_ARRIVAL_INTERFACE,
        FWPM_CONDITION_ARRIVAL_INTERFACE_TYPE,
        FWPM_CONDITION_ARRIVAL_TUNNEL_TYPE,
        FWPM_CONDITION_ARRIVAL_INTERFACE_INDEX,
        FWPM_CONDITION_NEXTHOP_SUB_INTERFACE_INDEX,
        FWPM_CONDITION_IP_NEXTHOP_INTERFACE,
        FWPM_CONDITION_NEXTHOP_INTERFACE_TYPE,
        FWPM_CONDITION_NEXTHOP_TUNNEL_TYPE,
        FWPM_CONDITION_NEXTHOP_INTERFACE_INDEX,
        FWPM_CONDITION_ORIGINAL_PROFILE_ID,
        FWPM_CONDITION_CURRENT_PROFILE_ID,
        FWPM_CONDITION_LOCAL_INTERFACE_PROFILE_ID,
        FWPM_CONDITION_ARRIVAL_INTERFACE_PROFILE_ID,
        FWPM_CONDITION_NEXTHOP_INTERFACE_PROFILE_ID,
        FWPM_CONDITION_REAUTHORIZE_REASON,
        FWPM_CONDITION_ORIGINAL_ICMP_TYPE,
        FWPM_CONDITION_IP_PHYSICAL_ARRIVAL_INTERFACE,
        FWPM_CONDITION_IP_PHYSICAL_NEXTHOP_INTERFACE,
        FWPM_CONDITION_INTERFACE_QUARANTINE_EPOCH,
        FWPM_CONDITION_INTERFACE_TYPE,
        FWPM_CONDITION_TUNNEL_TYPE,
        FWPM_CONDITION_IP_FORWARD_INTERFACE,
        FWPM_CONDITION_IP_PROTOCOL,
        FWPM_CONDITION_IP_LOCAL_PORT,
        FWPM_CONDITION_IP_REMOTE_PORT,
        FWPM_CONDITION_EMBEDDED_LOCAL_ADDRESS_TYPE,
        FWPM_CONDITION_EMBEDDED_REMOTE_ADDRESS,
        FWPM_CONDITION_EMBEDDED_PROTOCOL,
        FWPM_CONDITION_EMBEDDED_LOCAL_PORT,
        FWPM_CONDITION_EMBEDDED_REMOTE_PORT,
        FWPM_CONDITION_FLAGS,
        FWPM_CONDITION_DIRECTION,
        FWPM_CONDITION_INTERFACE_INDEX,
        FWPM_CONDITION_SUB_INTERFACE_INDEX,
        FWPM_CONDITION_SOURCE_INTERFACE_INDEX,
        FWPM_CONDITION_SOURCE_SUB_INTERFACE_INDEX,
        FWPM_CONDITION_DESTINATION_INTERFACE_INDEX,
        FWPM_CONDITION_DESTINATION_SUB_INTERFACE_INDEX,
        FWPM_CONDITION_ALE_APP_ID,
        FWPM_CONDITION_ALE_ORIGINAL_APP_ID,
        FWPM_CONDITION_ALE_USER_ID,
        FWPM_CONDITION_ALE_REMOTE_USER_ID,
        FWPM_CONDITION_ALE_REMOTE_MACHINE_ID,
        FWPM_CONDITION_ALE_PROMISCUOUS_MODE,
        FWPM_CONDITION_ALE_SIO_FIREWALL_SYSTEM_PORT,
        FWPM_CONDITION_ALE_REAUTH_REASON,
        FWPM_CONDITION_ALE_NAP_CONTEXT,
        FWPM_CONDITION_KM_AUTH_NAP_CONTEXT,
        FWPM_CONDITION_REMOTE_USER_TOKEN,
        FWPM_CONDITION_RPC_IF_UUID,
        FWPM_CONDITION_RPC_IF_VERSION,
        FWPM_CONDITION_RPC_IF_FLAG,
        FWPM_CONDITION_DCOM_APP_ID,
        FWPM_CONDITION_IMAGE_NAME,
        FWPM_CONDITION_RPC_PROTOCOL,
        FWPM_CONDITION_RPC_AUTH_TYPE,
        FWPM_CONDITION_RPC_AUTH_LEVEL,
        FWPM_CONDITION_SEC_ENCRYPT_ALGORITHM,
        FWPM_CONDITION_SEC_KEY_SIZE,
        FWPM_CONDITION_IP_LOCAL_ADDRESS_V4,
        FWPM_CONDITION_IP_LOCAL_ADDRESS_V6,
        FWPM_CONDITION_PIPE,
        FWPM_CONDITION_IP_REMOTE_ADDRESS_V4,
        FWPM_CONDITION_IP_REMOTE_ADDRESS_V6,
        FWPM_CONDITION_PROCESS_WITH_RPC_IF_UUID,
        FWPM_CONDITION_RPC_EP_VALUE,
        FWPM_CONDITION_RPC_EP_FLAGS,
        FWPM_CONDITION_CLIENT_TOKEN,
        FWPM_CONDITION_RPC_SERVER_NAME,
        FWPM_CONDITION_RPC_SERVER_PORT,
        FWPM_CONDITION_RPC_PROXY_AUTH_TYPE,
        FWPM_CONDITION_CLIENT_CERT_KEY_LENGTH,
        FWPM_CONDITION_CLIENT_CERT_OID,
        FWPM_CONDITION_NET_EVENT_TYPE,
        FWPM_CONDITION_PEER_NAME,
        FWPM_CONDITION_REMOTE_ID,
        FWPM_CONDITION_AUTHENTICATION_TYPE,
        FWPM_CONDITION_KM_TYPE,
        FWPM_CONDITION_KM_MODE,
        FWPM_CONDITION_IPSEC_POLICY_KEY,
        FWPM_CONDITION_QM_MODE,
        FWPM_CONDITION_COMPARTMENT_ID,
        FWPM_CONDITION_RESERVED0,
        FWPM_CONDITION_RESERVED1,
        FWPM_CONDITION_RESERVED2,
        FWPM_CONDITION_RESERVED3,
        FWPM_CONDITION_RESERVED4,
        FWPM_CONDITION_RESERVED5,
        FWPM_CONDITION_RESERVED6,
        FWPM_CONDITION_RESERVED7,
        FWPM_CONDITION_RESERVED8,
        FWPM_CONDITION_RESERVED9,
        FWPM_CONDITION_RESERVED10,
        FWPM_CONDITION_RESERVED11,
        FWPM_CONDITION_RESERVED12,
        FWPM_CONDITION_RESERVED13,
        FWPM_CONDITION_RESERVED14,
        FWPM_CONDITION_RESERVED15,
        FWPM_PROVIDER_IKEEXT,
        FWPM_PROVIDER_IPSEC_DOSP_CONFIG,
        FWPM_PROVIDER_TCP_CHIMNEY_OFFLOAD,
        FWPM_PROVIDER_TCP_TEMPLATES,
        FWPM_PROVIDER_MPSSVC_WSH,
        FWPM_PROVIDER_MPSSVC_WF,
        FWPM_PROVIDER_MPSSVC_EDP,
        FWPM_PROVIDER_MPSSVC_TENANT_RESTRICTIONS,
        FWPM_PROVIDER_MPSSVC_APP_ISOLATION,
        FWPM_CALLOUT_IPSEC_INBOUND_TRANSPORT_V4,
        FWPM_CALLOUT_IPSEC_INBOUND_TRANSPORT_V6,
        FWPM_CALLOUT_IPSEC_OUTBOUND_TRANSPORT_V4,
        FWPM_CALLOUT_IPSEC_OUTBOUND_TRANSPORT_V6,
        FWPM_CALLOUT_IPSEC_INBOUND_TUNNEL_V4,
        FWPM_CALLOUT_IPSEC_INBOUND_TUNNEL_V6,
        FWPM_CALLOUT_IPSEC_OUTBOUND_TUNNEL_V4,
        FWPM_CALLOUT_IPSEC_OUTBOUND_TUNNEL_V6,
        FWPM_CALLOUT_IPSEC_FORWARD_INBOUND_TUNNEL_V4,
        FWPM_CALLOUT_IPSEC_FORWARD_INBOUND_TUNNEL_V6,
        FWPM_CALLOUT_IPSEC_FORWARD_OUTBOUND_TUNNEL_V4,
        FWPM_CALLOUT_IPSEC_FORWARD_OUTBOUND_TUNNEL_V6,
        FWPM_CALLOUT_IPSEC_INBOUND_INITIATE_SECURE_V4,
        FWPM_CALLOUT_IPSEC_INBOUND_INITIATE_SECURE_V6,
        FWPM_CALLOUT_IPSEC_INBOUND_TUNNEL_ALE_ACCEPT_V4,
        FWPM_CALLOUT_IPSEC_INBOUND_TUNNEL_ALE_ACCEPT_V6,
        FWPM_CALLOUT_IPSEC_ALE_CONNECT_V4,
        FWPM_CALLOUT_IPSEC_ALE_CONNECT_V6,
        FWPM_CALLOUT_IPSEC_DOSP_FORWARD_V6,
        FWPM_CALLOUT_IPSEC_DOSP_FORWARD_V4,
        FWPM_CALLOUT_WFP_TRANSPORT_LAYER_V4_SILENT_DROP,
        FWPM_CALLOUT_WFP_TRANSPORT_LAYER_V6_SILENT_DROP,
        FWPM_CALLOUT_TCP_CHIMNEY_CONNECT_LAYER_V4,
        FWPM_CALLOUT_TCP_CHIMNEY_CONNECT_LAYER_V6,
        FWPM_CALLOUT_TCP_CHIMNEY_ACCEPT_LAYER_V4,
        FWPM_CALLOUT_TCP_CHIMNEY_ACCEPT_LAYER_V6,
        FWPM_CALLOUT_SET_OPTIONS_AUTH_CONNECT_LAYER_V4,
        FWPM_CALLOUT_SET_OPTIONS_AUTH_CONNECT_LAYER_V6,
        FWPM_CALLOUT_SET_OPTIONS_AUTH_RECV_ACCEPT_LAYER_V4,
        FWPM_CALLOUT_SET_OPTIONS_AUTH_RECV_ACCEPT_LAYER_V6,
        FWPM_CALLOUT_RESERVED_AUTH_CONNECT_LAYER_V4,
        FWPM_CALLOUT_RESERVED_AUTH_CONNECT_LAYER_V6,
        FWPM_CALLOUT_TEREDO_ALE_RESOURCE_ASSIGNMENT_V6,
        FWPM_CALLOUT_EDGE_TRAVERSAL_ALE_RESOURCE_ASSIGNMENT_V4,
        FWPM_CALLOUT_TEREDO_ALE_LISTEN_V6,
        FWPM_CALLOUT_EDGE_TRAVERSAL_ALE_LISTEN_V4,
        FWPM_CALLOUT_TCP_TEMPLATES_CONNECT_LAYER_V4,
        FWPM_CALLOUT_TCP_TEMPLATES_CONNECT_LAYER_V6,
        FWPM_CALLOUT_TCP_TEMPLATES_ACCEPT_LAYER_V4,
        FWPM_CALLOUT_TCP_TEMPLATES_ACCEPT_LAYER_V6,
        FWPM_CALLOUT_POLICY_SILENT_MODE_AUTH_CONNECT_LAYER_V4,
        FWPM_CALLOUT_POLICY_SILENT_MODE_AUTH_CONNECT_LAYER_V6,
        FWPM_CALLOUT_POLICY_SILENT_MODE_AUTH_RECV_ACCEPT_LAYER_V4,
        FWPM_CALLOUT_POLICY_SILENT_MODE_AUTH_RECV_ACCEPT_LAYER_V6,
        FWPM_CALLOUT_HTTP_TEMPLATE_SSL_HANDSHAKE,
        FWPM_CALLOUT_OUTBOUND_NETWORK_CONNECTION_POLICY_LAYER_V4,
        FWPM_CALLOUT_OUTBOUND_NETWORK_CONNECTION_POLICY_LAYER_V6,
        FWPM_CALLOUT_BUILT_IN_RESERVED_1,
        FWPM_CALLOUT_BUILT_IN_RESERVED_2,
        FWPM_CALLOUT_BUILT_IN_RESERVED_3,
        FWPM_CALLOUT_BUILT_IN_RESERVED_4,
        FWPM_PROVIDER_CONTEXT_SECURE_SOCKET_AUTHIP,
        FWPM_PROVIDER_CONTEXT_SECURE_SOCKET_IPSEC,
        FWPM_KEYING_MODULE_IKE,
        FWPM_KEYING_MODULE_AUTHIP,
        FWPM_KEYING_MODULE_IKEV2,
    ];
    assert_eq!(names.len(), 316);
    // Todas las capas de la tabla de ReWALL están entre las comprobadas.
    for known in layer::LAYERS {
        assert!(names.contains(&known.name), "{}", known.name);
        assert_eq!(known_name(known.key), Some(known.name));
    }
}

#[test]
fn las_flags_coinciden_con_las_del_crate_windows() {
    let pairs = [
        (filter::PERSISTENT, api::FWPM_FILTER_FLAG_PERSISTENT.0),
        (filter::BOOTTIME, api::FWPM_FILTER_FLAG_BOOTTIME.0),
        (
            filter::HAS_PROVIDER_CONTEXT,
            api::FWPM_FILTER_FLAG_HAS_PROVIDER_CONTEXT.0,
        ),
        (
            filter::CLEAR_ACTION_RIGHT,
            api::FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT.0,
        ),
        (
            filter::PERMIT_IF_CALLOUT_UNREGISTERED,
            api::FWPM_FILTER_FLAG_PERMIT_IF_CALLOUT_UNREGISTERED.0,
        ),
        (filter::DISABLED, api::FWPM_FILTER_FLAG_DISABLED.0),
        (filter::INDEXED, api::FWPM_FILTER_FLAG_INDEXED.0),
        (
            filter::HAS_SECURITY_REALM_PROVIDER_CONTEXT,
            api::FWPM_FILTER_FLAG_HAS_SECURITY_REALM_PROVIDER_CONTEXT,
        ),
        (filter::SYSTEMOS_ONLY, api::FWPM_FILTER_FLAG_SYSTEMOS_ONLY),
        (filter::GAMEOS_ONLY, api::FWPM_FILTER_FLAG_GAMEOS_ONLY),
        (filter::SILENT_MODE, api::FWPM_FILTER_FLAG_SILENT_MODE),
        (
            filter::IPSEC_NO_ACQUIRE_INITIATE,
            api::FWPM_FILTER_FLAG_IPSEC_NO_ACQUIRE_INITIATE,
        ),
        (filter::RESERVED0, api::FWPM_FILTER_FLAG_RESERVED0),
        (filter::RESERVED1, api::FWPM_FILTER_FLAG_RESERVED1),
        // `FWPM_FILTER_FLAG_RESERVED2` (0x4000, SDK 26100) no está en el crate `windows` 0.101.
        (provider::PERSISTENT, api::FWPM_PROVIDER_FLAG_PERSISTENT),
        (provider::DISABLED, api::FWPM_PROVIDER_FLAG_DISABLED),
        (sublayer::PERSISTENT, api::FWPM_SUBLAYER_FLAG_PERSISTENT),
    ];
    for (i, (model, windows)) in pairs.iter().enumerate() {
        assert_eq!(model, windows, "pareja {i}");
    }
}

#[test]
fn los_tipos_de_accion_coinciden_con_los_del_crate_windows() {
    assert_eq!(
        action::raw::FLAG_TERMINATING,
        api::FWP_ACTION_FLAG_TERMINATING
    );
    assert_eq!(
        action::raw::FLAG_NON_TERMINATING,
        api::FWP_ACTION_FLAG_NON_TERMINATING
    );
    assert_eq!(action::raw::FLAG_CALLOUT, api::FWP_ACTION_FLAG_CALLOUT);
    let pairs = [
        (ActionType::Block, api::FWP_ACTION_BLOCK),
        (ActionType::Permit, api::FWP_ACTION_PERMIT),
        (
            ActionType::CalloutTerminating,
            api::FWP_ACTION_CALLOUT_TERMINATING,
        ),
        (
            ActionType::CalloutInspection,
            api::FWP_ACTION_CALLOUT_INSPECTION,
        ),
        (ActionType::CalloutUnknown, api::FWP_ACTION_CALLOUT_UNKNOWN),
        (ActionType::Continue, api::FWP_ACTION_CONTINUE),
        (ActionType::None, api::FWP_ACTION_NONE),
        (ActionType::NoneNoMatch, api::FWP_ACTION_NONE_NO_MATCH),
    ];
    for (model, windows) in pairs {
        assert_eq!(model.raw(), Some(windows.0), "{model:?}");
        assert_eq!(ActionType::from_raw(windows.0), model);
    }
}

#[test]
fn los_tipos_de_comparacion_coinciden_con_los_del_crate_windows() {
    let pairs = [
        (MatchType::Equal, api::FWP_MATCH_EQUAL),
        (MatchType::Greater, api::FWP_MATCH_GREATER),
        (MatchType::Less, api::FWP_MATCH_LESS),
        (MatchType::GreaterOrEqual, api::FWP_MATCH_GREATER_OR_EQUAL),
        (MatchType::LessOrEqual, api::FWP_MATCH_LESS_OR_EQUAL),
        (MatchType::Range, api::FWP_MATCH_RANGE),
        (MatchType::FlagsAllSet, api::FWP_MATCH_FLAGS_ALL_SET),
        (MatchType::FlagsAnySet, api::FWP_MATCH_FLAGS_ANY_SET),
        (MatchType::FlagsNoneSet, api::FWP_MATCH_FLAGS_NONE_SET),
        (
            MatchType::EqualCaseInsensitive,
            api::FWP_MATCH_EQUAL_CASE_INSENSITIVE,
        ),
        (MatchType::NotEqual, api::FWP_MATCH_NOT_EQUAL),
        (MatchType::Prefix, api::FWP_MATCH_PREFIX),
        (MatchType::NotPrefix, api::FWP_MATCH_NOT_PREFIX),
    ];
    for (model, windows) in pairs {
        let raw = u32::try_from(windows.0).expect("no es negativo");
        assert_eq!(MatchType::from_raw(raw), model);
    }
    let max = u32::try_from(api::FWP_MATCH_TYPE_MAX.0).expect("no es negativo");
    assert_eq!(
        MatchType::from_raw(max),
        MatchType::Unknown(max.to_string())
    );
}

// --- Conversión de estructuras de WFP hechas a mano ------------------------------------------

/// UTF-16 terminado en cero.
fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(Some(0)).collect()
}

fn pwstr(buffer: &mut [u16]) -> PWSTR {
    PWSTR(buffer.as_mut_ptr())
}

fn api_guid(value: u128) -> GUID {
    GUID::from_u128(value)
}

/// El presupuesto entero de una lectura.
fn budget() -> Budget {
    Budget::new(MAX_SNAPSHOT_BYTES)
}

fn model_key(value: u128) -> Key {
    Key::Guid(Guid::from_u128(value))
}

fn condition_value(data_type: FWP_DATA_TYPE, value: FWP_CONDITION_VALUE0_0) -> ConditionValue {
    let v = FWP_CONDITION_VALUE0 {
        r#type: data_type,
        Anonymous: value,
    };
    // SAFETY: el valor se ha construido aquí con el miembro que indica el tipo, y sus punteros
    // apuntan a datos vivos del test.
    unsafe { convert::condition_value(&v, &mut budget()).expect("cabe en el presupuesto") }
}

/// Un descriptor de seguridad autorrelativo hecho por Windows a partir de su SDDL.
fn security_descriptor(sddl: &str) -> Vec<u8> {
    let text = wide(sddl);
    let mut sd = PSECURITY_DESCRIPTOR::default();
    let mut size = 0u32;
    // SAFETY: cadena terminada en cero y salidas válidas; la memoria se libera abajo.
    unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            PCWSTR(text.as_ptr()),
            SDDL_REVISION_1,
            &mut sd,
            Some(&mut size),
        )
    }
    .expect("SDDL válido");
    // SAFETY: Windows acaba de crear el descriptor; `size` es su tamaño.
    let bytes = unsafe { std::slice::from_raw_parts(sd.0.cast::<u8>(), size as usize) }.to_vec();
    // SAFETY: lo reservó `ConvertStringSecurityDescriptorToSecurityDescriptorW`, que pide
    // liberarlo con `LocalFree`.
    unsafe { LocalFree(Some(HLOCAL(sd.0))) };
    bytes
}

#[test]
fn valores_de_condicion_de_todos_los_tipos() {
    use ConditionValue as V;
    use FWP_CONDITION_VALUE0_0 as U;

    assert_eq!(condition_value(api::FWP_EMPTY, U { uint8: 0 }), V::Empty);
    assert_eq!(condition_value(api::FWP_UINT8, U { uint8: 6 }), V::U8(6));
    assert_eq!(
        condition_value(api::FWP_UINT16, U { uint16: 443 }),
        V::U16(443)
    );
    // Una dirección IPv4 suelta, en orden de host (como la escribe netsh: 192.168.1.0).
    assert_eq!(
        condition_value(
            api::FWP_UINT32,
            U {
                uint32: 0xC0A8_0100
            }
        ),
        V::U32(0xC0A8_0100)
    );
    let mut big = u64::MAX;
    assert_eq!(
        condition_value(api::FWP_UINT64, U { uint64: &mut big }),
        V::U64(u64::MAX)
    );
    assert_eq!(condition_value(api::FWP_INT8, U { int8: -5 }), V::I8(-5));
    assert_eq!(
        condition_value(api::FWP_INT16, U { int16: -300 }),
        V::I16(-300)
    );
    assert_eq!(
        condition_value(api::FWP_INT32, U { int32: -70000 }),
        V::I32(-70000)
    );
    let mut negative = -1i64;
    assert_eq!(
        condition_value(
            api::FWP_INT64,
            U {
                int64: &mut negative
            }
        ),
        V::I64(-1)
    );
    assert_eq!(
        condition_value(api::FWP_FLOAT, U { float32: 1.5 }),
        V::F32(1.5)
    );
    let mut double = -2.25f64;
    assert_eq!(
        condition_value(
            api::FWP_DOUBLE,
            U {
                double64: &mut double
            }
        ),
        V::F64(-2.25)
    );

    let v6: Ipv6Addr = "ff02::1:3".parse().unwrap();
    let mut array16 = FWP_BYTE_ARRAY16 {
        byteArray16: v6.octets(),
    };
    assert_eq!(
        condition_value(
            api::FWP_BYTE_ARRAY16_TYPE,
            U {
                byteArray16: &mut array16
            }
        ),
        V::ByteArray16(v6.octets())
    );
    let mut array6 = FWP_BYTE_ARRAY6 {
        byteArray6: [0, 0x11, 0x22, 0x33, 0x44, 0x55],
    };
    assert_eq!(
        condition_value(
            api::FWP_BYTE_ARRAY6_TYPE,
            U {
                byteArray6: &mut array6
            }
        ),
        V::ByteArray6([0, 0x11, 0x22, 0x33, 0x44, 0x55])
    );

    // El `ALE_APP_ID`: la ruta NT en UTF-16LE con su cero final, byte a byte.
    let mut app: Vec<u8> = wide(r"\device\harddiskvolume3\x.exe")
        .iter()
        .flat_map(|u| u.to_le_bytes())
        .collect();
    let app_bytes = app.clone();
    let mut app_blob = FWP_BYTE_BLOB {
        size: u32::try_from(app.len()).unwrap(),
        data: app.as_mut_ptr(),
    };
    let value = condition_value(
        api::FWP_BYTE_BLOB_TYPE,
        U {
            byteBlob: &mut app_blob,
        },
    );
    assert_eq!(value, V::Blob(app_bytes));
    assert_eq!(
        value.blob_as_utf16().as_deref(),
        Some(r"\device\harddiskvolume3\x.exe")
    );
    let mut empty_blob = FWP_BYTE_BLOB {
        size: 0,
        data: null_mut(),
    };
    assert_eq!(
        condition_value(
            api::FWP_BYTE_BLOB_TYPE,
            U {
                byteBlob: &mut empty_blob
            }
        ),
        V::Blob(Vec::new())
    );

    let mut name = wide("Servicio de prueba");
    assert_eq!(
        condition_value(
            api::FWP_UNICODE_STRING_TYPE,
            U {
                unicodeString: pwstr(&mut name)
            }
        ),
        V::String("Servicio de prueba".to_owned())
    );

    let mut v4 = FWP_V4_ADDR_AND_MASK {
        addr: 0xC000_0200,
        mask: 0xFFFF_FF00,
    };
    assert_eq!(
        condition_value(
            api::FWP_V4_ADDR_MASK,
            U {
                v4AddrMask: &mut v4
            }
        ),
        V::V4AddrMask {
            addr: Ipv4Addr::new(192, 0, 2, 0),
            mask: Ipv4Addr::new(255, 255, 255, 0),
        }
    );
    let doc: Ipv6Addr = "2001:db8::".parse().unwrap();
    let mut v6_mask = FWP_V6_ADDR_AND_MASK {
        addr: doc.octets(),
        prefixLength: 32,
    };
    assert_eq!(
        condition_value(
            api::FWP_V6_ADDR_MASK,
            U {
                v6AddrMask: &mut v6_mask
            }
        ),
        V::V6AddrMask {
            addr: doc,
            prefix_len: 32,
        }
    );
    // Un prefijo imposible no se inventa: desconocido, como en netsh.
    v6_mask.prefixLength = 129;
    assert_eq!(
        condition_value(
            api::FWP_V6_ADDR_MASK,
            U {
                v6AddrMask: &mut v6_mask
            }
        ),
        V::Unknown {
            data_type: "FWP_V6_ADDR_MASK".to_owned(),
            raw: String::new(),
        }
    );

    let mut range = FWP_RANGE0 {
        valueLow: FWP_VALUE0 {
            r#type: api::FWP_UINT16,
            Anonymous: FWP_VALUE0_0 { uint16: 49152 },
        },
        valueHigh: FWP_VALUE0 {
            r#type: api::FWP_UINT16,
            Anonymous: FWP_VALUE0_0 { uint16: 65535 },
        },
    };
    assert_eq!(
        condition_value(
            api::FWP_RANGE_TYPE,
            U {
                rangeValue: &mut range
            }
        ),
        V::Range {
            low: Box::new(V::U16(49152)),
            high: Box::new(V::U16(65535)),
        }
    );
}

#[test]
fn sid_y_descriptor_de_seguridad_como_texto() {
    use ConditionValue as V;
    use FWP_CONDITION_VALUE0_0 as U;

    // S-1-5-18 (LocalSystem): revisión 1, una subautoridad, autoridad NT (5) y 18.
    let mut sid_bytes: [u32; 3] = [0; 3];
    let raw: [u8; 12] = [1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0];
    // SAFETY: se copian 12 bytes en un búfer de 12 bytes alineado a 4, como pide `SID`.
    unsafe {
        std::ptr::copy_nonoverlapping(raw.as_ptr(), sid_bytes.as_mut_ptr().cast::<u8>(), 12);
    }
    assert_eq!(
        condition_value(
            api::FWP_SID,
            U {
                sid: sid_bytes.as_mut_ptr().cast::<SID>()
            }
        ),
        V::Sid("S-1-5-18".to_owned())
    );
    // Un SID con una revisión que no existe no se convierte.
    let mut bad_sid: [u32; 3] = [0; 3];
    let raw_bad: [u8; 12] = [9, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0];
    // SAFETY: igual que arriba.
    unsafe {
        std::ptr::copy_nonoverlapping(raw_bad.as_ptr(), bad_sid.as_mut_ptr().cast::<u8>(), 12);
    }
    assert_eq!(
        condition_value(
            api::FWP_SID,
            U {
                sid: bad_sid.as_mut_ptr().cast::<SID>()
            }
        ),
        V::Unknown {
            data_type: "FWP_SID".to_owned(),
            raw: String::new(),
        }
    );

    // El de `FWPM_CONDITION_ALE_USER_ID` de una regla del Firewall: ida y vuelta por SDDL.
    let sddl = "O:LSD:(A;;CC;;;S-1-5-21-1-2-3-1001)";
    let mut sd = security_descriptor(sddl);
    let mut blob = FWP_BYTE_BLOB {
        size: u32::try_from(sd.len()).unwrap(),
        data: sd.as_mut_ptr(),
    };
    assert_eq!(
        condition_value(api::FWP_SECURITY_DESCRIPTOR_TYPE, U { sd: &mut blob }),
        V::SecurityDescriptor(sddl.to_owned())
    );
    // Recortado, no cabe lo que dice tener: no se lee fuera del blob.
    // SAFETY: el descriptor está en `sd`, vivo.
    let full = unsafe { GetSecurityDescriptorLength(PSECURITY_DESCRIPTOR(sd.as_mut_ptr().cast())) };
    assert_eq!(full as usize, sd.len());
    blob.size = full - 4;
    assert_eq!(
        condition_value(api::FWP_SECURITY_DESCRIPTOR_TYPE, U { sd: &mut blob }),
        V::Unknown {
            data_type: "FWP_SECURITY_DESCRIPTOR_TYPE".to_owned(),
            raw: String::new(),
        }
    );
}

#[test]
fn lo_que_no_se_puede_leer_queda_como_desconocido() {
    use ConditionValue as V;
    use FWP_CONDITION_VALUE0_0 as U;
    let unknown = |data_type: &str| V::Unknown {
        data_type: data_type.to_owned(),
        raw: String::new(),
    };

    // Punteros nulos donde tendría que haber un valor.
    assert_eq!(
        condition_value(api::FWP_UINT64, U { uint64: null_mut() }),
        unknown("FWP_UINT64")
    );
    assert_eq!(
        condition_value(
            api::FWP_BYTE_BLOB_TYPE,
            U {
                byteBlob: null_mut()
            }
        ),
        unknown("FWP_BYTE_BLOB_TYPE")
    );
    assert_eq!(
        condition_value(api::FWP_SID, U { sid: null_mut() }),
        unknown("FWP_SID")
    );
    assert_eq!(
        condition_value(
            api::FWP_UNICODE_STRING_TYPE,
            U {
                unicodeString: PWSTR::null()
            }
        ),
        unknown("FWP_UNICODE_STRING_TYPE")
    );
    assert_eq!(
        condition_value(
            api::FWP_RANGE_TYPE,
            U {
                rangeValue: null_mut()
            }
        ),
        unknown("FWP_RANGE_TYPE")
    );
    // Los de token no se interpretan.
    assert_eq!(
        condition_value(
            api::FWP_TOKEN_INFORMATION_TYPE,
            U {
                tokenInformation: null_mut()
            }
        ),
        unknown("FWP_TOKEN_INFORMATION_TYPE")
    );
    // Un tipo que no existe todavía: su número.
    assert_eq!(
        condition_value(FWP_DATA_TYPE(0x200), U { uint32: 7 }),
        unknown("512")
    );
    // Los tipos de rango y máscara dentro de un `FWP_VALUE0` (un extremo de un rango) no
    // existen: desconocidos.
    let mut range = FWP_RANGE0 {
        valueLow: FWP_VALUE0 {
            r#type: api::FWP_V4_ADDR_MASK,
            Anonymous: FWP_VALUE0_0 { uint32: 0 },
        },
        valueHigh: FWP_VALUE0 {
            r#type: api::FWP_RANGE_TYPE,
            Anonymous: FWP_VALUE0_0 { uint32: 0 },
        },
    };
    assert_eq!(
        condition_value(
            api::FWP_RANGE_TYPE,
            U {
                rangeValue: &mut range
            }
        ),
        V::Range {
            low: Box::new(unknown("FWP_V4_ADDR_MASK")),
            high: Box::new(unknown("FWP_RANGE_TYPE")),
        }
    );
}

const FILTER_KEY: u128 = 0x1111_1111_2222_3333_4444_5555_6666_7777;
const PROVIDER_KEY: u128 = 0x3d4d_005d_b15a_424e_adae_662b_52d7_3c33;
const SUBLAYER_KEY: u128 = 0xeb20_8613_0b6b_4415_b97c_e7de_b022_a719;
const CALLOUT_KEY: u128 = 0xaaaa_bbbb_cccc_dddd_eeee_ffff_0000_1111;

#[test]
fn un_filtro_completo() {
    let mut name = wide("Bloquear x.exe");
    let mut description = wide("Filtro de prueba");
    let mut provider_key = api_guid(PROVIDER_KEY);
    let mut weight = 0x0F00_0000_0000_0001u64;
    let mut effective = 0x8F00_0000_0000_0001u64;
    let mut conditions = [
        FWPM_FILTER_CONDITION0 {
            fieldKey: api::FWPM_CONDITION_IP_PROTOCOL,
            matchType: api::FWP_MATCH_EQUAL,
            conditionValue: FWP_CONDITION_VALUE0 {
                r#type: api::FWP_UINT8,
                Anonymous: FWP_CONDITION_VALUE0_0 { uint8: 6 },
            },
        },
        FWPM_FILTER_CONDITION0 {
            fieldKey: api::FWPM_CONDITION_IP_REMOTE_PORT,
            matchType: api::FWP_MATCH_TYPE(42),
            conditionValue: FWP_CONDITION_VALUE0 {
                r#type: api::FWP_UINT16,
                Anonymous: FWP_CONDITION_VALUE0_0 { uint16: 443 },
            },
        },
    ];
    let f = FWPM_FILTER0 {
        filterKey: api_guid(FILTER_KEY),
        displayData: FWPM_DISPLAY_DATA0 {
            name: pwstr(&mut name),
            description: pwstr(&mut description),
        },
        flags: FWPM_FILTER_FLAGS(filter::PERSISTENT | filter::CLEAR_ACTION_RIGHT | 0x8000),
        providerKey: &mut provider_key,
        layerKey: api::FWPM_LAYER_ALE_AUTH_CONNECT_V4,
        subLayerKey: api_guid(SUBLAYER_KEY),
        weight: FWP_VALUE0 {
            r#type: api::FWP_UINT64,
            Anonymous: FWP_VALUE0_0 {
                uint64: &mut weight,
            },
        },
        numFilterConditions: 2,
        filterCondition: conditions.as_mut_ptr(),
        action: FWPM_ACTION0 {
            r#type: api::FWP_ACTION_BLOCK,
            Anonymous: FWPM_ACTION0_0 {
                calloutKey: api_guid(CALLOUT_KEY),
            },
        },
        filterId: 90255,
        effectiveWeight: FWP_VALUE0 {
            r#type: api::FWP_UINT64,
            Anonymous: FWP_VALUE0_0 {
                uint64: &mut effective,
            },
        },
        ..FWPM_FILTER0::default()
    };
    // SAFETY: todos los punteros apuntan a datos vivos de este test.
    let model = unsafe { convert::filter(&f, &mut budget()).expect("cabe en el presupuesto") };
    assert_eq!(model.filter_id, 90255);
    assert_eq!(model.key, model_key(FILTER_KEY));
    assert_eq!(model.name, "Bloquear x.exe");
    assert_eq!(model.description, "Filtro de prueba");
    assert_eq!(
        model.flags.bits,
        filter::PERSISTENT | filter::CLEAR_ACTION_RIGHT | 0x8000
    );
    assert!(model.flags.unknown.is_empty());
    assert_eq!(model.provider_key, Some(model_key(PROVIDER_KEY)));
    assert_eq!(model.layer_key, wk::FWPM_LAYER_ALE_AUTH_CONNECT_V4);
    assert_eq!(model.sublayer_key, model_key(SUBLAYER_KEY));
    assert_eq!(model.weight, RequestedWeight::Exact(0x0F00_0000_0000_0001));
    assert_eq!(model.effective_weight, 0x8F00_0000_0000_0001);
    // Un block no lleva callout, aunque la unión tenga algo.
    assert_eq!(model.action.action_type, ActionType::Block);
    assert_eq!(model.action.callout_key, None);
    assert_eq!(model.conditions.len(), 2);
    assert_eq!(model.conditions[0].field, wk::FWPM_CONDITION_IP_PROTOCOL);
    assert_eq!(model.conditions[0].match_type, MatchType::Equal);
    assert_eq!(model.conditions[0].value, ConditionValue::U8(6));
    assert_eq!(model.conditions[1].field, wk::FWPM_CONDITION_IP_REMOTE_PORT);
    assert_eq!(
        model.conditions[1].match_type,
        MatchType::Unknown("42".to_owned())
    );
    assert_eq!(model.conditions[1].value, ConditionValue::U16(443));
}

#[test]
fn pesos_callouts_y_campos_vacios_de_un_filtro() {
    let base = FWPM_FILTER0 {
        filterKey: api_guid(FILTER_KEY),
        layerKey: api::FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
        subLayerKey: api::FWPM_SUBLAYER_UNIVERSAL,
        action: FWPM_ACTION0 {
            r#type: api::FWP_ACTION_CALLOUT_TERMINATING,
            Anonymous: FWPM_ACTION0_0 {
                calloutKey: api_guid(CALLOUT_KEY),
            },
        },
        // Peso automático (`FWP_EMPTY`) y sin peso efectivo: los de `default()`.
        ..FWPM_FILTER0::default()
    };
    // SAFETY: sin punteros (nombres, proveedor y condiciones nulos).
    let model = unsafe { convert::filter(&base, &mut budget()).expect("cabe en el presupuesto") };
    assert_eq!(model.name, "");
    assert_eq!(model.description, "");
    assert_eq!(model.provider_key, None);
    assert_eq!(model.weight, RequestedWeight::Auto);
    assert_eq!(model.effective_weight, 0);
    assert!(model.conditions.is_empty());
    assert_eq!(model.sublayer_key, wk::FWPM_SUBLAYER_UNIVERSAL);
    assert_eq!(model.action.action_type, ActionType::CalloutTerminating);
    assert_eq!(model.action.callout_key, Some(model_key(CALLOUT_KEY)));

    // Rango de peso (`FWP_UINT8`) y una acción que no existe.
    let ranged = FWPM_FILTER0 {
        weight: FWP_VALUE0 {
            r#type: api::FWP_UINT8,
            Anonymous: FWP_VALUE0_0 { uint8: 8 },
        },
        action: FWPM_ACTION0 {
            r#type: api::FWP_ACTION_TYPE(0x4009),
            ..base.action
        },
        // Condiciones que dicen ser 3 pero sin array: ninguna, sin leer nada.
        numFilterConditions: 3,
        ..base
    };
    // SAFETY: sin punteros.
    let model = unsafe { convert::filter(&ranged, &mut budget()).expect("cabe en el presupuesto") };
    assert_eq!(model.weight, RequestedWeight::Range(8));
    assert_eq!(
        model.action.action_type,
        ActionType::Unknown("0x4009".to_owned())
    );
    assert_eq!(model.action.callout_key, None);
    assert!(model.conditions.is_empty());

    // Un peso de otro tipo, o un `FWP_UINT64` sin puntero.
    let odd = FWPM_FILTER0 {
        weight: FWP_VALUE0 {
            r#type: api::FWP_UINT32,
            Anonymous: FWP_VALUE0_0 { uint32: 8 },
        },
        ..base
    };
    // SAFETY: sin punteros.
    let model = unsafe { convert::filter(&odd, &mut budget()).expect("cabe en el presupuesto") };
    assert_eq!(
        model.weight,
        RequestedWeight::Unknown("FWP_UINT32".to_owned())
    );
    let null = FWPM_FILTER0 {
        weight: FWP_VALUE0 {
            r#type: api::FWP_UINT64,
            Anonymous: FWP_VALUE0_0 { uint64: null_mut() },
        },
        ..base
    };
    // SAFETY: el único puntero es nulo.
    let model = unsafe { convert::filter(&null, &mut budget()).expect("cabe en el presupuesto") };
    assert_eq!(
        model.weight,
        RequestedWeight::Unknown("FWP_UINT64".to_owned())
    );
}

#[test]
fn proveedor_subcapa_y_capa() {
    let mut name = wide("Proveedor de prueba");
    let mut service = wide("RewallTest");
    let p = FWPM_PROVIDER0 {
        providerKey: api_guid(PROVIDER_KEY),
        displayData: FWPM_DISPLAY_DATA0 {
            name: pwstr(&mut name),
            description: PWSTR::null(),
        },
        flags: provider::PERSISTENT,
        serviceName: pwstr(&mut service),
        ..FWPM_PROVIDER0::default()
    };
    // SAFETY: punteros a datos vivos del test o nulos.
    let model = unsafe { convert::provider(&p, &mut budget()).expect("cabe en el presupuesto") };
    assert_eq!(model.key, model_key(PROVIDER_KEY));
    assert_eq!(model.name, "Proveedor de prueba");
    assert_eq!(model.description, "");
    assert_eq!(model.flags.bits, provider::PERSISTENT);
    assert_eq!(model.service_name.as_deref(), Some("RewallTest"));
    // Sin servicio, `None` (netsh tampoco escribe nada).
    let mut empty = wide("");
    let without = FWPM_PROVIDER0 {
        serviceName: pwstr(&mut empty),
        ..p
    };
    // SAFETY: igual que arriba.
    assert_eq!(
        unsafe { convert::provider(&without, &mut budget()).expect("cabe en el presupuesto") }
            .service_name,
        None
    );

    // Un UTF-16 mal formado (un sustituto suelto) no hace fallar: se cambia por `�`.
    let mut broken: Vec<u16> = vec![0x0041, 0xD800, 0x0042, 0];
    let mut provider_key = api_guid(PROVIDER_KEY);
    let s = FWPM_SUBLAYER0 {
        subLayerKey: api_guid(SUBLAYER_KEY),
        displayData: FWPM_DISPLAY_DATA0 {
            name: pwstr(&mut broken),
            description: PWSTR::null(),
        },
        flags: sublayer::PERSISTENT,
        providerKey: &mut provider_key,
        weight: 0x7FFF,
        ..FWPM_SUBLAYER0::default()
    };
    // SAFETY: igual que arriba.
    let model = unsafe { convert::sublayer(&s, &mut budget()).expect("cabe en el presupuesto") };
    assert_eq!(model.key, model_key(SUBLAYER_KEY));
    assert_eq!(model.name, "A\u{FFFD}B");
    assert_eq!(model.weight, 0x7FFF);
    assert_eq!(model.flags.bits, sublayer::PERSISTENT);
    assert_eq!(model.provider_key, Some(model_key(PROVIDER_KEY)));
    let orphan = FWPM_SUBLAYER0 {
        providerKey: null_mut(),
        ..s
    };
    // SAFETY: igual que arriba.
    assert_eq!(
        unsafe { convert::sublayer(&orphan, &mut budget()).expect("cabe en el presupuesto") }
            .provider_key,
        None
    );

    let mut layer_name = wide("ALE Connect v4 Layer");
    let l = FWPM_LAYER0 {
        layerKey: api::FWPM_LAYER_ALE_AUTH_CONNECT_V4,
        displayData: FWPM_DISPLAY_DATA0 {
            name: pwstr(&mut layer_name),
            description: PWSTR::null(),
        },
        layerId: 48,
        ..FWPM_LAYER0::default()
    };
    // SAFETY: igual que arriba.
    let model = unsafe { convert::layer(&l, &mut budget()).expect("cabe en el presupuesto") };
    assert_eq!(model.key, wk::FWPM_LAYER_ALE_AUTH_CONNECT_V4);
    assert_eq!(model.layer_id, 48);
    assert_eq!(model.name, "ALE Connect v4 Layer");
}

// --- Presupuesto de lo que se copia de WFP ------------------------------------------------

/// Revisión de seguridad del prompt 11: sin presupuesto, un producto que escribe en WFP (P3)
/// podía inflar sin tope la memoria del lector con nombres, blobs o condiciones enormes. Cada
/// texto, blob y condición se cobra antes de copiarlo.
#[test]
fn lo_que_se_copia_de_wfp_tiene_un_presupuesto() {
    use FWP_CONDITION_VALUE0_0 as U;

    // Igual que lo que se deja leer de una copia de netsh (`rewall_netsh::MAX_STATE_BYTES`).
    assert_eq!(MAX_SNAPSHOT_BYTES, 256 * 1024 * 1024);

    // Un proveedor cuesta lo que ocupa en el modelo más sus textos: un nombre de 100 caracteres,
    // hasta 300 bytes en UTF-8. Con un byte menos, no cabe.
    let cost = size_of::<Provider>() + 300;
    let mut name = wide(&"x".repeat(100));
    let p = FWPM_PROVIDER0 {
        providerKey: api_guid(PROVIDER_KEY),
        displayData: FWPM_DISPLAY_DATA0 {
            name: pwstr(&mut name),
            description: PWSTR::null(),
        },
        ..FWPM_PROVIDER0::default()
    };
    // SAFETY: punteros a datos vivos del test o nulos.
    assert_eq!(
        unsafe { convert::provider(&p, &mut Budget::new(cost - 1)) },
        Err(OverBudget)
    );
    // SAFETY: igual que arriba.
    assert!(unsafe { convert::provider(&p, &mut Budget::new(cost)) }.is_ok());

    // Un blob de 1000 bytes no cabe en 999.
    let mut data = vec![7u8; 1000];
    let mut blob = FWP_BYTE_BLOB {
        size: 1000,
        data: data.as_mut_ptr(),
    };
    let value = FWP_CONDITION_VALUE0 {
        r#type: api::FWP_BYTE_BLOB_TYPE,
        Anonymous: U {
            byteBlob: &mut blob,
        },
    };
    // SAFETY: el blob apunta a 1000 bytes vivos.
    assert_eq!(
        unsafe { convert::condition_value(&value, &mut Budget::new(999)) },
        Err(OverBudget)
    );
    // SAFETY: igual que arriba.
    assert!(unsafe { convert::condition_value(&value, &mut Budget::new(1000)) }.is_ok());

    // Lo que se cobra se descuenta: dos blobs de 1000 no caben en 1999.
    let mut budget = Budget::new(1999);
    // SAFETY: igual que arriba.
    assert!(unsafe { convert::condition_value(&value, &mut budget) }.is_ok());
    // SAFETY: igual que arriba.
    assert_eq!(
        unsafe { convert::condition_value(&value, &mut budget) },
        Err(OverBudget)
    );

    // Las condiciones se cobran antes de leerlas: un filtro que dice tener 4 294 967 295 no se
    // lee (se para antes de mirar el array, que aquí solo tiene una).
    let mut conditions = [FWPM_FILTER_CONDITION0::default()];
    let huge = FWPM_FILTER0 {
        numFilterConditions: u32::MAX,
        filterCondition: conditions.as_mut_ptr(),
        ..FWPM_FILTER0::default()
    };
    // SAFETY: el presupuesto se agota antes de crear la vista del array (ver arriba).
    assert_eq!(
        unsafe { convert::filter(&huge, &mut Budget::new(MAX_SNAPSHOT_BYTES)) },
        Err(OverBudget)
    );

    // Y desde fuera es un error que lo dice.
    let error = WfpError::TooLarge {
        limit: MAX_SNAPSHOT_BYTES,
    };
    assert!(!error.is_access_denied());
    assert!(error.to_string().contains("256 MiB"), "{error}");
}

// --- Errores y permisos -------------------------------------------------------------------

#[test]
fn los_errores_dicen_que_funcion_fallo_y_por_que() {
    let denied = WfpError::Api {
        call: "FwpmFilterEnum0",
        code: 5,
    };
    assert!(denied.is_access_denied());
    let text = denied.to_string();
    assert!(
        text.starts_with("FwpmFilterEnum0 devolvió 0x00000005"),
        "{text}"
    );
    assert!(text.contains("administrador"), "{text}");
    let denied_hresult = WfpError::Api {
        call: "FwpmEngineGetOption0",
        code: 0x8007_0005,
    };
    assert!(denied_hresult.is_access_denied());

    let not_found = WfpError::Api {
        call: "FwpmFilterGetById0",
        code: 0x8032_0003,
    };
    assert!(!not_found.is_access_denied());
    assert!(
        not_found
            .to_string()
            .starts_with("FwpmFilterGetById0 devolvió 0x80320003"),
        "{not_found}"
    );
}

/// Sin administrador, abrir el motor funciona y leer da "acceso denegado" (SKILLS.md, "Eventos
/// de red", "Permisos"); como administrador, se lee. No cambia nada en WFP.
#[test]
fn sin_administrador_se_abre_el_motor_pero_leer_da_acceso_denegado() {
    let engine = Engine::open().expect("cualquiera puede abrir el motor");
    match (is_elevated(), engine.filters()) {
        (false, Err(error)) => {
            assert!(error.is_access_denied(), "{error}");
        }
        (false, Ok(_)) => panic!("sin administrador no se debería poder leer WFP"),
        (true, result) => {
            result.expect("como administrador se leen los filtros");
        }
    }
}

// --- Eventos de red --------------------------------------------------------------------------

/// Un evento hecho a mano, todo a cero: sin flags, sin tipo conocido y con punteros nulos.
fn zeroed_event() -> api::FWPM_NET_EVENT5 {
    // SAFETY: todo a cero es un valor válido de esta estructura: enteros a 0, punteros nulos y
    // uniones de enteros y punteros.
    unsafe { std::mem::zeroed() }
}

/// UTF-16LE con un cero al final, como el `appId` que da WFP.
fn utf16le(text: &str) -> Vec<u8> {
    text.encode_utf16()
        .chain(Some(0))
        .flat_map(u16::to_le_bytes)
        .collect()
}

fn byte_blob(bytes: &mut [u8]) -> FWP_BYTE_BLOB {
    FWP_BYTE_BLOB {
        size: bytes.len() as u32,
        data: bytes.as_mut_ptr(),
    }
}

/// Un SID con una sola subautoridad (`S-1-<autoridad>-<sub>`), en un búfer alineado a 4.
fn one_sub_sid(authority: u8, sub: u8) -> [u32; 3] {
    let raw: [u8; 12] = [1, 1, 0, 0, 0, 0, 0, authority, sub, 0, 0, 0];
    let mut sid: [u32; 3] = [0; 3];
    // SAFETY: se copian 12 bytes en un búfer de 12 bytes alineado a 4, como pide `SID`.
    unsafe { std::ptr::copy_nonoverlapping(raw.as_ptr(), sid.as_mut_ptr().cast::<u8>(), 12) };
    sid
}

/// FILETIME de un instante Unix.
fn filetime(unix_seconds: u64) -> windows::Win32::Foundation::FILETIME {
    let ticks = (unix_seconds + 11_644_473_600) * 10_000_000;
    windows::Win32::Foundation::FILETIME {
        dwLowDateTime: ticks as u32,
        dwHighDateTime: (ticks >> 32) as u32,
    }
}

fn convert_event(e: &api::FWPM_NET_EVENT5) -> NetEvent {
    // SAFETY: el evento se ha construido en el test, con punteros a datos vivos o nulos.
    unsafe { convert::net_event(e, &mut budget()) }.expect("cabe en el presupuesto")
}

const ALL_HEADER_FLAGS: u32 = api::FWPM_NET_EVENT_FLAG_IP_PROTOCOL_SET
    | api::FWPM_NET_EVENT_FLAG_LOCAL_ADDR_SET
    | api::FWPM_NET_EVENT_FLAG_REMOTE_ADDR_SET
    | api::FWPM_NET_EVENT_FLAG_LOCAL_PORT_SET
    | api::FWPM_NET_EVENT_FLAG_REMOTE_PORT_SET
    | api::FWPM_NET_EVENT_FLAG_APP_ID_SET
    | api::FWPM_NET_EVENT_FLAG_USER_ID_SET
    | api::FWPM_NET_EVENT_FLAG_IP_VERSION_SET
    | api::FWPM_NET_EVENT_FLAG_PACKAGE_ID_SET;

const APP: &str = "\\device\\harddiskvolume3\\program files\\ejemplo\\ejemplo.exe";

#[test]
fn las_constantes_de_eventos_coinciden_con_las_del_crate_windows() {
    use rewall_model::event::{
        NET_EVENT_TYPE_CAPABILITY_DROP, NET_EVENT_TYPE_CLASSIFY_DROP, keywords,
    };
    assert_eq!(
        NET_EVENT_TYPE_CLASSIFY_DROP,
        api::FWPM_NET_EVENT_TYPE_CLASSIFY_DROP.0 as u32
    );
    assert_eq!(
        NET_EVENT_TYPE_CAPABILITY_DROP,
        api::FWPM_NET_EVENT_TYPE_CAPABILITY_DROP.0 as u32
    );
    let pairs = [
        (
            keywords::INBOUND_MCAST,
            api::FWPM_NET_EVENT_KEYWORD_INBOUND_MCAST,
        ),
        (
            keywords::INBOUND_BCAST,
            api::FWPM_NET_EVENT_KEYWORD_INBOUND_BCAST,
        ),
        (
            keywords::CAPABILITY_DROP,
            api::FWPM_NET_EVENT_KEYWORD_CAPABILITY_DROP,
        ),
        (
            keywords::CAPABILITY_ALLOW,
            api::FWPM_NET_EVENT_KEYWORD_CAPABILITY_ALLOW,
        ),
        (
            keywords::CLASSIFY_ALLOW,
            api::FWPM_NET_EVENT_KEYWORD_CLASSIFY_ALLOW,
        ),
        (
            keywords::PORT_SCANNING_DROP,
            api::FWPM_NET_EVENT_KEYWORD_PORT_SCANNING_DROP,
        ),
    ];
    for (model, windows) in pairs {
        assert_eq!(model, windows);
    }
    assert_eq!(keywords::NAMES.len(), pairs.len());
}

/// Un descarte v4 con todos los campos de la cabecera: fecha UTC, IPv4 en orden de host,
/// puertos, `appId` en UTF-16LE con su cero, y los SID del usuario y del paquete como texto.
#[test]
fn un_descarte_v4_completo() {
    let mut app = utf16le(APP);
    let mut user = one_sub_sid(5, 18);
    let mut package = one_sub_sid(0, 0);
    let mut drop = api::FWPM_NET_EVENT_CLASSIFY_DROP2 {
        filterId: 90_255,
        layerId: 48,
        reauthReason: 2,
        originalProfile: 1,
        currentProfile: 4,
        msFwpDirection: 0x3901,
        isLoopback: false.into(),
        ..Default::default()
    };
    let mut e = zeroed_event();
    e.header.timeStamp = filetime(1_797_613_014);
    e.header.flags = ALL_HEADER_FLAGS;
    e.header.ipVersion = api::FWP_IP_VERSION_V4;
    e.header.ipProtocol = 6;
    e.header.Anonymous1.localAddrV4 = 0xC000_020A;
    e.header.Anonymous2.remoteAddrV4 = 0xC000_0201;
    e.header.localPort = 50_000;
    e.header.remotePort = 9;
    e.header.appId = byte_blob(&mut app);
    e.header.userId = user.as_mut_ptr().cast::<SID>();
    e.header.packageSid = package.as_mut_ptr().cast::<SID>();
    e.r#type = api::FWPM_NET_EVENT_TYPE_CLASSIFY_DROP;
    e.Anonymous.classifyDrop = &mut drop;

    let event = convert_event(&e);
    assert_eq!(event.time.to_string(), "2026-12-18 16:56:54 UTC");
    assert_eq!(
        event,
        NetEvent {
            time: event.time,
            kind: NetEventKind::ClassifyDrop {
                filter_id: 90_255,
                layer_id: 48,
                direction: Direction::Outbound,
                is_loopback: false,
                reauth_reason: 2,
                original_profile: 1,
                current_profile: 4,
            },
            ip_protocol: Some(6),
            local_addr: Some(Ipv4Addr::new(192, 0, 2, 10).into()),
            remote_addr: Some(Ipv4Addr::new(192, 0, 2, 1).into()),
            local_port: Some(50_000),
            remote_port: Some(9),
            app_id: Some(APP.to_owned()),
            user_sid: Some("S-1-5-18".to_owned()),
            package_sid: Some("S-1-0-0".to_owned()),
        }
    );
}

/// Los campos que las flags no marcan no se leen, aunque traigan datos; y una dirección
/// necesita también `IP_VERSION_SET` y una versión v4 o v6.
#[test]
fn solo_se_copian_los_campos_que_marcan_las_flags() {
    let mut app = utf16le(APP);
    let mut user = one_sub_sid(5, 18);
    let mut e = zeroed_event();
    e.header.timeStamp = filetime(0);
    e.header.ipVersion = api::FWP_IP_VERSION_V4;
    e.header.ipProtocol = 17;
    e.header.Anonymous1.localAddrV4 = 0xC000_020A;
    e.header.Anonymous2.remoteAddrV4 = 0xC000_0201;
    e.header.localPort = 1;
    e.header.remotePort = 2;
    e.header.appId = byte_blob(&mut app);
    e.header.userId = user.as_mut_ptr().cast::<SID>();
    // Un `packageSid` basura: sin su flag, ni se mira.
    e.header.packageSid = 0x10 as *mut SID;

    let none = convert_event(&e);
    assert_eq!(none.ip_protocol, None);
    assert_eq!((none.local_addr, none.remote_addr), (None, None));
    assert_eq!((none.local_port, none.remote_port), (None, None));
    assert_eq!(none.app_id, None);
    assert_eq!((none.user_sid, none.package_sid), (None, None));
    assert_eq!(none.kind, NetEventKind::Other(0));
    assert_eq!(none.time.to_string(), "1970-01-01 00:00:00 UTC");

    // Direcciones marcadas, pero sin `IP_VERSION_SET`: no se sabe qué miembro leer.
    e.header.flags =
        api::FWPM_NET_EVENT_FLAG_LOCAL_ADDR_SET | api::FWPM_NET_EVENT_FLAG_REMOTE_ADDR_SET;
    let without_version = convert_event(&e);
    assert_eq!(
        (without_version.local_addr, without_version.remote_addr),
        (None, None)
    );

    // Con la versión marcada pero que no es v4 ni v6 (`FWP_IP_VERSION_NONE`), tampoco.
    e.header.flags |= api::FWPM_NET_EVENT_FLAG_IP_VERSION_SET;
    e.header.ipVersion = api::FWP_IP_VERSION_NONE;
    let other_version = convert_event(&e);
    assert_eq!(
        (other_version.local_addr, other_version.remote_addr),
        (None, None)
    );

    // Solo la remota.
    e.header.flags =
        api::FWPM_NET_EVENT_FLAG_REMOTE_ADDR_SET | api::FWPM_NET_EVENT_FLAG_IP_VERSION_SET;
    e.header.ipVersion = api::FWP_IP_VERSION_V4;
    let remote_only = convert_event(&e);
    assert_eq!(remote_only.local_addr, None);
    assert_eq!(
        remote_only.remote_addr,
        Some(Ipv4Addr::new(192, 0, 2, 1).into())
    );
}

/// IPv6 (16 bytes en orden de red), descartes por capacidad, otros tipos y un descarte sin sus
/// datos.
#[test]
fn ipv6_capacidades_y_otros_tipos_de_evento() {
    let local = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x10);
    let remote = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
    let mut capability = api::FWPM_NET_EVENT_CAPABILITY_DROP0 {
        networkCapabilityId: api::FWPM_APPC_NETWORK_CAPABILITY_INTERNET_CLIENT,
        filterId: 77,
        isLoopback: true.into(),
    };
    let mut e = zeroed_event();
    e.header.flags = api::FWPM_NET_EVENT_FLAG_LOCAL_ADDR_SET
        | api::FWPM_NET_EVENT_FLAG_REMOTE_ADDR_SET
        | api::FWPM_NET_EVENT_FLAG_IP_VERSION_SET;
    e.header.ipVersion = api::FWP_IP_VERSION_V6;
    e.header.Anonymous1.localAddrV6 = FWP_BYTE_ARRAY16 {
        byteArray16: local.octets(),
    };
    e.header.Anonymous2.remoteAddrV6 = FWP_BYTE_ARRAY16 {
        byteArray16: remote.octets(),
    };
    e.r#type = api::FWPM_NET_EVENT_TYPE_CAPABILITY_DROP;
    e.Anonymous.capabilityDrop = &mut capability;

    let event = convert_event(&e);
    assert_eq!(event.local_addr, Some(local.into()));
    assert_eq!(event.remote_addr, Some(remote.into()));
    assert_eq!(
        event.kind,
        NetEventKind::CapabilityDrop {
            capability: api::FWPM_APPC_NETWORK_CAPABILITY_INTERNET_CLIENT.0 as u32,
            filter_id: 77,
            is_loopback: true,
        }
    );

    // Un descarte sin sus datos queda como otro tipo, con su número.
    e.r#type = api::FWPM_NET_EVENT_TYPE_CLASSIFY_DROP;
    e.Anonymous.classifyDrop = null_mut();
    assert_eq!(convert_event(&e).kind, NetEventKind::Other(3));
    e.r#type = api::FWPM_NET_EVENT_TYPE_CAPABILITY_DROP;
    e.Anonymous.capabilityDrop = null_mut();
    assert_eq!(convert_event(&e).kind, NetEventKind::Other(7));
    // Un fallo de IKE (tipo 0) no se distingue: su puntero ni se mira.
    e.r#type = api::FWPM_NET_EVENT_TYPE_IKEEXT_MM_FAILURE;
    e.Anonymous.ikeMmFailure = 0x10 as *mut _;
    assert_eq!(convert_event(&e).kind, NetEventKind::Other(0));
}

/// Un `appId` raro no rompe nada: sin cero final, con un byte suelto, con UTF-16 mal formado,
/// vacío o sin datos.
#[test]
fn un_app_id_raro_no_rompe_nada() {
    fn app_id(bytes: &mut [u8]) -> Option<String> {
        let mut e = zeroed_event();
        e.header.flags = api::FWPM_NET_EVENT_FLAG_APP_ID_SET;
        e.header.appId = byte_blob(bytes);
        convert_event(&e).app_id
    }
    // Sin cero final y con un byte de más.
    let mut odd: Vec<u8> = "abc".encode_utf16().flat_map(u16::to_le_bytes).collect();
    odd.push(b'x');
    assert_eq!(app_id(&mut odd).as_deref(), Some("abc"));
    // Lo que va después del primer cero no cuenta.
    let mut after_zero = utf16le("abc");
    after_zero.extend(utf16le("def"));
    assert_eq!(app_id(&mut after_zero).as_deref(), Some("abc"));
    // Un sustituto suelto (0xD800) se cambia por `?`.
    let mut lone: Vec<u8> = [0x61u16, 0xD800, 0x62, 0]
        .into_iter()
        .flat_map(u16::to_le_bytes)
        .collect();
    assert_eq!(app_id(&mut lone).as_deref(), Some("a?b"));
    // Vacío, solo un cero o sin datos: no hay programa.
    assert_eq!(app_id(&mut []), None);
    assert_eq!(app_id(&mut [0, 0]), None);
    let mut e = zeroed_event();
    e.header.flags = api::FWPM_NET_EVENT_FLAG_APP_ID_SET;
    e.header.appId = FWP_BYTE_BLOB {
        size: 1000,
        data: null_mut(),
    };
    assert_eq!(convert_event(&e).app_id, None);
}

/// F-201e20371f: NTFS admite un sustituto suelto en un nombre. Cambiado por `�`, que también vale en un
/// nombre, la ruta era la de **otro archivo** (puesto al lado), y el diagnóstico enseñaba su editor y su firma.
/// Tiene que quedar una ruta que no pueda ser la de ninguno, y la misma que da el filtro de ese programa.
#[test]
fn un_app_id_mal_formado_no_nombra_otro_archivo() {
    let mut blob: Vec<u8> = r"\device\harddiskvolume3\x\a"
        .encode_utf16()
        .chain([0xD800])
        .chain(".exe\0".encode_utf16())
        .flat_map(u16::to_le_bytes)
        .collect();
    let filtro = ConditionValue::Blob(blob.clone()).blob_as_utf16();
    let mut e = zeroed_event();
    e.header.flags = api::FWPM_NET_EVENT_FLAG_APP_ID_SET;
    e.header.appId = byte_blob(&mut blob);
    let app_id = convert_event(&e).app_id.expect("hay programa");
    assert!(!app_id.contains('\u{FFFD}'), "{app_id}");
    // Windows no admite `?` en un nombre: no hay archivo que se pueda confundir con este.
    assert!(app_id.ends_with(r"\a?.exe"), "{app_id}");
    assert_eq!(filtro, Some(app_id));
}

/// Lo que se copia de un evento se cobra de su presupuesto antes de copiarlo.
#[test]
fn un_evento_tiene_presupuesto() {
    assert_eq!(super::MAX_EVENT_BYTES, 256 * 1024);
    // 1000 caracteres y el cero: 1001 unidades UTF-16, hasta 3003 bytes en UTF-8.
    let mut app = utf16le(&"x".repeat(1000));
    let mut e = zeroed_event();
    e.header.flags = api::FWPM_NET_EVENT_FLAG_APP_ID_SET;
    e.header.appId = byte_blob(&mut app);
    let cost = size_of::<NetEvent>() + 3003;
    // SAFETY (los dos): evento hecho en el test, con punteros a datos vivos.
    assert_eq!(
        unsafe { convert::net_event(&e, &mut Budget::new(cost - 1)) },
        Err(OverBudget)
    );
    let event = unsafe { convert::net_event(&e, &mut Budget::new(cost)) }.expect("cabe justo");
    assert_eq!(event.app_id.map(|a| a.len()), Some(1000));
}

#[test]
fn la_recogida_apagada_se_reconoce_en_el_error() {
    let disabled = WfpError::Api {
        call: "FwpmNetEventEnum5",
        code: 0x8032_0013,
    };
    assert!(disabled.is_net_events_disabled());
    assert!(!disabled.is_access_denied());
    let text = disabled.to_string();
    assert!(
        text.starts_with("FwpmNetEventEnum5 devolvió 0x80320013"),
        "{text}"
    );
    assert!(text.contains("recogida de eventos"), "{text}");
    let denied = WfpError::Api {
        call: "FwpmNetEventEnum5",
        code: 5,
    };
    assert!(!denied.is_net_events_disabled());
}

/// Sin administrador, leer el estado de la recogida, el registro o suscribirse da "acceso
/// denegado"; como administrador, funciona. No cambia nada en WFP.
#[test]
fn sin_administrador_los_eventos_dan_acceso_denegado() {
    let engine = Engine::open().expect("cualquiera puede abrir el motor");
    let status = engine.event_collection_status();
    let events = engine.net_events();
    let subscription = super::subscribe();
    if is_elevated() {
        status.expect("como administrador se lee la recogida");
        events.expect("como administrador se lee el registro");
        subscription.expect("como administrador se suscribe");
    } else {
        for error in [status.err(), events.err(), subscription.err()] {
            let error = error.expect("sin administrador no se debería poder");
            assert!(error.is_access_denied(), "{error}");
        }
    }
}

/// X-11f2cdb088: un nombre o una descripción enormes (los escribe otro producto, P3) se recortan
/// al copiarlos. Enteros pasaban del tope de un texto del protocolo y dejaban sin `status` ni
/// `explain` por el pipe.
#[test]
fn un_texto_enorme_de_wfp_se_recorta() {
    // Muy por debajo del tope del protocolo: un informe lleva muchos nombres.
    let most = rewall_ipc::MAX_TEXT_BYTES / 8;
    let mut name = wide(&format!("Enorme {}", "\u{4E00}".repeat(100_000)));
    let mut description = wide(&"d".repeat(100_000));
    let mut service = wide(&"s".repeat(100_000));
    let p = FWPM_PROVIDER0 {
        displayData: FWPM_DISPLAY_DATA0 {
            name: pwstr(&mut name),
            description: pwstr(&mut description),
        },
        serviceName: pwstr(&mut service),
        ..FWPM_PROVIDER0::default()
    };
    // SAFETY: punteros a datos vivos del test.
    let model = unsafe { convert::provider(&p, &mut Budget::new(64 * 1024)) }
        .expect("solo se cobra lo que se copia");
    let service = model.service_name.expect("hay servicio");
    for text in [&model.name, &model.description, &service] {
        assert!(text.len() <= most, "{} bytes", text.len());
    }
    assert!(
        model.name.starts_with("Enorme \u{4E00}"),
        "{:.20}",
        model.name
    );
    // Se nota que está cortado.
    assert!(model.name.ends_with('…'));

    // El corte no parte un par de sustitutos (no inventa un `�`), caiga donde caiga.
    for lead in ["", "a"] {
        let mut name = wide(&format!("{lead}{}", "\u{1F600}".repeat(50_000)));
        let s = FWPM_SUBLAYER0 {
            displayData: FWPM_DISPLAY_DATA0 {
                name: pwstr(&mut name),
                description: PWSTR::null(),
            },
            ..FWPM_SUBLAYER0::default()
        };
        // SAFETY: igual que arriba.
        let model = unsafe { convert::sublayer(&s, &mut budget()) }.expect("cabe");
        assert!(model.name.len() <= most);
        assert!(!model.name.contains('\u{FFFD}'));
    }
}
