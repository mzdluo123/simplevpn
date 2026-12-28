//! Keeps traffic from bypassing the tunnel. Applications can choose an interface themselves,
//! and Windows sends DNS queries through all of them at once, so routes are not enough.

use std::{
    collections::HashMap,
    io,
    ptr::{null, null_mut},
    sync::Mutex,
};

use windows_sys::{
    Win32::{
        Foundation::HANDLE,
        NetworkManagement::WindowsFilteringPlatform::{
            FWP_ACTION_BLOCK, FWP_ACTION_PERMIT, FWP_ACTION_TYPE, FWP_BYTE_BLOB, FWP_BYTE_BLOB_TYPE,
            FWP_CONDITION_FLAG_IS_LOOPBACK, FWP_CONDITION_VALUE0, FWP_CONDITION_VALUE0_0, FWP_MATCH_EQUAL,
            FWP_MATCH_FLAGS_ALL_SET, FWP_UINT8, FWP_UINT16, FWP_UINT32, FWP_UINT64, FWP_VALUE0, FWP_VALUE0_0,
            FWPM_ACTION0, FWPM_CONDITION_ALE_APP_ID, FWPM_CONDITION_FLAGS, FWPM_CONDITION_IP_LOCAL_INTERFACE,
            FWPM_CONDITION_IP_LOCAL_PORT, FWPM_CONDITION_IP_PROTOCOL, FWPM_CONDITION_IP_REMOTE_PORT,
            FWPM_DISPLAY_DATA0, FWPM_FILTER_CONDITION0, FWPM_FILTER0, FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            FWPM_LAYER_ALE_AUTH_CONNECT_V6, FWPM_SESSION_FLAG_DYNAMIC, FWPM_SESSION0, FWPM_SUBLAYER0, FwpmEngineClose0,
            FwpmEngineOpen0, FwpmFilterAdd0, FwpmFilterDeleteById0, FwpmFreeMemory0, FwpmGetAppIdFromFileName0,
            FwpmSubLayerAdd0, FwpmTransactionAbort0, FwpmTransactionBegin0, FwpmTransactionCommit0,
        },
        Networking::WinSock::{IPPROTO_ICMPV6, IPPROTO_UDP},
        System::Rpc::RPC_C_AUTHN_WINNT,
    },
    core::GUID,
};

use crate::win::{check, wide};

const NAME: &str = "SimpleVPN";
const SUBLAYER: GUID = GUID::from_u128(0x5d1f3c0e_7f0b_4a53_9c55_2f1f6f0c7b61);

/// Router solicitation, neighbour solicitation and neighbour advertisement.
const NEIGHBOUR_DISCOVERY: [u16; 3] = [133, 135, 136];

/// Blocks outbound connections outside of the tunnel until dropped. The rules belong to a
/// dynamic session, so they also vanish when the process dies.
pub struct Firewall {
    engine: HANDLE,
    /// Extra virtual interfaces (e.g. Tailscale Wintun) permitted dynamically: LUID -> [v4, v6] filter IDs.
    extra: Mutex<HashMap<u64, [u64; 2]>>,
}

// SAFETY: the engine handle may be used from any thread; dynamic filter updates serialize on `extra`.
unsafe impl Send for Firewall {}
unsafe impl Sync for Firewall {}

/// The memory behind pointers in `value` must outlive the condition.
fn condition(field: GUID, kind: i32, value: FWP_CONDITION_VALUE0_0) -> FWPM_FILTER_CONDITION0 {
    FWPM_FILTER_CONDITION0 {
        fieldKey: field,
        matchType: FWP_MATCH_EQUAL,
        conditionValue: FWP_CONDITION_VALUE0 { r#type: kind, Anonymous: value },
    }
}

fn protocol(number: i32) -> FWPM_FILTER_CONDITION0 {
    condition(FWPM_CONDITION_IP_PROTOCOL, FWP_UINT8, FWP_CONDITION_VALUE0_0 { uint8: number as u8 })
}

/// For ICMP, the platform uses the local port field for the type and the remote one for the code.
fn number(field: GUID, value: u16) -> FWPM_FILTER_CONDITION0 {
    condition(field, FWP_UINT16, FWP_CONDITION_VALUE0_0 { uint16: value })
}

/// Identifies this executable to the filtering platform.
struct AppId(*mut FWP_BYTE_BLOB);

impl AppId {
    fn current() -> io::Result<Self> {
        let path = wide(std::env::current_exe()?);
        let mut id = null_mut();
        // SAFETY: the path is terminated and `id` receives an allocation freed in `drop`.
        check(unsafe { FwpmGetAppIdFromFileName0(path.as_ptr(), &mut id) })?;
        Ok(Self(id))
    }
}

impl Drop for AppId {
    fn drop(&mut self) {
        // SAFETY: allocated by the platform; the function resets our pointer.
        unsafe { FwpmFreeMemory0((&raw mut self.0).cast()) };
    }
}

impl Firewall {
    /// `tunnel` is the LUID of the interface that stays open.
    pub fn block_outside(tunnel: u64) -> io::Result<Self> {
        let mut name = wide(NAME);
        let display = FWPM_DISPLAY_DATA0 { name: name.as_mut_ptr(), description: null_mut() };
        let session = FWPM_SESSION0 { displayData: display, flags: FWPM_SESSION_FLAG_DYNAMIC, ..Default::default() };
        let mut handle = null_mut();
        // SAFETY: `session` and the name it points to outlive the call.
        check(unsafe { FwpmEngineOpen0(null(), RPC_C_AUTHN_WINNT, null(), &session, &mut handle) })?;
        let firewall = Self { engine: handle, extra: Mutex::new(HashMap::new()) };

        // The highest sublayer weight; within it, permitting filters outweigh the blocking one.
        let sublayer =
            FWPM_SUBLAYER0 { subLayerKey: SUBLAYER, displayData: display, weight: u16::MAX, ..Default::default() };
        // SAFETY: the handle is open and `sublayer` outlives the calls.
        unsafe {
            check(FwpmTransactionBegin0(handle, 0))?;
            check(FwpmSubLayerAdd0(handle, &sublayer, null_mut()))?;
        }
        firewall.add_rules(tunnel, display)?;
        // SAFETY: the handle has an open transaction. Without a commit, closing discards it.
        check(unsafe { FwpmTransactionCommit0(handle) })?;
        Ok(firewall)
    }

    /// Synchronizes extra permitted virtual interfaces (such as Tailscale's Wintun adapter).
    /// Physical adapters remain blocked; Tailscale's outer traffic follows SimpleVPN's default route.
    pub fn set_extra_interfaces(&self, luids: &[u64]) -> io::Result<()> {
        let mut extra = self.extra.lock().unwrap();
        let to_remove: Vec<u64> = extra.keys().copied().filter(|luid| !luids.contains(luid)).collect();
        let to_add: Vec<u64> = luids.iter().copied().filter(|luid| !extra.contains_key(luid)).collect();
        if to_remove.is_empty() && to_add.is_empty() {
            return Ok(());
        }
        let mut name = wide(NAME);
        let display = FWPM_DISPLAY_DATA0 { name: name.as_mut_ptr(), description: null_mut() };
        // SAFETY: `self.engine` is open and `extra` serializes transactions.
        check(unsafe { FwpmTransactionBegin0(self.engine, 0) })?;
        let result = (|| -> io::Result<Vec<(u64, [u64; 2])>> {
            for luid in &to_remove {
                if let Some(ids) = extra.get(luid) {
                    for id in ids {
                        // SAFETY: `id` was returned by `FwpmFilterAdd0` on this session.
                        check(unsafe { FwpmFilterDeleteById0(self.engine, *id) })?;
                    }
                }
            }
            let mut added = Vec::with_capacity(to_add.len());
            for mut luid in to_add {
                let interface = condition(
                    FWPM_CONDITION_IP_LOCAL_INTERFACE,
                    FWP_UINT64,
                    FWP_CONDITION_VALUE0_0 { uint64: &mut luid },
                );
                let v4 = self.add(&FWPM_LAYER_ALE_AUTH_CONNECT_V4, display, FWP_ACTION_PERMIT, &[interface])?;
                let v6 = self.add(&FWPM_LAYER_ALE_AUTH_CONNECT_V6, display, FWP_ACTION_PERMIT, &[interface])?;
                added.push((luid, [v4, v6]));
            }
            // SAFETY: open transaction started above.
            check(unsafe { FwpmTransactionCommit0(self.engine) })?;
            Ok(added)
        })();
        match result {
            Ok(added) => {
                for luid in to_remove {
                    extra.remove(&luid);
                }
                for (luid, ids) in added {
                    log::info!("permitting virtual interface LUID {luid:#x} alongside SimpleVPN");
                    extra.insert(luid, ids);
                }
                Ok(())
            }
            Err(err) => {
                // SAFETY: rolls back the failed transaction so the session stays usable.
                unsafe { FwpmTransactionAbort0(self.engine) };
                Err(err)
            }
        }
    }

    fn add_rules(&self, mut tunnel: u64, display: FWPM_DISPLAY_DATA0) -> io::Result<()> {
        let app = AppId::current()?;
        let interface =
            condition(FWPM_CONDITION_IP_LOCAL_INTERFACE, FWP_UINT64, FWP_CONDITION_VALUE0_0 { uint64: &mut tunnel });
        let service =
            condition(FWPM_CONDITION_ALE_APP_ID, FWP_BYTE_BLOB_TYPE, FWP_CONDITION_VALUE0_0 { byteBlob: app.0 });
        let loopback = FWPM_FILTER_CONDITION0 {
            matchType: FWP_MATCH_FLAGS_ALL_SET,
            ..condition(
                FWPM_CONDITION_FLAGS,
                FWP_UINT32,
                FWP_CONDITION_VALUE0_0 { uint32: FWP_CONDITION_FLAG_IS_LOOPBACK },
            )
        };
        let dhcp = |client, server| {
            [
                protocol(IPPROTO_UDP),
                number(FWPM_CONDITION_IP_LOCAL_PORT, client),
                number(FWPM_CONDITION_IP_REMOTE_PORT, server),
            ]
        };
        let layers = [(FWPM_LAYER_ALE_AUTH_CONNECT_V4, dhcp(68, 67)), (FWPM_LAYER_ALE_AUTH_CONNECT_V6, dhcp(546, 547))];
        for (layer, dhcp) in &layers {
            self.add(layer, display, FWP_ACTION_BLOCK, &[])?;
            self.add(layer, display, FWP_ACTION_PERMIT, &[interface])?;
            self.add(layer, display, FWP_ACTION_PERMIT, &[loopback])?;
            self.add(layer, display, FWP_ACTION_PERMIT, &[service])?;
            self.add(layer, display, FWP_ACTION_PERMIT, dhcp)?;
        }
        for kind in NEIGHBOUR_DISCOVERY {
            let discovery = [
                protocol(IPPROTO_ICMPV6),
                number(FWPM_CONDITION_IP_LOCAL_PORT, kind),
                number(FWPM_CONDITION_IP_REMOTE_PORT, 0),
            ];
            self.add(&FWPM_LAYER_ALE_AUTH_CONNECT_V6, display, FWP_ACTION_PERMIT, &discovery)?;
        }
        Ok(())
    }

    /// Adds a filter that applies when all `conditions` match and returns its platform ID.
    fn add(
        &self,
        layer: &GUID,
        display: FWPM_DISPLAY_DATA0,
        action: FWP_ACTION_TYPE,
        conditions: &[FWPM_FILTER_CONDITION0],
    ) -> io::Result<u64> {
        let weight = if action == FWP_ACTION_PERMIT { 15 } else { 0 };
        let filter = FWPM_FILTER0 {
            displayData: display,
            layerKey: *layer,
            subLayerKey: SUBLAYER,
            weight: FWP_VALUE0 { r#type: FWP_UINT8, Anonymous: FWP_VALUE0_0 { uint8: weight } },
            numFilterConditions: conditions.len() as u32,
            filterCondition: conditions.as_ptr().cast_mut(),
            action: FWPM_ACTION0 { r#type: action, ..Default::default() },
            ..Default::default()
        };
        let mut id = 0u64;
        // SAFETY: the filter and everything it points to are valid and only read.
        check(unsafe { FwpmFilterAdd0(self.engine, &filter, null_mut(), &mut id) })?;
        Ok(id)
    }
}

impl Drop for Firewall {
    fn drop(&mut self) {
        // SAFETY: opened in `block_outside`. Closing a dynamic session deletes its rules.
        unsafe { FwpmEngineClose0(self.engine) };
    }
}
