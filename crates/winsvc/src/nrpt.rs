//! Strips competing catch-all `.` rules from Windows' Name Resolution Policy Table (NRPT) while
//! SimpleVPN runs, watches for updates, and restores them on exit (or after a crash).
//!
//! When Tailscale enables "Override DNS servers", it writes a catch-all `.` NRPT rule pointing to
//! `100.100.100.100`. NRPT takes precedence over per-interface DNS (`198.18.0.2`), so without this
//! normal internet lookups would bypass SimpleVPN's virtual resolver or fail when blocked.

use std::{
    io,
    ptr::{null, null_mut},
    sync::{Arc, Mutex},
    thread,
};

use tokio::sync::Notify;
use windows_sys::Win32::{
    Foundation::{
        CloseHandle, ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA, ERROR_NO_MORE_ITEMS, FreeLibrary, HANDLE, WAIT_OBJECT_0,
    },
    System::{
        LibraryLoader::{GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW},
        Registry::{
            HKEY, HKEY_LOCAL_MACHINE, KEY_NOTIFY, KEY_READ, KEY_WRITE, REG_DWORD, REG_MULTI_SZ,
            REG_NOTIFY_CHANGE_LAST_SET, REG_NOTIFY_CHANGE_NAME, REG_SZ, RegCloseKey, RegCreateKeyExW, RegDeleteKeyW,
            RegEnumKeyExW, RegNotifyChangeKeyValue, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW,
        },
        Threading::{CreateEventW, INFINITE, SetEvent, WaitForMultipleObjects},
    },
};

use crate::win::{check, wide};

const NRPT_LOCAL: &str = r"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig";
const NRPT_PARENT: &str = r"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters";
const NRPT_GP: &str = r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\DnsPolicyConfig";
/// Persisted across crashes so `restore_stale()` can undo edits if the process was killed.
const BACKUP_ROOT: &str = r"SOFTWARE\SimpleVPN\NrptBackup";

const VALUE_NAME: &str = "Name";
const VALUE_OPTIONS: &str = "ConfigOptions";
const VALUE_SERVERS: &str = "GenericDNSServers";
const BACKUP_ORIG_NAME: &str = "OriginalName";
const BACKUP_ORIG_OPTIONS: &str = "OriginalOptions";
const BACKUP_APPLIED_NAME: &str = "AppliedName";
const BACKUP_APPLIED_OPTIONS: &str = "AppliedOptions";

/// Bit in `ConfigOptions` that activates `GenericDNSServers` override.
const NRPT_OVERRIDE_DNS: u32 = 0x8;
const TAILSCALE_DNS_V4: &str = "100.100.100.100";
const TAILSCALE_DNS_V6: &str = "fd7a:115c:a1e0::53";

struct RegKey(HKEY);

impl RegKey {
    fn open(root: HKEY, path: &str, access: u32) -> io::Result<Option<Self>> {
        let mut key = null_mut();
        // SAFETY: `path` is NUL-terminated and `key` receives a handle closed on drop.
        let code = unsafe { RegOpenKeyExW(root, wide(path).as_ptr(), 0, access, &mut key) };
        if code == ERROR_FILE_NOT_FOUND {
            return Ok(None);
        }
        check(code)?;
        Ok(Some(Self(key)))
    }

    fn create(root: HKEY, path: &str, access: u32) -> io::Result<Self> {
        let mut key = null_mut();
        // SAFETY: `path` is NUL-terminated and `key` receives a handle closed on drop.
        check(unsafe {
            RegCreateKeyExW(root, wide(path).as_ptr(), 0, null(), 0, access, null(), &mut key, null_mut())
        })?;
        Ok(Self(key))
    }

    fn subkeys(&self) -> io::Result<Vec<String>> {
        let mut result = Vec::new();
        let mut index = 0u32;
        let mut buf = vec![0u16; 256];
        loop {
            let mut len = buf.len() as u32;
            // SAFETY: `buf` has space for `len` UTF-16 code units.
            let code = unsafe {
                RegEnumKeyExW(self.0, index, buf.as_mut_ptr(), &mut len, null_mut(), null_mut(), null_mut(), null_mut())
            };
            match code {
                0 => {
                    result.push(String::from_utf16_lossy(&buf[..len as usize]));
                    index += 1;
                }
                ERROR_NO_MORE_ITEMS => return Ok(result),
                ERROR_MORE_DATA => buf.resize(buf.len() * 2, 0),
                code => return Err(io::Error::from_raw_os_error(code as i32)),
            }
        }
    }

    fn read_raw(&self, name: &str) -> io::Result<Option<(u32, Vec<u8>)>> {
        let name = wide(name);
        let mut kind = 0u32;
        let mut size = 0u32;
        // SAFETY: queries the required byte length for `name`.
        let code = unsafe { RegQueryValueExW(self.0, name.as_ptr(), null_mut(), &mut kind, null_mut(), &mut size) };
        if code == ERROR_FILE_NOT_FOUND {
            return Ok(None);
        }
        check(code)?;
        let mut data = vec![0u8; size as usize];
        // SAFETY: `data` has length `size`.
        check(unsafe { RegQueryValueExW(self.0, name.as_ptr(), null_mut(), &mut kind, data.as_mut_ptr(), &mut size) })?;
        data.truncate(size as usize);
        Ok(Some((kind, data)))
    }

    fn read_dword(&self, name: &str) -> io::Result<Option<u32>> {
        let Some((kind, data)) = self.read_raw(name)? else { return Ok(None) };
        if kind != REG_DWORD || data.len() < 4 {
            return Ok(None);
        }
        Ok(Some(u32::from_ne_bytes(data[..4].try_into().unwrap())))
    }

    fn read_multi_sz(&self, name: &str) -> io::Result<Option<Vec<String>>> {
        let Some((kind, data)) = self.read_raw(name)? else { return Ok(None) };
        if kind != REG_MULTI_SZ && kind != REG_SZ {
            return Ok(None);
        }
        Ok(Some(decode_multi_sz(&data)))
    }

    fn read_string(&self, name: &str) -> io::Result<Option<String>> {
        let Some((kind, data)) = self.read_raw(name)? else { return Ok(None) };
        if kind == REG_MULTI_SZ {
            return Ok(Some(decode_multi_sz(&data).join(";")));
        }
        if kind != REG_SZ {
            return Ok(None);
        }
        let units = bytes_to_u16(&data);
        let end = units.iter().position(|&c| c == 0).unwrap_or(units.len());
        Ok(Some(String::from_utf16_lossy(&units[..end])))
    }

    fn write_dword(&self, name: &str, value: u32) -> io::Result<()> {
        let bytes = value.to_ne_bytes();
        // SAFETY: `bytes` holds 4 bytes for `REG_DWORD`.
        check(unsafe { RegSetValueExW(self.0, wide(name).as_ptr(), 0, REG_DWORD, bytes.as_ptr(), bytes.len() as u32) })
    }

    fn write_multi_sz(&self, name: &str, values: &[String]) -> io::Result<()> {
        let bytes = encode_multi_sz(values);
        // SAFETY: `bytes` is a valid double-NUL-terminated UTF-16 `REG_MULTI_SZ` buffer.
        check(unsafe {
            RegSetValueExW(self.0, wide(name).as_ptr(), 0, REG_MULTI_SZ, bytes.as_ptr(), bytes.len() as u32)
        })
    }
}

impl Drop for RegKey {
    fn drop(&mut self) {
        // SAFETY: handle opened or created by `RegKey`.
        unsafe { RegCloseKey(self.0) };
    }
}

fn bytes_to_u16(bytes: &[u8]) -> Vec<u16> {
    bytes.chunks_exact(2).map(|pair| u16::from_ne_bytes([pair[0], pair[1]])).collect()
}

fn decode_multi_sz(bytes: &[u8]) -> Vec<String> {
    let units = bytes_to_u16(bytes);
    let mut out = Vec::new();
    let mut start = 0;
    while start < units.len() {
        let end = units[start..].iter().position(|&c| c == 0).map_or(units.len(), |pos| start + pos);
        if end == start {
            break;
        }
        out.push(String::from_utf16_lossy(&units[start..end]));
        start = end + 1;
    }
    out
}

fn encode_multi_sz(values: &[String]) -> Vec<u8> {
    let mut units = Vec::new();
    for value in values {
        if !value.is_empty() {
            units.extend(value.encode_utf16());
            units.push(0);
        }
    }
    if units.is_empty() {
        units.push(0);
    }
    units.push(0);
    let mut bytes = Vec::with_capacity(units.len() * 2);
    for unit in units {
        bytes.extend_from_slice(&unit.to_ne_bytes());
    }
    bytes
}

fn is_tailscale_servers(servers: &str) -> bool {
    servers
        .split(|c: char| c == ';' || c == ',' || c.is_whitespace())
        .any(|server| server.eq_ignore_ascii_case(TAILSCALE_DNS_V4) || server.eq_ignore_ascii_case(TAILSCALE_DNS_V6))
}

/// Computes the replacement `(Name, ConfigOptions)` for an NRPT rule, or `None` if it does not
/// act as a catch-all `.` DNS override.
fn rewrite_rule(
    names: &[String],
    options: u32,
    servers: &str,
    tailscale_suffixes: &[String],
) -> Option<(Vec<String>, u32)> {
    if (options & NRPT_OVERRIDE_DNS) == 0 || !names.iter().any(|name| name == ".") {
        return None;
    }
    let mut kept: Vec<String> = names.iter().filter(|name| name.as_str() != ".").cloned().collect();
    if kept.is_empty() && is_tailscale_servers(servers) {
        // When Tailscale enables "Override DNS servers", it only writes `.` to NRPT and puts its
        // tailnet suffix on the interface. Keep MagicDNS working alongside SimpleVPN.
        for suffix in tailscale_suffixes.iter().map(String::as_str).chain(["ts.net"]) {
            let trimmed = suffix.trim().trim_matches('.');
            if trimmed.is_empty() {
                continue;
            }
            let nrpt_domain = format!(".{trimmed}");
            if !kept.iter().any(|existing| existing.eq_ignore_ascii_case(&nrpt_domain)) {
                kept.push(nrpt_domain);
            }
        }
    }
    if !kept.is_empty() {
        Some((kept, options))
    } else {
        // Non-Tailscale catch-all rule with no other domains: disable the override bit instead of
        // writing an empty Name list.
        Some((names.to_vec(), options & !NRPT_OVERRIDE_DNS))
    }
}

/// Flushes Windows' DNS client cache so NRPT changes take effect immediately.
fn flush_dns_cache() {
    // SAFETY: `LOAD_LIBRARY_SEARCH_SYSTEM32` loads the system DLL only; `DnsFlushResolverCache`
    // takes no arguments and returns `BOOL`.
    unsafe {
        let module = LoadLibraryExW(wide("dnsapi.dll").as_ptr(), null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32);
        if module.is_null() {
            return;
        }
        if let Some(proc) = GetProcAddress(module, c"DnsFlushResolverCache".as_ptr().cast()) {
            let flush: unsafe extern "system" fn() -> i32 = std::mem::transmute(proc);
            let _ = flush();
        }
        FreeLibrary(module);
    }
}

fn delete_key(root: HKEY, path: &str) {
    // SAFETY: `path` is NUL-terminated.
    let _ = unsafe { RegDeleteKeyW(root, wide(path).as_ptr()) };
}

fn backup_rule(
    subkey: &str,
    original_name: &[String],
    original_options: u32,
    applied_name: &[String],
    applied_options: u32,
) -> io::Result<()> {
    let key = RegKey::create(HKEY_LOCAL_MACHINE, &format!(r"{BACKUP_ROOT}\{subkey}"), KEY_WRITE)?;
    key.write_multi_sz(BACKUP_ORIG_NAME, original_name)?;
    key.write_dword(BACKUP_ORIG_OPTIONS, original_options)?;
    key.write_multi_sz(BACKUP_APPLIED_NAME, applied_name)?;
    key.write_dword(BACKUP_APPLIED_OPTIONS, applied_options)
}

#[derive(Clone)]
struct Restricted {
    subkey: String,
    original_name: Vec<String>,
    original_options: u32,
    applied_name: Vec<String>,
    applied_options: u32,
}

fn restore_one(entry: &Restricted) -> io::Result<bool> {
    let path = format!(r"{NRPT_LOCAL}\{}", entry.subkey);
    let Some(key) = RegKey::open(HKEY_LOCAL_MACHINE, &path, KEY_READ | KEY_WRITE)? else {
        return Ok(false);
    };
    let current_name = key.read_multi_sz(VALUE_NAME)?.unwrap_or_default();
    let current_options = key.read_dword(VALUE_OPTIONS)?.unwrap_or_default();
    if current_name != entry.applied_name || current_options != entry.applied_options {
        return Ok(false);
    }
    if entry.original_name != entry.applied_name {
        key.write_multi_sz(VALUE_NAME, &entry.original_name)?;
    }
    if entry.original_options != entry.applied_options {
        key.write_dword(VALUE_OPTIONS, entry.original_options)?;
    }
    Ok(true)
}

/// Restores NRPT rules left behind if a previous SimpleVPN process was killed abruptly.
pub fn restore_stale() -> io::Result<()> {
    let Some(root) = RegKey::open(HKEY_LOCAL_MACHINE, BACKUP_ROOT, KEY_READ | KEY_WRITE)? else {
        return Ok(());
    };
    let mut restored = false;
    for subkey in root.subkeys()? {
        let backup_path = format!(r"{BACKUP_ROOT}\{subkey}");
        if let Some(backup) = RegKey::open(HKEY_LOCAL_MACHINE, &backup_path, KEY_READ)? {
            let entry = (|| -> io::Result<Option<Restricted>> {
                let (Some(original_name), Some(original_options), Some(applied_name), Some(applied_options)) = (
                    backup.read_multi_sz(BACKUP_ORIG_NAME)?,
                    backup.read_dword(BACKUP_ORIG_OPTIONS)?,
                    backup.read_multi_sz(BACKUP_APPLIED_NAME)?,
                    backup.read_dword(BACKUP_APPLIED_OPTIONS)?,
                ) else {
                    return Ok(None);
                };
                Ok(Some(Restricted {
                    subkey: subkey.clone(),
                    original_name,
                    original_options,
                    applied_name,
                    applied_options,
                }))
            })()?;
            drop(backup);
            if let Some(entry) = entry {
                match restore_one(&entry) {
                    Ok(true) => {
                        log::info!("restored NRPT rule {}", entry.subkey);
                        restored = true;
                    }
                    Ok(false) => {}
                    Err(err) => log::warn!("restoring NRPT rule {}: {err}", entry.subkey),
                }
            }
        }
        delete_key(HKEY_LOCAL_MACHINE, &backup_path);
    }
    drop(root);
    delete_key(HKEY_LOCAL_MACHINE, BACKUP_ROOT);
    if restored {
        flush_dns_cache();
    }
    Ok(())
}

fn has_gp_catch_all() -> bool {
    let Ok(Some(root)) = RegKey::open(HKEY_LOCAL_MACHINE, NRPT_GP, KEY_READ) else { return false };
    let Ok(subkeys) = root.subkeys() else { return false };
    for subkey in subkeys {
        let Ok(Some(key)) = RegKey::open(HKEY_LOCAL_MACHINE, &format!(r"{NRPT_GP}\{subkey}"), KEY_READ) else {
            continue;
        };
        let options = key.read_dword(VALUE_OPTIONS).ok().flatten().unwrap_or_default();
        let names = key.read_multi_sz(VALUE_NAME).ok().flatten().unwrap_or_default();
        if (options & NRPT_OVERRIDE_DNS) != 0 && names.iter().any(|name| name == ".") {
            return true;
        }
    }
    false
}

struct State {
    restricted: Vec<Restricted>,
    warned_gp: bool,
}

/// Manages NRPT catch-all rules for the lifetime of a tunnel.
pub struct Nrpt {
    state: Mutex<State>,
}

impl Nrpt {
    pub(crate) fn new() -> Self {
        if let Err(err) = restore_stale() {
            log::warn!("restoring stale NRPT backup: {err}");
        }
        Self { state: Mutex::new(State { restricted: Vec::new(), warned_gp: false }) }
    }

    /// Strips any catch-all `.` NRPT override rules so normal queries go to SimpleVPN's resolver.
    pub fn keep_dns(&self, tailscale_suffixes: &[String]) -> io::Result<()> {
        let mut state = self.state.lock().unwrap();
        if !state.warned_gp && has_gp_catch_all() {
            state.warned_gp = true;
            log::warn!("a Group Policy NRPT rule overrides all DNS queries and may bypass SimpleVPN");
        }
        let Some(root) = RegKey::open(HKEY_LOCAL_MACHINE, NRPT_LOCAL, KEY_READ)? else {
            return Ok(());
        };
        let mut changed = false;
        for subkey in root.subkeys()? {
            let path = format!(r"{NRPT_LOCAL}\{subkey}");
            let Some(key) = RegKey::open(HKEY_LOCAL_MACHINE, &path, KEY_READ | KEY_WRITE)? else {
                continue;
            };
            let original_options = key.read_dword(VALUE_OPTIONS)?.unwrap_or_default();
            let original_name = key.read_multi_sz(VALUE_NAME)?.unwrap_or_default();
            let servers = key.read_string(VALUE_SERVERS)?.unwrap_or_default();
            let Some((applied_name, applied_options)) =
                rewrite_rule(&original_name, original_options, &servers, tailscale_suffixes)
            else {
                continue;
            };
            if let Err(err) = backup_rule(&subkey, &original_name, original_options, &applied_name, applied_options) {
                log::warn!("persisting NRPT backup for {subkey}: {err}");
            }
            if applied_name != original_name {
                key.write_multi_sz(VALUE_NAME, &applied_name)?;
            }
            if applied_options != original_options {
                key.write_dword(VALUE_OPTIONS, applied_options)?;
            }
            log::info!("NRPT rule {subkey} no longer overrides every DNS query");
            state.restricted.retain(|other| other.subkey != subkey);
            state.restricted.push(Restricted {
                subkey,
                original_name,
                original_options,
                applied_name,
                applied_options,
            });
            changed = true;
        }
        if changed {
            flush_dns_cache();
        }
        Ok(())
    }
    /// Restores all modified NRPT rules that have not been changed by another program. Idempotent.
    pub fn restore(&self) {
        let restricted = std::mem::take(&mut self.state.lock().unwrap().restricted);
        if restricted.is_empty() {
            return;
        }
        let mut restored = false;
        for entry in &restricted {
            match restore_one(entry) {
                Ok(true) => restored = true,
                Ok(false) => {}
                Err(err) => log::warn!("restoring NRPT rule {}: {err}", entry.subkey),
            }
            delete_key(HKEY_LOCAL_MACHINE, &format!(r"{BACKUP_ROOT}\{}", entry.subkey));
        }
        delete_key(HKEY_LOCAL_MACHINE, BACKUP_ROOT);
        if restored {
            flush_dns_cache();
        }
    }
}

impl Drop for Nrpt {
    fn drop(&mut self) {
        self.restore();
    }
}

struct EventHandle(HANDLE);

// SAFETY: Win32 event handles can be signaled and closed from any thread.
unsafe impl Send for EventHandle {}
unsafe impl Sync for EventHandle {}

impl EventHandle {
    fn new(manual_reset: bool) -> io::Result<Self> {
        // SAFETY: creates an unnamed event handle owned by `EventHandle`.
        let handle = unsafe { CreateEventW(null(), i32::from(manual_reset), 0, null()) };
        if handle.is_null() {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(handle))
    }

    fn set(&self) {
        // SAFETY: `self.0` is a valid event handle.
        let _ = unsafe { SetEvent(self.0) };
    }
}

impl Drop for EventHandle {
    fn drop(&mut self) {
        // SAFETY: owned by `EventHandle`.
        unsafe { CloseHandle(self.0) };
    }
}

/// Watches the NRPT registry tree for edits by Tailscale or other VPNs.
pub struct NrptWatch {
    stop: Arc<EventHandle>,
    thread: Option<thread::JoinHandle<()>>,
}

impl NrptWatch {
    pub fn new(changed: Arc<Notify>) -> io::Result<Self> {
        let stop = Arc::new(EventHandle::new(true)?);
        let stop_signal = stop.clone();
        let thread = thread::Builder::new().name("nrpt-watch".into()).spawn(move || {
            let Ok(reg_event) = EventHandle::new(false) else { return };
            let handles = [stop_signal.0, reg_event.0];
            loop {
                let key = RegKey::open(HKEY_LOCAL_MACHINE, NRPT_LOCAL, KEY_NOTIFY | KEY_READ)
                    .ok()
                    .flatten()
                    .or_else(|| RegKey::open(HKEY_LOCAL_MACHINE, NRPT_PARENT, KEY_NOTIFY | KEY_READ).ok().flatten());
                let Some(key) = key else { return };
                // SAFETY: `key.0` and `reg_event.0` stay valid until `WaitForMultipleObjects` returns.
                let code = unsafe {
                    RegNotifyChangeKeyValue(
                        key.0,
                        1,
                        REG_NOTIFY_CHANGE_NAME | REG_NOTIFY_CHANGE_LAST_SET,
                        reg_event.0,
                        1,
                    )
                };
                if code != 0 {
                    return;
                }
                // SAFETY: both handles remain alive across the wait.
                let waited = unsafe { WaitForMultipleObjects(2, handles.as_ptr(), 0, INFINITE) };
                if waited == WAIT_OBJECT_0 {
                    return;
                }
                if waited == WAIT_OBJECT_0 + 1 {
                    changed.notify_one();
                } else {
                    return;
                }
            }
        })?;
        Ok(Self { stop, thread: Some(thread) })
    }
}

impl Drop for NrptWatch {
    fn drop(&mut self) {
        self.stop.set();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn multi_sz_round_trips() {
        let values = vec![".".into(), ".ts.net".into()];
        assert_eq!(decode_multi_sz(&encode_multi_sz(&values)), values);
        assert!(decode_multi_sz(&encode_multi_sz(&[])).is_empty());
    }

    #[test]
    fn tailscale_catch_all_keeps_magicdns_suffixes() {
        let suffixes = vec!["example.ts.net".into()];
        assert_eq!(
            rewrite_rule(&[".".into()], NRPT_OVERRIDE_DNS, "100.100.100.100;fd7a:115c:a1e0::53", &suffixes),
            Some((vec![".example.ts.net".into(), ".ts.net".into()], NRPT_OVERRIDE_DNS))
        );
        assert_eq!(
            rewrite_rule(&[".".into()], NRPT_OVERRIDE_DNS, "100.100.100.100", &[]),
            Some((vec![".ts.net".into()], NRPT_OVERRIDE_DNS))
        );
    }

    #[test]
    fn non_tailscale_and_split_rules_are_handled_cleanly() {
        // Rule with both `.` and a named domain keeps its named domain.
        assert_eq!(
            rewrite_rule(&[".".into(), ".corp.example".into()], NRPT_OVERRIDE_DNS, "10.0.0.53", &[]),
            Some((vec![".corp.example".into()], NRPT_OVERRIDE_DNS))
        );
        // Rule with only `.` and non-Tailscale server disables override bit.
        assert_eq!(rewrite_rule(&[".".into()], NRPT_OVERRIDE_DNS, "1.1.1.1", &[]), Some((vec![".".into()], 0)));
        // Split-DNS rule without `.` is untouched.
        assert_eq!(rewrite_rule(&[".example.ts.net".into()], NRPT_OVERRIDE_DNS, "100.100.100.100", &[]), None);
        // Rule without override flag is untouched.
        assert_eq!(rewrite_rule(&[".".into()], 0, "100.100.100.100", &[]), None);
    }
}
