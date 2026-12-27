//! C interface; see `include/tunnel.h` for the contract.

use std::{
    ffi::{CStr, CString, c_char, c_void},
    os::fd::{FromRawFd, OwnedFd},
    ptr,
    sync::Arc,
};

use tunnel_core::{ErrorCode, PacketSink, logbuf};
use zeroize::Zeroizing;

use crate::host::{self, Event, Host};

#[repr(C)]
#[derive(Clone, Copy)]
pub struct TunnelCallbacks {
    context: *mut c_void,
    write_packet: Option<unsafe extern "C" fn(*mut c_void, *const u8, usize)>,
    on_event: Option<unsafe extern "C" fn(*mut c_void, i32, *const c_char)>,
    protect: Option<unsafe extern "C" fn(*mut c_void, i32) -> bool>,
}

// SAFETY: the header requires callbacks that may be called from any thread.
unsafe impl Send for TunnelCallbacks {}
// SAFETY: as above.
unsafe impl Sync for TunnelCallbacks {}

const EVENT_STATUS: i32 = 0;
const EVENT_PROFILE: i32 = 1;

impl Host for TunnelCallbacks {
    fn on_event(&self, event: Event<'_>) {
        let Some(on_event) = self.on_event else { return };
        let (kind, json) = match event {
            Event::Status(status) => (EVENT_STATUS, serde_json::to_string(status)),
            Event::Profile(profile) => (EVENT_PROFILE, serde_json::to_string(profile)),
        };
        if let Some(json) = json.ok().and_then(|json| CString::new(json).ok()) {
            // SAFETY: the caller keeps `context` valid until `tunnel_stop` returns.
            unsafe { on_event(self.context, kind, json.as_ptr()) };
        }
    }

    fn protect(&self, fd: i32) -> bool {
        // SAFETY: as above.
        self.protect.is_none_or(|protect| unsafe { protect(self.context, fd) })
    }
}

/// SAFETY: `text` must be null or a valid C string that outlives the result.
unsafe fn str_arg<'a>(text: *const c_char) -> Option<&'a str> {
    if text.is_null() {
        return None;
    }
    // SAFETY: guaranteed by the caller.
    unsafe { CStr::from_ptr(text) }.to_str().ok()
}

/// SAFETY: `callbacks` must be null or valid.
unsafe fn callbacks_arg(callbacks: *const TunnelCallbacks) -> TunnelCallbacks {
    // SAFETY: guaranteed by the caller.
    unsafe { callbacks.as_ref() }.copied().unwrap_or(TunnelCallbacks {
        context: ptr::null_mut(),
        write_packet: None,
        on_event: None,
        protect: None,
    })
}

fn string_result(text: Option<String>) -> *mut c_char {
    text.and_then(|text| CString::new(text).ok()).map_or(ptr::null_mut(), CString::into_raw)
}

fn code(result: Result<(), ErrorCode>) -> i32 {
    match result {
        Ok(()) => 0,
        Err(ErrorCode::NotSignedIn) => 1,
        Err(ErrorCode::Unreachable) => 2,
        Err(_) => 3,
    }
}

/// # Safety
/// See `tunnel.h`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tunnel_start(config: *const c_char, callbacks: *const TunnelCallbacks) -> i32 {
    // SAFETY: the header requires valid arguments.
    let (config, callbacks) = unsafe { (str_arg(config), callbacks_arg(callbacks)) };
    let Some(config) = config else { return code(Err(ErrorCode::NotSignedIn)) };
    let sink = callbacks.write_packet.map(|write| -> PacketSink {
        Arc::new(move |packet| {
            // Capture the whole struct, which is what may cross threads.
            let callbacks = &callbacks;
            // SAFETY: the caller keeps `context` valid until `tunnel_stop` returns.
            unsafe { write(callbacks.context, packet.as_ptr(), packet.len()) }
        })
    });
    code(host::start(config, Arc::new(callbacks), sink))
}

#[unsafe(no_mangle)]
pub extern "C" fn tunnel_stop() {
    host::stop();
}

/// # Safety
/// See `tunnel.h`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tunnel_attach_fd(fd: i32) -> i32 {
    if fd < 0 {
        return code(Err(ErrorCode::Internal));
    }
    // SAFETY: the caller passes ownership of the descriptor.
    code(host::attach_fd(unsafe { OwnedFd::from_raw_fd(fd) }))
}

/// # Safety
/// See `tunnel.h`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tunnel_input(packet: *const u8, len: usize) {
    if !packet.is_null() {
        // SAFETY: the header requires `len` readable bytes.
        host::input(unsafe { std::slice::from_raw_parts(packet, len) });
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn tunnel_set_network(available: bool, kind: i32) {
    host::set_network(available, kind);
}

#[unsafe(no_mangle)]
pub extern "C" fn tunnel_set_interactive(on: bool) {
    host::set_interactive(on);
}

#[unsafe(no_mangle)]
pub extern "C" fn tunnel_status() -> *mut c_char {
    string_result(host::status())
}

/// # Safety
/// See `tunnel.h`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tunnel_login(
    bootstrap: *const c_char,
    username: *const c_char,
    password: *const c_char,
    device: *const c_char,
    callbacks: *const TunnelCallbacks,
) -> *mut c_char {
    // SAFETY: the header requires valid arguments.
    let (bootstrap, username, password, device, callbacks) = unsafe {
        (str_arg(bootstrap), str_arg(username), str_arg(password), str_arg(device), callbacks_arg(callbacks))
    };
    let (Some(bootstrap), Some(username), Some(password), Some(device)) = (bootstrap, username, password, device)
    else {
        return ptr::null_mut();
    };
    let password = Zeroizing::new(password.to_owned());
    string_result(Some(host::sign_in(bootstrap, username, password, device, Arc::new(callbacks))))
}

/// # Safety
/// See `tunnel.h`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tunnel_logout(config: *const c_char, callbacks: *const TunnelCallbacks) -> i32 {
    // SAFETY: the header requires valid arguments.
    let (config, callbacks) = unsafe { (str_arg(config), callbacks_arg(callbacks)) };
    code(host::logout(config.unwrap_or_default(), Arc::new(callbacks)))
}

#[unsafe(no_mangle)]
pub extern "C" fn tunnel_probe(max_seconds: u16) -> *mut c_char {
    string_result(Some(host::probe(max_seconds)))
}

/// # Safety
/// See `tunnel.h`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tunnel_parse_bootstrap(text: *const c_char) -> *mut c_char {
    // SAFETY: the header requires a valid argument.
    string_result(unsafe { str_arg(text) }.and_then(host::parse_bootstrap))
}

#[unsafe(no_mangle)]
pub extern "C" fn tunnel_log() -> *mut c_char {
    string_result(Some(logbuf::export()))
}

/// # Safety
/// `text` must come from a function of this library and must not be used afterwards.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tunnel_free(text: *mut c_char) {
    if !text.is_null() {
        // SAFETY: created by `CString::into_raw` above. Profiles contain a private key.
        drop(Zeroizing::new(unsafe { CString::from_raw(text) }.into_bytes()));
    }
}
