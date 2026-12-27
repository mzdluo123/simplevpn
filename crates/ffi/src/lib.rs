//! Bindings between the core and the system layers: C functions (`include/tunnel.h`) and, on
//! Android, JNI. Windows links the core directly and does not use this crate.

#![cfg(unix)]

mod c;
mod host;
#[cfg(target_os = "android")]
mod jni;
