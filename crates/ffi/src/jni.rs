//! JNI bindings for `com.rainchan.simplevpn.TunnelCore`.

use std::{
    os::fd::{FromRawFd, OwnedFd},
    ptr,
    sync::Arc,
};

use jni::{
    JNIEnv, JavaVM,
    objects::{GlobalRef, JObject, JString, JValue},
    sys::{JNI_TRUE, jboolean, jint, jstring},
};
use tunnel_core::logbuf;
use zeroize::Zeroizing;

use crate::host::{self, Event, Host};

/// Implements `TunnelCore.Callbacks`.
struct JavaHost {
    vm: JavaVM,
    callbacks: GlobalRef,
}

impl JavaHost {
    fn new(env: &JNIEnv<'_>, callbacks: &JObject<'_>) -> Option<Arc<Self>> {
        Some(Arc::new(Self { vm: env.get_java_vm().ok()?, callbacks: env.new_global_ref(callbacks).ok()? }))
    }

    fn call<T>(&self, f: impl FnOnce(&mut JNIEnv<'_>, &JObject<'_>) -> jni::errors::Result<T>) -> Option<T> {
        // Runtime threads stay attached until they exit.
        let mut env = self.vm.attach_current_thread_as_daemon().ok()?;
        let result = env.with_local_frame(8, |env| {
            let result = f(env, &self.callbacks);
            if env.exception_check()? {
                env.exception_describe()?;
                env.exception_clear()?;
            }
            result
        });
        result.ok()
    }
}

impl Host for JavaHost {
    fn on_event(&self, event: Event<'_>) {
        let (method, json) = match event {
            Event::Status(status) => ("onStatus", serde_json::to_string(status)),
            Event::Profile(profile) => ("onProfile", serde_json::to_string(profile)),
        };
        let Ok(json) = json else { return };
        self.call(|env, callbacks| {
            let json = env.new_string(json)?;
            env.call_method(callbacks, method, "(Ljava/lang/String;)V", &[JValue::Object(&json)])?;
            Ok(())
        });
    }

    fn protect(&self, fd: i32) -> bool {
        self.call(|env, callbacks| env.call_method(callbacks, "protect", "(I)Z", &[JValue::Int(fd)])?.z())
            .unwrap_or(false)
    }
}

fn string(env: &mut JNIEnv<'_>, text: &JString<'_>) -> String {
    env.get_string(text).map(Into::into).unwrap_or_default()
}

fn to_java(env: &mut JNIEnv<'_>, text: Option<String>) -> jstring {
    text.and_then(|text| env.new_string(text).ok()).map_or(ptr::null_mut(), |text| text.into_raw())
}

#[unsafe(no_mangle)]
extern "system" fn Java_com_rainchan_simplevpn_TunnelCore_start(
    mut env: JNIEnv<'_>,
    _: JObject<'_>,
    config: JString<'_>,
    callbacks: JObject<'_>,
) -> jboolean {
    let config = Zeroizing::new(string(&mut env, &config));
    let Some(host) = JavaHost::new(&env, &callbacks) else { return 0 };
    host::start(&config, host, None).is_ok().into()
}

#[unsafe(no_mangle)]
extern "system" fn Java_com_rainchan_simplevpn_TunnelCore_stop(_: JNIEnv<'_>, _: JObject<'_>) {
    host::stop();
}

#[unsafe(no_mangle)]
extern "system" fn Java_com_rainchan_simplevpn_TunnelCore_attachFd(
    _: JNIEnv<'_>,
    _: JObject<'_>,
    fd: jint,
) -> jboolean {
    if fd < 0 {
        return 0;
    }
    // SAFETY: the caller detached the descriptor from its ParcelFileDescriptor.
    host::attach_fd(unsafe { OwnedFd::from_raw_fd(fd) }).is_ok().into()
}

#[unsafe(no_mangle)]
extern "system" fn Java_com_rainchan_simplevpn_TunnelCore_setNetwork(
    _: JNIEnv<'_>,
    _: JObject<'_>,
    available: jboolean,
    kind: jint,
) {
    host::set_network(available == JNI_TRUE, kind);
}

#[unsafe(no_mangle)]
extern "system" fn Java_com_rainchan_simplevpn_TunnelCore_setInteractive(_: JNIEnv<'_>, _: JObject<'_>, on: jboolean) {
    host::set_interactive(on == JNI_TRUE);
}

#[unsafe(no_mangle)]
extern "system" fn Java_com_rainchan_simplevpn_TunnelCore_status(mut env: JNIEnv<'_>, _: JObject<'_>) -> jstring {
    to_java(&mut env, host::status())
}

#[unsafe(no_mangle)]
extern "system" fn Java_com_rainchan_simplevpn_TunnelCore_login(
    mut env: JNIEnv<'_>,
    _: JObject<'_>,
    bootstrap: JString<'_>,
    username: JString<'_>,
    password: JString<'_>,
    device: JString<'_>,
    callbacks: JObject<'_>,
) -> jstring {
    let (bootstrap, username) = (string(&mut env, &bootstrap), string(&mut env, &username));
    let (password, device) = (Zeroizing::new(string(&mut env, &password)), string(&mut env, &device));
    let Some(host) = JavaHost::new(&env, &callbacks) else { return ptr::null_mut() };
    let result = host::sign_in(&bootstrap, &username, password, &device, host);
    to_java(&mut env, Some(result))
}

#[unsafe(no_mangle)]
extern "system" fn Java_com_rainchan_simplevpn_TunnelCore_logout(
    mut env: JNIEnv<'_>,
    _: JObject<'_>,
    config: JString<'_>,
    callbacks: JObject<'_>,
) -> jboolean {
    let config = Zeroizing::new(string(&mut env, &config));
    let Some(host) = JavaHost::new(&env, &callbacks) else { return 0 };
    host::logout(&config, host).is_ok().into()
}

#[unsafe(no_mangle)]
extern "system" fn Java_com_rainchan_simplevpn_TunnelCore_probe(
    mut env: JNIEnv<'_>,
    _: JObject<'_>,
    max_seconds: jint,
) -> jstring {
    let result = host::probe(max_seconds.clamp(0, u16::MAX.into()) as u16);
    to_java(&mut env, Some(result))
}

#[unsafe(no_mangle)]
extern "system" fn Java_com_rainchan_simplevpn_TunnelCore_parseBootstrap(
    mut env: JNIEnv<'_>,
    _: JObject<'_>,
    text: JString<'_>,
) -> jstring {
    let text = string(&mut env, &text);
    to_java(&mut env, host::parse_bootstrap(&text))
}

#[unsafe(no_mangle)]
extern "system" fn Java_com_rainchan_simplevpn_TunnelCore_log(mut env: JNIEnv<'_>, _: JObject<'_>) -> jstring {
    to_java(&mut env, Some(logbuf::export()))
}
