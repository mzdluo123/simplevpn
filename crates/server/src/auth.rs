//! Password verification with limits against guessing.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex, OnceLock},
    time::Duration,
};

use argon2::{
    Argon2,
    password_hash::{PasswordHasher, PasswordVerifier, phc::PasswordHash},
};
use tokio::{sync::Semaphore, time::Instant};
use zeroize::Zeroizing;

use crate::Result;

/// Argon2id needs 19 MiB per run.
const PARALLEL_HASHES: usize = 4;
const FREE_FAILURES: u32 = 5;
const FIRST_LOCK: Duration = Duration::from_secs(30);
const MAX_LOCK: Duration = Duration::from_secs(3600);
const MAX_TRACKED_NAMES: usize = 10_000;
/// Limit across all accounts. Every client may arrive from the same proxy address, so addresses
/// are useless for this.
const BURST: f64 = 30.0;
const PER_SECOND: f64 = 1.0;

pub fn hash_password(password: &str) -> Result<String> {
    Ok(Argon2::default().hash_password(password.as_bytes()).map_err(|err| err.to_string())?.to_string())
}

fn verify(password: &str, hash: &str) -> bool {
    PasswordHash::new(hash).is_ok_and(|hash| Argon2::default().verify_password(password.as_bytes(), &hash).is_ok())
}

/// Verified instead of a real hash when the user does not exist, so both cases take equally long.
fn dummy_hash() -> &'static str {
    static HASH: OnceLock<String> = OnceLock::new();
    HASH.get_or_init(|| hash_password("no such user").expect("Argon2 works with default parameters"))
}

struct Failures {
    count: u32,
    locked_until: Instant,
}

struct Limits {
    names: HashMap<String, Failures>,
    tokens: f64,
    refilled: Instant,
}

pub struct Authenticator {
    limits: Mutex<Limits>,
    hashing: Arc<Semaphore>,
}

fn lock_time(failures: u32) -> Duration {
    match failures.checked_sub(FREE_FAILURES) {
        Some(extra) => FIRST_LOCK.saturating_mul(1 << extra.min(7)).min(MAX_LOCK),
        None => Duration::ZERO,
    }
}

impl Default for Authenticator {
    fn default() -> Self {
        dummy_hash();
        Self {
            limits: Mutex::new(Limits { names: HashMap::new(), tokens: BURST, refilled: Instant::now() }),
            hashing: Arc::new(Semaphore::new(PARALLEL_HASHES)),
        }
    }
}

impl Authenticator {
    /// Counts the attempt as failed before it is verified, so parallel guesses cannot slip
    /// through. Returns how long to wait if it is not allowed.
    fn begin(&self, name: &str) -> Result<(), Duration> {
        let now = Instant::now();
        let mut limits = self.limits.lock().unwrap();
        if let Some(entry) = limits.names.get(name)
            && entry.locked_until > now
        {
            return Err(entry.locked_until - now);
        }
        let elapsed = now.duration_since(limits.refilled).as_secs_f64();
        limits.tokens = (limits.tokens + elapsed * PER_SECOND).min(BURST);
        limits.refilled = now;
        if limits.tokens < 1.0 {
            return Err(Duration::from_secs(1));
        }
        limits.tokens -= 1.0;
        if limits.names.len() >= MAX_TRACKED_NAMES && !limits.names.contains_key(name) {
            limits.names.retain(|_, entry| entry.locked_until > now);
        }
        let entry = limits.names.entry(name.to_owned()).or_insert(Failures { count: 0, locked_until: now });
        entry.count = entry.count.saturating_add(1);
        entry.locked_until = now + lock_time(entry.count);
        Ok(())
    }

    /// `hash` is `None` for an unknown user. `Err` says how long the caller has to wait.
    pub async fn check(&self, name: &str, password: Zeroizing<String>, hash: Option<String>) -> Result<bool, Duration> {
        self.begin(name)?;
        let permit = self.hashing.clone().acquire_owned().await.expect("semaphore is never closed");
        let verified = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let ok = verify(&password, hash.as_deref().unwrap_or_else(|| dummy_hash()));
            ok && hash.is_some()
        })
        .await
        .unwrap_or(false);
        if verified {
            self.limits.lock().unwrap().names.remove(name);
        }
        Ok(verified)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn password(text: &str) -> Zeroizing<String> {
        Zeroizing::new(text.into())
    }

    #[tokio::test(start_paused = true)]
    async fn repeated_failures_lock_the_name_for_longer_each_time() {
        let auth = Authenticator::default();
        let hash = hash_password("right").unwrap();
        assert!(hash.starts_with("$argon2id$"));
        for name in ["alice", "nobody"] {
            let stored = (name == "alice").then(|| hash.clone());
            for _ in 0..5 {
                assert_eq!(auth.check(name, password("wrong"), stored.clone()).await, Ok(false));
            }
            let wait = auth.check(name, password("right"), stored.clone()).await.unwrap_err();
            assert!(wait <= FIRST_LOCK && wait > FIRST_LOCK / 2);
            tokio::time::advance(FIRST_LOCK).await;
            assert_eq!(auth.check(name, password("wrong"), stored.clone()).await, Ok(false));
            assert!(auth.check(name, password("wrong"), stored).await.unwrap_err() > FIRST_LOCK);
        }
        tokio::time::advance(2 * FIRST_LOCK).await;
        assert_eq!(auth.check("alice", password("right"), Some(hash.clone())).await, Ok(true));
        assert_eq!(auth.check("alice", password("wrong"), Some(hash)).await, Ok(false), "success resets the count");
    }

    #[tokio::test(start_paused = true)]
    async fn attempts_are_limited_across_all_names() {
        let auth = Authenticator::default();
        let allowed = (0..100).filter(|i| auth.begin(&format!("user{i}")).is_ok()).count();
        assert_eq!(allowed, BURST as usize);
        tokio::time::advance(Duration::from_secs(3)).await;
        assert!(auth.begin("later").is_ok());
    }
}
