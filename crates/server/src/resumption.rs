//! Sessions whose keys open further connections without another handshake.

use std::{
    collections::{HashMap, VecDeque},
    sync::{Arc, Mutex},
    time::Duration,
};

use tokio::time::Instant;
use tunnel_proto::handshake::{SESSION_LIFETIME, SESSION_STREAMS, Session, SessionId};

use crate::device::Device;

/// Accepts streams a little longer than clients open them, because requests take time.
const GRACE: Duration = Duration::from_secs(60);
/// The oldest session makes room; its client performs another handshake.
const MAX_SESSIONS: usize = 16 * 1024;
const WORDS: usize = SESSION_STREAMS as usize / 64;

struct Entry {
    session: Arc<Session>,
    device: Arc<Device>,
    /// One bit per stream number. A repeated number means a replay.
    used: Box<[u64; WORDS]>,
}

#[derive(Default)]
struct Sessions {
    by_id: HashMap<SessionId, Entry>,
    by_age: VecDeque<(Instant, SessionId)>,
}

impl Sessions {
    fn remove_oldest(&mut self) {
        if let Some((_, id)) = self.by_age.pop_front() {
            self.by_id.remove(&id);
        }
    }

    fn remove_expired(&mut self) {
        while self.by_age.front().is_some_and(|(created, _)| created.elapsed() >= SESSION_LIFETIME + GRACE) {
            self.remove_oldest();
        }
    }
}

#[derive(Default)]
pub struct SessionStore(Mutex<Sessions>);

impl SessionStore {
    /// Must be called before the client learns that its handshake succeeded.
    pub fn insert(&self, session: Arc<Session>, device: Arc<Device>) {
        let mut sessions = self.0.lock().unwrap();
        sessions.remove_expired();
        if sessions.by_age.len() >= MAX_SESSIONS {
            sessions.remove_oldest();
        }
        let mut used = Box::new([0; WORDS]);
        // The connection of the handshake itself.
        used[0] = 1;
        sessions.by_age.push_back((Instant::now(), session.id));
        sessions.by_id.insert(session.id, Entry { session, device, used });
    }

    pub fn get(&self, id: &SessionId) -> Option<(Arc<Session>, Arc<Device>)> {
        let mut sessions = self.0.lock().unwrap();
        sessions.remove_expired();
        let entry = sessions.by_id.get(id).filter(|entry| !entry.device.revoked.is_cancelled())?;
        Some((entry.session.clone(), entry.device.clone()))
    }

    /// Reserves a stream number. `false` if it was used before or does not exist.
    pub fn claim(&self, id: &SessionId, stream: u32) -> bool {
        let mut sessions = self.0.lock().unwrap();
        let word = sessions.by_id.get_mut(id).and_then(|entry| entry.used.get_mut(stream as usize / 64));
        let Some(word) = word else { return false };
        let bit = 1 << (stream % 64);
        let is_new = *word & bit == 0;
        *word |= bit;
        is_new
    }

    /// Forgets keys that nobody may use any more, even if no client connects.
    pub fn remove_expired(&self) {
        self.0.lock().unwrap().remove_expired();
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use tunnel_proto::{
        Hello, Mode, Network, Welcome,
        handshake::{ClientHandshake, Credentials, Message1, ServerHandshake, generate_keypair},
    };

    use super::*;

    fn session() -> Arc<Session> {
        let (server, device) = (generate_keypair().unwrap(), generate_keypair().unwrap());
        let hello = Hello {
            mode: Mode::Dns,
            network: Network::Wifi,
            keep: false,
            timestamp: 0,
            target: None,
            early_data: Vec::new(),
        };
        let (_, header) = ClientHandshake::start(Credentials::Device(&device.private), &server.public, &hello).unwrap();
        let Ok(Message1::New(message)) = Message1::decode(&header) else { panic!() };
        let (handshake, ..) = ServerHandshake::accept(&server.private, &message).unwrap();
        handshake.respond(Welcome { ping_seconds: 0, config_version: 0 }).unwrap().0.session().clone()
    }

    #[tokio::test(start_paused = true)]
    async fn each_stream_is_accepted_once_until_the_session_expires() {
        let store = SessionStore::default();
        let (session, device) = (session(), Device::new("a".into(), HashMap::new()));
        store.insert(session.clone(), device.clone());
        for stream in [1, 63, 64, SESSION_STREAMS - 1] {
            assert!(store.claim(&session.id, stream));
            assert!(!store.claim(&session.id, stream), "stream {stream} was replayed");
        }
        assert!(!store.claim(&session.id, 0), "the handshake used it");
        assert!(!store.claim(&session.id, SESSION_STREAMS));
        assert!(!store.claim(&session.id, u32::MAX));

        tokio::time::advance(SESSION_LIFETIME + Duration::from_secs(1)).await;
        assert!(store.get(&session.id).is_some(), "requests may be under way");
        tokio::time::advance(GRACE).await;
        assert!(store.get(&session.id).is_none());
        assert!(!store.claim(&session.id, 5));
        assert_eq!(Arc::strong_count(&session), 1, "the keys must be gone");
    }

    #[tokio::test]
    async fn sessions_of_a_revoked_device_are_refused() {
        let store = SessionStore::default();
        let (session, device) = (session(), Device::new("a".into(), HashMap::new()));
        store.insert(session.clone(), device.clone());
        assert!(store.get(&session.id).is_some());
        device.revoked.cancel();
        assert!(store.get(&session.id).is_none());
    }
}
