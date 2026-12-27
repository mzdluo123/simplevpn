//! Opens connections: with a Noise IK handshake, or with the keys of an earlier one. All key
//! handling stays inside `snow`.
//!
//! The connections of a session share its two keys, one per direction. Each connection is a
//! stream with a number of its own, and nonces are `stream << 32 | message`, so none repeats.
//! Stream 0 is the connection that performed the handshake.

use std::{sync::Arc, time::Duration};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use snow::{Builder, HandshakeState, StatelessTransportState};

use crate::Address;

pub const KEY_LEN: usize = 32;
pub const MAX_EARLY_DATA: usize = 2048;
/// Allowed difference between client and server clocks; also how long the server remembers
/// message 1 to reject replays.
pub const MAX_CLOCK_SKEW: u64 = 600;
/// How long a client opens new streams with the keys of one handshake. Open streams keep them.
pub const SESSION_LIFETIME: Duration = Duration::from_secs(120);
pub const SESSION_STREAMS: u32 = 4096;

const PATTERN: &str = "Noise_IK_25519_AESGCM_SHA256";
const PROLOGUE: &[u8] = b"simplevpn/2";
/// First byte of message 1.
const NEW_SESSION: u8 = 1;
const RESUMED: u8 = 2;
const TAG_LEN: usize = 16;
const SESSION_ID_LEN: usize = 16;
/// Ephemeral key, encrypted static key and payload tag.
const NOISE_OVERHEAD: usize = KEY_LEN + KEY_LEN + TAG_LEN + TAG_LEN;
const FLAG_KEEP: u8 = 1;
const FIXED_HELLO_LEN: usize = 11;
const MAX_HELLO: usize = FIXED_HELLO_LEN + 1 + 1 + 255 + 2 + MAX_EARLY_DATA;
const WELCOME_LEN: usize = 6;

#[derive(Debug, thiserror::Error)]
pub enum HandshakeError {
    #[error("noise: {0}")]
    Noise(#[from] snow::Error),
    #[error("malformed handshake message")]
    Malformed,
    #[error("too many messages in one connection")]
    Exhausted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Tcp,
    Udp,
    Dns,
    Probe,
    Enroll,
    Config,
}

impl Mode {
    const ALL: [Self; 6] = [Self::Tcp, Self::Udp, Self::Dns, Self::Probe, Self::Enroll, Self::Config];
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Network {
    #[default]
    Other,
    Wifi,
    Cellular,
}

impl Network {
    pub const ALL: [Self; 3] = [Self::Other, Self::Wifi, Self::Cellular];
}

/// Content of message 1. Without a session it has no forward secrecy, so it must never carry a
/// password.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hello {
    pub mode: Mode,
    pub network: Network,
    /// Ask the server to keep this connection alive.
    pub keep: bool,
    /// Unix seconds; bounds the server's replay cache.
    pub timestamp: u64,
    /// Present exactly in TCP mode.
    pub target: Option<Address>,
    pub early_data: Vec<u8>,
}

impl Hello {
    fn encode(&self) -> Vec<u8> {
        debug_assert_eq!(self.mode == Mode::Tcp, self.target.is_some());
        debug_assert!(self.early_data.len() <= MAX_EARLY_DATA);
        let mut out = Vec::with_capacity(FIXED_HELLO_LEN + 20 + self.early_data.len());
        out.extend_from_slice(&[self.mode as u8, self.network as u8, u8::from(self.keep) * FLAG_KEEP]);
        out.extend_from_slice(&self.timestamp.to_be_bytes());
        if let Some(target) = &self.target {
            target.encode(&mut out);
        }
        out.extend_from_slice(&self.early_data);
        out
    }

    fn decode(buf: &[u8]) -> Option<Self> {
        let (&[mode, network, flags], rest) = buf.split_first_chunk::<3>()?;
        let mode = *Mode::ALL.get(mode as usize)?;
        let network = Network::ALL.get(network as usize).copied().unwrap_or_default();
        let (timestamp, rest) = rest.split_first_chunk::<8>()?;
        let (target, early_data) = if mode == Mode::Tcp {
            let (target, rest) = Address::decode(rest)?;
            (Some(target), rest)
        } else {
            (None, rest)
        };
        if early_data.len() > MAX_EARLY_DATA {
            return None;
        }
        Some(Self {
            mode,
            network,
            keep: flags & FLAG_KEEP != 0,
            timestamp: u64::from_be_bytes(*timestamp),
            target,
            early_data: early_data.to_vec(),
        })
    }
}

/// Content of message 2.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Welcome {
    pub ping_seconds: u16,
    pub config_version: u32,
}

impl Welcome {
    fn encode(self) -> [u8; WELCOME_LEN] {
        let ([a, b], [c, d, e, f]) = (self.ping_seconds.to_be_bytes(), self.config_version.to_be_bytes());
        [a, b, c, d, e, f]
    }

    fn decode(buf: &[u8]) -> Result<Self, HandshakeError> {
        let [a, b, c, d, e, f] = *buf else { return Err(HandshakeError::Malformed) };
        Ok(Self { ping_seconds: u16::from_be_bytes([a, b]), config_version: u32::from_be_bytes([c, d, e, f]) })
    }
}

fn builder<'a>() -> Result<Builder<'a>, HandshakeError> {
    Ok(Builder::new(PATTERN.parse()?).prologue(PROLOGUE)?)
}

pub struct Keypair {
    pub private: [u8; KEY_LEN],
    pub public: [u8; KEY_LEN],
}

pub fn generate_keypair() -> Result<Keypair, HandshakeError> {
    let pair = builder()?.generate_keypair()?;
    Ok(Keypair {
        private: pair.private.try_into().map_err(|_| HandshakeError::Malformed)?,
        public: pair.public.try_into().map_err(|_| HandshakeError::Malformed)?,
    })
}

/// Derives the public key by running the first half of a handshake against ourselves, which
/// keeps curve arithmetic inside `snow`.
pub fn public_key(private: &[u8; KEY_LEN]) -> Result<[u8; KEY_LEN], HandshakeError> {
    use snow::resolvers::{CryptoResolver, DefaultResolver};
    let mut dh = DefaultResolver.resolve_dh(&snow::params::DHChoice::Curve25519).ok_or(HandshakeError::Malformed)?;
    dh.set(private);
    dh.pubkey().get(..KEY_LEN).and_then(|key| key.try_into().ok()).ok_or(HandshakeError::Malformed)
}

/// Start of the client's ephemeral key. Any change to that key fails decryption, so the ID also
/// identifies the message for the replay check.
pub type SessionId = [u8; SESSION_ID_LEN];

/// The keys agreed in one handshake.
pub struct Session {
    pub id: SessionId,
    keys: StatelessTransportState,
}

impl Session {
    fn new(id: SessionId, handshake: HandshakeState) -> Result<Arc<Self>, HandshakeError> {
        Ok(Arc::new(Self { id, keys: handshake.into_stateless_transport_mode()? }))
    }
}

/// Encrypts the messages of one connection.
pub struct StreamCipher {
    session: Arc<Session>,
    next_sent: u64,
    next_received: u64,
}

impl StreamCipher {
    /// Every stream number must be used for one connection only.
    fn new(session: Arc<Session>, stream: u32) -> Self {
        let first = u64::from(stream) << 32;
        Self { session, next_sent: first, next_received: first }
    }

    pub fn session(&self) -> &Arc<Session> {
        &self.session
    }

    /// Moves on to the next nonce of the stream, never into those of another one.
    fn take(next: &mut u64) -> Result<u64, HandshakeError> {
        let nonce = *next;
        if nonce as u32 == u32::MAX {
            return Err(HandshakeError::Exhausted);
        }
        *next += 1;
        Ok(nonce)
    }

    pub(crate) fn seal(&mut self, plain: &[u8], out: &mut [u8]) -> Result<usize, HandshakeError> {
        Ok(self.session.keys.write_message(Self::take(&mut self.next_sent)?, plain, out)?)
    }

    pub(crate) fn open(&mut self, message: &[u8], out: &mut [u8]) -> Result<usize, HandshakeError> {
        Ok(self.session.keys.read_message(Self::take(&mut self.next_received)?, message, out)?)
    }
}

/// How a client proves who it is.
#[derive(Clone, Copy)]
pub enum Credentials<'a> {
    /// The private key of the device; starts a session.
    Device(&'a [u8; KEY_LEN]),
    /// A stream of an existing session that was never used before.
    Stream(&'a Arc<Session>, u32),
}

enum ClientState {
    New(Box<HandshakeState>, SessionId),
    Resumed(StreamCipher),
}

pub struct ClientHandshake(ClientState);

impl ClientHandshake {
    /// Returns the state and the `X-Tunnel` header value.
    pub fn start(
        credentials: Credentials<'_>,
        server_public: &[u8; KEY_LEN],
        hello: &Hello,
    ) -> Result<(Self, String), HandshakeError> {
        let payload = hello.encode();
        let (state, message) = match credentials {
            Credentials::Device(private) => {
                let mut state =
                    builder()?.local_private_key(private)?.remote_public_key(server_public)?.build_initiator()?;
                let mut message = vec![0; 1 + NOISE_OVERHEAD + payload.len()];
                message[0] = NEW_SESSION;
                state.write_message(&payload, &mut message[1..])?;
                let id = *message[1..].first_chunk().ok_or(HandshakeError::Malformed)?;
                (ClientState::New(Box::new(state), id), message)
            }
            Credentials::Stream(session, stream) => {
                let mut cipher = StreamCipher::new(session.clone(), stream);
                let mut message = Vec::with_capacity(1 + SESSION_ID_LEN + 4 + payload.len() + TAG_LEN);
                message.push(RESUMED);
                message.extend_from_slice(&session.id);
                message.extend_from_slice(&stream.to_be_bytes());
                let start = message.len();
                message.resize(start + payload.len() + TAG_LEN, 0);
                cipher.seal(&payload, &mut message[start..])?;
                (ClientState::Resumed(cipher), message)
            }
        };
        Ok((Self(state), URL_SAFE_NO_PAD.encode(message)))
    }

    /// Length of the message the server answers with.
    pub fn answer_len(&self) -> usize {
        match &self.0 {
            ClientState::New(..) => KEY_LEN + WELCOME_LEN + TAG_LEN,
            ClientState::Resumed(_) => WELCOME_LEN + TAG_LEN,
        }
    }

    pub fn finish(self, message2: &[u8]) -> Result<(StreamCipher, Welcome), HandshakeError> {
        let mut payload = [0; KEY_LEN + WELCOME_LEN + TAG_LEN];
        let (cipher, len) = match self.0 {
            ClientState::New(mut state, id) => {
                let len = state.read_message(message2, &mut payload)?;
                (StreamCipher::new(Session::new(id, *state)?, 0), len)
            }
            ClientState::Resumed(mut cipher) => {
                let len = cipher.open(message2, &mut payload)?;
                (cipher, len)
            }
        };
        Ok((cipher, Welcome::decode(&payload[..len])?))
    }
}

/// Message 1 as the server receives it.
pub enum Message1 {
    New(Vec<u8>),
    Resumed { session: SessionId, stream: u32, sealed: Vec<u8> },
}

impl Message1 {
    pub fn decode(header: &str) -> Result<Self, HandshakeError> {
        let mut message = URL_SAFE_NO_PAD.decode(header).map_err(|_| HandshakeError::Malformed)?;
        if message.len() > 1 + NOISE_OVERHEAD + MAX_HELLO {
            return Err(HandshakeError::Malformed);
        }
        match message.first() {
            Some(&NEW_SESSION) => Ok(Self::New(message.split_off(1))),
            Some(&RESUMED) => {
                let (session, rest) = message[1..].split_first_chunk().ok_or(HandshakeError::Malformed)?;
                let (stream, sealed) = rest.split_first_chunk().ok_or(HandshakeError::Malformed)?;
                Ok(Self::Resumed { session: *session, stream: u32::from_be_bytes(*stream), sealed: sealed.to_vec() })
            }
            _ => Err(HandshakeError::Malformed),
        }
    }
}

enum ServerState {
    New(Box<HandshakeState>, SessionId),
    Resumed(StreamCipher),
}

pub struct ServerHandshake {
    state: ServerState,
    pub hello: Hello,
}

impl ServerHandshake {
    /// Accepts a new session. Also returns its ID, which must not have been seen before, and the
    /// public key of the device.
    pub fn accept(private: &[u8; KEY_LEN], message: &[u8]) -> Result<(Self, SessionId, [u8; KEY_LEN]), HandshakeError> {
        let id = *message.first_chunk().ok_or(HandshakeError::Malformed)?;
        let mut state = builder()?.local_private_key(private)?.build_responder()?;
        let mut payload = vec![0; message.len()];
        let len = state.read_message(message, &mut payload)?;
        let hello = Hello::decode(&payload[..len]).ok_or(HandshakeError::Malformed)?;
        let device_key =
            state.get_remote_static().and_then(|key| key.try_into().ok()).ok_or(HandshakeError::Malformed)?;
        Ok((Self { state: ServerState::New(Box::new(state), id), hello }, id, device_key))
    }

    /// Accepts a stream of a known session. The caller must refuse a stream number that was used
    /// before, but only after this succeeded: until then the number may be forged.
    pub fn resume(session: Arc<Session>, stream: u32, sealed: &[u8]) -> Result<Self, HandshakeError> {
        let mut cipher = StreamCipher::new(session, stream);
        let mut payload = vec![0; sealed.len()];
        let len = cipher.open(sealed, &mut payload)?;
        let hello = Hello::decode(&payload[..len]).ok_or(HandshakeError::Malformed)?;
        Ok(Self { state: ServerState::Resumed(cipher), hello })
    }

    pub fn is_new_session(&self) -> bool {
        matches!(self.state, ServerState::New(..))
    }

    /// Returns message 2 for the client.
    pub fn respond(self, welcome: Welcome) -> Result<(StreamCipher, Vec<u8>), HandshakeError> {
        let mut message = vec![0; KEY_LEN + WELCOME_LEN + TAG_LEN];
        let (cipher, len) = match self.state {
            ServerState::New(mut state, id) => {
                let len = state.write_message(&welcome.encode(), &mut message)?;
                (StreamCipher::new(Session::new(id, *state)?, 0), len)
            }
            ServerState::Resumed(mut cipher) => {
                let len = cipher.seal(&welcome.encode(), &mut message)?;
                (cipher, len)
            }
        };
        message.truncate(len);
        Ok((cipher, message))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const WELCOME: Welcome = Welcome { ping_seconds: 270, config_version: 12 };

    fn hello() -> Hello {
        Hello {
            mode: Mode::Tcp,
            network: Network::Cellular,
            keep: true,
            timestamp: 1_800_000_000,
            target: Some("1.2.3.4:443".parse::<std::net::SocketAddr>().unwrap().into()),
            early_data: vec![0xab; MAX_EARLY_DATA],
        }
    }

    fn new_message(header: &str) -> Vec<u8> {
        let Message1::New(message) = Message1::decode(header).unwrap() else { panic!("not a new session") };
        message
    }

    fn session() -> (StreamCipher, StreamCipher) {
        let (server, device) = (generate_keypair().unwrap(), generate_keypair().unwrap());
        assert_eq!(public_key(&server.private).unwrap(), server.public);
        let credentials = Credentials::Device(&device.private);
        let (client, header) = ClientHandshake::start(credentials, &server.public, &hello()).unwrap();
        let (accepted, id, device_key) = ServerHandshake::accept(&server.private, &new_message(&header)).unwrap();
        assert_eq!(device_key, device.public);
        assert_eq!(accepted.hello, hello());
        let (server_cipher, message2) = accepted.respond(WELCOME).unwrap();
        assert_eq!(message2.len(), client.answer_len());
        let (client_cipher, welcome) = client.finish(&message2).unwrap();
        assert_eq!(welcome, WELCOME);
        assert!(id == client_cipher.session().id && id == server_cipher.session().id);
        (client_cipher, server_cipher)
    }

    /// Both directions work, and a message of one stream is worthless in another.
    #[test]
    fn streams_of_a_session_are_separate() {
        let (mut client0, mut server0) = session();
        let open = |stream| {
            let credentials = Credentials::Stream(client0.session(), stream);
            let (client, header) = ClientHandshake::start(credentials, &[0; KEY_LEN], &hello()).unwrap();
            let Message1::Resumed { session, stream: number, sealed } = Message1::decode(&header).unwrap() else {
                panic!("not resumed")
            };
            assert_eq!((session, number), (server0.session().id, stream));
            assert!(ServerHandshake::resume(server0.session().clone(), stream + 1, &sealed).is_err());
            let accepted = ServerHandshake::resume(server0.session().clone(), stream, &sealed).unwrap();
            assert_eq!(accepted.hello, hello());
            let (server, message2) = accepted.respond(WELCOME).unwrap();
            assert_eq!(message2.len(), client.answer_len());
            let (client, welcome) = client.finish(&message2).unwrap();
            assert_eq!(welcome, WELCOME);
            (client, server)
        };
        let (mut client1, mut server1) = open(1);
        let (mut client2, mut server2) = open(2);
        let (mut a, mut b, mut out) = ([0; 32], [0; 32], [0; 32]);
        for _ in 0..3 {
            let len = client1.seal(b"same", &mut a).unwrap();
            client2.seal(b"same", &mut b).unwrap();
            assert_ne!(a, b, "a nonce was repeated");
            assert!(server0.open(&a[..len], &mut out).is_err());
            assert_eq!(server1.open(&a[..len], &mut out).unwrap(), 4);
            assert_eq!(server2.open(&b[..len], &mut out).unwrap(), 4);
            let len = server1.seal(b"back", &mut a).unwrap();
            assert!(client0.open(&a[..len], &mut out).is_err());
            assert_eq!(client1.open(&a[..len], &mut out).unwrap(), 4);
        }
    }

    #[test]
    fn a_stream_ends_before_it_reaches_the_nonces_of_the_next() {
        let (client, _) = session();
        let mut cipher = StreamCipher::new(client.session().clone(), 7);
        cipher.next_sent = (8 << 32) - 2;
        assert!(cipher.seal(b"x", &mut [0; 32]).is_ok());
        assert!(matches!(cipher.seal(b"x", &mut [0; 32]), Err(HandshakeError::Exhausted)));
        assert!(matches!(cipher.seal(b"x", &mut [0; 32]), Err(HandshakeError::Exhausted)));
    }

    #[test]
    fn wrong_key_and_tampering_are_rejected() {
        let (server, device) = (generate_keypair().unwrap(), generate_keypair().unwrap());
        let (_, header) =
            ClientHandshake::start(Credentials::Device(&device.private), &server.public, &hello()).unwrap();
        let message = new_message(&header);
        assert!(ServerHandshake::accept(&device.private, &message).is_err());
        for at in [0, 31, 40, 90, message.len() - 1] {
            let mut bad = message.clone();
            bad[at] ^= 0x80;
            assert!(ServerHandshake::accept(&server.private, &bad).is_err(), "byte {at}");
        }
        for cut in [0, 10, 95, message.len() - 1] {
            assert!(ServerHandshake::accept(&server.private, &message[..cut]).is_err());
        }
        for bad in ["", "AA", "Ag", "AgAAAAAAAAAAAAAAAAAAAAAAAA", "!"] {
            assert!(Message1::decode(bad).is_err(), "{bad}");
        }
    }
}
