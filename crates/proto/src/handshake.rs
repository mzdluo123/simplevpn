//! Noise IK handshake. All key and nonce handling stays inside `snow`.

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use snow::{Builder, HandshakeState, TransportState};

use crate::Address;

pub const KEY_LEN: usize = 32;
pub const MESSAGE2_LEN: usize = 54;
pub const MAX_EARLY_DATA: usize = 2048;
/// Allowed difference between client and server clocks; also how long the server remembers
/// message 1 to reject replays.
pub const MAX_CLOCK_SKEW: u64 = 600;

const PATTERN: &str = "Noise_IK_25519_AESGCM_SHA256";
const PROLOGUE: &[u8] = b"simplevpn/1";
const VERSION: u8 = 1;
const TAG_LEN: usize = 16;
/// Ephemeral key, encrypted static key and payload tag.
const MESSAGE1_OVERHEAD: usize = KEY_LEN + KEY_LEN + TAG_LEN + TAG_LEN;
const FLAG_KEEP: u8 = 1;
const FIXED_HELLO_LEN: usize = 12;
const MAX_HELLO: usize = FIXED_HELLO_LEN + 1 + 1 + 255 + 2 + MAX_EARLY_DATA;

#[derive(Debug, thiserror::Error)]
pub enum HandshakeError {
    #[error("noise: {0}")]
    Noise(#[from] snow::Error),
    #[error("malformed handshake message")]
    Malformed,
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

/// Content of message 1. It has no forward secrecy, so it must never carry a password.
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
        out.extend_from_slice(&[VERSION, self.mode as u8, self.network as u8, u8::from(self.keep) * FLAG_KEEP]);
        out.extend_from_slice(&self.timestamp.to_be_bytes());
        if let Some(target) = &self.target {
            target.encode(&mut out);
        }
        out.extend_from_slice(&self.early_data);
        out
    }

    fn decode(buf: &[u8]) -> Option<Self> {
        let (&[version, mode, network, flags], rest) = buf.split_first_chunk::<4>()?;
        if version != VERSION {
            return None;
        }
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

pub struct ClientHandshake(HandshakeState);

impl ClientHandshake {
    /// Returns the state and the `X-Tunnel` header value.
    pub fn start(
        private: &[u8; KEY_LEN],
        server_public: &[u8; KEY_LEN],
        hello: &Hello,
    ) -> Result<(Self, String), HandshakeError> {
        let mut state = builder()?.local_private_key(private)?.remote_public_key(server_public)?.build_initiator()?;
        let payload = hello.encode();
        let mut message = vec![0; MESSAGE1_OVERHEAD + payload.len()];
        let len = state.write_message(&payload, &mut message)?;
        Ok((Self(state), URL_SAFE_NO_PAD.encode(&message[..len])))
    }

    pub fn finish(mut self, message2: &[u8]) -> Result<(TransportState, Welcome), HandshakeError> {
        let mut payload = [0; MESSAGE2_LEN];
        let len = self.0.read_message(message2, &mut payload)?;
        let [a, b, c, d, e, f] = payload[..len] else { return Err(HandshakeError::Malformed) };
        let welcome =
            Welcome { ping_seconds: u16::from_be_bytes([a, b]), config_version: u32::from_be_bytes([c, d, e, f]) };
        Ok((self.0.into_transport_mode()?, welcome))
    }
}

pub struct ServerHandshake {
    state: HandshakeState,
    pub device_key: [u8; KEY_LEN],
    /// The client's ephemeral key. Any change to it fails decryption, so it identifies the message.
    pub replay_id: [u8; KEY_LEN],
    pub hello: Hello,
}

impl ServerHandshake {
    pub fn accept(private: &[u8; KEY_LEN], header: &str) -> Result<Self, HandshakeError> {
        let message = URL_SAFE_NO_PAD.decode(header).map_err(|_| HandshakeError::Malformed)?;
        if message.len() > MESSAGE1_OVERHEAD + MAX_HELLO {
            return Err(HandshakeError::Malformed);
        }
        let replay_id = *message.first_chunk().ok_or(HandshakeError::Malformed)?;
        let mut state = builder()?.local_private_key(private)?.build_responder()?;
        let mut payload = vec![0; message.len()];
        let len = state.read_message(&message, &mut payload)?;
        let hello = Hello::decode(&payload[..len]).ok_or(HandshakeError::Malformed)?;
        let device_key =
            state.get_remote_static().and_then(|key| key.try_into().ok()).ok_or(HandshakeError::Malformed)?;
        Ok(Self { state, device_key, replay_id, hello })
    }

    pub fn respond(mut self, welcome: Welcome) -> Result<(TransportState, [u8; MESSAGE2_LEN]), HandshakeError> {
        let mut payload = [0; 6];
        payload[..2].copy_from_slice(&welcome.ping_seconds.to_be_bytes());
        payload[2..].copy_from_slice(&welcome.config_version.to_be_bytes());
        let mut message = [0; MESSAGE2_LEN];
        let len = self.state.write_message(&payload, &mut message)?;
        debug_assert_eq!(len, MESSAGE2_LEN);
        Ok((self.state.into_transport_mode()?, message))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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

    #[test]
    fn handshake_carries_hello_and_welcome() {
        let (server, device) = (generate_keypair().unwrap(), generate_keypair().unwrap());
        assert_eq!(public_key(&server.private).unwrap(), server.public);
        let (client, header) = ClientHandshake::start(&device.private, &server.public, &hello()).unwrap();
        let accepted = ServerHandshake::accept(&server.private, &header).unwrap();
        assert_eq!(accepted.device_key, device.public);
        assert_eq!(accepted.hello, hello());
        let welcome = Welcome { ping_seconds: 270, config_version: 12 };
        let (_, message2) = accepted.respond(welcome).unwrap();
        assert_eq!(client.finish(&message2).unwrap().1, welcome);
    }

    #[test]
    fn wrong_key_and_tampering_are_rejected() {
        let (server, device) = (generate_keypair().unwrap(), generate_keypair().unwrap());
        let (_, header) = ClientHandshake::start(&device.private, &server.public, &hello()).unwrap();
        assert!(ServerHandshake::accept(&device.private, &header).is_err());
        let message = URL_SAFE_NO_PAD.decode(&header).unwrap();
        for at in [0, 31, 40, 90, message.len() - 1] {
            let mut bad = message.clone();
            bad[at] ^= 0x80;
            assert!(ServerHandshake::accept(&server.private, &URL_SAFE_NO_PAD.encode(bad)).is_err(), "byte {at}");
        }
        for cut in [0, 10, 95, message.len() - 1] {
            assert!(ServerHandshake::accept(&server.private, &URL_SAFE_NO_PAD.encode(&message[..cut])).is_err());
        }
    }
}
