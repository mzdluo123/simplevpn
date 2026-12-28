//! Named pipe for the interface. Every message is one line of JSON: requests
//! `{"id", "method", "params"}`, answers `{"id", "result"}` or `{"id", "error": {"code",
//! "details"}}` in any order, and pushed `{"event": "status", "status"}`.

use std::{io, sync::Arc};

use serde::Deserialize;
use serde_json::{json, value::RawValue};
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWriteExt, BufReader},
    net::windows::named_pipe::{NamedPipeServer, ServerOptions},
    sync::{Semaphore, broadcast::error::RecvError, mpsc},
    task::JoinSet,
};
use zeroize::{Zeroize, Zeroizing};

use crate::{host::Host, win::SecurityDescriptor};

pub const PIPE_NAME: &str = r"\\.\pipe\simplevpn";

/// Nothing for remote logons, everything for SYSTEM and administrators. Interactive users may
/// read and write, but not create instances of the pipe (0x4), which would let them pose as the
/// service. The interface checks the owner before it sends a password.
pub const PIPE_SDDL: &str = "O:SYD:P(D;;GA;;;NU)(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x12019b;;;IU)";

const MAX_CLIENTS: usize = 32;
const MAX_CALLS_PER_CLIENT: usize = 16;
const MAX_LINE: usize = 64 * 1024;

pub struct Server {
    name: String,
    security: SecurityDescriptor,
    next: NamedPipeServer,
}

fn create(name: &str, security: &SecurityDescriptor, first: bool) -> io::Result<NamedPipeServer> {
    let mut attributes = security.attributes();
    let mut options = ServerOptions::new();
    options.first_pipe_instance(first).reject_remote_clients(true);
    // SAFETY: the attributes and the descriptor they point to outlive the call.
    unsafe { options.create_with_security_attributes_raw(name, (&raw mut attributes).cast()) }
}

impl Server {
    /// Fails if the pipe exists, because it could belong to somebody else.
    pub fn bind(name: &str, sddl: &str) -> io::Result<Self> {
        let security = SecurityDescriptor::from_sddl(sddl)?;
        let next = create(name, &security, true)?;
        Ok(Self { name: name.to_owned(), security, next })
    }

    /// Serves clients until creating the pipe fails.
    pub async fn run(mut self, host: Arc<Host>) -> io::Result<()> {
        let clients = Arc::new(Semaphore::new(MAX_CLIENTS));
        loop {
            let permit = clients.clone().acquire_owned().await.expect("semaphore is never closed");
            // Fails if the client is gone already.
            let connected = self.next.connect().await.is_ok();
            // The new instance comes first, so that the name never becomes free for others.
            let pipe = std::mem::replace(&mut self.next, create(&self.name, &self.security, false)?);
            if connected {
                let host = host.clone();
                tokio::spawn(async move {
                    // Errors mean that the client disconnected.
                    let _ = serve(pipe, host).await;
                    drop(permit);
                });
            }
        }
    }
}

async fn serve(pipe: NamedPipeServer, host: Arc<Host>) -> io::Result<()> {
    let mut events = host.subscribe();
    let (reader, mut writer) = tokio::io::split(pipe);
    let (answers, mut answered) = mpsc::channel::<String>(MAX_CALLS_PER_CLIENT);
    let write = async {
        loop {
            let mut line = tokio::select! {
                Some(answer) = answered.recv() => answer,
                event = events.recv() => {
                    let status = match event {
                        Ok(status) => status,
                        // Only the latest state matters to a slow client.
                        Err(RecvError::Lagged(_)) => host.status(),
                        Err(RecvError::Closed) => return Ok(()),
                    };
                    json!({ "event": "status", "status": status }).to_string()
                }
            };
            line.push('\n');
            writer.write_all(line.as_bytes()).await?;
        }
    };
    tokio::select! {
        result = write => result,
        result = read_calls(BufReader::new(reader), &host, answers) => result,
    }
}

#[derive(Deserialize)]
struct Call {
    id: u64,
    method: String,
    params: Option<Box<RawValue>>,
}

async fn read_calls<R: AsyncRead + Unpin>(
    mut reader: BufReader<R>,
    host: &Arc<Host>,
    answers: mpsc::Sender<String>,
) -> io::Result<()> {
    let calls = Arc::new(Semaphore::new(MAX_CALLS_PER_CLIENT));
    // Measurements are pointless without the client and end with it. Everything else completes.
    let mut probes = JoinSet::new();
    // Requests can contain a password.
    let mut line = Zeroizing::new(Vec::new());
    loop {
        let permit = calls.clone().acquire_owned().await.expect("semaphore is never closed");
        line.zeroize();
        if (&mut reader).take(MAX_LINE as u64).read_until(b'\n', &mut line).await? == 0 {
            return Ok(());
        }
        // A line that is too long is cut off and therefore invalid.
        let Call { id, method, params } = serde_json::from_slice(&line)?;
        let params = params.map(|params| Zeroizing::new(Box::<str>::from(params)));
        let is_probe = method == "runProbe";
        let (host, answers) = (host.clone(), answers.clone());
        let run = async move {
            let answer = match host.call(&method, params.as_deref().map(|params| &**params)).await {
                Ok(result) => json!({ "id": id, "result": result }),
                Err(error) => json!({ "id": id, "error": error }),
            };
            let _ = answers.send(answer.to_string()).await;
            drop(permit);
        };
        while probes.try_join_next().is_some() {}
        if is_probe {
            probes.spawn(run);
        } else {
            tokio::spawn(run);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{
        fs::OpenOptions,
        os::windows::{fs::OpenOptionsExt, io::IntoRawHandle},
        sync::atomic::{AtomicU32, Ordering},
        time::Duration,
    };

    use serde_json::Value;
    use tokio::{net::windows::named_pipe::NamedPipeClient, time::timeout};
    use windows_sys::Win32::{
        Foundation::ERROR_PIPE_BUSY,
        Storage::FileSystem::{FILE_FLAG_OVERLAPPED, FILE_GENERIC_READ, FILE_WRITE_DATA},
    };

    use super::*;
    use crate::storage::{
        Storage,
        tests::{TempDir, profile, save_signed_in},
    };

    const PATIENCE: Duration = Duration::from_secs(20);

    struct Client(BufReader<NamedPipeClient>);

    impl Client {
        /// Opens the pipe with the rights that the access list gives to users.
        async fn connect(name: &str) -> Self {
            let mut options = OpenOptions::new();
            options.access_mode(FILE_GENERIC_READ | FILE_WRITE_DATA).custom_flags(FILE_FLAG_OVERLAPPED);
            let file = loop {
                match options.open(name) {
                    // The service has not created the next instance yet.
                    Err(err) if err.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) => {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                    result => break result.unwrap(),
                }
            };
            // SAFETY: the handle is an overlapped pipe that we give away.
            Self(BufReader::new(unsafe { NamedPipeClient::from_raw_handle(file.into_raw_handle()) }.unwrap()))
        }

        async fn send(&mut self, request: Value) {
            self.0.write_all(format!("{request}\n").as_bytes()).await.unwrap();
        }

        async fn receive(&mut self) -> Value {
            let mut line = String::new();
            timeout(PATIENCE, self.0.read_line(&mut line)).await.unwrap().unwrap();
            serde_json::from_str(&line).unwrap()
        }

        /// Skips events, which may arrive at any time.
        async fn answer(&mut self) -> Value {
            loop {
                let answer = self.receive().await;
                if !answer["id"].is_null() {
                    return answer;
                }
            }
        }

        async fn call(&mut self, method: &str, params: Value) -> Value {
            self.send(json!({ "id": 7, "method": method, "params": params })).await;
            self.answer().await
        }
    }

    struct Fixture {
        name: String,
        host: Arc<Host>,
        dir: TempDir,
    }

    impl Fixture {
        fn new(prepare: impl FnOnce(&Storage)) -> Self {
            static NEXT: AtomicU32 = AtomicU32::new(0);
            let id = NEXT.fetch_add(1, Ordering::Relaxed);
            let name = format!(r"\\.\pipe\simplevpn-test-{}-{id}", std::process::id());
            let dir = TempDir::new();
            let storage = Storage::new(dir.0.clone());
            prepare(&storage);
            let host = Host::new(storage);
            // Only SYSTEM may set itself as the owner; the test's account needs to create instances.
            let sddl = format!("{}(A;;GA;;;OW)", PIPE_SDDL.strip_prefix("O:SY").unwrap());
            let server = Server::bind(&name, &sddl).unwrap();
            assert!(Server::bind(&name, &sddl).is_err(), "the name can only be taken once");
            tokio::spawn(server.run(host.clone()));
            Self { name, host, dir }
        }

        async fn client(&self) -> Client {
            Client::connect(&self.name).await
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn answers_without_a_profile() {
        let fixture = Fixture::new(|_| {});
        let mut client = fixture.client().await;
        let status = client.call("status", Value::Null).await;
        assert_eq!(status["result"]["state"], "signedOut");
        assert_eq!(client.call("start", Value::Null).await["error"]["code"], "not_signed_in");
        assert_eq!(client.call("stop", Value::Null).await, json!({ "id": 7, "result": null }));
        assert_eq!(client.call("runProbe", json!({ "maxSeconds": 30 })).await["error"]["code"], "unreachable");
        assert_eq!(client.call("nonsense", Value::Null).await["error"]["code"], "internal");
        assert_eq!(client.call("updateSettings", json!({ "startOnBoot": 1 })).await["error"]["code"], "internal");

        let login = json!({ "username": "a", "password": "b", "deviceName": "c", "replaceDevice": null });
        assert_eq!(client.call("login", login).await["error"]["code"], "bad_bootstrap");
        assert_eq!(client.call("servers", Value::Null).await["result"], json!({ "selected": null, "servers": [] }));
        let bad = client.call("addServer", json!({ "uri": "https://example.com" })).await;
        assert_eq!(bad["error"]["code"], "bad_bootstrap");
        let uri = profile(80).bootstrap.to_uri();
        let id = client.call("addServer", json!({ "uri": uri })).await["result"].clone();
        let server = json!({ "id": id, "name": null, "address": "127.0.0.1", "username": null });
        let servers = client.call("servers", Value::Null).await["result"].clone();
        assert_eq!(servers, json!({ "selected": id, "servers": [server] }));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn servers_are_independent_of_each_other() {
        // Port 0 makes the attempts to tell the servers fail at once.
        let mut other = profile(0);
        other.username = "bob".into();
        other.bootstrap.endpoints[0].port = 81;
        let fixture = Fixture::new(|storage| save_signed_in(storage, &[profile(0), other.clone()]));
        let mut client = fixture.client().await;
        assert_eq!(client.call("status", Value::Null).await["result"]["username"], "alice");

        // The same configuration again is not a new server.
        let again = client.call("addServer", json!({ "uri": other.bootstrap.to_uri() })).await;
        assert_eq!(again["result"], "s1");
        let new = client.call("addServer", json!({ "uri": profile(82).bootstrap.to_uri() })).await["result"].clone();
        client.call("renameServer", json!({ "id": new, "name": "home" })).await;
        client.call("renameServer", json!({ "id": "s1", "name": "office" })).await;
        client.call("renameServer", json!({ "id": "s1", "name": null })).await;

        assert_eq!(client.call("selectServer", json!({ "id": "s1" })).await["result"], Value::Null);
        assert_eq!(client.call("status", Value::Null).await["result"]["username"], "bob");
        client.call("selectServer", json!({ "id": new })).await;
        assert_eq!(client.call("status", Value::Null).await["result"]["state"], "signedOut");
        assert_eq!(client.call("start", Value::Null).await["error"]["code"], "not_signed_in");

        // Removing one that is not selected leaves the selection alone.
        client.call("removeServer", json!({ "id": "s0" })).await;
        let bob = json!({ "id": "s1", "name": null, "address": "127.0.0.1", "username": "bob" });
        let home = json!({ "id": new, "name": "home", "address": "127.0.0.1", "username": null });
        let servers = client.call("servers", Value::Null).await["result"].clone();
        assert_eq!(servers, json!({ "selected": new, "servers": [bob, home] }));
        client.call("removeServer", json!({ "id": new })).await;
        assert_eq!(client.call("status", Value::Null).await["result"]["username"], "bob");

        // The list and the remaining key survive a restart, the removed one is gone.
        let storage = Storage::new(fixture.dir.0.clone());
        assert!(storage.profile("s0").unwrap().is_none());
        assert_eq!(Host::new(storage).status().username.as_deref(), Some("bob"));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_damaged_profile_does_not_affect_other_servers() {
        let fixture = Fixture::new(|storage| save_signed_in(storage, &[profile(0), profile(0)]));
        std::fs::write(fixture.dir.0.join("s0.dat"), "damaged").unwrap();
        let host = Host::new(Storage::new(fixture.dir.0.clone()));
        let servers = host.call("servers", None).await.unwrap();
        assert_eq!(
            (&servers["servers"][0]["username"], &servers["servers"][1]["username"]),
            (&Value::Null, &"alice".into())
        );
        host.call("removeServer", Some(r#"{"id":"s0"}"#)).await.unwrap();
        assert!(!fixture.dir.0.join("s0.dat").exists());
        assert_eq!(host.status().username.as_deref(), Some("alice"));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn clients_cannot_name_files() {
        let fixture = Fixture::new(|storage| save_signed_in(storage, &[profile(0)]));
        let outside = fixture.dir.0.with_extension("dat");
        std::fs::write(&outside, "precious").unwrap();
        let id = format!("../{}", fixture.dir.0.file_name().unwrap().to_str().unwrap());
        let mut client = fixture.client().await;
        for method in ["selectServer", "removeServer", "renameServer"] {
            let answer = client.call(method, json!({ "id": id, "name": "x" })).await;
            assert_eq!(answer["error"]["code"], "internal", "{method}");
        }
        assert!(outside.exists());
        std::fs::remove_file(outside).unwrap();
        assert_eq!(client.call("status", Value::Null).await["result"]["username"], "alice");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn clients_share_one_state() {
        let fixture = Fixture::new(|storage| save_signed_in(storage, &[profile(1)]));
        let (mut first, mut second) = (fixture.client().await, fixture.client().await);
        let status = first.call("status", Value::Null).await;
        assert_eq!(
            (&status["result"]["state"], &status["result"]["username"]),
            (&"disconnected".into(), &"alice".into())
        );
        let settings = json!({ "startOnBoot": true, "powerSaving": false });
        assert_eq!(first.call("updateSettings", settings.clone()).await["result"], Value::Null);
        assert_eq!(second.call("settings", Value::Null).await["result"], settings);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn sign_out_removes_the_key_without_the_server_and_tells_everyone() {
        // Port 0 makes the attempt to tell the server fail at once.
        let fixture = Fixture::new(|storage| save_signed_in(storage, &[profile(0)]));
        let (mut first, mut second) = (fixture.client().await, fixture.client().await);
        // Answers show that both clients are being served and will see the event.
        second.call("status", Value::Null).await;
        assert_eq!(first.call("logout", Value::Null).await["result"], Value::Null);
        let event = second.receive().await;
        assert_eq!((&event["event"], &event["status"]["state"]), (&"status".into(), &"signedOut".into()));
        assert_eq!(first.call("start", Value::Null).await["error"]["code"], "not_signed_in");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn slow_sign_in_does_not_delay_other_calls() {
        let fixture = Fixture::new(|_| {});
        let mut client = fixture.client().await;
        client.call("addServer", json!({ "uri": profile(1).bootstrap.to_uri() })).await;
        let slow = fixture.host.sign_in.lock().await;
        let login = json!({ "username": "a", "password": "b", "deviceName": "c" });
        client.send(json!({ "id": 1, "method": "login", "params": login })).await;
        client.send(json!({ "id": 2, "method": "stop" })).await;
        client.send(json!({ "id": 3, "method": "status" })).await;
        let mut done = [client.answer().await["id"].as_u64(), client.answer().await["id"].as_u64()];
        done.sort();
        assert_eq!(done, [Some(2), Some(3)]);
        drop(slow);
        let login = client.answer().await;
        assert_eq!(login["id"], 1);
        assert!(["unreachable", "no_network"].contains(&login["error"]["code"].as_str().unwrap()), "{login}");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn malformed_and_oversized_lines_end_the_connection_only() {
        let fixture = Fixture::new(|_| {});
        let oversized = format!("{{\"id\":1,\"method\":\"{}\"}}\n", "x".repeat(MAX_LINE));
        for line in ["not json\n", &oversized] {
            let mut client = fixture.client().await;
            // Writing fails once the service has hung up.
            let _ = client.0.write_all(line.as_bytes()).await;
            let mut rest = Vec::new();
            let _ = timeout(PATIENCE, client.0.read_to_end(&mut rest)).await.unwrap();
            assert!(rest.is_empty());
        }
        assert_eq!(fixture.client().await.call("status", Value::Null).await["result"]["state"], "signedOut");
    }
}
