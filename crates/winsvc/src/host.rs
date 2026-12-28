//! What the interface can ask of the service, independent of how requests arrive.

use std::{
    collections::HashMap,
    io,
    sync::{Arc, Mutex, MutexGuard},
    time::Duration,
};

use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use tokio::{
    sync::{broadcast, oneshot},
    task::spawn_blocking,
};
use tunnel_core::{
    DeviceInfo, Engine, EngineConfig, ErrorCode, LoginError, Outside, Profile, SocketHook, Status, TunnelState,
    account, logbuf,
};
use tunnel_proto::Bootstrap;
use zeroize::Zeroizing;

use crate::{
    device::{self, Device},
    storage::{Server, Servers, Settings, Storage},
    tunnel::{APP_VERSION, Power, Tunnel},
    uplink::Uplink,
};

const BOOT_ATTEMPTS: u32 = 5;
const BOOT_RETRY: Duration = Duration::from_secs(5);

/// A failed request, in the form the interface expects.
#[derive(Debug, Serialize)]
pub struct CallError {
    pub code: ErrorCode,
    /// Seconds to wait for `too_many_attempts`, a JSON array of devices for `device_limit`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub details: Option<String>,
}

impl From<ErrorCode> for CallError {
    fn from(code: ErrorCode) -> Self {
        Self { code, details: None }
    }
}

impl From<io::Error> for CallError {
    fn from(err: io::Error) -> Self {
        log::error!("{err}");
        ErrorCode::Internal.into()
    }
}

impl From<LoginError> for CallError {
    fn from(err: LoginError) -> Self {
        let details = match err.code {
            ErrorCode::TooManyAttempts => err.retry_after.map(|seconds| seconds.to_string()),
            ErrorCode::DeviceLimit => serde_json::to_string(&err.devices).ok(),
            _ => None,
        };
        Self { code: err.code, details }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct LoginParams {
    username: String,
    password: Zeroizing<String>,
    device_name: String,
    replace_device: Option<String>,
}

#[derive(Deserialize)]
struct AddParams {
    uri: String,
}

#[derive(Deserialize)]
struct RenameParams {
    id: String,
    name: Option<String>,
}

#[derive(Deserialize)]
struct ServerParams {
    id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ProbeParams {
    max_seconds: u32,
}

fn parse<T: DeserializeOwned>(params: Option<&str>) -> Result<T, CallError> {
    // The error could quote the parameters, so it is not logged.
    params.and_then(|params| serde_json::from_str(params).ok()).ok_or_else(|| ErrorCode::Internal.into())
}

struct State {
    servers: Servers,
    /// Users of the stored profiles by server ID.
    usernames: HashMap<String, String>,
    settings: Settings,
    power: Power,
    tunnel: Option<Tunnel>,
}

pub struct Host {
    storage: Arc<Storage>,
    events: broadcast::Sender<Status>,
    /// Held while the tunnel starts or stops and while servers or profiles change. A tunnel always
    /// leads to the selected server.
    control: tokio::sync::Mutex<()>,
    /// Held during a sign-in, which can take long and must not delay anything else.
    pub(crate) sign_in: tokio::sync::Mutex<()>,
    state: Mutex<State>,
}

impl Host {
    pub fn new(storage: Storage) -> Arc<Self> {
        let servers = storage.servers().unwrap_or_else(|err| {
            log::error!("reading the servers: {err}");
            Servers::default()
        });
        let mut usernames = HashMap::new();
        for server in &servers.all {
            match storage.profile(&server.id) {
                Ok(Some(profile)) => _ = usernames.insert(server.id.clone(), profile.username),
                Ok(None) => {}
                Err(err) => log::error!("reading a profile: {err}"),
            }
        }
        let settings = storage.settings().unwrap_or_else(|err| {
            log::error!("reading the settings: {err}");
            None
        });
        let state =
            State { servers, usernames, settings: settings.unwrap_or_default(), power: Power::default(), tunnel: None };
        Arc::new(Self {
            storage: Arc::new(storage),
            events: broadcast::channel(16).0,
            control: Default::default(),
            sign_in: Default::default(),
            state: Mutex::new(state),
        })
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap()
    }

    /// Changes of the tunnel state.
    pub fn subscribe(&self) -> broadcast::Receiver<Status> {
        self.events.subscribe()
    }

    pub fn status(&self) -> Status {
        let state = self.state();
        match &state.tunnel {
            Some(tunnel) => tunnel.engine().status(),
            None => {
                let username = state.username().cloned();
                Status {
                    state: if username.is_some() { TunnelState::Disconnected } else { TunnelState::SignedOut },
                    error_code: None,
                    username,
                    connected_at_ms: 0,
                    rx_bytes: 0,
                    tx_bytes: 0,
                }
            }
        }
    }

    pub async fn call(self: &Arc<Self>, method: &str, params: Option<&str>) -> Result<Value, CallError> {
        match method {
            "login" => self.login(parse(params)?).await?,
            "logout" => self.logout().await?,
            "start" => self.start().await?,
            "stop" => self.stop().await,
            "status" => return Ok(json!(self.status())),
            "servers" => return Ok(self.servers()),
            "addServer" => return Ok(self.add_server(parse(params)?).await?.into()),
            "renameServer" => self.rename_server(parse(params)?).await?,
            "selectServer" => self.select_server(parse(params)?).await?,
            "removeServer" => self.remove_server(parse(params)?).await?,
            "runProbe" => return self.probe(parse(params)?).await,
            "exportLogs" => return Ok(logbuf::export().into()),
            "settings" => return Ok(json!(self.state().settings)),
            "updateSettings" => self.update_settings(parse(params)?)?,
            _ => return Err(ErrorCode::Internal.into()),
        }
        Ok(Value::Null)
    }

    /// Tells every interface that something changed, also if it is not the state itself.
    fn announce(&self) {
        // Fails only while no interface is connected.
        let _ = self.events.send(self.status());
    }

    fn servers(&self) -> Value {
        let state = self.state();
        let servers = state.servers.all.iter();
        let servers = servers.map(|server| {
            let username = state.usernames.get(&server.id);
            json!({ "id": server.id, "name": server.name, "address": server.address(), "username": username })
        });
        json!({ "selected": state.servers.selected, "servers": servers.collect::<Vec<_>>() })
    }

    /// Stores the changed list before anybody sees it. The caller holds `control`.
    fn change_servers<T>(&self, change: impl FnOnce(&mut Servers) -> Result<T, ErrorCode>) -> Result<T, CallError> {
        let mut servers = self.state().servers.clone();
        let result = change(&mut servers)?;
        self.storage.save_servers(&servers)?;
        self.state().servers = servers;
        Ok(result)
    }

    /// Returns the ID of the new server, or of the old one with the same configuration.
    async fn add_server(&self, params: AddParams) -> Result<String, CallError> {
        let bootstrap = Bootstrap::parse(&params.uri).map_err(|_| ErrorCode::BadBootstrap)?;
        let _control = self.control.lock().await;
        let id = self.change_servers(|servers| {
            if let Some(server) = servers.all.iter().find(|server| server.bootstrap == bootstrap) {
                return Ok(server.id.clone());
            }
            let id = getrandom::u64().map_err(|_| ErrorCode::Internal)?;
            let server = Server::new(format!("{id:016x}"), bootstrap);
            let id = server.id.clone();
            servers.selected.get_or_insert_with(|| id.clone());
            servers.all.push(server);
            Ok(id)
        })?;
        self.announce();
        Ok(id)
    }

    async fn rename_server(&self, params: RenameParams) -> Result<(), CallError> {
        let _control = self.control.lock().await;
        self.change_servers(|servers| {
            servers.find(&params.id).ok_or(ErrorCode::Internal)?.name = params.name;
            Ok(())
        })?;
        self.announce();
        Ok(())
    }

    /// A running tunnel moves to the new server, or stops if nobody is signed in there.
    async fn select_server(self: &Arc<Self>, params: ServerParams) -> Result<(), CallError> {
        let _control = self.control.lock().await;
        if self.state().servers.selected.as_ref() == Some(&params.id) {
            return Ok(());
        }
        self.change_servers(|servers| {
            servers.selected = Some(servers.find(&params.id).ok_or(ErrorCode::Internal)?.id.clone());
            Ok(())
        })?;
        let was_running = self.engine().is_some();
        self.stop_tunnel().await;
        self.announce();
        if was_running && self.state().username().is_some() { self.start_tunnel().await } else { Ok(()) }
    }

    /// If the server was selected, the first of the others takes its place.
    async fn remove_server(&self, params: ServerParams) -> Result<(), CallError> {
        let ServerParams { id } = params;
        let control = self.control.lock().await;
        self.state().servers.find(&id).ok_or(ErrorCode::Internal)?;
        if self.state().servers.selected.as_ref() == Some(&id) {
            self.sign_out(&id).await?;
        }
        // An unreadable profile must not keep the user from deleting it.
        let profile = self.storage.profile(&id).ok().flatten();
        self.storage.delete_profile(&id)?;
        self.change_servers(|servers| {
            servers.all.retain(|server| server.id != id);
            if servers.selected.as_ref() == Some(&id) {
                servers.selected = servers.all.first().map(|server| server.id.clone());
            }
            Ok(())
        })?;
        self.state().usernames.remove(&id);
        self.announce();
        log::info!("server removed");
        drop(control);
        // Takes a while and does not concern the tunnel, which leads to another server.
        if let Some(profile) = profile {
            self.remove_device(profile).await;
        }
        Ok(())
    }

    async fn login(&self, params: LoginParams) -> Result<(), CallError> {
        let _sign_in = self.sign_in.lock().await;
        let Server { id, bootstrap, .. } = self.state().servers.selected().cloned().ok_or(ErrorCode::BadBootstrap)?;
        let device =
            DeviceInfo { name: params.device_name, platform: "windows".into(), replace: params.replace_device };
        let outside = self.outside()?;
        let profile = account::login(bootstrap, params.username, params.password, device, outside).await?;

        let _control = self.control.lock().await;
        // Somebody else may have removed or changed the server meanwhile.
        let is_selected = {
            let mut state = self.state();
            state.servers.find(&id).ok_or(ErrorCode::Internal)?;
            state.servers.selected.as_ref() == Some(&id)
        };
        if is_selected {
            self.stop_tunnel().await;
        }
        self.storage.save_profile(&id, &profile)?;
        self.state().usernames.insert(id, profile.username);
        self.announce();
        log::info!("signed in");
        Ok(())
    }

    async fn logout(&self) -> Result<(), CallError> {
        let _control = self.control.lock().await;
        let selected = self.state().servers.selected.clone();
        if let Some(id) = selected {
            self.sign_out(&id).await?;
        }
        Ok(())
    }

    /// Signs out of the selected server. Succeeds without the server as well: the user must be able
    /// to remove the key. The caller holds `control`.
    async fn sign_out(&self, id: &str) -> Result<(), CallError> {
        if let Some(profile) = self.storage.profile(id).ok().flatten() {
            self.remove_device(profile).await;
        }
        self.stop_tunnel().await;
        self.storage.delete_profile(id)?;
        self.state().usernames.remove(id);
        self.announce();
        log::info!("signed out");
        Ok(())
    }

    /// Tells the server of the profile to forget this device, if it can be reached.
    async fn remove_device(&self, profile: Profile) {
        let result = match self.engine() {
            Some(engine) if engine.profile().is_same_device(&profile) => engine.logout().await,
            _ => match self.outside() {
                Ok(outside) => {
                    let app_version = APP_VERSION.into();
                    tunnel_core::logout(
                        EngineConfig { profile, app_version, mtu: device::MTU, low_memory: false },
                        outside,
                    )
                    .await
                }
                Err(code) => Err(code),
            },
        };
        if let Err(code) = result {
            log::warn!("the server was not told about the sign-out: {code:?}");
        }
    }

    fn engine(&self) -> Option<Arc<Engine>> {
        self.state().tunnel.as_ref().map(|tunnel| tunnel.engine().clone())
    }

    /// For connections that do not belong to the tunnel. Another server's may be running.
    fn outside(&self) -> Result<Outside, ErrorCode> {
        let uplink = Uplink::detect(None).map_err(|err| {
            log::warn!("reading routes: {err}");
            ErrorCode::Internal
        })?;
        uplink.network().ok_or(ErrorCode::NoNetwork)?;
        let bound = uplink.clone();
        let hook: SocketHook = Arc::new(move |socket, addr| bound.bind(socket, addr));
        Ok(match self.engine() {
            Some(_) => Outside::with_nameservers(hook, Arc::new(move || uplink.nameservers())),
            None => Outside::new(hook),
        })
    }

    async fn start(self: &Arc<Self>) -> Result<(), CallError> {
        let _control = self.control.lock().await;
        self.start_tunnel().await
    }

    /// The caller holds `control`.
    async fn start_tunnel(self: &Arc<Self>) -> Result<(), CallError> {
        if self.engine().is_some_and(|engine| engine.status().state != TunnelState::Failed) {
            return Ok(());
        }
        self.stop_tunnel().await;
        let server = self.state().servers.selected.clone().ok_or(ErrorCode::NotSignedIn)?;
        let profile = self.storage.profile(&server)?.ok_or(ErrorCode::NotSignedIn)?;
        let device = spawn_blocking(Device::open).await.map_err(io::Error::from)??;
        let (lost_tx, lost_rx) = oneshot::channel();
        let engine = {
            // Held so that nobody sees the engine's first event before the tunnel is in place.
            let mut state = self.state();
            let mut tunnel =
                Tunnel::start(server, profile, device, self.storage.clone(), self.events.clone(), lost_tx)?;
            tunnel.set_power(state.power, state.settings.power_saving);
            let engine = tunnel.engine().clone();
            state.tunnel = Some(tunnel);
            engine
        };
        tokio::spawn(self.clone().stop_when_lost(engine, lost_rx));
        Ok(())
    }

    /// Without its interface the tunnel is useless, but the firewall would still block everything.
    async fn stop_when_lost(self: Arc<Self>, engine: Arc<Engine>, lost: oneshot::Receiver<()>) {
        if lost.await.is_ok() {
            let _control = self.control.lock().await;
            if self.engine().is_some_and(|current| Arc::ptr_eq(&current, &engine)) {
                self.stop_tunnel().await;
            }
        }
    }

    pub async fn stop(&self) {
        let _control = self.control.lock().await;
        self.stop_tunnel().await;
    }

    /// The caller holds `control`.
    async fn stop_tunnel(&self) {
        let tunnel = self.state().tunnel.take();
        if let Some(tunnel) = tunnel
            && spawn_blocking(|| tunnel.stop()).await.is_err()
        {
            log::error!("stopping the tunnel failed");
        }
    }

    async fn probe(&self, params: ProbeParams) -> Result<Value, CallError> {
        let engine = self.engine().ok_or(ErrorCode::Unreachable)?;
        let max_seconds = u16::try_from(params.max_seconds).unwrap_or(u16::MAX);
        Ok(json!(engine.probe(max_seconds).await?))
    }

    fn update_settings(&self, settings: Settings) -> Result<(), CallError> {
        self.storage.save_settings(&settings)?;
        let mut state = self.state();
        state.settings = settings;
        state.apply_power();
        Ok(())
    }

    /// Returns after the engine was told, so that connections are closed before a suspend goes on.
    /// Must be called inside the runtime.
    pub fn update_power(&self, update: impl FnOnce(&mut Power)) {
        let mut state = self.state();
        update(&mut state.power);
        state.apply_power();
    }

    /// Connects when the service starts, if the user wants that. Early during boot, parts that the
    /// interface needs may not be ready yet.
    pub async fn connect_at_boot(self: Arc<Self>) {
        let wanted = {
            let state = self.state();
            state.settings.start_on_boot && state.username().is_some()
        };
        if !wanted {
            return;
        }
        for _ in 0..BOOT_ATTEMPTS {
            match self.start().await {
                Err(CallError { code: ErrorCode::Internal, .. }) => tokio::time::sleep(BOOT_RETRY).await,
                _ => return,
            }
        }
    }
}

impl State {
    /// Who is signed in to the selected server.
    fn username(&self) -> Option<&String> {
        self.usernames.get(self.servers.selected.as_ref()?)
    }

    fn apply_power(&mut self) {
        if let Some(tunnel) = &mut self.tunnel {
            tunnel.set_power(self.power, self.settings.power_saving);
        }
    }
}
