//! What the interface can ask of the service, independent of how requests arrive.

use std::{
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
    DeviceInfo, Engine, EngineConfig, ErrorCode, LoginError, Platform, Profile, SocketHook, Status, TunnelState,
    logbuf, login,
};
use tunnel_proto::Bootstrap;
use zeroize::Zeroizing;

use crate::{
    device::{self, Device},
    storage::{Settings, Storage},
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
struct BootstrapParams {
    uri: String,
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
    /// User of the stored profile.
    username: Option<String>,
    settings: Settings,
    power: Power,
    tunnel: Option<Tunnel>,
}

pub struct Host {
    storage: Arc<Storage>,
    events: broadcast::Sender<Status>,
    /// Held while the tunnel starts or stops and while the profile is replaced.
    control: tokio::sync::Mutex<()>,
    /// Held during a sign-in, which can take long and must not delay anything else.
    pub(crate) sign_in: tokio::sync::Mutex<()>,
    state: Mutex<State>,
}

impl Host {
    pub fn new(storage: Storage) -> Arc<Self> {
        let username = storage.profile().unwrap_or_else(|err| {
            log::error!("reading the profile: {err}");
            None
        });
        let settings = storage.settings().unwrap_or_else(|err| {
            log::error!("reading the settings: {err}");
            None
        });
        let state = State {
            username: username.map(|profile| profile.username),
            settings: settings.unwrap_or_default(),
            power: Power::default(),
            tunnel: None,
        };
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
            None => Status {
                state: if state.username.is_some() { TunnelState::Disconnected } else { TunnelState::SignedOut },
                error_code: None,
                username: state.username.clone(),
                connected_at_ms: 0,
                rx_bytes: 0,
                tx_bytes: 0,
            },
        }
    }

    pub async fn call(self: &Arc<Self>, method: &str, params: Option<&str>) -> Result<Value, CallError> {
        match method {
            "login" => self.login(parse(params)?).await?,
            "logout" => self.logout().await?,
            "start" => self.start().await?,
            "stop" => self.stop().await,
            "status" => return Ok(json!(self.status())),
            "hasBootstrap" => return Ok(json!(self.storage.bootstrap()?.is_some())),
            "importBootstrap" => {
                let BootstrapParams { uri } = parse(params)?;
                self.storage.save_bootstrap(&Bootstrap::parse(&uri).map_err(|_| ErrorCode::BadBootstrap)?)?;
            }
            "runProbe" => return self.probe(parse(params)?).await,
            "exportLogs" => return Ok(logbuf::export().into()),
            "settings" => return Ok(json!(self.state().settings)),
            "updateSettings" => self.update_settings(parse(params)?)?,
            _ => return Err(ErrorCode::Internal.into()),
        }
        Ok(Value::Null)
    }

    async fn login(&self, params: LoginParams) -> Result<(), CallError> {
        let _sign_in = self.sign_in.lock().await;
        let bootstrap = self.storage.bootstrap()?.ok_or(ErrorCode::BadBootstrap)?;
        let device =
            DeviceInfo { name: params.device_name, platform: "windows".into(), replace: params.replace_device };
        let hook = direct_hook()?;
        let profile = login(bootstrap, params.username, params.password, device, hook).await?;

        let _control = self.control.lock().await;
        self.stop_tunnel().await;
        self.storage.save_profile(&profile)?;
        self.state().username = Some(profile.username);
        let _ = self.events.send(self.status());
        log::info!("signed in");
        Ok(())
    }

    /// Succeeds without the server as well: the user must be able to remove the key.
    async fn logout(&self) -> Result<(), CallError> {
        let _control = self.control.lock().await;
        if let Err(code) = self.remove_device().await {
            log::warn!("the server was not told about the sign-out: {code:?}");
        }
        self.stop_tunnel().await;
        self.storage.delete_profile()?;
        self.state().username = None;
        let _ = self.events.send(self.status());
        log::info!("signed out");
        Ok(())
    }

    async fn remove_device(&self) -> Result<(), ErrorCode> {
        if let Some(engine) = self.engine() {
            return engine.logout().await;
        }
        let profile = self.storage.profile().ok().flatten().ok_or(ErrorCode::NotSignedIn)?;
        let hook = direct_hook()?;
        let config = EngineConfig { profile, app_version: APP_VERSION.into(), mtu: device::MTU, low_memory: false };
        let engine = Engine::start(config, Arc::new(Unattended), hook, Arc::new(|_| {}))?;
        let result = engine.logout().await;
        engine.stop();
        result
    }

    fn engine(&self) -> Option<Arc<Engine>> {
        self.state().tunnel.as_ref().map(|tunnel| tunnel.engine().clone())
    }

    async fn start(self: &Arc<Self>) -> Result<(), CallError> {
        let _control = self.control.lock().await;
        if self.engine().is_some_and(|engine| engine.status().state != TunnelState::Failed) {
            return Ok(());
        }
        self.stop_tunnel().await;
        let profile = self.storage.profile()?.ok_or(ErrorCode::NotSignedIn)?;
        let device = spawn_blocking(Device::open).await.map_err(io::Error::from)??;
        let (lost_tx, lost_rx) = oneshot::channel();
        let engine = {
            // Held so that nobody sees the engine's first event before the tunnel is in place.
            let mut state = self.state();
            let mut tunnel = Tunnel::start(profile, device, self.storage.clone(), self.events.clone(), lost_tx)?;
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
            state.settings.start_on_boot && state.username.is_some()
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
    fn apply_power(&mut self) {
        if let Some(tunnel) = &mut self.tunnel {
            tunnel.set_power(self.power, self.settings.power_saving);
        }
    }
}

/// For connections without a running tunnel.
fn direct_hook() -> Result<SocketHook, ErrorCode> {
    let uplink = Uplink::detect(None).map_err(|err| {
        log::warn!("reading routes: {err}");
        ErrorCode::Internal
    })?;
    uplink.network().ok_or(ErrorCode::NoNetwork)?;
    Ok(Arc::new(move |socket, addr| uplink.bind(socket, addr)))
}

/// For the engine that only signs out.
struct Unattended;

impl Platform for Unattended {
    fn on_status(&self, _: Status) {}

    fn save_profile(&self, _: &Profile) {}
}
