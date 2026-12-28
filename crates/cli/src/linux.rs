use std::{
    fs::{self, OpenOptions},
    io::{self, BufRead, Write},
    net::SocketAddr,
    os::{
        fd::{AsRawFd, OwnedFd},
        unix::fs::OpenOptionsExt,
    },
    path::{Path, PathBuf},
    process::ExitCode,
    sync::Arc,
};

use clap::{Parser, Subcommand};
use tokio::io::{AsyncBufReadExt, BufReader};
use tunnel_core::{
    DeviceInfo, Engine, EngineConfig, Outside, Platform, Profile, SocketHook, Status, fd::FdDevice, login,
};
use tunnel_proto::Bootstrap;
use zeroize::Zeroizing;

type Error = Box<dyn std::error::Error + Send + Sync>;

/// A packet holds a whole frame of the tunnel, so nothing is split.
const MTU: u16 = 16444;

#[derive(Parser)]
#[command(version, about = "Tunnel client for testing the core on Linux")]
struct Cli {
    /// Where the device key and configuration are kept, unencrypted
    #[arg(long, global = true, default_value = "profile.json")]
    profile: PathBuf,
    /// Send outer connections through this interface
    #[arg(long, global = true)]
    interface: Option<String>,
    /// Look the server up here instead of through the system, which may ask through the tunnel
    #[arg(long, global = true, value_name = "ADDRESS:PORT")]
    nameserver: Option<SocketAddr>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Sign in; reads the password from standard input
    Login {
        #[arg(long)]
        bootstrap: String,
        #[arg(long)]
        user: String,
        #[arg(long, default_value = "command line")]
        device: String,
        #[arg(long)]
        replace: Option<String>,
    },
    /// Run the tunnel on an existing TUN interface. Commands on standard input:
    /// `network wifi|cellular|other|none`, `screen on|off`, `status`, `probe SECONDS`, `logout`
    Run {
        #[arg(long, default_value = "tun0")]
        tun: String,
    },
}

pub fn main() -> ExitCode {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();
    let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build();
    match runtime.map_err(Error::from).and_then(|runtime| runtime.block_on(run(Cli::parse()))) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

fn save(path: &Path, profile: &Profile) -> io::Result<()> {
    let mut file = OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(path)?;
    file.write_all(&serde_json::to_vec_pretty(profile)?)
}

fn outside(interface: Option<String>, nameserver: Option<SocketAddr>) -> Outside {
    let hook: SocketHook = Arc::new(move |socket, _| match &interface {
        Some(name) => socket.bind_device(Some(name.as_bytes())),
        None => Ok(()),
    });
    match nameserver {
        Some(server) => Outside::with_nameservers(hook, Arc::new(move || vec![server])),
        None => Outside::new(hook),
    }
}

struct Terminal {
    profile: PathBuf,
}

fn print_status(status: &Status) {
    println!("status {}", serde_json::to_string(status).expect("status serializes"));
}

impl Platform for Terminal {
    fn on_status(&self, status: Status) {
        print_status(&status);
    }

    fn save_profile(&self, profile: &Profile) {
        if let Err(err) = save(&self.profile, profile) {
            eprintln!("saving the profile: {err}");
        }
        println!("configuration {}", profile.config.version);
    }
}

fn open_tun(name: &str) -> io::Result<OwnedFd> {
    let file = OpenOptions::new().read(true).write(true).open("/dev/net/tun")?;
    // SAFETY: all-zero is a valid `ifreq`.
    let mut request: libc::ifreq = unsafe { std::mem::zeroed() };
    if name.len() >= request.ifr_name.len() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    for (to, from) in request.ifr_name.iter_mut().zip(name.bytes()) {
        *to = from as libc::c_char;
    }
    request.ifr_ifru.ifru_flags = (libc::IFF_TUN | libc::IFF_NO_PI) as libc::c_short;
    // SAFETY: TUNSETIFF reads and writes one `ifreq`.
    if unsafe { libc::ioctl(file.as_raw_fd(), libc::TUNSETIFF as _, &mut request) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(file.into())
}

async fn run(cli: Cli) -> Result<(), Error> {
    let outside = outside(cli.interface, cli.nameserver);
    match cli.command {
        Command::Login { bootstrap, user, device, replace } => {
            let mut line = Zeroizing::new(String::new());
            io::stdin().lock().read_line(&mut line)?;
            let password = Zeroizing::new(line.trim_end_matches(['\r', '\n']).to_owned());
            let device = DeviceInfo { name: device, platform: "linux".into(), replace };
            match login(Bootstrap::parse(&bootstrap)?, user, password, device, outside).await {
                Ok(profile) => {
                    save(&cli.profile, &profile)?;
                    println!("signed in, device {}", profile.device_id);
                    Ok(())
                }
                Err(err) => Err(serde_json::to_string(&err)?.into()),
            }
        }
        Command::Run { tun } => {
            let profile: Profile = serde_json::from_slice(&fs::read(&cli.profile)?)?;
            let config =
                EngineConfig { profile, app_version: env!("CARGO_PKG_VERSION").into(), mtu: MTU, low_memory: false };
            let device = FdDevice::new();
            let terminal = Arc::new(Terminal { profile: cli.profile });
            let engine = Engine::start(config, terminal, outside, device.sink()).map_err(|err| format!("{err:?}"))?;
            device.attach(open_tun(&tun)?, &engine, MTU)?;
            follow_commands(&engine).await?;
            engine.stop();
            Ok(())
        }
    }
}

async fn follow_commands(engine: &Arc<Engine>) -> Result<(), Error> {
    let mut lines = BufReader::new(tokio::io::stdin()).lines();
    while let Some(line) = lines.next_line().await? {
        match line.split_whitespace().collect::<Vec<_>>()[..] {
            ["network", "none"] => engine.set_network(None),
            ["network", name] => engine.set_network(Some(serde_json::from_value(name.into())?)),
            ["screen", state] => engine.set_interactive(state == "on"),
            ["status"] => print_status(&engine.status()),
            ["probe", seconds] => {
                let (engine, seconds) = (engine.clone(), seconds.parse()?);
                tokio::spawn(async move {
                    println!("probe {:?}", engine.probe(seconds).await);
                });
            }
            ["logout"] => println!("logout {:?}", engine.logout().await),
            ["quit"] => return Ok(()),
            _ => eprintln!("unknown command"),
        }
    }
    Ok(())
}
