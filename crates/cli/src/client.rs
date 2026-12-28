use std::{
    fs::{self, OpenOptions},
    io::{self, BufRead, IsTerminal, Write},
    net::SocketAddr,
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    process::ExitCode,
    sync::Arc,
};

use clap::{Parser, Subcommand};
use tunnel_core::{DeviceInfo, EngineConfig, Outside, Platform, Profile, SocketHook, Status, login, logout};
use tunnel_proto::Bootstrap;
use zeroize::Zeroizing;

use crate::{
    system::{self, MTU},
    up::up,
};

pub type Error = Box<dyn std::error::Error + Send + Sync>;

#[derive(Parser)]
#[command(version, about = "Tunnel client for the command line")]
struct Cli {
    /// Where the device key and configuration are kept, unencrypted
    #[arg(long, global = true, default_value = "profile.json")]
    profile: PathBuf,
    /// Send outer connections through this interface
    #[arg(long, global = true)]
    interface: Option<String>,
    /// Look the server up here instead of through the DNS servers of the network
    #[arg(long, global = true, value_name = "ADDRESS:PORT")]
    nameserver: Option<SocketAddr>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Sign in; asks for the password, or reads it from standard input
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
    /// Send all traffic of this computer through the tunnel until Ctrl-C; needs root
    Up,
    /// Remove this device from the account and delete the profile
    Logout,
    /// For tests: run the tunnel on an existing TUN interface. Commands on standard input:
    /// `network wifi|cellular|other|none`, `screen on|off`, `status`, `probe SECONDS`, `logout`
    #[cfg(target_os = "linux")]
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
    let hook: SocketHook = Arc::new(move |socket, addr| match &interface {
        Some(name) => system::bind(socket, addr, name),
        None => Ok(()),
    });
    match nameserver {
        Some(server) => Outside::with_nameservers(hook, Arc::new(move || vec![server])),
        None => Outside::new(hook),
    }
}

pub struct Terminal {
    profile: PathBuf,
}

pub fn print_status(status: &Status) {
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

fn read_password() -> io::Result<Zeroizing<String>> {
    if io::stdin().is_terminal() {
        return rpassword::prompt_password("Password: ").map(Zeroizing::new);
    }
    let mut line = Zeroizing::new(String::new());
    io::stdin().lock().read_line(&mut line)?;
    Ok(Zeroizing::new(line.trim_end_matches(['\r', '\n']).to_owned()))
}

fn load(path: &Path) -> Result<Profile, Error> {
    let content = fs::read(path).map(Zeroizing::new).map_err(|err| format!("{}: {err}", path.display()))?;
    Ok(serde_json::from_slice(&content)?)
}

fn engine_config(profile: Profile) -> EngineConfig {
    EngineConfig { profile, app_version: env!("CARGO_PKG_VERSION").into(), mtu: MTU, low_memory: false }
}

async fn run(cli: Cli) -> Result<(), Error> {
    match cli.command {
        Command::Login { bootstrap, user, device, replace } => {
            let bootstrap = Bootstrap::parse(&bootstrap)?;
            let password = read_password()?;
            let device = DeviceInfo { name: device, platform: std::env::consts::OS.into(), replace };
            match login(bootstrap, user, password, device, outside(cli.interface, cli.nameserver)).await {
                Ok(profile) => {
                    save(&cli.profile, &profile)?;
                    println!("signed in, device {}", profile.device_id);
                    Ok(())
                }
                Err(err) => Err(serde_json::to_string(&err)?.into()),
            }
        }
        Command::Up => {
            let config = engine_config(load(&cli.profile)?);
            up(config, Terminal { profile: cli.profile }, cli.interface, cli.nameserver).await
        }
        Command::Logout => {
            let config = engine_config(load(&cli.profile)?);
            logout(config, outside(cli.interface, cli.nameserver))
                .await
                .map_err(|err| format!("the profile is kept: {err:?}"))?;
            Ok(fs::remove_file(&cli.profile)?)
        }
        #[cfg(target_os = "linux")]
        Command::Run { tun } => {
            let config = engine_config(load(&cli.profile)?);
            system::run(config, Terminal { profile: cli.profile }, outside(cli.interface, cli.nameserver), &tun).await
        }
    }
}
