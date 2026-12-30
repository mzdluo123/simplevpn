use std::{
    env,
    io::{self, BufRead, IsTerminal, Write},
    net::SocketAddr,
    path::PathBuf,
    process::ExitCode,
    sync::Arc,
};

use clap::{Parser, Subcommand};
use tokio::sync::Notify;
use tunnel_core::{
    DeviceInfo, EngineConfig, Outside, Platform, Profile, SocketHook, Status, TunnelState, login, logout,
};
use tunnel_proto::Bootstrap;
use zeroize::Zeroizing;

#[cfg(windows)]
use crate::system::up;
#[cfg(unix)]
use crate::up::up;
use crate::{
    profiles::{self, Profiles, load, parse_name, save},
    system::{self, MTU},
};

pub type Error = Box<dyn std::error::Error + Send + Sync>;

#[derive(Parser)]
#[command(version, about = "Tunnel client for the command line")]
struct Cli {
    /// Use the profile in this file instead of searching for one
    #[arg(long, global = true, value_name = "PATH")]
    profile: Option<PathBuf>,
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
    /// Sign in; asks for the bootstrap link, the user name and the password, or reads them from
    /// standard input, one per line
    Login {
        /// Name for the new profile [default: default]
        #[arg(value_parser = parse_name)]
        name: Option<String>,
        /// Sign in again and replace the profile of this name. Empty answers keep its bootstrap
        /// link and user name
        #[arg(long)]
        overwrite: bool,
        /// Name of this device in the account
        #[arg(long)]
        device: Option<String>,
        /// Sign out the device with this ID
        #[arg(long, value_name = "DEVICE_ID")]
        replace: Option<String>,
    },
    /// Send all traffic through the tunnel until Ctrl-C; requires administrator privileges
    Up {
        #[arg(value_parser = parse_name)]
        name: Option<String>,
    },
    /// Show all profiles; `*` marks the one used without a name
    List,
    /// Choose the profile used without a name
    Use {
        #[arg(value_parser = parse_name)]
        name: String,
    },
    /// Remove this device from the account and delete the profile
    Logout {
        #[arg(value_parser = parse_name)]
        name: Option<String>,
    },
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

/// Wake `up` on a terminal failure so it can restore networking.
pub struct Listener {
    pub terminal: Terminal,
    pub failed: Arc<Notify>,
}

impl Platform for Listener {
    fn on_status(&self, status: Status) {
        if status.state == TunnelState::Failed {
            self.failed.notify_one();
        }
        self.terminal.on_status(status);
    }

    fn save_profile(&self, profile: &Profile) {
        self.terminal.save_profile(profile);
    }
}

/// The next line of standard input, without a prompt unless a person types it.
fn read_line(prompt: &str) -> io::Result<Zeroizing<String>> {
    if io::stdin().is_terminal() {
        print!("{prompt}: ");
        io::stdout().flush()?;
    }
    let mut line = Zeroizing::new(String::new());
    io::stdin().lock().read_line(&mut line)?;
    Ok(Zeroizing::new(line.trim_end_matches(['\r', '\n']).to_owned()))
}

fn read_password() -> io::Result<Zeroizing<String>> {
    if io::stdin().is_terminal() {
        return rpassword::prompt_password("Password: ").map(Zeroizing::new);
    }
    read_line("Password")
}

/// Asks for the server and the user. Empty answers keep those of `old`.
fn read_account(old: Option<Profile>) -> Result<(Bootstrap, String), Error> {
    let (old_bootstrap, old_user) = old.map(|old| (old.bootstrap, old.username)).unzip();
    let keep = if old_bootstrap.is_some() { " [unchanged]" } else { "" };
    let link = read_line(&format!("Bootstrap link{keep}"))?;
    let bootstrap = match (link.trim(), old_bootstrap) {
        ("", Some(bootstrap)) => bootstrap,
        ("", None) => return Err("the bootstrap link is missing".into()),
        (link, _) => Bootstrap::parse(link)?,
    };
    let keep = old_user.as_ref().map(|user| format!(" [{user}]")).unwrap_or_default();
    let user = read_line(&format!("User name{keep}"))?;
    let user = match (user.trim(), old_user) {
        ("", Some(user)) => user,
        ("", None) => return Err("the user name is missing".into()),
        (user, _) => user.into(),
    };
    Ok((bootstrap, user))
}

/// The file that `--profile` names, or the result of a search.
fn find(path: Option<PathBuf>, name: Option<&str>) -> Result<PathBuf, Error> {
    let path = match path {
        Some(path) => path,
        None => Profiles::open()?.find(name, &env::current_dir()?)?,
    };
    log::info!("using the profile {}", path.display());
    Ok(path)
}

fn list() -> Result<(), Error> {
    let (profiles, cwd) = (Profiles::open()?, env::current_dir()?);
    let used = profiles.find(None, &cwd).ok();
    let local = Some(profiles::local(&cwd)).filter(|path| path.exists());
    let local = local.map(|path| (path.display().to_string(), path));
    for (name, path) in profiles.names()?.into_iter().map(|name| (name.clone(), profiles.path(&name))).chain(local) {
        let mark = if used.as_ref() == Some(&path) { '*' } else { ' ' };
        match load(&path) {
            Ok(profile) => {
                let endpoint = profile.candidates().into_iter().next();
                let address = endpoint.map(|endpoint| endpoint.address).unwrap_or_default();
                println!("{mark} {name:<16} {:<16} {address}", profile.username);
            }
            Err(err) => println!("{mark} {name:<16} error: {err}"),
        }
    }
    Ok(())
}

fn engine_config(profile: Profile) -> EngineConfig {
    EngineConfig { profile, app_version: env!("CARGO_PKG_VERSION").into(), mtu: MTU, low_memory: false }
}

async fn run(cli: Cli) -> Result<(), Error> {
    if let (
        Some(_),
        Command::Login { name: Some(_), .. } | Command::Up { name: Some(_) } | Command::Logout { name: Some(_) },
    ) = (&cli.profile, &cli.command)
    {
        return Err("give either a name or --profile".into());
    }
    match cli.command {
        Command::Login { name, overwrite, device, replace } => {
            // A file named by its path is always replaced.
            let (path, named) = match cli.profile {
                Some(path) => (path, None),
                None => {
                    let (profiles, name) = (Profiles::open()?, name.as_deref().unwrap_or(profiles::DEFAULT));
                    (profiles.path(name), Some((profiles, name)))
                }
            };
            let exists = path.exists();
            if let Some((_, name)) = &named
                && exists
                && !overwrite
            {
                return Err(format!(
                    "the profile {name} already exists; choose another name with `login NAME`, or replace it with --overwrite"
                )
                .into());
            }
            let _lock = exists.then(|| profiles::lock(&path)).transpose()?;
            let (bootstrap, user) = read_account(if exists { load(&path).ok() } else { None })?;
            let password = read_password()?;
            let device = device.unwrap_or_else(|| match &named {
                Some((_, name)) => format!("command line ({name})"),
                None => "command line".into(),
            });
            let device = DeviceInfo { name: device, platform: env::consts::OS.into(), replace };
            if let Some((profiles, _)) = &named {
                profiles.create()?;
            }
            let profile = login(bootstrap, user, password, device, outside(cli.interface, cli.nameserver))
                .await
                .map_err(|err| serde_json::to_string(&err).map_or_else(Error::from, Error::from))?;
            save(&path, &profile)?;
            println!("signed in, device {}, profile {}", profile.device_id, path.display());
            if let Some((profiles, name)) = &named
                && profiles.selected()?.is_none()
            {
                profiles.select(name)?;
            }
            Ok(())
        }
        Command::Up { name } => {
            let path = find(cli.profile, name.as_deref())?;
            let _lock = profiles::lock(&path)?;
            up(engine_config(load(&path)?), Terminal { profile: path }, cli.interface, cli.nameserver).await
        }
        Command::List => list(),
        Command::Use { name } => Profiles::open()?.select(&name),
        Command::Logout { name } => {
            let path = find(cli.profile, name.as_deref())?;
            let lock = profiles::lock(&path)?;
            logout(engine_config(load(&path)?), outside(cli.interface, cli.nameserver))
                .await
                .map_err(|err| format!("the profile is kept: {err:?}"))?;
            Ok(profiles::remove(&path, lock)?)
        }
        #[cfg(target_os = "linux")]
        Command::Run { tun } => {
            let path = find(cli.profile, None)?;
            let config = engine_config(load(&path)?);
            system::run(config, Terminal { profile: path }, outside(cli.interface, cli.nameserver), &tun).await
        }
    }
}
