use std::{
    io::{self, BufRead},
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    process::ExitCode,
};

use clap::{Parser, Subcommand};
use tunnel_proto::{Bootstrap, http::unix_now};
use tunnel_server::{Error, Result, auth, config, db::Database, publish, server};
use zeroize::Zeroizing;

const MIN_PASSWORD: usize = 8;

#[derive(Parser)]
#[command(version, about = "Tunnel server and its administration")]
struct Cli {
    #[arg(long, global = true, default_value = "/etc/tunnel/server.toml")]
    config: PathBuf,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run the server
    Run,
    /// Create the private key named in the configuration and print the public key
    Keygen,
    #[command(subcommand)]
    User(UserCommand),
    #[command(subcommand)]
    Device(DeviceCommand),
    #[command(subcommand)]
    Config(ConfigCommand),
    /// Print the bootstrap link and QR code for signing in
    Bootstrap {
        /// Connect to this domain name or IP address instead of the published ones
        #[arg(long)]
        address: Option<String>,
    },
    /// Write a consistent copy of the database to standard output
    Backup,
}

/// Manage accounts
#[derive(Subcommand)]
enum UserCommand {
    /// Create an account; asks for the password
    Add {
        name: String,
        /// Read the password from the first line of standard input
        #[arg(long)]
        password_stdin: bool,
    },
    /// Change a password; signed-in devices keep working
    Passwd {
        name: String,
        /// Also sign out all devices of the user
        #[arg(long)]
        revoke_devices: bool,
        #[arg(long)]
        password_stdin: bool,
    },
    /// Set how many devices the user may have
    Limit {
        name: String,
        devices: usize,
    },
    /// Delete an account and sign out its devices
    Remove {
        name: String,
    },
    List,
}

/// Manage signed-in devices
#[derive(Subcommand)]
enum DeviceCommand {
    List {
        user: String,
    },
    /// Sign out a device and close its connections
    Revoke {
        id: String,
    },
}

/// Manage the configuration sent to devices
#[derive(Subcommand)]
enum ConfigCommand {
    /// Check client.json, assign the next version and send it to devices
    Publish {
        /// Publish even if no endpoint can be reached from here
        #[arg(long)]
        force: bool,
    },
    /// Print the published configuration
    Show,
}

fn main() -> ExitCode {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();
    match run(Cli::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> Result<()> {
    let config = config::ServerConfig::load(&cli.config)?;
    if matches!(cli.command, Command::Keygen) {
        let public = config::create_key(&config.private_key_file)?;
        hand_over(&config.private_key_file, &config.database)?;
        println!("server_public_key: {}", tunnel_proto::config::encode_key(&public));
        return Ok(());
    }
    drop_root(&config.database)?;
    let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build()?;
    runtime.block_on(async {
        match cli.command {
            Command::Run => serve(config).await,
            Command::Keygen => unreachable!("handled above"),
            Command::User(command) => user(command, &config).await,
            Command::Device(command) => device(command, &config).await,
            Command::Config(command) => client_config(command, &config).await,
            Command::Bootstrap { address } => bootstrap(address, &config),
            Command::Backup => Ok(Database::open(&config.database)?.backup(&mut io::stdout().lock())?),
        }
    })
}

fn database_owner(database: &Path) -> Result<std::fs::Metadata> {
    let dir = database.parent().filter(|dir| !dir.as_os_str().is_empty()).unwrap_or(Path::new("."));
    std::fs::metadata(dir).map_err(|err| format!("{}: {err}", dir.display()).into())
}

fn is_root() -> bool {
    // SAFETY: geteuid has no preconditions.
    unsafe { libc::geteuid() == 0 }
}

/// Administrators run this tool as root. Files it creates next to the database must belong to
/// the user the server runs as, so become the owner of that directory.
fn drop_root(database: &Path) -> Result<()> {
    if !is_root() {
        return Ok(());
    }
    let owner = database_owner(database)?;
    if owner.uid() == 0 {
        return Ok(());
    }
    // SAFETY: plain system calls; the group list pointer is not read for a count of 0.
    let ok = unsafe {
        libc::setgroups(0, std::ptr::null()) == 0 && libc::setgid(owner.gid()) == 0 && libc::setuid(owner.uid()) == 0
    };
    if ok { Ok(()) } else { Err(io::Error::last_os_error().into()) }
}

/// Lets the server's user read a key that root created.
fn hand_over(file: &Path, database: &Path) -> Result<()> {
    if is_root() {
        let owner = database_owner(database)?;
        std::os::unix::fs::chown(file, Some(owner.uid()), Some(owner.gid()))?;
    }
    Ok(())
}

async fn serve(config: config::ServerConfig) -> Result<()> {
    let server = server::Server::new(config)?;
    let listener = server.listen()?;
    log::info!("listening on {}", listener.local_addr()?);
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    tokio::select! {
        result = server.run(listener) => result,
        _ = terminate.recv() => Ok(()),
        result = tokio::signal::ctrl_c() => Ok(result?),
    }
}

async fn apply(config: &config::ServerConfig) -> Result<()> {
    if !server::notify(&config.control_socket()).await? {
        println!("The server is not running; the change applies when it starts.");
    }
    Ok(())
}

fn read_password(stdin: bool) -> Result<Zeroizing<String>> {
    let password = if stdin {
        let mut line = Zeroizing::new(String::new());
        io::stdin().lock().read_line(&mut line)?;
        Zeroizing::new(line.trim_end_matches(['\r', '\n']).to_owned())
    } else {
        let password = Zeroizing::new(rpassword::prompt_password("Password: ")?);
        if *password != *Zeroizing::new(rpassword::prompt_password("Repeat password: ")?) {
            return Err("the passwords differ".into());
        }
        password
    };
    if password.chars().count() < MIN_PASSWORD {
        return Err(format!("the password needs at least {MIN_PASSWORD} characters").into());
    }
    Ok(password)
}

async fn user(command: UserCommand, config: &config::ServerConfig) -> Result<()> {
    let mut db = Database::open(&config.database)?;
    match command {
        UserCommand::Add { name, password_stdin } => {
            if name.is_empty() || name.len() > 64 || name.chars().any(|c| c.is_control() || c.is_whitespace()) {
                return Err("user names have 1 to 64 characters without spaces".into());
            }
            if db.user(&name)?.is_some() {
                return Err(format!("user {name} already exists").into());
            }
            db.add_user(&name, &auth::hash_password(&read_password(password_stdin)?)?)?;
            println!("User {name} created.");
        }
        UserCommand::Passwd { name, revoke_devices, password_stdin } => {
            let user = db.require_user(&name)?;
            db.set_password(user.id, &auth::hash_password(&read_password(password_stdin)?)?, revoke_devices)?;
            apply(config).await?;
            println!("Password changed.");
        }
        UserCommand::Limit { name, devices } => {
            db.set_max_devices(db.require_user(&name)?.id, devices)?;
            println!("{name} may have {devices} devices.");
        }
        UserCommand::Remove { name } => {
            db.remove_user(db.require_user(&name)?.id)?;
            apply(config).await?;
            println!("User {name} removed.");
        }
        UserCommand::List => {
            for (name, devices, max) in db.users()? {
                println!("{name}\t{devices}/{max} devices");
            }
        }
    }
    Ok(())
}

fn age(at: u64) -> String {
    match unix_now().saturating_sub(at) / 3600 {
        0 => "less than an hour ago".into(),
        hours @ 1..48 => format!("{hours} h ago"),
        hours => format!("{} days ago", hours / 24),
    }
}

async fn device(command: DeviceCommand, config: &config::ServerConfig) -> Result<()> {
    let db = Database::open(&config.database)?;
    match command {
        DeviceCommand::List { user } => {
            for device in db.devices_of(db.require_user(&user)?.id)? {
                let seen = device.last_seen.map_or("never used".into(), |at| format!("used {}", age(at)));
                println!(
                    "{}\t{}\t{}\tadded {}, {seen}",
                    device.id,
                    device.platform,
                    device.name,
                    age(device.created_at)
                );
            }
        }
        DeviceCommand::Revoke { id } => {
            if !db.remove_device(&id)? {
                return Err(format!("device {id} does not exist").into());
            }
            apply(config).await?;
            println!("Device {id} revoked.");
        }
    }
    Ok(())
}

async fn client_config(command: ConfigCommand, config: &config::ServerConfig) -> Result<()> {
    let mut db = Database::open(&config.database)?;
    match command {
        ConfigCommand::Publish { force } => {
            let new = publish::read(&config.client_config, config.ipv6)?;
            let checked = publish::check_endpoints(&new, &config.keys()?, |line| println!("{line}")).await;
            if !force {
                checked?;
            }
            let version = db.publish(new)?;
            apply(config).await?;
            println!("Version {version} published.");
        }
        ConfigCommand::Show => {
            let current = db.current_config()?.ok_or("nothing published yet")?;
            println!("{}", serde_json::to_string_pretty(&current)?);
        }
    }
    Ok(())
}

fn bootstrap(address: Option<String>, config: &config::ServerConfig) -> Result<()> {
    let current = Database::open(&config.database)?
        .current_config()?
        .ok_or_else(|| Error::from("publish a configuration first: tunnel-server config publish"))?;
    let mut bootstrap = Bootstrap { endpoints: current.endpoints };
    if let Some(address) = address {
        bootstrap.endpoints.iter_mut().for_each(|endpoint| endpoint.address.clone_from(&address));
        // Endpoints that differed only in their address.
        bootstrap.endpoints.dedup();
        bootstrap.validate()?;
    }
    let uri = bootstrap.to_uri();
    let code = qrcode::QrCode::with_error_correction_level(&uri, qrcode::EcLevel::L)?;
    println!("{uri}\n");
    println!("{}", code.render::<qrcode::render::unicode::Dense1x2>().build());
    Ok(())
}
