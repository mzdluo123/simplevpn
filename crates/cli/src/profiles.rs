//! Where profiles are kept and which of them a command uses.

use std::{
    env,
    fs::{self, File, OpenOptions},
    io::{self, Write},
    path::{Path, PathBuf},
};

use tunnel_core::Profile;
use zeroize::Zeroizing;

use crate::client::Error;

#[cfg(unix)]
const EXTENSION: &str = "json";
#[cfg(windows)]
const EXTENSION: &str = "dat";
/// The profile that sign-ins without a name create.
pub const DEFAULT: &str = "default";
/// Holds the name that `use` chose.
const SELECTED: &str = "selected";
const MAX_NAME: usize = 32;

/// The name becomes a file name on every system, also on those that ignore case.
pub fn parse_name(name: &str) -> Result<String, String> {
    let is_allowed = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_';
    if name.is_empty() || name.len() > MAX_NAME || name.starts_with('-') || !name.bytes().all(is_allowed) {
        return Err(format!("use up to {MAX_NAME} characters out of a-z, 0-9, '-' and '_'"));
    }
    // Windows opens a device instead of a file for these, whatever the extension.
    let is_numbered = |rest: &str| matches!(rest.as_bytes(), [b'1'..=b'9']);
    if matches!(name, "con" | "prn" | "aux" | "nul")
        || name.strip_prefix("com").or(name.strip_prefix("lpt")).is_some_and(is_numbered)
    {
        return Err("Windows reserves this name".into());
    }
    Ok(name.into())
}

/// The user who ran `sudo`; the profiles belong to them and not to root.
#[cfg(unix)]
fn sudo_user() -> Option<(u32, u32)> {
    // SAFETY: always succeeds.
    if unsafe { libc::geteuid() } != 0 {
        return None;
    }
    let id = |name| env::var(name).ok()?.parse().ok();
    Some((id("SUDO_UID")?, id("SUDO_GID")?))
}

#[cfg(unix)]
fn home_of(uid: u32) -> io::Result<PathBuf> {
    use std::{ffi::CStr, os::unix::ffi::OsStringExt};
    let mut buf = vec![0; 16384];
    // SAFETY: all-zero is a valid `passwd`, and `found` is only read after a success.
    let mut user: libc::passwd = unsafe { std::mem::zeroed() };
    let mut found = std::ptr::null_mut();
    // SAFETY: the pointers are valid, and the length is that of `buf`.
    let code = unsafe { libc::getpwuid_r(uid, &mut user, buf.as_mut_ptr(), buf.len(), &mut found) };
    if code != 0 {
        return Err(io::Error::from_raw_os_error(code));
    }
    if found.is_null() {
        return Err(io::Error::other(format!("no user has the ID {uid}")));
    }
    // SAFETY: after a success this is a terminated string in `buf`.
    let home = unsafe { CStr::from_ptr(user.pw_dir) };
    Ok(std::ffi::OsString::from_vec(home.to_bytes().to_vec()).into())
}

/// Gives a file that root created to the user who ran `sudo`.
#[cfg(unix)]
fn hand_over(path: &Path) -> io::Result<()> {
    match sudo_user() {
        Some((uid, gid)) => std::os::unix::fs::lchown(path, Some(uid), Some(gid)),
        None => Ok(()),
    }
}

#[cfg(windows)]
fn hand_over(_: &Path) -> io::Result<()> {
    Ok(())
}

/// The profiles of the user.
pub struct Profiles {
    dir: PathBuf,
}

impl Profiles {
    pub fn open() -> Result<Self, Error> {
        #[cfg(unix)]
        let dir = match sudo_user() {
            // `sudo` may have set HOME to that of root.
            Some((uid, _)) => home_of(uid)?,
            None => env::var_os("HOME").filter(|home| !home.is_empty()).ok_or("HOME is not set, use --profile")?.into(),
        }
        .join(".config/simplevpn");
        #[cfg(windows)]
        let dir = PathBuf::from(env::var_os("LOCALAPPDATA").ok_or("LOCALAPPDATA is not set, use --profile")?)
            .join("SimpleVPN-CLI");
        Ok(Self { dir })
    }

    /// Creates the directory if necessary.
    pub fn create(&self) -> io::Result<()> {
        for dir in [self.dir.parent().expect("has a parent"), &self.dir] {
            #[cfg(unix)]
            let created = std::os::unix::fs::DirBuilderExt::mode(&mut fs::DirBuilder::new(), 0o700).create(dir);
            #[cfg(windows)]
            let created = fs::create_dir(dir);
            match created {
                Ok(()) => hand_over(dir)?,
                Err(_) if dir.is_dir() => {}
                Err(err) => return Err(io::Error::new(err.kind(), format!("{}: {err}", dir.display()))),
            }
        }
        Ok(())
    }

    pub fn path(&self, name: &str) -> PathBuf {
        self.dir.join(format!("{name}.{EXTENSION}"))
    }

    pub fn names(&self) -> io::Result<Vec<String>> {
        let entries = match fs::read_dir(&self.dir) {
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            entries => entries?,
        };
        let mut names = Vec::new();
        for entry in entries {
            let path = PathBuf::from(entry?.file_name());
            if path.extension().is_some_and(|extension| extension == EXTENSION)
                && let Some(name) = path.file_stem().and_then(|name| name.to_str())
                && parse_name(name).is_ok()
            {
                names.push(name.to_owned());
            }
        }
        names.sort_unstable();
        Ok(names)
    }

    /// `None` also if the selected profile no longer exists.
    pub fn selected(&self) -> io::Result<Option<String>> {
        let name = match fs::read_to_string(self.dir.join(SELECTED)) {
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
            name => name?,
        };
        Ok(parse_name(name.trim()).ok().filter(|name| self.path(name).exists()))
    }

    pub fn select(&self, name: &str) -> Result<(), Error> {
        if !self.path(name).exists() {
            return Err(self.unknown(name)?);
        }
        let path = self.dir.join(SELECTED);
        fs::write(&path, format!("{name}\n"))?;
        Ok(hand_over(&path)?)
    }

    /// Finds the profile for a command. `cwd` is the current directory.
    pub fn find(&self, name: Option<&str>, cwd: &Path) -> Result<PathBuf, Error> {
        if let Some(name) = name {
            let candidates = [self.path(name), cwd.join(format!("{name}.{EXTENSION}"))];
            return match candidates.into_iter().find(|path| path.exists()) {
                Some(path) => Ok(path),
                None => Err(self.unknown(name)?),
            };
        }
        if let Some(name) = self.selected()? {
            return Ok(self.path(&name));
        }
        let local = local(cwd);
        if local.exists() {
            return Ok(local);
        }
        match &self.names()?[..] {
            [] => Err("no profile found, run `login` first or use --profile".into()),
            [name] => Ok(self.path(name)),
            names => Err(format!("several profiles exist, name one of them: {}", names.join(", ")).into()),
        }
    }

    fn unknown(&self, name: &str) -> io::Result<Error> {
        let names = self.names()?;
        let known = if names.is_empty() { "there are none".into() } else { format!("known: {}", names.join(", ")) };
        Ok(format!("no profile is called {name}; {known}").into())
    }
}

/// Where earlier versions kept the only profile.
pub fn local(cwd: &Path) -> PathBuf {
    cwd.join("profile").with_extension(EXTENSION)
}

/// Keeps other processes from replacing or removing a profile while `up` may still write it.
/// Lasts until the file is closed.
#[cfg(unix)]
pub fn lock(path: &Path) -> Result<File, Error> {
    use std::os::fd::AsRawFd;
    let file = File::open(path).map_err(|err| format!("{}: {err}", path.display()))?;
    // SAFETY: the descriptor is open.
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
        return Ok(file);
    }
    let err = io::Error::last_os_error();
    Err(match err.kind() {
        io::ErrorKind::WouldBlock => in_use(path),
        _ => err.into(),
    })
}

/// A file of its own, because saving replaces the profile.
#[cfg(windows)]
pub fn lock(path: &Path) -> Result<File, Error> {
    use std::os::windows::fs::OpenOptionsExt;
    const ERROR_SHARING_VIOLATION: i32 = 32;
    fs::metadata(path).map_err(|err| format!("{}: {err}", path.display()))?;
    let options = OpenOptions::new().write(true).create(true).truncate(false).share_mode(0).clone();
    options.open(path.with_extension("lock")).map_err(|err| match err.raw_os_error() {
        Some(ERROR_SHARING_VIOLATION) => in_use(path),
        _ => err.into(),
    })
}

fn in_use(path: &Path) -> Error {
    format!("{} is in use, disconnect first", path.display()).into()
}

/// Deletes a profile and its lock.
pub fn remove(path: &Path, lock: File) -> io::Result<()> {
    fs::remove_file(path)?;
    drop(lock);
    #[cfg(windows)]
    let _ = fs::remove_file(path.with_extension("lock"));
    Ok(())
}

pub fn load(path: &Path) -> Result<Profile, Error> {
    let content = fs::read(path).map(Zeroizing::new).map_err(|err| format!("{}: {err}", path.display()))?;
    #[cfg(windows)]
    let content = tunnel_winsvc::unprotect(&content)
        .map_err(|err| format!("cannot decrypt {} with this Windows account: {err}", path.display()))?;
    Ok(serde_json::from_slice(&content).map_err(|err| format!("{}: {err}", path.display()))?)
}

#[cfg(unix)]
pub fn save(path: &Path, profile: &Profile) -> io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let is_new = !path.exists();
    let mut file = OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(path)?;
    if is_new {
        hand_over(path)?;
    }
    file.write_all(&Zeroizing::new(serde_json::to_vec_pretty(profile)?))
}

#[cfg(windows)]
pub fn save(path: &Path, profile: &Profile) -> io::Result<()> {
    let encrypted = tunnel_winsvc::protect(&Zeroizing::new(serde_json::to_vec(profile)?))?;
    // Never truncate a working profile or follow an existing link from the elevated process.
    let tmp = path.with_extension(format!("{}.tmp", std::process::id()));
    let mut file = File::create_new(&tmp)?;
    let result = file.write_all(&encrypted).and_then(|_| file.sync_all());
    drop(file);
    result.and_then(|_| fs::rename(&tmp, path)).inspect_err(|_| {
        let _ = fs::remove_file(tmp);
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_safe_file_names() {
        for name in ["work", "home-2", "a_b", "com", "com10", "console", &"a".repeat(MAX_NAME)] {
            assert!(parse_name(name).is_ok(), "{name}");
        }
        for name in ["", "Work", "../x", "a/b", "a.b", "-x", "a b", "nul", "com1", "lpt9", &"a".repeat(MAX_NAME + 1)] {
            assert!(parse_name(name).is_err(), "{name}");
        }
    }

    #[test]
    fn profiles_are_found_in_order() {
        let root = env::temp_dir().join(format!("tunnel-cli-{}", std::process::id()));
        let cwd = root.join("cwd");
        fs::create_dir_all(&cwd).unwrap();
        let profiles = Profiles { dir: root.join("config/simplevpn") };
        assert!(profiles.find(None, &cwd).is_err());

        profiles.create().unwrap();
        let touch = |path: &Path| fs::write(path, "").unwrap();
        touch(&profiles.path("work"));
        assert_eq!(profiles.find(None, &cwd).unwrap(), profiles.path("work"), "the only one");
        touch(&profiles.path("home"));
        assert!(profiles.find(None, &cwd).unwrap_err().to_string().contains("home, work"));
        touch(&local(&cwd));
        assert_eq!(profiles.find(None, &cwd).unwrap(), local(&cwd));
        profiles.select("home").unwrap();
        assert_eq!(profiles.find(None, &cwd).unwrap(), profiles.path("home"));

        assert!(profiles.find(Some("other"), &cwd).is_err() && profiles.select("other").is_err());
        let other = cwd.join(format!("other.{EXTENSION}"));
        touch(&other);
        assert_eq!(profiles.find(Some("other"), &cwd).unwrap(), other);
        touch(&profiles.path("other"));
        assert_eq!(profiles.find(Some("other"), &cwd).unwrap(), profiles.path("other"));

        fs::remove_file(profiles.path("home")).unwrap();
        assert_eq!(profiles.selected().unwrap(), None, "the selected one is gone");
        fs::remove_dir_all(root).unwrap();
    }
}
