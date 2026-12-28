//! What the service keeps on disk. Only SYSTEM and administrators can open the directory, and
//! the profiles, which hold the device's keys, are encrypted for the service's account as well.

use std::{
    fs::{self, File},
    io::{self, Write},
    path::{Path, PathBuf},
    ptr::{null, null_mut},
    sync::Mutex,
};

use serde::{Deserialize, Serialize, de::DeserializeOwned};
use tunnel_core::Profile;
use tunnel_proto::Bootstrap;
use windows_sys::Win32::{
    Foundation::LocalFree,
    Security::{
        Authorization::{GetNamedSecurityInfoW, SE_FILE_OBJECT, SetNamedSecurityInfoW},
        Cryptography::{CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData},
        DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl, IsWellKnownSid, OWNER_SECURITY_INFORMATION,
        PROTECTED_DACL_SECURITY_INFORMATION, WinBuiltinAdministratorsSid, WinLocalSystemSid,
    },
    Storage::FileSystem::CreateDirectoryW,
};
use zeroize::Zeroizing;

use crate::win::{SecurityDescriptor, check, check_bool, wide};

/// Full access for SYSTEM and administrators, nothing inherited from ProgramData.
pub const DIRECTORY_SDDL: &str = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";

const SERVERS: &str = "servers.json";
/// Versions that knew only one server kept its bootstrap configuration here, and its profile where
/// the ID `profile` leads.
const SINGLE_BOOTSTRAP: &str = "bootstrap.json";
const SINGLE_ID: &str = "profile";
const SETTINGS: &str = "settings.json";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Settings {
    pub start_on_boot: bool,
    pub power_saving: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self { start_on_boot: false, power_saving: true }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Server {
    pub id: String,
    /// `None` until the user chooses one.
    pub name: Option<String>,
    pub bootstrap: Bootstrap,
}

impl Server {
    pub fn new(id: String, bootstrap: Bootstrap) -> Self {
        Self { id, name: None, bootstrap }
    }

    pub fn address(&self) -> &str {
        // A bootstrap configuration has at least one endpoint.
        self.bootstrap.endpoints.first().map_or("", |endpoint| &endpoint.address)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Servers {
    /// ID of the server that the tunnel uses; `None` only while there is none.
    pub selected: Option<String>,
    #[serde(rename = "servers")]
    pub all: Vec<Server>,
}

impl Servers {
    pub fn find(&mut self, id: &str) -> Option<&mut Server> {
        self.all.iter_mut().find(|server| server.id == id)
    }

    pub fn selected(&self) -> Option<&Server> {
        let id = self.selected.as_ref()?;
        self.all.iter().find(|server| server.id == *id)
    }
}

/// `id` becomes part of a path, so it must come from the stored list and never from a client.
fn profile_file(id: &str) -> String {
    format!("{id}.dat")
}

pub struct Storage {
    dir: PathBuf,
    /// Writers share the name of the temporary file.
    writing: Mutex<()>,
}

impl Storage {
    /// `dir` must exist, see `protect_directory`.
    pub fn new(dir: PathBuf) -> Self {
        Self { dir, writing: Mutex::new(()) }
    }

    pub fn servers(&self) -> io::Result<Servers> {
        if let Some(servers) = self.read_json(SERVERS)? {
            return Ok(servers);
        }
        let Some(bootstrap) = self.read_json(SINGLE_BOOTSTRAP)? else { return Ok(Servers::default()) };
        let server = Server::new(SINGLE_ID.into(), bootstrap);
        let servers = Servers { selected: Some(server.id.clone()), all: vec![server] };
        self.save_servers(&servers)?;
        self.delete(SINGLE_BOOTSTRAP)?;
        Ok(servers)
    }

    pub fn save_servers(&self, servers: &Servers) -> io::Result<()> {
        self.write(SERVERS, &serde_json::to_vec(servers)?)
    }

    /// What a sign-in to the server `id` left behind.
    pub fn profile(&self, id: &str) -> io::Result<Option<Profile>> {
        let Some(encrypted) = self.read(&profile_file(id))? else { return Ok(None) };
        Ok(Some(serde_json::from_slice(&unprotect(&encrypted)?)?))
    }

    pub fn save_profile(&self, id: &str, profile: &Profile) -> io::Result<()> {
        let plain = Zeroizing::new(serde_json::to_vec(profile)?);
        self.write(&profile_file(id), &protect(&plain)?)
    }

    pub fn delete_profile(&self, id: &str) -> io::Result<()> {
        self.delete(&profile_file(id))
    }

    pub fn settings(&self) -> io::Result<Option<Settings>> {
        self.read_json(SETTINGS)
    }

    pub fn save_settings(&self, settings: &Settings) -> io::Result<()> {
        self.write(SETTINGS, &serde_json::to_vec(settings)?)
    }

    fn read_json<T: DeserializeOwned>(&self, name: &str) -> io::Result<Option<T>> {
        Ok(self.read(name)?.map(|data| serde_json::from_slice(&data)).transpose()?)
    }

    fn read(&self, name: &str) -> io::Result<Option<Vec<u8>>> {
        match fs::read(self.dir.join(name)) {
            Ok(data) => Ok(Some(data)),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(err),
        }
    }

    fn delete(&self, name: &str) -> io::Result<()> {
        let _writing = self.writing.lock().unwrap();
        match fs::remove_file(self.dir.join(name)) {
            Err(err) if err.kind() != io::ErrorKind::NotFound => Err(err),
            _ => Ok(()),
        }
    }

    /// Readers and a crash see either the old or the new content.
    fn write(&self, name: &str, data: &[u8]) -> io::Result<()> {
        let _writing = self.writing.lock().unwrap();
        let temporary = self.dir.join("new.tmp");
        let mut file = File::create(&temporary)?;
        file.write_all(data)?;
        file.sync_all()?;
        drop(file);
        fs::rename(temporary, self.dir.join(name))
    }
}

/// Creates the directory with the given access list, or applies the list to an existing one.
pub fn protect_directory(dir: &Path, sddl: &str) -> io::Result<()> {
    let security = SecurityDescriptor::from_sddl(sddl)?;
    match fs::symlink_metadata(dir) {
        Ok(found) if found.is_dir() && is_owner_trusted(dir)? => return set_access(dir, &security),
        // Any user may create entries in ProgramData. Someone else's directory could be a link,
        // or contain files that stay open to them.
        Ok(found) if found.is_dir() => fs::remove_dir_all(dir)?,
        Ok(_) => fs::remove_dir(dir).or_else(|_| fs::remove_file(dir))?,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(err),
    }
    // SAFETY: the path is terminated and the attributes outlive the call.
    check_bool(unsafe { CreateDirectoryW(wide(dir).as_ptr(), &security.attributes()) })
}

fn is_owner_trusted(dir: &Path) -> io::Result<bool> {
    let (mut owner, mut descriptor) = (null_mut(), null_mut());
    // SAFETY: the out pointers are valid; `owner` points into `descriptor`, which we free.
    unsafe {
        check(GetNamedSecurityInfoW(
            wide(dir).as_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner,
            null_mut(),
            null_mut(),
            null_mut(),
            &mut descriptor,
        ))?;
        let _descriptor = SecurityDescriptor::from_raw(descriptor);
        Ok(IsWellKnownSid(owner, WinLocalSystemSid) != 0 || IsWellKnownSid(owner, WinBuiltinAdministratorsSid) != 0)
    }
}

fn set_access(dir: &Path, security: &SecurityDescriptor) -> io::Result<()> {
    let (mut present, mut defaulted, mut dacl) = (0, 0, null_mut());
    // SAFETY: `dacl` points into `security`, which outlives the calls.
    unsafe {
        check_bool(GetSecurityDescriptorDacl(security.as_ptr(), &mut present, &mut dacl, &mut defaulted))?;
        check(SetNamedSecurityInfoW(
            wide(dir).as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            dacl,
            null(),
        ))
    }
}

fn blob(data: &[u8]) -> io::Result<CRYPT_INTEGER_BLOB> {
    let size = u32::try_from(data.len()).map_err(|_| io::ErrorKind::InvalidInput)?;
    Ok(CRYPT_INTEGER_BLOB { cbData: size, pbData: data.as_ptr().cast_mut() })
}

/// Copies the output of DPAPI and frees it.
///
/// # Safety
/// `output` must be the result of a successful DPAPI call.
unsafe fn take(output: CRYPT_INTEGER_BLOB) -> Zeroizing<Vec<u8>> {
    // SAFETY: guaranteed by the caller; nobody else uses the buffer.
    unsafe {
        let data = std::slice::from_raw_parts_mut(output.pbData, output.cbData as usize);
        let copy = Zeroizing::new(data.to_vec());
        zeroize::Zeroize::zeroize(data);
        LocalFree(output.pbData.cast());
        copy
    }
}

/// Encrypts for the account the process runs as.
pub fn protect(plain: &[u8]) -> io::Result<Zeroizing<Vec<u8>>> {
    let mut output = CRYPT_INTEGER_BLOB::default();
    // SAFETY: the input is only read, and `output` receives an allocation that `take` frees.
    unsafe {
        check_bool(CryptProtectData(
            &blob(plain)?,
            null(),
            null(),
            null(),
            null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output,
        ))?;
        Ok(take(output))
    }
}

pub fn unprotect(encrypted: &[u8]) -> io::Result<Zeroizing<Vec<u8>>> {
    let mut output = CRYPT_INTEGER_BLOB::default();
    // SAFETY: as in `protect`.
    unsafe {
        check_bool(CryptUnprotectData(
            &blob(encrypted)?,
            null_mut(),
            null(),
            null(),
            null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output,
        ))?;
        Ok(take(output))
    }
}

#[cfg(test)]
pub mod tests {
    use std::sync::atomic::{AtomicU32, Ordering};

    use super::*;

    /// A directory that is removed when the test ends.
    pub struct TempDir(pub PathBuf);

    impl TempDir {
        pub fn new() -> Self {
            static NEXT: AtomicU32 = AtomicU32::new(0);
            let id = NEXT.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!("tunnel-winsvc-{}-{id}", std::process::id()));
            fs::create_dir(&dir).unwrap();
            Self(dir)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    /// A signed-in device whose server is `127.0.0.1:port`.
    pub fn profile(port: u16) -> Profile {
        let key = tunnel_proto::config::encode_key(&[7; 32]);
        let endpoint = serde_json::json!({
            "address": "127.0.0.1", "port": port, "host": "a.example", "path": "/t", "server_public_key": key,
        });
        serde_json::from_value(serde_json::json!({
            "username": "alice",
            "device_id": "d1",
            "private_key": key,
            "config": { "version": 3, "endpoints": [endpoint] },
            "bootstrap": { "endpoints": [endpoint] },
        }))
        .unwrap()
    }

    /// Saves a server for each profile, with the IDs `s0`, `s1` and so on, and selects the first.
    pub fn save_signed_in(storage: &Storage, profiles: &[Profile]) {
        let all: Vec<_> = (0..).zip(profiles).map(|(i, p)| Server::new(format!("s{i}"), p.bootstrap.clone())).collect();
        for (server, profile) in all.iter().zip(profiles) {
            storage.save_profile(&server.id, profile).unwrap();
        }
        storage.save_servers(&Servers { selected: Some("s0".into()), all }).unwrap();
    }

    #[test]
    fn profile_round_trip_is_encrypted() {
        let dir = TempDir::new();
        let storage = Storage::new(dir.0.clone());
        assert!(storage.profile("a").unwrap().is_none());
        storage.save_profile("a", &profile(80)).unwrap();
        storage.save_profile("a", &profile(81)).unwrap();
        storage.save_profile("b", &profile(82)).unwrap();
        let file = dir.0.join(profile_file("a"));
        let raw = fs::read(&file).unwrap();
        for secret in ["alice", "a.example", "private_key"] {
            assert!(!raw.windows(secret.len()).any(|window| window == secret.as_bytes()), "{secret}");
        }
        let loaded = storage.profile("a").unwrap().unwrap();
        assert_eq!((loaded.username.as_str(), loaded.config.endpoints[0].port), ("alice", 81));
        assert!(loaded.key().is_some());

        fs::write(file, &raw[..raw.len() - 1]).unwrap();
        assert!(storage.profile("a").is_err(), "damaged data must not look like a profile");
        storage.delete_profile("a").unwrap();
        storage.delete_profile("a").unwrap();
        assert!(storage.profile("a").unwrap().is_none());
        assert_eq!(storage.profile("b").unwrap().unwrap().config.endpoints[0].port, 82);
    }

    #[test]
    fn the_only_server_of_an_old_version_stays_signed_in() {
        let dir = TempDir::new();
        let storage = Storage::new(dir.0.clone());
        assert_eq!(storage.servers().unwrap(), Servers::default());
        // What the old version wrote.
        storage.write("bootstrap.json", &serde_json::to_vec(&profile(80).bootstrap).unwrap()).unwrap();
        let plain = serde_json::to_vec(&profile(80)).unwrap();
        storage.write("profile.dat", &protect(&plain).unwrap()).unwrap();

        let servers = storage.servers().unwrap();
        let [server] = &servers.all[..] else { panic!("{servers:?}") };
        assert_eq!((&servers.selected, server.address()), (&Some(server.id.clone()), "127.0.0.1"));
        assert_eq!(server.bootstrap, profile(80).bootstrap);
        assert!(storage.profile(&server.id).unwrap().is_some());
        // The old file must not come back once the user removes the server.
        storage.save_servers(&Servers::default()).unwrap();
        assert_eq!(storage.servers().unwrap(), Servers::default());
        assert!(!dir.0.join("bootstrap.json").exists());
    }

    #[test]
    fn foreign_directory_is_replaced_by_a_protected_one() {
        let parent = TempDir::new();
        let dir = parent.0.join("data");
        fs::create_dir(&dir).unwrap();
        fs::write(dir.join(SETTINGS), "planted").unwrap();
        // The test account must be able to look inside, which the real list prevents. The files of
        // an administrator's token belong to the group, whose directories are kept.
        let trusted = is_owner_trusted(&dir).unwrap();
        protect_directory(&dir, &format!("{DIRECTORY_SDDL}(A;OICI;FA;;;OW)")).unwrap();
        assert_eq!(dir.join(SETTINGS).exists(), trusted);

        let mut descriptor = null_mut();
        // SAFETY: only the descriptor is requested, and it is freed below.
        let _descriptor = unsafe {
            check(GetNamedSecurityInfoW(
                wide(&dir).as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                null_mut(),
                null_mut(),
                &mut descriptor,
            ))
            .unwrap();
            SecurityDescriptor::from_raw(descriptor)
        };
        let (mut control, mut revision) = (0, 0);
        // SAFETY: the descriptor is valid until the end of the test.
        unsafe {
            check_bool(windows_sys::Win32::Security::GetSecurityDescriptorControl(
                descriptor,
                &mut control,
                &mut revision,
            ))
            .unwrap();
        }
        assert_ne!(control & windows_sys::Win32::Security::SE_DACL_PROTECTED, 0);
    }
}
