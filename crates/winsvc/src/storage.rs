//! What the service keeps on disk. Only SYSTEM and administrators can open the directory, and
//! the profile, which holds the device key, is encrypted for the service's account as well.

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

const PROFILE: &str = "profile.dat";
const BOOTSTRAP: &str = "bootstrap.json";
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

    pub fn profile(&self) -> io::Result<Option<Profile>> {
        let Some(encrypted) = self.read(PROFILE)? else { return Ok(None) };
        Ok(Some(serde_json::from_slice(&unprotect(&encrypted)?)?))
    }

    pub fn save_profile(&self, profile: &Profile) -> io::Result<()> {
        let plain = Zeroizing::new(serde_json::to_vec(profile)?);
        self.write(PROFILE, &protect(&plain)?)
    }

    pub fn delete_profile(&self) -> io::Result<()> {
        let _writing = self.writing.lock().unwrap();
        match fs::remove_file(self.dir.join(PROFILE)) {
            Err(err) if err.kind() != io::ErrorKind::NotFound => Err(err),
            _ => Ok(()),
        }
    }

    pub fn bootstrap(&self) -> io::Result<Option<Bootstrap>> {
        self.read_json(BOOTSTRAP)
    }

    pub fn save_bootstrap(&self, bootstrap: &Bootstrap) -> io::Result<()> {
        self.write(BOOTSTRAP, &serde_json::to_vec(bootstrap)?)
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
fn protect(plain: &[u8]) -> io::Result<Zeroizing<Vec<u8>>> {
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

fn unprotect(encrypted: &[u8]) -> io::Result<Zeroizing<Vec<u8>>> {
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

    #[test]
    fn profile_round_trip_is_encrypted() {
        let dir = TempDir::new();
        let storage = Storage::new(dir.0.clone());
        assert!(storage.profile().unwrap().is_none());
        storage.save_profile(&profile(80)).unwrap();
        storage.save_profile(&profile(81)).unwrap();
        let raw = fs::read(dir.0.join(PROFILE)).unwrap();
        for secret in ["alice", "a.example", "private_key"] {
            assert!(!raw.windows(secret.len()).any(|window| window == secret.as_bytes()), "{secret}");
        }
        let loaded = storage.profile().unwrap().unwrap();
        assert_eq!((loaded.username.as_str(), loaded.config.endpoints[0].port), ("alice", 81));
        assert!(loaded.key().is_some());

        fs::write(dir.0.join(PROFILE), &raw[..raw.len() - 1]).unwrap();
        assert!(storage.profile().is_err(), "damaged data must not look like a profile");
        storage.delete_profile().unwrap();
        storage.delete_profile().unwrap();
        assert!(storage.profile().unwrap().is_none());
    }

    #[test]
    fn deleting_the_profile_keeps_settings_and_bootstrap() {
        let dir = TempDir::new();
        let storage = Storage::new(dir.0.clone());
        assert_eq!(storage.settings().unwrap(), None);
        let settings = Settings { start_on_boot: true, power_saving: false };
        storage.save_settings(&settings).unwrap();
        storage.save_bootstrap(&profile(80).bootstrap).unwrap();
        storage.save_profile(&profile(80)).unwrap();
        storage.delete_profile().unwrap();
        assert_eq!(storage.settings().unwrap(), Some(settings));
        assert_eq!(storage.bootstrap().unwrap(), Some(profile(80).bootstrap));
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
