//! Device-bound sealed Bitwarden session persistence on Linux (`0600` file, symlink-safe).

use std::{
    fs::{self, DirBuilder, OpenOptions},
    io::{self, Read, Write},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::{Path, PathBuf},
};

use sha2::{Digest, Sha256};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::controller::VaultSessionStore;

pub const SEALED_SESSION_FILENAME: &str = "vault-session.sealed";

/// Derives a 16-byte device-binding identifier from `/etc/machine-id` text.
///
/// - A 32-character hexadecimal string (after trimming whitespace) is decoded directly into 16 bytes.
/// - Any other non-empty string is hashed with SHA-256 and its leading 16 bytes are used.
/// - Empty or whitespace-only input returns `None`.
pub fn derive_machine_hardware_uuid_from_str(raw: &str) -> Option<[u8; 16]> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.len() == 32 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        let mut out = [0u8; 16];
        for (idx, chunk) in trimmed.as_bytes().as_chunks::<2>().0.iter().enumerate() {
            let hi = hex_nibble(chunk[0])?;
            let lo = hex_nibble(chunk[1])?;
            out[idx] = (hi << 4) | lo;
        }
        return Some(out);
    }
    let digest = Sha256::digest(trimmed.as_bytes());
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest[..16]);
    Some(out)
}

const fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Reads the host machine ID from `/etc/machine-id` (or `/var/lib/dbus/machine-id` fallback)
/// and derives a 16-byte device binding key.
pub fn linux_hardware_uuid() -> Option<[u8; 16]> {
    for path in ["/etc/machine-id", "/var/lib/dbus/machine-id"] {
        if let Ok(raw) = fs::read_to_string(path)
            && let Some(id) = derive_machine_hardware_uuid_from_str(&raw)
        {
            return Some(id);
        }
    }
    None
}

/// Stores `SSK1` device-sealed Bitwarden session bytes in `<state_parent_dir>/vault-session.sealed`
/// with owner-only `0600` permissions and symlink rejection.
#[derive(Clone, Debug)]
pub struct LinuxSealedFileSessionStore {
    path: PathBuf,
}

impl LinuxSealedFileSessionStore {
    pub const fn new(path: PathBuf) -> Self {
        Self { path }
    }

    pub fn for_state_path(state_path: &Path) -> Self {
        let parent = state_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        Self::new(parent.join(SEALED_SESSION_FILENAME))
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn ensure_safe_parent(&self) -> Result<&Path, String> {
        let parent = self
            .path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .ok_or_else(|| "sealed session path has no parent directory".to_owned())?;
        match fs::symlink_metadata(parent) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(format!(
                        "refusing to use symlink parent directory: {}",
                        parent.display()
                    ));
                }
                if !meta.is_dir() {
                    return Err(format!(
                        "sealed session parent is not a directory: {}",
                        parent.display()
                    ));
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                DirBuilder::new()
                    .recursive(true)
                    .mode(0o700)
                    .create(parent)
                    .map_err(|e| format!("failed to create sealed session directory: {e}"))?;
            }
            Err(err) => {
                return Err(format!(
                    "failed to inspect sealed session parent directory: {err}"
                ));
            }
        }
        Ok(parent)
    }

    fn check_parent_not_symlink(&self) -> Result<(), String> {
        let Some(parent) = self.path.parent().filter(|p| !p.as_os_str().is_empty()) else {
            return Ok(());
        };
        match fs::symlink_metadata(parent) {
            Ok(meta) if meta.file_type().is_symlink() => Err(format!(
                "refusing to access symlink parent directory: {}",
                parent.display()
            )),
            Ok(meta) if !meta.is_dir() => Err(format!(
                "sealed session parent is not a directory: {}",
                parent.display()
            )),
            Ok(_) => Ok(()),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(format!("failed to inspect parent directory: {err}")),
        }
    }
}

impl VaultSessionStore for LinuxSealedFileSessionStore {
    fn save(&self, data: &[u8]) -> Result<(), String> {
        let parent = self.ensure_safe_parent()?;
        if let Ok(meta) = fs::symlink_metadata(&self.path) {
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "refusing to overwrite symlink sealed session file: {}",
                    self.path.display()
                ));
            }
            if !meta.is_file() {
                return Err(format!(
                    "refusing to overwrite non-regular sealed session path: {}",
                    self.path.display()
                ));
            }
        }

        let tmp_path = parent.join(format!(".{SEALED_SESSION_FILENAME}.tmp.{}", Uuid::new_v4()));
        let write_result = (|| -> Result<(), String> {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&tmp_path)
                .map_err(|e| format!("failed to create temp sealed session file: {e}"))?;
            file.write_all(data)
                .map_err(|e| format!("failed to write sealed session bytes: {e}"))?;
            file.sync_all()
                .map_err(|e| format!("failed to sync sealed session file: {e}"))?;
            drop(file);
            fs::rename(&tmp_path, &self.path)
                .map_err(|e| format!("failed to rename sealed session file into place: {e}"))?;
            Ok(())
        })();
        if write_result.is_err() {
            let _ = fs::remove_file(&tmp_path);
        }
        write_result
    }

    fn load(&self) -> Result<Option<Zeroizing<Vec<u8>>>, String> {
        self.check_parent_not_symlink()?;
        let meta = match fs::symlink_metadata(&self.path) {
            Ok(m) => m,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(err) => {
                return Err(format!("failed to inspect sealed session file: {err}"));
            }
        };
        if meta.file_type().is_symlink() {
            return Err(format!(
                "refusing to read symlink sealed session file: {}",
                self.path.display()
            ));
        }
        if !meta.is_file() {
            return Err(format!(
                "sealed session path is not a regular file: {}",
                self.path.display()
            ));
        }
        let mut file = OpenOptions::new()
            .read(true)
            .open(&self.path)
            .map_err(|e| format!("failed to open sealed session file: {e}"))?;
        let mut buf = Zeroizing::new(Vec::new());
        file.read_to_end(&mut buf)
            .map_err(|e| format!("failed to read sealed session file: {e}"))?;
        Ok(Some(buf))
    }

    fn delete(&self) -> Result<(), String> {
        self.check_parent_not_symlink()?;
        match fs::symlink_metadata(&self.path) {
            Ok(meta) => {
                if meta.is_dir() {
                    return Err(format!(
                        "refusing to delete directory at sealed session path: {}",
                        self.path.display()
                    ));
                }
                match fs::remove_file(&self.path) {
                    Ok(()) => Ok(()),
                    Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
                    Err(err) => Err(format!("failed to remove sealed session file: {err}")),
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(format!("failed to inspect sealed session file: {err}")),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::{PermissionsExt, symlink};

    use super::*;
    use crate::vaultwarden::VaultSessionResumeMaterial;

    #[test]
    fn derives_hardware_uuid_from_hex_and_arbitrary_strings() {
        let hex = "0123456789abcdef0123456789ABCDEF\n";
        let expected = [
            0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab,
            0xcd, 0xef,
        ];
        assert_eq!(
            derive_machine_hardware_uuid_from_str(hex),
            Some(expected),
            "32-char hex machine-id should decode directly to 16 bytes"
        );

        let fallback = derive_machine_hardware_uuid_from_str("custom-host-identifier")
            .expect("non-empty non-hex string should hash to 16 bytes");
        let digest = Sha256::digest(b"custom-host-identifier");
        assert_eq!(
            &fallback[..],
            &digest[..16],
            "non-hex machine-id should use leading 16 bytes of SHA-256"
        );

        assert_eq!(
            derive_machine_hardware_uuid_from_str("   \n\t "),
            None,
            "whitespace-only machine-id should return None"
        );
        assert_eq!(
            derive_machine_hardware_uuid_from_str(""),
            None,
            "empty machine-id should return None"
        );
    }

    #[test]
    fn sealed_store_roundtrip_permissions_and_symlink_rejection() {
        let temp = tempfile::tempdir().expect("create temp dir");
        let state_dir = temp.path().join("nested-state");
        let state_path = state_dir.join("state.json");
        let store = LinuxSealedFileSessionStore::for_state_path(&state_path);

        assert_eq!(
            store.load().expect("missing file loads as None"),
            None,
            "non-existent sealed file should return Ok(None)"
        );

        let device_a = derive_machine_hardware_uuid_from_str("11111111111111111111111111111111")
            .expect("device a");
        let device_b = derive_machine_hardware_uuid_from_str("22222222222222222222222222222222")
            .expect("device b");
        let resume = VaultSessionResumeMaterial::test_resume(Uuid::new_v4());
        let sealed = resume.seal_for_device(&device_a).expect("seal session");

        store.save(&sealed).expect("save sealed session");

        let dir_mode = fs::metadata(&state_dir)
            .expect("state dir metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dir_mode, 0o700, "parent directory should be mode 0700");

        let file_mode = fs::metadata(store.path())
            .expect("sealed file metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(file_mode, 0o600, "sealed session file should be mode 0600");

        let loaded = store
            .load()
            .expect("load sealed session")
            .expect("sealed bytes present");
        assert_eq!(&*loaded, &*sealed, "loaded bytes match saved sealed bytes");

        let opened = VaultSessionResumeMaterial::open_for_device(&loaded, &device_a)
            .expect("open with matching machine-id succeeds");
        assert_eq!(
            opened.email_lower, "alice@example.com",
            "unsealed email matches"
        );
        assert!(
            VaultSessionResumeMaterial::open_for_device(&loaded, &device_b).is_err(),
            "different machine-id must fail to decrypt sealed session"
        );

        store.delete().expect("delete sealed session");
        assert_eq!(
            store.load().expect("load after delete"),
            None,
            "sealed file should be gone after delete"
        );

        // Symlink target rejection
        let decoy = temp.path().join("decoy.txt");
        fs::write(&decoy, b"decoy").expect("write decoy");
        symlink(&decoy, store.path()).expect("create symlink target");
        assert!(
            store.save(b"abc").is_err(),
            "save must reject symlink target file"
        );
        assert!(
            store.load().is_err(),
            "load must reject symlink target file"
        );
        fs::remove_file(store.path()).expect("remove target symlink");

        // Symlink parent directory rejection
        let real_dir = temp.path().join("real-dir");
        fs::create_dir(&real_dir).expect("create real dir");
        let link_dir = temp.path().join("link-dir");
        symlink(&real_dir, &link_dir).expect("create symlink dir");
        let link_store = LinuxSealedFileSessionStore::for_state_path(&link_dir.join("state.json"));
        assert!(
            link_store.save(b"abc").is_err(),
            "save must reject symlink parent directory"
        );
        assert!(
            link_store.load().is_err(),
            "load must reject symlink parent directory"
        );
    }
}
