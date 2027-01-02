//! Shared two-stage runtime directory resolution, manifest handling, and pre-`dlopen` validation.
//!
//! This module depends only on `std` and `sha2` so `starstream-launcher` can compile it directly
//! via `#[path = "../runtime_loader.rs"]` without linking `libstarstream_browser.rlib` or any
//! Objective-C classes from the macOS bridge.

use std::{
    ffi::OsStr,
    fmt,
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

use sha2::{Digest, Sha256};

/// ABI version checked by `starstream-launcher` before calling `starstream_core_entry`.
pub const CORE_ABI_VERSION: u32 = 1;
/// Filename of the core dynamic library inside `Contents/Frameworks` and `versions/<ver>`.
pub const CORE_DYLIB_NAME: &str = "libstarstream_core.dylib";
/// Filename of the active external runtime manifest.
pub const MANIFEST_FILENAME: &str = "active.manifest";
/// Subdirectory under the runtime directory that stores versioned core libraries.
pub const VERSIONS_DIR_NAME: &str = "versions";
/// Environment variable overriding the external runtime directory path.
pub const RUNTIME_DIR_ENV: &str = "STARSTREAM_RUNTIME_DIR";

static TMP_MANIFEST_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Strict three-part semantic version (`major.minor.patch`, optional leading `v`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct SemVer(u64, u64, u64);

impl SemVer {
    /// Parses `x.y.z` or `vx.y.z` rejecting leading zeros, prereleases, and trailing characters.
    pub fn parse(raw: &str) -> Option<Self> {
        let mut parts = raw.strip_prefix('v').unwrap_or(raw).split('.');
        let mut next = || {
            let s = parts.next()?;
            if (s.starts_with('0') && s.len() > 1) || !s.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            s.parse().ok()
        };
        let version = Self(next()?, next()?, next()?);
        parts.next().is_none().then_some(version)
    }
}

impl fmt::Display for SemVer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.0, self.1, self.2)
    }
}

/// Encodes raw bytes as a lowercase hexadecimal string.
pub fn hex_digest(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// Pure runtime directory resolution given platform and environment values.
pub fn runtime_dir_from_env(
    target_os: &str,
    override_dir: Option<&OsStr>,
    home: Option<&Path>,
    appdata: Option<&Path>,
) -> PathBuf {
    if let Some(custom) = override_dir.filter(|v| !v.is_empty()) {
        return PathBuf::from(custom);
    }
    match target_os {
        "macos" => {
            let base = home.unwrap_or_else(|| Path::new("."));
            base.join("Library")
                .join("Application Support")
                .join("starstream-browser")
                .join("runtime")
        }
        "windows" => {
            if let Some(roaming) = appdata.filter(|p| !p.as_os_str().is_empty()) {
                roaming.join("starstream-browser").join("runtime")
            } else {
                let base = home.unwrap_or_else(|| Path::new("."));
                base.join("AppData")
                    .join("Roaming")
                    .join("starstream-browser")
                    .join("runtime")
            }
        }
        _ => {
            let base = home.unwrap_or_else(|| Path::new("."));
            base.join(".local")
                .join("share")
                .join("starstream-browser")
                .join("runtime")
        }
    }
}

/// Returns the non-empty `STARSTREAM_RUNTIME_DIR` override when explicitly configured.
pub fn custom_runtime_dir_override() -> Option<PathBuf> {
    std::env::var_os(RUNTIME_DIR_ENV)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

/// Resolves the active external runtime directory from the current process environment.
pub fn resolve_runtime_dir() -> PathBuf {
    let override_dir = std::env::var_os(RUNTIME_DIR_ENV);
    let home = std::env::var_os("HOME").map(PathBuf::from);
    let appdata = std::env::var_os("APPDATA").map(PathBuf::from);
    runtime_dir_from_env(
        std::env::consts::OS,
        override_dir.as_deref(),
        home.as_deref(),
        appdata.as_deref(),
    )
}

/// Computes the bundled `Contents/Frameworks/libstarstream_core.dylib` path relative to the launcher.
pub fn bundled_core_path(launcher_exe: &Path) -> Option<PathBuf> {
    Some(
        launcher_exe
            .parent()?
            .parent()?
            .join("Frameworks")
            .join(CORE_DYLIB_NAME),
    )
}

/// Parsed contents of `active.manifest` (`version=<x.y.z>\nsha256=<64-hex>\n`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuntimeManifest {
    pub version: String,
    pub sha256: String,
}

impl RuntimeManifest {
    /// Constructs a validated manifest normalizing version (`x.y.z`) and lowercase SHA-256 hex.
    pub fn new(version: &str, sha256: &str) -> Option<Self> {
        let clean_ver = SemVer::parse(version)?.to_string();
        if sha256.len() != 64 || !sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        Some(Self {
            version: clean_ver,
            sha256: sha256.to_ascii_lowercase(),
        })
    }

    /// Parses strict `version=<x.y.z>\nsha256=<64-hex>\n` manifest text.
    pub fn parse(text: &str) -> Option<Self> {
        let mut version: Option<&str> = None;
        let mut sha256: Option<&str> = None;
        for line in text.lines() {
            if line.is_empty() {
                continue;
            }
            let (key, value) = line.split_once('=')?;
            match key {
                "version" if version.is_none() => version = Some(value),
                "sha256" if sha256.is_none() => sha256 = Some(value),
                _ => return None,
            }
        }
        let raw_ver = version?;
        let raw_sha = sha256?;
        let parsed = SemVer::parse(raw_ver)?;
        if raw_ver != parsed.to_string() {
            return None;
        }
        Self::new(raw_ver, raw_sha)
    }

    /// Serializes the manifest into canonical line-oriented format.
    pub fn encode(&self) -> String {
        format!("version={}\nsha256={}\n", self.version, self.sha256)
    }
}

/// Ensures a directory exists without symlinks and restricts Unix mode to `0700`.
pub fn ensure_secure_dir(dir: &Path) -> io::Result<()> {
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "runtime directory path is not a regular directory",
                ));
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            if let Some(parent) = dir.parent() {
                fs::create_dir_all(parent)?;
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                let mut builder = fs::DirBuilder::new();
                builder.mode(0o700);
                builder.create(dir)?;
            }
            #[cfg(not(unix))]
            fs::DirBuilder::new().create(dir)?;
        }
        Err(err) => return Err(err),
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

/// Atomically writes `active.manifest` with `0600` permissions on Unix.
pub fn write_manifest_atomic(path: &Path, manifest: &RuntimeManifest) -> io::Result<()> {
    let parent = path.parent().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "manifest path has no parent directory",
        )
    })?;
    ensure_secure_dir(parent)?;
    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "refusing to overwrite symlink manifest",
        ));
    }

    let payload = manifest.encode();
    let pid = std::process::id();
    let mut created = None;
    for _ in 0..32 {
        let seq = TMP_MANIFEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let tmp_path = parent.join(format!(".active.manifest.tmp.{pid}.{seq}"));
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        match opts.open(&tmp_path) {
            Ok(file) => {
                created = Some((tmp_path, file));
                break;
            }
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
            Err(err) => return Err(err),
        }
    }
    let (tmp_path, mut file) = created.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::AlreadyExists,
            "unable to allocate temporary manifest file",
        )
    })?;

    let write_result = (|| -> io::Result<()> {
        file.write_all(payload.as_bytes())?;
        file.sync_all()?;
        drop(file);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600))?;
        }
        fs::rename(&tmp_path, path)
    })();
    if write_result.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_result
}

/// Candidate core library returned by [`select_core_candidates`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CoreCandidate {
    pub path: PathBuf,
    pub is_external: bool,
    pub version: String,
}

#[cfg(unix)]
fn current_euid() -> u32 {
    // SAFETY: POSIX `geteuid` is always safe to call and has no preconditions.
    unsafe extern "C" {
        fn geteuid() -> u32;
    }
    // SAFETY: `geteuid` returns the effective user ID of the calling process without side effects.
    unsafe { geteuid() }
}

fn verify_entry_security(path: &Path, expect_dir: bool) -> bool {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };
    let kind = meta.file_type();
    if kind.is_symlink() {
        return false;
    }
    let kind_matches = if expect_dir {
        kind.is_dir()
    } else {
        kind.is_file()
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        kind_matches && meta.uid() == current_euid() && (meta.mode() & 0o022) == 0
    }
    #[cfg(not(unix))]
    {
        kind_matches
    }
}

fn read_verified_file_to_string(path: &Path) -> Option<String> {
    if !verify_entry_security(path, false) {
        return None;
    }
    let pre = fs::symlink_metadata(path).ok()?;
    let file = File::open(path).ok()?;
    let opened = file.metadata().ok()?;
    if !opened.is_file() {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if opened.dev() != pre.dev()
            || opened.ino() != pre.ino()
            || opened.uid() != current_euid()
            || (opened.mode() & 0o022) != 0
        {
            return None;
        }
    }
    let _ = pre;
    let mut out = String::new();
    file.take(4096).read_to_string(&mut out).ok()?;
    Some(out)
}

fn hash_verified_file_hex(path: &Path) -> Option<String> {
    if !verify_entry_security(path, false) {
        return None;
    }
    let pre = fs::symlink_metadata(path).ok()?;
    let mut file = File::open(path).ok()?;
    let opened = file.metadata().ok()?;
    if !opened.is_file() {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if opened.dev() != pre.dev()
            || opened.ino() != pre.ino()
            || opened.uid() != current_euid()
            || (opened.mode() & 0o022) != 0
        {
            return None;
        }
    }
    let _ = pre;
    let mut hasher = Sha256::new();
    let mut buf = [0_u8; 16_384];
    loop {
        let count = file.read(&mut buf).ok()?;
        if count == 0 {
            break;
        }
        hasher.update(&buf[..count]);
    }
    Some(hex_digest(&hasher.finalize()))
}

fn select_verified_external_core(
    runtime_dir: &Path,
    bundled_version: &str,
) -> Option<CoreCandidate> {
    let bundled_sem = SemVer::parse(bundled_version)?;
    if !verify_entry_security(runtime_dir, true) {
        return None;
    }

    let manifest_path = runtime_dir.join(MANIFEST_FILENAME);
    let manifest_text = read_verified_file_to_string(&manifest_path)?;
    let manifest = RuntimeManifest::parse(&manifest_text)?;
    let ext_sem = SemVer::parse(&manifest.version)?;
    if ext_sem <= bundled_sem {
        return None;
    }

    let versions_root = runtime_dir.join(VERSIONS_DIR_NAME);
    if !verify_entry_security(&versions_root, true) {
        return None;
    }
    let target_dir = versions_root.join(&manifest.version);
    if !verify_entry_security(&target_dir, true) {
        return None;
    }
    let dylib_path = target_dir.join(CORE_DYLIB_NAME);
    let actual_sha = hash_verified_file_hex(&dylib_path)?;
    if actual_sha != manifest.sha256 {
        return None;
    }

    Some(CoreCandidate {
        path: dylib_path,
        is_external: true,
        version: manifest.version,
    })
}

/// Returns ordered core library candidates (`[external, bundled]` or `[bundled]`).
///
/// The external core is preferred only when its `SemVer` is strictly greater than
/// `bundled_version`, all runtime path components are symlink-free and owner-only writable,
/// and the `.dylib` SHA-256 matches `active.manifest`.
pub fn select_core_candidates(
    runtime_dir: &Path,
    bundled_version: &str,
    bundled_dylib: &Path,
) -> Vec<CoreCandidate> {
    let mut candidates = Vec::with_capacity(2);
    if let Some(external) = select_verified_external_core(runtime_dir, bundled_version) {
        candidates.push(external);
    }
    candidates.push(CoreCandidate {
        path: bundled_dylib.to_path_buf(),
        is_external: false,
        version: bundled_version.trim_start_matches('v').to_owned(),
    });
    candidates
}

#[cfg(test)]
mod tests {
    use super::*;

    fn create_valid_external_runtime(runtime_dir: &Path, version: &str, payload: &[u8]) -> PathBuf {
        ensure_secure_dir(runtime_dir).expect("runtime dir");
        let versions = runtime_dir.join(VERSIONS_DIR_NAME);
        ensure_secure_dir(&versions).expect("versions dir");
        let ver_dir = versions.join(version);
        ensure_secure_dir(&ver_dir).expect("version dir");
        let dylib = ver_dir.join(CORE_DYLIB_NAME);
        fs::write(&dylib, payload).expect("write dylib");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&dylib, fs::Permissions::from_mode(0o755)).expect("chmod dylib");
        }
        let digest = hex_digest(&Sha256::digest(payload));
        let manifest = RuntimeManifest::new(version, &digest).expect("manifest");
        write_manifest_atomic(&runtime_dir.join(MANIFEST_FILENAME), &manifest)
            .expect("write manifest");
        dylib
    }

    #[test]
    fn runtime_dir_resolution_prefers_non_empty_override_and_defaults_per_os() {
        let mac = runtime_dir_from_env("macos", None, Some(Path::new("/Users/alice")), None);
        assert_eq!(
            mac,
            PathBuf::from("/Users/alice/Library/Application Support/starstream-browser/runtime"),
            "macOS default runtime dir"
        );
        let win = runtime_dir_from_env(
            "windows",
            None,
            Some(Path::new(r"C:\Users\alice")),
            Some(Path::new(r"C:\Users\alice\AppData\Roaming")),
        );
        assert_eq!(
            win,
            PathBuf::from(r"C:\Users\alice\AppData\Roaming")
                .join("starstream-browser")
                .join("runtime"),
            "Windows default runtime dir"
        );
        let linux = runtime_dir_from_env("linux", None, Some(Path::new("/home/alice")), None);
        assert_eq!(
            linux,
            PathBuf::from("/home/alice/.local/share/starstream-browser/runtime"),
            "Linux default runtime dir"
        );
        let empty_override = runtime_dir_from_env(
            "macos",
            Some(OsStr::new("")),
            Some(Path::new("/Users/alice")),
            None,
        );
        assert_eq!(empty_override, mac, "empty env override falls back");
        let custom = runtime_dir_from_env(
            "macos",
            Some(OsStr::new("/custom/runtime")),
            Some(Path::new("/Users/alice")),
            None,
        );
        assert_eq!(
            custom,
            PathBuf::from("/custom/runtime"),
            "non-empty override wins"
        );
        let expected_env_override = std::env::var_os(RUNTIME_DIR_ENV)
            .filter(|v| !v.is_empty())
            .map(PathBuf::from);
        assert_eq!(
            custom_runtime_dir_override(),
            expected_env_override,
            "env helper mirrors STARSTREAM_RUNTIME_DIR"
        );
        assert_eq!(CORE_ABI_VERSION, 1, "stable core ABI version");
        assert!(
            !resolve_runtime_dir().as_os_str().is_empty(),
            "resolved runtime directory is non-empty"
        );
    }

    #[test]
    fn manifest_round_trip_and_strict_rejection() {
        let sha = "a".repeat(64);
        let manifest = RuntimeManifest::new("v1.2.3", &sha.to_uppercase()).expect("new manifest");
        assert_eq!(manifest.version, "1.2.3", "strips leading v");
        assert_eq!(manifest.sha256, sha, "lowercases sha256");
        let encoded = manifest.encode();
        assert_eq!(
            encoded,
            format!("version=1.2.3\nsha256={sha}\n"),
            "canonical manifest format"
        );
        assert_eq!(
            RuntimeManifest::parse(&encoded),
            Some(manifest),
            "round-trip parse"
        );
        for bad in [
            format!("version=v1.2.3\nsha256={sha}\n"),
            format!("version=../1.2.3\nsha256={sha}\n"),
            format!("version=1.2.3\nsha256={}\n", "z".repeat(64)),
            format!("version=1.2.3\nsha256={sha}\nextra=1\n"),
            format!("version=1.2.3\nversion=1.2.3\nsha256={sha}\n"),
            "version=1.2.3\n".to_owned(),
        ] {
            assert!(
                RuntimeManifest::parse(&bad).is_none(),
                "invalid manifest rejected: {bad}"
            );
        }
    }

    #[test]
    fn selects_newer_verified_external_core_and_keeps_bundled_fallback() {
        let temp = tempfile::tempdir().expect("tempdir");
        let runtime_dir = temp.path().join("runtime");
        let bundled = temp.path().join("bundled.dylib");
        let ext_dylib = create_valid_external_runtime(&runtime_dir, "0.2.0", b"core-0.2.0");

        let candidates = select_core_candidates(&runtime_dir, "0.1.16", &bundled);
        assert_eq!(candidates.len(), 2, "external plus bundled fallback");
        assert_eq!(candidates[0].path, ext_dylib, "external core first");
        assert!(candidates[0].is_external, "marked external");
        assert_eq!(candidates[0].version, "0.2.0", "external version");
        assert_eq!(candidates[1].path, bundled, "bundled fallback second");
        assert!(!candidates[1].is_external, "marked bundled");

        // Equal or older external version falls back to bundled only.
        let equal = select_core_candidates(&runtime_dir, "0.2.0", &bundled);
        assert_eq!(equal.len(), 1, "equal version uses bundled");
        assert!(!equal[0].is_external, "bundled chosen when equal");

        let newer_bundled = select_core_candidates(&runtime_dir, "0.3.0", &bundled);
        assert_eq!(newer_bundled.len(), 1, "newer bundled wins");
        assert!(!newer_bundled[0].is_external, "bundled chosen when newer");
    }

    #[test]
    fn falls_back_on_sha_mismatch_and_manifest_permissions() {
        let temp = tempfile::tempdir().expect("tempdir");
        let runtime_dir = temp.path().join("runtime");
        let bundled = temp.path().join("bundled.dylib");
        let ext_dylib = create_valid_external_runtime(&runtime_dir, "0.2.0", b"original-core");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(runtime_dir.join(MANIFEST_FILENAME))
                .expect("manifest meta")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "active.manifest written with 0600");
        }

        fs::write(&ext_dylib, b"tampered-core").expect("tamper dylib");
        let candidates = select_core_candidates(&runtime_dir, "0.1.16", &bundled);
        assert_eq!(candidates.len(), 1, "tampered dylib rejected");
        assert!(!candidates[0].is_external, "falls back to bundled");
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlinks_and_group_or_world_writable_components() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let temp = tempfile::tempdir().expect("tempdir");
        let bundled = temp.path().join("bundled.dylib");

        // 1. Group-writable dylib rejected.
        let rt_mode = temp.path().join("rt-mode");
        let dylib = create_valid_external_runtime(&rt_mode, "0.2.0", b"core");
        fs::set_permissions(&dylib, fs::Permissions::from_mode(0o775)).expect("chmod g+w");
        assert_eq!(
            select_core_candidates(&rt_mode, "0.1.16", &bundled).len(),
            1,
            "group-writable dylib rejected"
        );
        fs::set_permissions(&dylib, fs::Permissions::from_mode(0o755)).expect("restore dylib");

        // 2. Group-writable runtime_dir rejected.
        fs::set_permissions(&rt_mode, fs::Permissions::from_mode(0o720)).expect("chmod rt g+w");
        assert_eq!(
            select_core_candidates(&rt_mode, "0.1.16", &bundled).len(),
            1,
            "group-writable runtime dir rejected"
        );
        fs::set_permissions(&rt_mode, fs::Permissions::from_mode(0o700)).expect("restore rt");
        assert_eq!(
            select_core_candidates(&rt_mode, "0.1.16", &bundled).len(),
            2,
            "restored permissions accepted"
        );

        // 3. Symlinked runtime_dir rejected.
        let link_rt = temp.path().join("rt-link");
        symlink(&rt_mode, &link_rt).expect("symlink rt");
        assert_eq!(
            select_core_candidates(&link_rt, "0.1.16", &bundled).len(),
            1,
            "symlink runtime_dir rejected"
        );

        // 4. Symlinked active.manifest rejected.
        let rt_manifest_link = temp.path().join("rt-manifest-link");
        let _ = create_valid_external_runtime(&rt_manifest_link, "0.2.0", b"core");
        let real_manifest = temp.path().join("real.manifest");
        fs::rename(rt_manifest_link.join(MANIFEST_FILENAME), &real_manifest)
            .expect("move manifest");
        symlink(&real_manifest, rt_manifest_link.join(MANIFEST_FILENAME))
            .expect("symlink manifest");
        assert_eq!(
            select_core_candidates(&rt_manifest_link, "0.1.16", &bundled).len(),
            1,
            "symlink active.manifest rejected"
        );

        // 5. Symlinked dylib rejected.
        let rt_dylib_link = temp.path().join("rt-dylib-link");
        let dylib2 = create_valid_external_runtime(&rt_dylib_link, "0.2.0", b"core");
        let real_dylib = temp.path().join("real.dylib");
        fs::rename(&dylib2, &real_dylib).expect("move dylib");
        symlink(&real_dylib, &dylib2).expect("symlink dylib");
        assert_eq!(
            select_core_candidates(&rt_dylib_link, "0.1.16", &bundled).len(),
            1,
            "symlink dylib rejected"
        );
    }

    #[test]
    fn resolves_bundled_core_path_from_app_launcher() {
        let exe = Path::new("/Applications/Starstream.app/Contents/MacOS/starstream-browser");
        assert_eq!(
            bundled_core_path(exe),
            Some(PathBuf::from(
                "/Applications/Starstream.app/Contents/Frameworks/libstarstream_core.dylib"
            )),
            "bundled core under Contents/Frameworks"
        );
    }
}
