//! Release discovery, standalone binary replacement, and two-stage external core `.dylib` updates.

use std::{
    ffi::OsString,
    fs,
    io::{self, Read, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::Duration,
};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use url::Url;
use uuid::Uuid;

use crate::runtime_loader::{
    CORE_DYLIB_NAME, MANIFEST_FILENAME, RUNTIME_DIR_ENV, RuntimeManifest, VERSIONS_DIR_NAME,
    custom_runtime_dir_override, ensure_secure_dir, resolve_runtime_dir, write_manifest_atomic,
};
pub use crate::runtime_loader::{SemVer, hex_digest};

pub const BASE: &str = env!("CARGO_PKG_REPOSITORY");
pub const APP_ASSET: &str = "Starstream-universal-apple-darwin.app.zip";
pub const CORE_ASSET: &str = "starstream-core-universal-apple-darwin.dylib";
pub const BIN_ASSET: &str = "starstream-browser-universal-apple-darwin";
pub const LINUX_ARCHIVE_ASSET: &str = "starstream-browser-x86_64-unknown-linux-gnu.tar.gz";

/// Returns the expected GitHub Release asset name for a given target OS and install layout.
pub const fn release_asset_for_os(target_os: &str, is_app_bundle: bool) -> &'static str {
    if matches!(target_os.as_bytes(), b"linux") {
        LINUX_ARCHIVE_ASSET
    } else if is_app_bundle {
        CORE_ASSET
    } else {
        BIN_ASSET
    }
}
const UA: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/135.0.0.0 Safari/537.36";

#[derive(Debug, PartialEq, Eq)]
pub enum UpdaterError {
    ForbiddenApiHost,
    InvalidUrl,
    Network,
    InvalidRelease,
    ChecksumMismatch,
    Permission,
    InvalidBundle,
    Io,
}
impl UpdaterError {
    pub fn message(&self) -> &'static str {
        match self {
            Self::Permission => "インストール先への書き込み権限がありません。",
            Self::ChecksumMismatch => "SHA-256 が一致しないため更新を中止しました。",
            Self::Network => "更新情報またはファイルを取得できませんでした。",
            Self::InvalidBundle => "アプリの構成、署名またはバージョンを確認できませんでした。",
            Self::Io => "更新ファイルの保存または再起動の準備に失敗しました。",
            _ => "更新情報または配布先が不正です。",
        }
    }
}
impl From<io::Error> for UpdaterError {
    fn from(e: io::Error) -> Self {
        if e.kind() == io::ErrorKind::PermissionDenied {
            Self::Permission
        } else {
            Self::Io
        }
    }
}
type Result<T> = std::result::Result<T, UpdaterError>;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseNotesEntry {
    pub text: String,
    pub updated: String,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Release {
    pub tag: String,
    pub notes: ReleaseNotesEntry,
    pub available: bool,
}

fn decode(raw: &str) -> String {
    let mut pieces = raw.split('&');
    let mut out = pieces.next().unwrap_or_default().to_owned();
    for piece in pieces {
        if let Some((key, tail)) = piece.split_once(';') {
            let ch = match key {
                "lt" => Some('<'),
                "gt" => Some('>'),
                "amp" => Some('&'),
                "apos" => Some('\''),
                "quot" => Some('"'),
                _ => key
                    .strip_prefix("#x")
                    .and_then(|v| u32::from_str_radix(v, 16).ok())
                    .or_else(|| key.strip_prefix('#')?.parse().ok())
                    .and_then(char::from_u32),
            };
            if let Some(c) = ch {
                out.push(c);
                out.push_str(tail);
                continue;
            }
        }
        out.push('&');
        out.push_str(piece);
    }
    out
}
fn plain(html: &str) -> String {
    let mut text = String::new();
    for chunk in html.split('<') {
        if let Some((markup, rest)) = chunk.split_once('>') {
            match markup
                .split_whitespace()
                .next()
                .unwrap_or_default()
                .trim_matches('/')
            {
                "p" | "h1" | "h2" | "h3" | "h4" | "br" | "pre" | "li" => text.push('\n'),
                _ => (),
            }
            if markup.split_whitespace().next() == Some("li") {
                text.push_str("• ");
            }
            text.push_str(rest);
        } else {
            text.push_str(chunk);
        }
    }
    decode(&text)
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join("\n")
}
fn element<'a>(entry: &'a str, name: &str) -> Option<&'a str> {
    let body = entry.split_once(&format!("<{name}"))?.1.split_once('>')?.1;
    Some(body.split_once(&format!("</{name}>"))?.0.trim())
}
pub fn extract_release_notes_from_atom(xml: &str, target: &str) -> Option<ReleaseNotesEntry> {
    xml.split("<entry").skip(1).find_map(|part| {
        let entry = part.split_once("</entry>")?.0;
        let link = entry.split("<link").skip(1).find_map(|v| {
            let href = v.split_once('>')?.0.split_once("href=")?.1;
            href.split(['"', '\''])
                .nth(1)?
                .split_once("/releases/tag/")
                .map(|(_, t)| t)
        });
        let tag = link
            .or_else(|| {
                element(entry, "id")?
                    .rsplit('/')
                    .next()
                    .filter(|s| SemVer::parse(s).is_some())
            })
            .or_else(|| element(entry, "title"))?;
        (tag == target).then(|| ReleaseNotesEntry {
            text: plain(&decode(element(entry, "content").unwrap_or_default())),
            updated: element(entry, "updated").unwrap_or_default().to_owned(),
        })
    })
}

fn validate(url: &Url) -> Result<()> {
    let host = url.host_str().unwrap_or_default().trim_end_matches('.');
    if host == "api.github.com" {
        return Err(UpdaterError::ForbiddenApiHost);
    }
    if !url.username().is_empty()
        || url.password().is_some()
        || !(url.scheme() == "https"
            || url.scheme() == "http" && matches!(host, "127.0.0.1" | "localhost"))
    {
        return Err(UpdaterError::InvalidUrl);
    }
    Ok(())
}

pub struct Updater {
    base: Url,
    agent: ureq::Agent,
}
impl Updater {
    pub fn new(base: &str) -> Result<Self> {
        let base = Url::parse(base.trim_end_matches('/')).map_err(|_| UpdaterError::InvalidUrl)?;
        validate(&base)?;
        if base.query().is_some() || base.fragment().is_some() {
            return Err(UpdaterError::InvalidUrl);
        }
        Ok(Self {
            base,
            agent: ureq::Agent::config_builder()
                .max_redirects(0)
                .http_status_as_error(false)
                .timeout_global(Some(Duration::from_secs(90)))
                .build()
                .into(),
        })
    }
    fn tag(&self, location: &str) -> Result<String> {
        let url = self
            .base
            .join(location)
            .map_err(|_| UpdaterError::InvalidUrl)?;
        validate(&url)?;
        let (path, tag) = url
            .path()
            .rsplit_once("/releases/tag/")
            .ok_or(UpdaterError::InvalidRelease)?;
        if url.origin() != self.base.origin()
            || path != self.base.path().trim_end_matches('/')
            || SemVer::parse(tag).is_none()
        {
            return Err(UpdaterError::InvalidRelease);
        }
        Ok(tag.into())
    }
    fn get(&self, path: &str) -> Result<ureq::http::Response<ureq::Body>> {
        let mut url = Url::parse(&format!(
            "{}/releases{path}",
            self.base.as_str().trim_end_matches('/')
        ))
        .map_err(|_| UpdaterError::InvalidUrl)?;
        for _ in 0..6 {
            validate(&url)?;
            if self.base.scheme() == "https" && url.scheme() != "https" {
                return Err(UpdaterError::InvalidUrl);
            }
            let response = self
                .agent
                .get(url.as_str())
                .header("User-Agent", UA)
                .call()
                .map_err(|_| UpdaterError::Network)?;
            match response.status().as_u16() {
                301 | 302 | 303 | 307 | 308 => {
                    url = url
                        .join(
                            response
                                .headers()
                                .get("location")
                                .and_then(|v| v.to_str().ok())
                                .ok_or(UpdaterError::InvalidUrl)?,
                        )
                        .map_err(|_| UpdaterError::InvalidUrl)?;
                    validate(&url)?;
                    if path == "/latest" {
                        return Ok(response);
                    }
                }
                200 => return Ok(response),
                404 if path == "/latest" => return Ok(response),
                _ => return Err(UpdaterError::Network),
            }
        }
        Err(UpdaterError::Network)
    }
    fn text(&self, path: &str, limit: u64) -> Result<String> {
        self.get(path)?
            .body_mut()
            .with_config()
            .limit(limit)
            .read_to_string()
            .map_err(|_| UpdaterError::Network)
    }
    pub fn check_for_updates(&self, current: &str) -> Result<Option<Release>> {
        let latest = self.get("/latest")?;
        if latest.status() == 404 {
            return Ok(None);
        }
        let tag = self.tag(
            latest
                .headers()
                .get("location")
                .and_then(|v| v.to_str().ok())
                .ok_or(UpdaterError::InvalidRelease)?,
        )?;
        let available =
            SemVer::parse(&tag).is_some_and(|v| SemVer::parse(current).is_some_and(|c| v > c));
        let tag = if available {
            tag
        } else {
            format!("v{}", current.trim_start_matches('v'))
        };
        let xml = match self.text(".atom", 4 * 1024 * 1024) {
            Ok(s) => s,
            Err(UpdaterError::Network) => String::new(),
            Err(e) => return Err(e),
        };
        let notes = extract_release_notes_from_atom(&xml, &tag)
            .filter(|n| !n.text.is_empty())
            .unwrap_or_else(|| ReleaseNotesEntry {
                text: "リリースノートはありません。".into(),
                updated: String::new(),
            });
        Ok(Some(Release {
            tag,
            notes,
            available,
        }))
    }
    fn download_verified(&self, tag: &str, asset: &str, dir: &Path) -> Result<(PathBuf, String)> {
        let url = format!("/download/{tag}/{asset}");
        let expected = checksum(&self.text(&format!("{url}.sha256"), 4096)?, asset)?;
        let download = dir.join(asset);
        let mut file = fs::File::create_new(&download)?;
        let mut response = self.get(&url)?;
        let mut reader = response
            .body_mut()
            .with_config()
            .limit(256 * 1024 * 1024)
            .reader();
        let mut hash = Sha256::new();
        let mut buf = [0; 16384];
        loop {
            let count = reader.read(&mut buf)?;
            if count == 0 {
                break;
            }
            hash.update(&buf[..count]);
            file.write_all(&buf[..count])?;
        }
        file.sync_all()?;
        drop(file);
        if hex_digest(&hash.finalize()) != expected {
            return Err(UpdaterError::ChecksumMismatch);
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&download, fs::Permissions::from_mode(0o755))?;
        }
        Ok((download, expected))
    }
    fn stage_standalone(&self, bin_path: PathBuf, tag: &str) -> Result<Staged> {
        let parent = bin_path.parent().ok_or(UpdaterError::Permission)?;
        let dir = stage_dir(parent)?;
        let (download, _) = self.download_verified(tag, BIN_ASSET, &dir.0)?;
        let staged_path = parent.join(format!(".starstream-browser.staged.{}", Uuid::new_v4()));
        fs::rename(download, &staged_path)?;
        Ok(Staged {
            kind: StagedKind::StandaloneBinary {
                target: bin_path,
                staged_path,
            },
            armed: true,
        })
    }
    fn stage_app_core(
        &self,
        app_path: PathBuf,
        tag: &str,
        clean_ver: &str,
        runtime_dir: PathBuf,
        custom_runtime_dir: Option<PathBuf>,
    ) -> Result<Staged> {
        ensure_runtime_dir(&runtime_dir)?;
        let dir = stage_dir(&runtime_dir)?;
        let (download, expected_sha256) = self.download_verified(tag, CORE_ASSET, &dir.0)?;
        let launcher = app_path.join("Contents/MacOS/starstream-browser");
        if !launcher.is_file() {
            return Err(UpdaterError::InvalidBundle);
        }
        verify_core_dylib(&download, &dir.0, &launcher, clean_ver, &expected_sha256)?;

        let dylib_path = install_versioned_core(&runtime_dir, clean_ver, &download)?;
        let manifest = RuntimeManifest::new(clean_ver, &expected_sha256)
            .ok_or(UpdaterError::InvalidRelease)?;
        let staged_manifest =
            runtime_dir.join(format!(".active.manifest.staged.{}", Uuid::new_v4()));
        write_manifest_atomic(&staged_manifest, &manifest)?;

        Ok(Staged {
            kind: StagedKind::AppCore {
                app_path,
                runtime_dir,
                custom_runtime_dir,
                staged_manifest,
                version: clean_ver.to_owned(),
                dylib_path,
            },
            armed: true,
        })
    }
    pub fn stage(&self, exe: &Path, tag: &str) -> Result<Staged> {
        let clean_ver = SemVer::parse(tag)
            .ok_or(UpdaterError::InvalidRelease)?
            .to_string();
        match InstallTarget::resolve(exe) {
            InstallTarget::AppBundle { app_path } => self.stage_app_core(
                app_path,
                tag,
                &clean_ver,
                resolve_runtime_dir(),
                custom_runtime_dir_override(),
            ),
            InstallTarget::StandaloneBinary { bin_path } => self.stage_standalone(bin_path, tag),
        }
    }
    pub fn stage_with_runtime_dir(
        &self,
        exe: &Path,
        tag: &str,
        runtime_dir: &Path,
    ) -> Result<Staged> {
        let clean_ver = SemVer::parse(tag)
            .ok_or(UpdaterError::InvalidRelease)?
            .to_string();
        match InstallTarget::resolve(exe) {
            InstallTarget::AppBundle { app_path } => self.stage_app_core(
                app_path,
                tag,
                &clean_ver,
                runtime_dir.to_path_buf(),
                Some(runtime_dir.to_path_buf()),
            ),
            InstallTarget::StandaloneBinary { bin_path } => self.stage_standalone(bin_path, tag),
        }
    }
}

fn ensure_runtime_dir(dir: &Path) -> Result<()> {
    if let Ok(meta) = fs::symlink_metadata(dir)
        && (meta.file_type().is_symlink() || !meta.is_dir())
    {
        return Err(UpdaterError::InvalidBundle);
    }
    ensure_secure_dir(dir).map_err(|err| match err.kind() {
        io::ErrorKind::InvalidInput => UpdaterError::InvalidBundle,
        io::ErrorKind::PermissionDenied => UpdaterError::Permission,
        _ => UpdaterError::Io,
    })
}

fn install_versioned_core(runtime_dir: &Path, clean_ver: &str, download: &Path) -> Result<PathBuf> {
    let versions_dir = runtime_dir.join(VERSIONS_DIR_NAME);
    ensure_runtime_dir(&versions_dir)?;
    let final_ver_dir = versions_dir.join(clean_ver);
    if let Ok(meta) = fs::symlink_metadata(&final_ver_dir)
        && (meta.file_type().is_symlink() || !meta.is_dir())
    {
        return Err(UpdaterError::InvalidBundle);
    }

    let tmp_ver_dir = versions_dir.join(format!(".tmp-{clean_ver}-{}", Uuid::new_v4()));
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        let mut builder = fs::DirBuilder::new();
        builder.mode(0o700);
        builder.create(&tmp_ver_dir)?;
    }
    #[cfg(not(unix))]
    fs::DirBuilder::new().create(&tmp_ver_dir)?;
    let staged_dylib = tmp_ver_dir.join(CORE_DYLIB_NAME);
    let place_result = (|| -> Result<PathBuf> {
        fs::rename(download, &staged_dylib)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&staged_dylib, fs::Permissions::from_mode(0o755))?;
        }
        let final_dylib = final_ver_dir.join(CORE_DYLIB_NAME);
        if final_ver_dir.exists() {
            ensure_runtime_dir(&final_ver_dir)?;
            if let Ok(meta) = fs::symlink_metadata(&final_dylib)
                && meta.file_type().is_symlink()
            {
                return Err(UpdaterError::InvalidBundle);
            }
            fs::rename(&staged_dylib, &final_dylib)?;
            let _ = fs::remove_dir_all(&tmp_ver_dir);
        } else {
            fs::rename(&tmp_ver_dir, &final_ver_dir)?;
        }
        Ok(final_dylib)
    })();
    if place_result.is_err() {
        let _ = fs::remove_dir_all(&tmp_ver_dir);
    }
    place_result
}

#[cfg(target_os = "macos")]
fn verify_core_dylib(
    dylib: &Path,
    scratch_dir: &Path,
    launcher: &Path,
    clean_ver: &str,
    expected_sha256: &str,
) -> Result<()> {
    let removal = Command::new("/usr/bin/xattr")
        .args(["-d", "com.apple.quarantine"])
        .arg(dylib)
        .output()?;
    if !removal.status.success() {
        let attrs = Command::new("/usr/bin/xattr").arg(dylib).output()?;
        if !attrs.status.success()
            || String::from_utf8_lossy(&attrs.stdout).contains("com.apple.quarantine")
        {
            return Err(UpdaterError::InvalidBundle);
        }
    }
    if !Command::new("/usr/bin/codesign")
        .args(["--verify", "--strict"])
        .arg(dylib)
        .status()?
        .success()
    {
        return Err(UpdaterError::InvalidBundle);
    }

    let probe_runtime = scratch_dir.join("probe-runtime");
    let probe_versions = probe_runtime.join(VERSIONS_DIR_NAME);
    let probe_ver_dir = probe_versions.join(clean_ver);
    ensure_runtime_dir(&probe_runtime)?;
    ensure_runtime_dir(&probe_versions)?;
    ensure_runtime_dir(&probe_ver_dir)?;
    let probe_dylib = probe_ver_dir.join(CORE_DYLIB_NAME);
    fs::copy(dylib, &probe_dylib)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&probe_dylib, fs::Permissions::from_mode(0o755))?;
    }
    let manifest =
        RuntimeManifest::new(clean_ver, expected_sha256).ok_or(UpdaterError::InvalidRelease)?;
    write_manifest_atomic(&probe_runtime.join(MANIFEST_FILENAME), &manifest)?;

    let output = Command::new(launcher)
        .arg("--version")
        .env(RUNTIME_DIR_ENV, &probe_runtime)
        .output()?;
    if !output.status.success()
        || String::from_utf8_lossy(&output.stdout).trim()
            != format!("starstream-browser {clean_ver}")
    {
        return Err(UpdaterError::InvalidBundle);
    }
    Ok(())
}

#[cfg(not(target_os = "macos"))]
fn verify_core_dylib(
    _dylib: &Path,
    _scratch_dir: &Path,
    _launcher: &Path,
    clean_ver: &str,
    expected_sha256: &str,
) -> Result<()> {
    RuntimeManifest::new(clean_ver, expected_sha256)
        .map(|_| ())
        .ok_or(UpdaterError::InvalidBundle)
}

fn checksum(text: &str, asset: &str) -> Result<String> {
    let mut parts = text.split_whitespace();
    let hex = parts.next().unwrap_or_default();
    if hex.len() != 64
        || !hex.bytes().all(|b| b.is_ascii_hexdigit())
        || parts.next() != Some(asset)
        || parts.next().is_some()
    {
        return Err(UpdaterError::ChecksumMismatch);
    }
    Ok(hex.to_ascii_lowercase())
}

#[derive(Debug)]
pub enum InstallTarget {
    AppBundle { app_path: PathBuf },
    StandaloneBinary { bin_path: PathBuf },
}
impl InstallTarget {
    pub fn resolve(exe: &Path) -> Self {
        if let Some(dir) = exe.parent().filter(|p| p.ends_with("Contents/MacOS"))
            && let Some(app) = dir
                .ancestors()
                .nth(2)
                .filter(|p| p.extension().is_some_and(|s| s == "app"))
        {
            return Self::AppBundle {
                app_path: app.into(),
            };
        }
        Self::StandaloneBinary {
            bin_path: exe.into(),
        }
    }
    pub fn asset(&self) -> &'static str {
        match self {
            Self::AppBundle { .. } => CORE_ASSET,
            Self::StandaloneBinary { .. } => BIN_ASSET,
        }
    }
}

struct Scratch(PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn stage_dir(parent: &Path) -> Result<Scratch> {
    let path = parent.join(format!(".update-{}", Uuid::new_v4()));
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        let mut builder = fs::DirBuilder::new();
        builder.mode(0o700);
        builder
            .create(&path)
            .map_err(|_| UpdaterError::Permission)?;
    }
    #[cfg(not(unix))]
    fs::DirBuilder::new()
        .create(&path)
        .map_err(|_| UpdaterError::Permission)?;
    Ok(Scratch(path))
}

enum StagedKind {
    StandaloneBinary {
        target: PathBuf,
        staged_path: PathBuf,
    },
    AppCore {
        app_path: PathBuf,
        runtime_dir: PathBuf,
        custom_runtime_dir: Option<PathBuf>,
        staged_manifest: PathBuf,
        version: String,
        dylib_path: PathBuf,
    },
}

pub struct Staged {
    kind: StagedKind,
    armed: bool,
}
impl Drop for Staged {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        match &self.kind {
            StagedKind::StandaloneBinary { staged_path, .. } => {
                let _ = fs::remove_file(staged_path);
            }
            StagedKind::AppCore {
                staged_manifest, ..
            } => {
                let _ = fs::remove_file(staged_manifest);
            }
        }
    }
}
impl Staged {
    pub fn path(&self) -> &Path {
        match &self.kind {
            StagedKind::StandaloneBinary { staged_path, .. } => staged_path,
            StagedKind::AppCore { dylib_path, .. } => dylib_path,
        }
    }
    pub fn staged_manifest_path(&self) -> Option<&Path> {
        match &self.kind {
            StagedKind::StandaloneBinary { .. } => None,
            StagedKind::AppCore {
                staged_manifest, ..
            } => Some(staged_manifest),
        }
    }
    pub fn restart(
        mut self,
        pid: u32,
        background: bool,
        args: &[&str],
    ) -> Result<std::process::Child> {
        let child = match &self.kind {
            StagedKind::StandaloneBinary {
                target,
                staged_path,
            } => bin_helper(pid, target, staged_path, args).spawn()?,
            StagedKind::AppCore {
                app_path,
                runtime_dir,
                custom_runtime_dir,
                staged_manifest,
                version,
                ..
            } => core_helper(&CoreHelperParams {
                opener: Path::new("/usr/bin/open"),
                pid,
                app: app_path,
                runtime_dir,
                staged_manifest,
                keep_version: version,
                mode: if background { "app-bg" } else { "app" },
                custom_runtime_dir: custom_runtime_dir.as_deref(),
                args,
            })
            .spawn()?,
        };
        self.armed = false;
        Ok(child)
    }
}

const BIN_SCRIPT: &str = r#"
PATH=/usr/bin:/bin
pid=$1 target=$2 staged=$3 backup=$4
shift 4
n=0
while kill -0 "$pid" 2>/dev/null; do
 if [ "$n" -ge 30 ]; then rm -rf "$staged"; exit 1; fi
 sleep 1
 n=$((n+1))
done
mv "$target" "$backup" || { rm -rf "$staged"; exit 1; }
mv "$staged" "$target" || { mv "$backup" "$target"; exit 1; }
rm -rf "$backup"
exec "$target" "$@"
"#;

const CORE_SCRIPT: &str = r#"
PATH=/usr/bin:/bin
opener=$1 pid=$2 app=$3 runtime_dir=$4 staged=$5 active=$6 keep=$7 mode=$8 env_override=$9
shift 9
n=0
while kill -0 "$pid" 2>/dev/null; do
 if [ "$n" -ge 30 ]; then rm -f "$staged"; exit 1; fi
 sleep 1
 n=$((n+1))
done
mv "$staged" "$active" || { rm -f "$staged"; exit 1; }
versions="$runtime_dir/versions"
if [ -d "$versions" ] && [ ! -L "$versions" ]; then
 for entry in "$versions"/*; do
  [ -e "$entry" ] || [ -L "$entry" ] || continue
  base=${entry##*/}
  if [ "$base" != "$keep" ]; then
   rm -rf "$entry"
  fi
 done
fi
case "$mode" in
 app)
  if [ -n "$env_override" ]; then
   if [ "$#" -eq 0 ]; then exec "$opener" -a "$app" --env "$env_override"; fi
   exec "$opener" -a "$app" --env "$env_override" --args "$@"
  else
   if [ "$#" -eq 0 ]; then exec "$opener" -a "$app"; fi
   exec "$opener" -a "$app" --args "$@"
  fi ;;
 app-bg)
  if [ -n "$env_override" ]; then
   if [ "$#" -eq 0 ]; then exec "$opener" -g -j -n -a "$app" --env "$env_override"; fi
   exec "$opener" -g -j -n -a "$app" --env "$env_override" --args "$@"
  else
   if [ "$#" -eq 0 ]; then exec "$opener" -g -j -n -a "$app"; fi
   exec "$opener" -g -j -n -a "$app" --args "$@"
  fi ;;
esac
"#;

fn bin_helper(pid: u32, target: &Path, staged: &Path, args: &[&str]) -> Command {
    let mut cmd = Command::new("/bin/sh");
    cmd.args(["-c", BIN_SCRIPT, "--"])
        .arg(pid.to_string())
        .arg(target)
        .arg(staged)
        .arg(target.with_file_name(format!(".backup-{}", Uuid::new_v4())))
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    cmd
}

struct CoreHelperParams<'a> {
    opener: &'a Path,
    pid: u32,
    app: &'a Path,
    runtime_dir: &'a Path,
    staged_manifest: &'a Path,
    keep_version: &'a str,
    mode: &'a str,
    custom_runtime_dir: Option<&'a Path>,
    args: &'a [&'a str],
}

fn core_helper(params: &CoreHelperParams<'_>) -> Command {
    let env_override = params.custom_runtime_dir.map_or_else(OsString::new, |dir| {
        let mut s = OsString::from(RUNTIME_DIR_ENV);
        s.push("=");
        s.push(dir);
        s
    });
    let mut cmd = Command::new("/bin/sh");
    cmd.args(["-c", CORE_SCRIPT, "--"])
        .arg(params.opener)
        .arg(params.pid.to_string())
        .arg(params.app)
        .arg(params.runtime_dir)
        .arg(params.staged_manifest)
        .arg(params.runtime_dir.join(MANIFEST_FILENAME))
        .arg(params.keep_version)
        .arg(params.mode)
        .arg(env_override)
        .args(params.args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    cmd
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_urls_and_notes() {
        assert!(
            SemVer::parse("v1.10.0") > SemVer::parse("1.9.9"),
            "numeric order"
        );
        for bad in ["1.0.0-beta", "v01.0.0", "1.2", "1.2.3/.."] {
            assert!(SemVer::parse(bad).is_none(), "invalid {bad}");
        }
        for url in ["https://API.GITHUB.COM", "http://api.github.com./x"] {
            assert!(
                matches!(Updater::new(url), Err(UpdaterError::ForbiddenApiHost)),
                "forbidden"
            );
        }
        assert!(Updater::new("http://example.com").is_err(), "require TLS");
        let client = Updater::new(BASE).expect("base");
        assert_eq!(
            client
                .tag("/miyabisun/starstream-browser/releases/tag/v1.2.3")
                .expect("tag"),
            "v1.2.3",
            "location"
        );
        assert!(
            matches!(
                client.tag("https://api.github.com/releases/tag/v1.2.3"),
                Err(UpdaterError::ForbiddenApiHost)
            ),
            "redirect denied"
        );
        let atom = r#"<feed><entry><title>v1</title></entry><entry><link rel="alternate" href="https://github.com/example/repo/releases/tag/v1.2.3"/><updated>today</updated><content type="html">&lt;h2&gt;News&lt;/h2&gt;&lt;li&gt;&lt;code&gt;A&lt;/code&gt; &amp;amp; &#x42;&#33;&lt;/li&gt;</content></entry></feed>"#;
        let notes = extract_release_notes_from_atom(atom, "v1.2.3").expect("notes");
        assert_eq!(notes.text, "News\n• A & B!", "plain");
        assert_eq!(notes.updated, "today", "date");
        assert!(
            extract_release_notes_from_atom(atom, "v1.2").is_none(),
            "exact tag"
        );
    }

    #[test]
    fn paths_and_checksums() {
        assert_eq!(
            InstallTarget::resolve(Path::new("/a/Foo.app/Contents/MacOS/bar")).asset(),
            CORE_ASSET,
            "app bundle updates via core dylib"
        );
        assert_eq!(
            InstallTarget::resolve(Path::new("/a/Foo.app/bar")).asset(),
            BIN_ASSET,
            "standalone binary updates via binary asset"
        );
        assert_eq!(
            APP_ASSET, "Starstream-universal-apple-darwin.app.zip",
            "keeps APP_ASSET constant for archive distribution"
        );
        assert!(
            checksum(&format!("{}  other", "a".repeat(64)), BIN_ASSET).is_err(),
            "wrong filename"
        );
        assert!(
            matches!(
                stage_dir(Path::new("/dev/null")),
                Err(UpdaterError::Permission)
            ),
            "unwritable"
        );
    }

    #[cfg(unix)]
    #[test]
    fn waits_swaps_and_rolls_back_standalone_binary() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().expect("dir");
        let target = dir.path().join("a ' $(false)");
        let staged = dir.path().join("stage");
        let observed_args = dir.path().join("args.txt");
        let custom_state = dir.path().join("custom profile.json");
        fs::write(&target, "old").expect("old");
        fs::write(
            &staged,
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$@\" > '{}'\nexit 0\n",
                observed_args.display()
            ),
        )
        .expect("new");
        fs::set_permissions(&staged, fs::Permissions::from_mode(0o700)).expect("chmod");
        let mut parent = Command::new("sleep").arg("2").spawn().expect("parent");
        let custom_state_str = custom_state.to_str().expect("utf8");
        let mut child = bin_helper(
            parent.id(),
            &target,
            &staged,
            &["--state", custom_state_str],
        )
        .spawn()
        .expect("helper");
        std::thread::sleep(std::time::Duration::from_millis(100));
        assert_eq!(fs::read(&target).expect("old"), b"old", "await parent");
        parent.kill().expect("stop");
        parent.wait().expect("wait");
        assert!(child.wait().expect("helper").success(), "restart");
        let new = fs::read(&target).expect("new");
        assert_ne!(new, b"old", "replaced");
        assert_eq!(
            fs::read_to_string(&observed_args).expect("args"),
            format!("--state\n{custom_state_str}\n"),
            "forwards --state path verbatim across spaces"
        );
        assert!(
            !bin_helper(parent.id(), &target, &staged, &[])
                .status()
                .expect("rollback")
                .success(),
            "missing stage"
        );
        assert_eq!(fs::read(&target).expect("restored"), new, "rollback");
    }

    #[cfg(unix)]
    #[test]
    fn core_helper_activates_manifest_cleans_old_versions_and_leaves_app_untouched() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().expect("dir");
        let app = dir.path().join("Starstream.app");
        let app_marker = app.join("Contents/MacOS/starstream-browser");
        fs::create_dir_all(app.join("Contents/MacOS")).expect("app dirs");
        fs::write(&app_marker, b"fixed-launcher-bytes").expect("launcher");

        let runtime_dir = dir.path().join("runtime");
        let old_ver_dir = runtime_dir.join(VERSIONS_DIR_NAME).join("0.1.15");
        let new_ver_dir = runtime_dir.join(VERSIONS_DIR_NAME).join("9.9.0");
        ensure_secure_dir(&runtime_dir).expect("rt");
        ensure_secure_dir(&runtime_dir.join(VERSIONS_DIR_NAME)).expect("versions");
        ensure_secure_dir(&old_ver_dir).expect("old ver");
        ensure_secure_dir(&new_ver_dir).expect("new ver");
        fs::write(old_ver_dir.join(CORE_DYLIB_NAME), b"old-dylib").expect("old dylib");
        fs::write(new_ver_dir.join(CORE_DYLIB_NAME), b"new-dylib").expect("new dylib");

        let manifest = RuntimeManifest::new("9.9.0", &"a".repeat(64)).expect("manifest");
        let staged_manifest = runtime_dir.join(".active.manifest.staged.test");
        write_manifest_atomic(&staged_manifest, &manifest).expect("write staged manifest");

        let observed_args = dir.path().join("open-args.txt");
        let fake_open = dir.path().join("fake-open");
        fs::write(
            &fake_open,
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$@\" > '{}'\nexit 0\n",
                observed_args.display()
            ),
        )
        .expect("fake open");
        fs::set_permissions(&fake_open, fs::Permissions::from_mode(0o700)).expect("chmod open");

        let mut parent = Command::new("sleep").arg("2").spawn().expect("parent");
        let mut child = core_helper(&CoreHelperParams {
            opener: &fake_open,
            pid: parent.id(),
            app: &app,
            runtime_dir: &runtime_dir,
            staged_manifest: &staged_manifest,
            keep_version: "9.9.0",
            mode: "app-bg",
            custom_runtime_dir: Some(&runtime_dir),
            args: &["--smoke-background", "--state", "/tmp/state.json"],
        })
        .spawn()
        .expect("core helper");

        std::thread::sleep(std::time::Duration::from_millis(100));
        assert!(
            !runtime_dir.join(MANIFEST_FILENAME).exists(),
            "active.manifest waits for parent exit"
        );
        parent.kill().expect("kill parent");
        parent.wait().expect("wait parent");
        assert!(child.wait().expect("helper exit").success(), "helper ok");

        assert_eq!(
            fs::read(&app_marker).expect("launcher unchanged"),
            b"fixed-launcher-bytes",
            "Starstream.app remains completely untouched"
        );
        let active_text =
            fs::read_to_string(runtime_dir.join(MANIFEST_FILENAME)).expect("active manifest");
        assert_eq!(
            RuntimeManifest::parse(&active_text),
            Some(manifest),
            "active.manifest atomically activated"
        );
        assert!(!old_ver_dir.exists(), "old version directory cleaned up");
        assert!(
            new_ver_dir.join(CORE_DYLIB_NAME).is_file(),
            "new version dylib preserved"
        );
        let open_args = fs::read_to_string(&observed_args).expect("open args");
        assert!(
            open_args.contains("-g\n-j\n-n\n-a\n")
                && open_args.contains(&format!(
                    "--env\n{RUNTIME_DIR_ENV}={}\n",
                    runtime_dir.display()
                ))
                && open_args.contains("--args\n--smoke-background\n--state\n/tmp/state.json\n"),
            "open invoked with background flags, env override, and args: {open_args}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn refuses_symlink_runtime_dir_when_staging_core() {
        let dir = tempfile::tempdir().expect("dir");
        let real_rt = dir.path().join("real-rt");
        fs::create_dir_all(&real_rt).expect("real rt");
        let link_rt = dir.path().join("link-rt");
        std::os::unix::fs::symlink(&real_rt, &link_rt).expect("symlink");
        assert_eq!(
            ensure_runtime_dir(&link_rt),
            Err(UpdaterError::InvalidBundle),
            "symlink runtime dir rejected"
        );
    }

    #[test]
    fn resolves_linux_and_macos_release_assets() {
        assert_eq!(
            release_asset_for_os("linux", false),
            LINUX_ARCHIVE_ASSET,
            "Linux resolves to tar.gz release archive"
        );
        assert_eq!(
            release_asset_for_os("macos", true),
            CORE_ASSET,
            "macOS app bundle resolves to universal core dylib"
        );
        assert_eq!(
            release_asset_for_os("macos", false),
            BIN_ASSET,
            "macOS standalone binary resolves to universal binary"
        );
    }
}
