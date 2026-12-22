//! Release discovery and same-volume replacement.
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{self, Read, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::Duration,
};
use url::Url;
use uuid::Uuid;

pub const BASE: &str = env!("CARGO_PKG_REPOSITORY");
pub const APP_ASSET: &str = "Starstream-universal-apple-darwin.app.zip";
pub const BIN_ASSET: &str = "starstream-browser-universal-apple-darwin";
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

#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct SemVer(u64, u64, u64);
impl SemVer {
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
    pub fn stage(&self, exe: &Path, tag: &str) -> Result<Staged> {
        SemVer::parse(tag).ok_or(UpdaterError::InvalidRelease)?;
        let install = InstallTarget::resolve(exe);
        let asset = install.asset();
        let target = match install {
            InstallTarget::AppBundle { app_path } => app_path,
            InstallTarget::StandaloneBinary { bin_path } => bin_path,
        };
        let parent = target.parent().ok_or(UpdaterError::Permission)?;
        let dir = stage_dir(parent)?;
        let url = format!("/download/{tag}/{asset}");
        let expected = checksum(&self.text(&format!("{url}.sha256"), 4096)?, asset)?;
        let download = dir.0.join(asset);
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
        let (source, name) = if asset == APP_ASSET {
            (unpack(&download, &dir.0, tag)?, "Starstream.app")
        } else {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&download, fs::Permissions::from_mode(0o755))?;
            }
            (download, "starstream-browser")
        };
        let path = parent.join(format!(".{name}.staged.{}", Uuid::new_v4()));
        fs::rename(source, &path)?;
        Ok(Staged {
            target,
            path,
            app: asset == APP_ASSET,
        })
    }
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
            Self::AppBundle { .. } => APP_ASSET,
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
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder
        .create(&path)
        .map_err(|_| UpdaterError::Permission)?;
    Ok(Scratch(path))
}
fn check_tree(dir: &Path) -> Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let kind = entry.file_type()?;
        if kind.is_dir() {
            check_tree(&entry.path())?;
        } else if !kind.is_file() {
            return Err(UpdaterError::InvalidBundle);
        }
    }
    Ok(())
}
fn valid_member(name: &str) -> bool {
    let path = Path::new(name);
    (path.starts_with("Starstream.app") || path.starts_with("__MACOSX"))
        && !name.contains(['\\', ':'])
        && path
            .components()
            .all(|c| matches!(c, std::path::Component::Normal(_)))
}

fn preflight_archive(zip: &Path) -> Result<()> {
    // Reject traversal and Unix symlinks before ditto writes any members.
    for mode in ["-1", "-l"] {
        let listing = Command::new("/usr/bin/unzip")
            .args(["-Z", mode])
            .arg(zip)
            .output()?;
        let lines =
            std::str::from_utf8(&listing.stdout).map_err(|_| UpdaterError::InvalidBundle)?;
        if !listing.status.success()
            || lines.is_empty()
            || lines.lines().any(|line| {
                if mode == "-1" {
                    !valid_member(line)
                } else {
                    line.starts_with('l')
                }
            })
        {
            return Err(UpdaterError::InvalidBundle);
        }
    }
    Ok(())
}
fn unpack(zip: &Path, dir: &Path, tag: &str) -> Result<PathBuf> {
    preflight_archive(zip)?;
    let out = dir.join("unpack");
    if !Command::new("/usr/bin/ditto")
        .args(["-x", "-k"])
        .arg(zip)
        .arg(&out)
        .status()?
        .success()
    {
        return Err(UpdaterError::InvalidBundle);
    }
    check_tree(&out)?;
    let app = out.join("Starstream.app");
    let bin = app.join("Contents/MacOS/starstream-browser");
    if !bin.is_file() || !app.join("Contents/Info.plist").is_file() {
        return Err(UpdaterError::InvalidBundle);
    }
    let removal = Command::new("/usr/bin/xattr")
        .args(["-dr", "com.apple.quarantine"])
        .arg(&app)
        .output()?;
    if !removal.status.success() {
        let attrs = Command::new("/usr/bin/xattr")
            .arg("-r")
            .arg(&app)
            .output()?;
        if !attrs.status.success()
            || String::from_utf8_lossy(&attrs.stdout).contains("com.apple.quarantine")
        {
            return Err(UpdaterError::InvalidBundle);
        }
    }
    if !Command::new("/usr/bin/codesign")
        .args(["--verify", "--deep", "--strict"])
        .arg(&app)
        .status()?
        .success()
    {
        return Err(UpdaterError::InvalidBundle);
    }
    let version = Command::new(bin).arg("--version").output()?;
    if !version.status.success()
        || String::from_utf8_lossy(&version.stdout).trim()
            != format!("starstream-browser {}", tag.trim_start_matches('v'))
    {
        return Err(UpdaterError::InvalidBundle);
    }
    Ok(app)
}
pub struct Staged {
    target: PathBuf,
    path: PathBuf,
    app: bool,
}
impl Drop for Staged {
    fn drop(&mut self) {
        if !self.path.as_os_str().is_empty() {
            if self.app {
                let _ = fs::remove_dir_all(&self.path);
            } else {
                let _ = fs::remove_file(&self.path);
            }
        }
    }
}
impl Staged {
    pub fn path(&self) -> &Path {
        &self.path
    }
    pub fn restart(
        mut self,
        pid: u32,
        background: bool,
        args: &[&str],
    ) -> Result<std::process::Child> {
        let mode = match (self.app, background) {
            (false, _) => "bin",
            (true, true) => "app-bg",
            (true, false) => "app",
        };
        let child = helper(pid, &self.target, &self.path, mode, args).spawn()?;
        self.path.clear();
        Ok(child)
    }
}
const SCRIPT: &str = r#"
PATH=/usr/bin:/bin
pid=$1 target=$2 staged=$3 backup=$4 mode=$5
shift 5
n=0
while kill -0 "$pid" 2>/dev/null; do
 if [ "$n" -ge 30 ]; then rm -rf "$staged"; exit 1; fi
 sleep 1
 n=$((n+1))
done
mv "$target" "$backup" || { rm -rf "$staged"; exit 1; }
mv "$staged" "$target" || { mv "$backup" "$target"; exit 1; }
rm -rf "$backup"
case "$mode" in
 app)
    if [ "$#" -eq 0 ]; then exec /usr/bin/open -a "$target"; fi
    exec /usr/bin/open -a "$target" --args "$@" ;;
 app-bg) exec /usr/bin/open -g -j -n -a "$target" --args "$@" ;;
 bin) exec "$target" "$@" ;;
esac
"#;
fn helper(pid: u32, target: &Path, staged: &Path, mode: &str, args: &[&str]) -> Command {
    let mut cmd = Command::new("/bin/sh");
    cmd.args(["-c", SCRIPT, "--"])
        .arg(pid.to_string())
        .arg(target)
        .arg(staged)
        .arg(target.with_file_name(format!(".backup-{}", Uuid::new_v4())))
        .arg(mode)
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
pub fn hex_digest(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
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
            APP_ASSET,
            "bundle"
        );
        assert_eq!(
            InstallTarget::resolve(Path::new("/a/Foo.app/bar")).asset(),
            BIN_ASSET,
            "binary"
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
    fn waits_swaps_and_rolls_back() {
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
        let mut child = helper(
            parent.id(),
            &target,
            &staged,
            "bin",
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
            !helper(parent.id(), &target, &staged, "bin", &[])
                .status()
                .expect("rollback")
                .success(),
            "missing stage"
        );
        assert_eq!(fs::read(&target).expect("restored"), new, "rollback");
    }

    #[cfg(unix)]
    #[test]
    fn refuses_links_and_unexpected_archive_paths() {
        let root = tempfile::tempdir().expect("dir");
        std::os::unix::fs::symlink("/tmp", root.path().join("Starstream.app")).expect("link");
        assert_eq!(
            check_tree(root.path()),
            Err(UpdaterError::InvalidBundle),
            "escape"
        );
        for path in [
            "/Starstream.app/Contents",
            "Starstream.app/../outside",
            "Other.app/file",
            "Starstream.app/Contents/../../outside",
        ] {
            assert!(!valid_member(path), "unsafe member {path}");
        }
        assert!(
            valid_member("Starstream.app/Contents/MacOS/starstream-browser"),
            "ship executable"
        );
    }
}
