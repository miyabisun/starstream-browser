//! Content-addressed storage for rasterized sidebar icons.
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    fs,
    io::{Cursor, Write},
    path::{Path, PathBuf},
};

pub const MAX_CACHED_FAVICONS: usize = 256;
pub const MAX_PNG_BYTES: usize = 65_536;

fn valid_key(key: &str) -> bool {
    key.len() == 32 && key.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn directory(state: &Path) -> PathBuf {
    state.with_file_name("favicons")
}

pub fn resolve_favicon_path(state: &Path, key: &str) -> Option<PathBuf> {
    if !valid_key(key) {
        return None;
    }
    let dir = directory(state);
    if !dir.symlink_metadata().ok()?.is_dir() {
        return None;
    }
    let path = dir.join(format!("{key}.png"));
    let meta = path.symlink_metadata().ok()?;
    (meta.is_file() && (1..=MAX_PNG_BYTES as u64).contains(&meta.len())).then_some(path)
}

fn png_key(bytes: &[u8]) -> Result<String, String> {
    if !(1..=MAX_PNG_BYTES).contains(&bytes.len())
        || !matches!(
            crate::ui_state::parse_png_dimensions(bytes),
            Ok((1..=64, 1..=64))
        )
    {
        return Err("Invalid favicon size".into());
    }
    let mut decoder = png::Decoder::new(Cursor::new(bytes));
    decoder.set_limits(png::Limits { bytes: 1024 * 1024 });
    let mut reader = decoder.read_info().map_err(|e| e.to_string())?;
    if reader.info().animation_control.is_some() {
        return Err("Animated favicon".into());
    }
    let mut pixels = vec![0; 64 * 64 * 8];
    reader.next_frame(&mut pixels).map_err(|e| e.to_string())?;
    reader.finish().map_err(|e| e.to_string())?;
    let mut prefix = [0; 16];
    prefix.copy_from_slice(&Sha256::digest(bytes)[..16]);
    Ok(format!("{:032x}", u128::from_be_bytes(prefix)))
}

pub fn save_favicon_png(state: &Path, bytes: &[u8]) -> Result<String, String> {
    save_favicon_png_with_references(state, bytes, &BTreeSet::new())
}

pub(crate) fn save_favicon_png_with_references(
    state: &Path,
    bytes: &[u8],
    refs: &BTreeSet<String>,
) -> Result<String, String> {
    let key = png_key(bytes)?;
    if resolve_favicon_path(state, &key)
        .and_then(|p| fs::read(p).ok())
        .as_deref()
        == Some(bytes)
    {
        return Ok(key);
    }
    let dir = directory(state);
    let write = || -> std::io::Result<()> {
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true);
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
            builder.mode(0o700);
            opts.mode(0o600);
        }
        builder.create(&dir)?;
        if !dir.symlink_metadata()?.is_dir() {
            return Err(std::io::Error::other("Invalid favicon directory"));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
        }
        let tmp = dir.join(format!(".{}", uuid::Uuid::new_v4()));
        let mut file = opts.open(&tmp)?;
        let result = file
            .write_all(bytes)
            .and_then(|()| file.sync_all())
            .and_then(|()| prune(state, refs, Some(&key)))
            .and_then(|()| fs::rename(&tmp, dir.join(format!("{key}.png"))));
        if result.is_err() {
            let _ = fs::remove_file(tmp);
        }
        result
    };
    write().map_err(|e| e.to_string())?;
    Ok(key)
}

pub fn prune_unreferenced_favicons(state: &Path, refs: &BTreeSet<String>) {
    let _ = prune(state, refs, None);
}

fn prune(state: &Path, refs: &BTreeSet<String>, new_key: Option<&str>) -> std::io::Result<()> {
    let dir = directory(state);
    if !dir.symlink_metadata()?.is_dir() {
        return Err(std::io::Error::other("Invalid favicon directory"));
    }
    let entries = fs::read_dir(dir)?;
    let mut count = 0usize;
    let mut removable = Vec::new();
    for entry in entries {
        let entry = entry?;
        let path = entry.path();
        let Some(key) = path
            .file_name()
            .and_then(|s| s.to_str())
            .and_then(|s| s.strip_suffix(".png"))
            .filter(|k| valid_key(k))
        else {
            continue;
        };
        if Some(key) == new_key || !entry.file_type()?.is_file() {
            continue;
        }
        count += 1;
        if !refs.contains(key) {
            removable.push(path);
        }
    }
    let limit = if new_key.is_some() {
        MAX_CACHED_FAVICONS - 1
    } else {
        0
    };
    if count <= limit {
        return Ok(());
    }
    if new_key.is_some() {
        if removable.len() < count - limit {
            return Err(std::io::Error::other("All favicon slots are in use"));
        }
        removable.sort_by_cached_key(|path| path.metadata().and_then(|m| m.modified()).ok());
    }
    for path in removable.into_iter().take(count - limit) {
        fs::remove_file(path)?;
    }
    Ok(())
}

#[cfg(any(test, target_os = "macos"))]
pub(crate) fn sample_png(color: [u8; 3]) -> Vec<u8> {
    let mut bytes = Vec::new();
    let mut encoder = png::Encoder::new(&mut bytes, 8, 8);
    encoder.set_color(png::ColorType::Rgb);
    let mut writer = encoder.write_header().expect("fixture header");
    let mut pixels = color.repeat(64);
    for i in [11, 18, 19, 20, 25, 26, 27, 28, 29, 34, 35, 36, 43] {
        pixels[i * 3..i * 3 + 3].fill(255);
    }
    writer.write_image_data(&pixels).expect("fixture pixels");
    writer.finish().expect("fixture PNG");
    bytes
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn favicon_roundtrip_and_validation() {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("state.json");
        let mut bytes = sample_png([23, 55, 93]);
        let key = save_favicon_png(&state, &bytes).unwrap();
        assert_eq!(key.len(), 32);
        assert_eq!(save_favicon_png(&state, &bytes).unwrap(), key);
        let path = resolve_favicon_path(&state, &key).unwrap();
        assert_eq!(fs::read(&path).unwrap(), bytes);
        assert_eq!(fs::read_dir(path.parent().unwrap()).unwrap().count(), 1);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(path.metadata().unwrap().permissions().mode() & 0o777, 0o600);
            assert_eq!(
                path.parent()
                    .unwrap()
                    .metadata()
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o700
            );
        }
        for bad in [
            "../x",
            "/etc/passwd",
            "a\\b",
            &"z".repeat(32),
            &"A".repeat(32),
        ] {
            assert!(
                !valid_key(bad) && resolve_favicon_path(&state, bad).is_none(),
                "reject {bad}"
            );
        }
        bytes[43] ^= 1;
        for bad in [&[][..], b"GIF89a", &bytes, &vec![0; 65537]] {
            assert!(
                save_favicon_png(&state, bad).is_err(),
                "reject malformed PNG"
            );
        }
    }

    #[test]
    fn favicon_eviction_and_pruning_preserve_references() {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("state.json");
        let key = save_favicon_png(&state, &sample_png([1, 2, 3])).unwrap();
        let refs = BTreeSet::from([key.clone()]);
        let folder = dir.path().join("favicons");
        for i in 1..MAX_CACHED_FAVICONS {
            fs::write(folder.join(format!("{i:032x}.png")), b"old").unwrap();
        }
        let latest =
            save_favicon_png_with_references(&state, &sample_png([4, 5, 6]), &refs).unwrap();
        assert_eq!(fs::read_dir(&folder).unwrap().count(), MAX_CACHED_FAVICONS);
        assert!(
            resolve_favicon_path(&state, &latest).is_some(),
            "new icon survives"
        );
        let all_refs = fs::read_dir(&folder)
            .unwrap()
            .map(|entry| {
                entry
                    .unwrap()
                    .path()
                    .file_stem()
                    .unwrap()
                    .to_str()
                    .unwrap()
                    .to_owned()
            })
            .collect();
        assert!(
            save_favicon_png_with_references(&state, &sample_png([22, 44, 66]), &all_refs).is_err(),
            "a full cache must not evict referenced files"
        );
        assert_eq!(fs::read_dir(&folder).unwrap().count(), MAX_CACHED_FAVICONS);
        prune_unreferenced_favicons(&state, &refs);
        assert_eq!(fs::read_dir(folder).unwrap().count(), 1);
        assert!(
            resolve_favicon_path(&state, &key).is_some(),
            "preserve surviving tab"
        );
    }
}
