//! Bounded local inputs of the commands.

use std::io::Read;
use std::path::Path;

use redline_core::Contract;
use redline_core::contracts::TargetManifest;

const MAX_INPUT_BYTES: u64 = 1024 * 1024;

pub fn read_bounded(path: &Path) -> Result<String, String> {
    // A pipe or a device would block here or never end.
    if std::fs::metadata(path).is_ok_and(|metadata| !metadata.is_file()) {
        return Err("not a regular file".to_owned());
    }
    let mut text = String::new();
    let file = std::fs::File::open(path).map_err(|error| format!("cannot open file: {error}"))?;
    let read = file
        .take(MAX_INPUT_BYTES + 1)
        .read_to_string(&mut text)
        .map_err(|error| format!("cannot read file: {error}"))?;
    if read as u64 > MAX_INPUT_BYTES {
        return Err(format!("file exceeds {MAX_INPUT_BYTES} bytes"));
    }
    Ok(text)
}

/// Loads a manifest and builds its address policy, so that a forbidden scope is
/// refused before anything else happens.
pub fn load_manifest(path: &Path) -> Result<TargetManifest, String> {
    let text = read_bounded(path).map_err(|error| format!("manifest: {error}"))?;
    let manifest =
        TargetManifest::from_json(&text).map_err(|error| format!("manifest: {error}"))?;
    manifest
        .scope_policy()
        .map_err(|error| format!("scope: {error}"))?;
    Ok(manifest)
}
