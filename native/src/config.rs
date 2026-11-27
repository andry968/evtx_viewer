//! Persisted MCP settings.
//!
//! The file lives in `$XDG_CONFIG_HOME/evtx_viewer/config.json` (falling back to
//! `$HOME/.config/evtx_viewer/config.json`), is written atomically and is only
//! readable by the user. A broken file never stops the viewer: it is reported on
//! stderr and treated as "MCP off, no token".

use std::fs;
use std::io::{self, Write};
use std::path::PathBuf;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default)]
pub struct McpConfig {
    pub mcp_enabled: bool,
    pub mcp_token: String,
}

#[derive(Serialize, Deserialize)]
struct ConfigFile {
    #[serde(default)]
    mcp_enabled: bool,
    #[serde(default)]
    mcp_token: String,
}

pub fn config_dir() -> PathBuf {
    if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME") {
        if !xdg.trim().is_empty() {
            return PathBuf::from(xdg).join("evtx_viewer");
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        if !home.trim().is_empty() {
            return PathBuf::from(home).join(".config").join("evtx_viewer");
        }
    }
    PathBuf::from(".evtx_viewer")
}

pub fn config_path() -> PathBuf {
    config_dir().join("config.json")
}

/// Reads the config, falling back to the defaults on any problem.
pub fn load() -> McpConfig {
    let path = config_path();
    match fs::read(&path) {
        Ok(bytes) => match serde_json::from_slice::<ConfigFile>(&bytes) {
            Ok(file) => McpConfig {
                mcp_enabled: file.mcp_enabled,
                mcp_token: file.mcp_token.trim().to_string(),
            },
            Err(e) => {
                eprintln!("evtx_viewer: ignoring invalid {}: {e}", path.display());
                McpConfig::default()
            }
        },
        Err(e) if e.kind() == io::ErrorKind::NotFound => McpConfig::default(),
        Err(e) => {
            eprintln!("evtx_viewer: cannot read {}: {e}", path.display());
            McpConfig::default()
        }
    }
}

/// Atomic write: temp file in the same directory, then rename.
pub fn save(cfg: &McpConfig) -> io::Result<()> {
    let dir = config_dir();
    fs::create_dir_all(&dir)?;
    set_mode(&dir, 0o700)?;

    let path = dir.join("config.json");
    let tmp = dir.join("config.json.tmp");
    let body = serde_json::to_vec_pretty(&ConfigFile {
        mcp_enabled: cfg.mcp_enabled,
        mcp_token: cfg.mcp_token.clone(),
    })?;

    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&tmp)?;
    file.write_all(&body)?;
    file.sync_all()?;
    drop(file);
    fs::rename(&tmp, &path)?;
    set_mode(&path, 0o600)?;
    Ok(())
}

fn set_mode(path: &std::path::Path, mode: u32) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    }
    #[cfg(not(unix))]
    let _ = (path, mode);
    Ok(())
}

/// 32 random bytes as a `evtx_` prefixed base64url string (no padding).
///
/// The randomness comes from `uuid` (getrandom), which is already a dependency,
/// so no extra RNG crate is pulled in.
pub fn generate_token() -> String {
    let mut bytes = [0u8; 32];
    bytes[..16].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    bytes[16..].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    format!("evtx_{}", URL_SAFE_NO_PAD.encode(bytes))
}

/// `evtx_...a1b2` — enough to recognise a token without exposing it.
pub fn mask_token(token: &str) -> String {
    if token.is_empty() {
        return String::new();
    }
    if token.len() <= 12 {
        return "…".to_string();
    }
    format!("{}...{}", &token[..5], &token[token.len() - 4..])
}
