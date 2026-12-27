use std::fs;
use std::path::{Path, PathBuf};

/// Resolved default user configuration for `/config/users.toml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DefaultUserConfig {
    pub uid: u32,
    pub name: String,
    pub home: String,
}

impl DefaultUserConfig {
    pub fn new(uid: u32, name: impl Into<String>) -> Self {
        let name = sanitize_user_name(&name.into());
        let home = format!("/users/{name}");
        Self { uid, name, home }
    }
}

pub fn sanitize_user_name(raw: &str) -> String {
    let cleaned: String = raw
        .trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
        .take(32)
        .collect();
    if cleaned.is_empty() {
        "admin".to_string()
    } else {
        cleaned.to_ascii_lowercase()
    }
}

/// Resolves the default user from:
/// 1. Explicit `DINOFORGE_USER` / `DINOFORGE_UID` environment variables
/// 2. An optional `users.toml` override file (`$DINOFORGE_USERS_TOML`, `<out_dir>/users.toml`,
///    or `<repo_root>/config/users.toml`)
/// 3. Fallback `uid = 1000, name = "admin"` (zero hardcoded personal usernames!)
pub fn resolve_default_user(repo_root: &Path, out_dir: &Path) -> DefaultUserConfig {
    let env_uid = std::env::var("DINOFORGE_UID")
        .ok()
        .and_then(|v| v.trim().parse::<u32>().ok());

    if let Ok(env_user) = std::env::var("DINOFORGE_USER")
        && !env_user.trim().is_empty()
    {
        return DefaultUserConfig::new(env_uid.unwrap_or(1000), env_user);
    }

    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Ok(p) = std::env::var("DINOFORGE_USERS_TOML")
        && !p.trim().is_empty()
    {
        candidates.push(PathBuf::from(p));
    }
    candidates.push(out_dir.join("users.toml"));
    candidates.push(repo_root.join("config/users.toml"));

    for path in candidates {
        if let Ok(raw) = fs::read_to_string(&path)
            && let Some(parsed) = parse_default_user_from_toml(&raw)
        {
            return parsed;
        }
    }

    DefaultUserConfig::new(env_uid.unwrap_or(1000), "admin")
}

/// Parses a `[[user]]` or `[user]` entry (`uid`, `name`, optional `home`) from `users.toml` or `machine.toml`.
pub fn parse_default_user_from_toml(toml_text: &str) -> Option<DefaultUserConfig> {
    let mut in_user_section = false;
    let mut uid: Option<u32> = None;
    let mut name: Option<String> = None;
    let mut home: Option<String> = None;

    for raw_line in toml_text.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            if in_user_section && name.is_some() {
                break;
            }
            in_user_section = line == "[[user]]" || line == "[user]" || line == "[default_user]";
            continue;
        }
        if !in_user_section {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            let key = k.trim();
            let val = v.trim().trim_matches('"').trim_matches('\'');
            match key {
                "uid" => {
                    if let Ok(n) = val.parse::<u32>() {
                        uid = Some(n);
                    }
                }
                "name" if !val.is_empty() => {
                    name = Some(sanitize_user_name(val));
                }
                "home" if !val.is_empty() => {
                    home = Some(val.to_string());
                }
                _ => {}
            }
        }
    }

    let resolved_name = name?;
    let resolved_home = home.unwrap_or_else(|| format!("/users/{resolved_name}"));
    Some(DefaultUserConfig {
        uid: uid.unwrap_or(1000),
        name: resolved_name,
        home: resolved_home,
    })
}
