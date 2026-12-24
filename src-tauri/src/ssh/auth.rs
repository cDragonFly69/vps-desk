use russh::keys::{load_secret_key, Error as KeyError, PrivateKey};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub enum SshAuth {
    Password {
        password: String,
    },
    PrivateKey {
        path: String,
        passphrase: Option<String>,
    },
}

pub fn expand_private_key_path(raw: &str) -> Result<PathBuf, String> {
    let mut value = raw.trim();
    if value.len() >= 2 {
        let bytes = value.as_bytes();
        let first = bytes[0];
        let last = bytes[value.len() - 1];
        if (first == b'"' && last == b'"') || (first == b'\'' && last == b'\'') {
            value = value[1..value.len() - 1].trim();
        }
    }
    if value.is_empty() {
        return Err("请选择 SSH 私钥文件。".into());
    }
    if value.contains('\0') {
        return Err("私钥路径无效。".into());
    }

    Ok(PathBuf::from(expand_home_tokens(value)?))
}

fn home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
}

fn expand_home_tokens(value: &str) -> Result<String, String> {
    let needs_home = value == "~"
        || value.starts_with("~/")
        || value.starts_with("~\\")
        || value.starts_with("$HOME")
        || value.starts_with("${HOME}")
        || value.contains("%USERPROFILE%");
    if !needs_home {
        return Ok(value.to_string());
    }

    let home =
        home_dir().ok_or_else(|| "无法解析当前用户主目录，请填写私钥的完整路径。".to_string())?;
    let home_s = home.to_string_lossy();
    let home_trimmed = home_s.trim_end_matches(['/', '\\']);

    if value == "~" {
        return Ok(home_trimmed.to_string());
    }
    if let Some(rest) = value
        .strip_prefix("~/")
        .or_else(|| value.strip_prefix("~\\"))
    {
        return Ok(format!("{home_trimmed}/{rest}"));
    }
    if let Some(rest) = value.strip_prefix("${HOME}") {
        return Ok(format!("{home_trimmed}{rest}"));
    }
    if let Some(rest) = value.strip_prefix("$HOME") {
        if rest.is_empty() || rest.starts_with('/') || rest.starts_with('\\') {
            return Ok(format!("{home_trimmed}{rest}"));
        }
    }
    #[cfg(windows)]
    {
        if let Some(rest) = value.strip_prefix("%USERPROFILE%") {
            return Ok(format!("{home_trimmed}{rest}"));
        }
    }
    Ok(value.to_string())
}

pub fn resolve_private_key_file(raw: &str) -> Result<PathBuf, String> {
    let path = expand_private_key_path(raw)?;
    if !path.exists() {
        return Err(format!("找不到私钥文件：{}", path.display()));
    }
    if !path.is_file() {
        return Err("所选路径不是私钥文件。".into());
    }
    Ok(path)
}

fn map_key_load_error(path: &Path, passphrase_provided: bool, err: KeyError) -> String {
    match err {
        KeyError::KeyIsEncrypted if !passphrase_provided => {
            "该私钥已加密，请填写私钥密码短语。".into()
        }
        KeyError::KeyIsEncrypted | KeyError::KeyIsCorrupt if passphrase_provided => {
            "私钥密码短语不正确，或无法解密该私钥。".into()
        }
        KeyError::CouldNotReadKey | KeyError::IO(_) => {
            format!("无法读取私钥文件：{}", path.display())
        }
        _ => "无法读取 SSH 私钥，请确认文件是 OpenSSH 或 PEM 格式。".into(),
    }
}

pub fn load_ssh_private_key(
    raw_path: &str,
    passphrase: Option<&str>,
) -> Result<PrivateKey, String> {
    let path = resolve_private_key_file(raw_path)?;
    let password = passphrase.map(str::trim).filter(|s| !s.is_empty());
    match load_secret_key(&path, password) {
        Ok(key) => Ok(key),
        Err(err) => {
            if password.is_some()
                && matches!(load_secret_key(&path, None), Err(KeyError::KeyIsEncrypted))
            {
                return Err("私钥密码短语不正确，或无法解密该私钥。".into());
            }
            Err(map_key_load_error(&path, password.is_some(), err))
        }
    }
}

pub fn private_key_needs_passphrase(raw_path: &str) -> Result<bool, String> {
    let path = resolve_private_key_file(raw_path)?;
    match load_secret_key(&path, None) {
        Ok(_) => Ok(false),
        Err(KeyError::KeyIsEncrypted) => Ok(true),
        Err(err) => Err(map_key_load_error(&path, false, err)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::process::Command;

    fn generate_ed25519(path: &Path, passphrase: &str) {
        let status = Command::new("ssh-keygen")
            .args(["-t", "ed25519", "-q", "-f"])
            .arg(path)
            .args(["-N", passphrase])
            .status()
            .expect("ssh-keygen should be available in the test environment");
        assert!(status.success(), "failed to generate a temporary test key");
        let _ = fs::remove_file(path.with_extension("pub"));
        let pub_path = PathBuf::from(format!("{}.pub", path.display()));
        let _ = fs::remove_file(pub_path);
    }

    #[test]
    fn expand_private_key_path_keeps_spaces_and_strips_quotes() {
        let expanded = expand_private_key_path("  \"/tmp/ssh-key-2026-12-19 (1).key\"  ").unwrap();
        assert_eq!(expanded, PathBuf::from("/tmp/ssh-key-2026-12-19 (1).key"));
    }

    #[test]
    fn expand_private_key_path_supports_home_and_dollar_home() {
        let home = home_dir().expect("HOME or USERPROFILE");
        let from_tilde = expand_private_key_path("~/Downloads/ssh-key-2026-12-19 (1).key").unwrap();
        let from_env =
            expand_private_key_path("$HOME/Downloads/ssh-key-2026-12-19 (1).key").unwrap();
        assert_eq!(
            from_tilde,
            home.join("Downloads/ssh-key-2026-12-19 (1).key")
        );
        assert_eq!(from_env, home.join("Downloads/ssh-key-2026-12-19 (1).key"));
    }

    #[test]
    fn load_ssh_private_key_reads_unencrypted_key_with_spaces_in_name() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ssh-key-2026-12-19 (1).key");
        generate_ed25519(&path, "");
        let key = load_ssh_private_key(path.to_str().unwrap(), None).unwrap();
        assert!(!key.is_encrypted());
        assert!(!private_key_needs_passphrase(path.to_str().unwrap()).unwrap());
    }

    #[test]
    fn load_ssh_private_key_requires_and_accepts_passphrase() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("encrypted.key");
        generate_ed25519(&path, "test-passphrase");
        let path_s = path.to_str().unwrap();

        assert!(private_key_needs_passphrase(path_s).unwrap());
        let missing = load_ssh_private_key(path_s, None).unwrap_err();
        assert_eq!(missing, "该私钥已加密，请填写私钥密码短语。");

        let wrong = load_ssh_private_key(path_s, Some("wrong-passphrase")).unwrap_err();
        assert_eq!(wrong, "私钥密码短语不正确，或无法解密该私钥。");

        let key = load_ssh_private_key(path_s, Some("test-passphrase")).unwrap();
        assert!(!key.is_encrypted());
    }

    #[test]
    fn load_ssh_private_key_rejects_missing_file_without_leaking_contents() {
        let err = load_ssh_private_key("/tmp/vps-desk-missing-test.key", None).unwrap_err();
        assert!(err.contains("找不到私钥文件"));
        assert!(!err.contains("BEGIN"));
        assert!(!err.contains("PRIVATE"));
    }
}
