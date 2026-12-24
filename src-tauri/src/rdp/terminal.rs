use regex::Regex;
use std::sync::OnceLock;

pub fn ssh_cli_args(
    host: &str,
    port: u16,
    username: &str,
    identity_file: Option<&str>,
) -> Result<Vec<String>, String> {
    static HOST_RE: OnceLock<Regex> = OnceLock::new();
    static USER_RE: OnceLock<Regex> = OnceLock::new();

    let host_re = HOST_RE.get_or_init(|| Regex::new(r"^[A-Za-z0-9._:\-\[\]]{1,253}$").unwrap());
    let user_re = USER_RE.get_or_init(|| Regex::new(r"^[a-zA-Z_][a-zA-Z0-9_.-]{0,31}$").unwrap());

    let h = host.trim();
    let u = username.trim();
    if !host_re.is_match(h) || port == 0 {
        return Err("无效的服务器地址或端口。".into());
    }
    if !user_re.is_match(u) {
        return Err("无效的 SSH 用户名。".into());
    }
    let mut args = Vec::new();
    if let Some(path) = identity_file.map(str::trim).filter(|p| !p.is_empty()) {
        if path.contains('\0') {
            return Err("无效的 SSH 私钥路径。".into());
        }
        args.push("-i".to_string());
        args.push(path.to_string());
    }
    args.push("-p".to_string());
    args.push(port.to_string());
    args.push(format!("{u}@{h}"));
    Ok(args)
}

#[cfg(any(test, target_os = "windows", target_os = "macos"))]
fn quote_cli_arg(value: &str) -> String {
    if value
        .chars()
        .any(|c| c.is_whitespace() || matches!(c, '"' | '\'' | '&' | '|' | '<' | '>' | '^'))
    {
        format!("\"{}\"", value.replace('"', "\\\""))
    } else {
        value.to_string()
    }
}

#[cfg(any(test, target_os = "windows", target_os = "macos"))]
fn join_ssh_command(args: &[String]) -> String {
    let mut parts = vec!["ssh".to_string()];
    parts.extend(args.iter().map(|arg| quote_cli_arg(arg)));
    parts.join(" ")
}

pub fn launch_ssh_terminal(
    host: &str,
    port: u16,
    username: &str,
    identity_file: Option<&str>,
) -> Result<(), String> {
    let args = ssh_cli_args(host, port, username, identity_file)?;

    #[cfg(target_os = "windows")]
    {
        if std::process::Command::new("wt.exe")
            .arg("ssh")
            .args(&args)
            .spawn()
            .is_ok()
        {
            return Ok(());
        }
        let cmd_str = join_ssh_command(&args);
        std::process::Command::new("cmd.exe")
            .args([
                "/C",
                "start",
                "powershell.exe",
                "-NoExit",
                "-Command",
                &cmd_str,
            ])
            .spawn()
            .map_err(|e| format!("无法打开 SSH 终端：{e}"))?;
        Ok(())
    }

    #[cfg(target_os = "macos")]
    {
        let ssh_cmd = format!("/usr/bin/{}", join_ssh_command(&args));
        let literal = format!("\"{}\"", ssh_cmd.replace('\\', "\\\\").replace('"', "\\\""));
        let status = std::process::Command::new("/usr/bin/osascript")
            .args([
                "-e",
                "tell application \"Terminal\"",
                "-e",
                "activate",
                "-e",
                &format!("do script {literal}"),
                "-e",
                "end tell",
            ])
            .status()
            .map_err(|e| format!("无法打开 macOS 终端：{e}"))?;
        if !status.success() {
            return Err("打开 macOS 终端失败。".into());
        }
        Ok(())
    }

    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        let _ = args;
        Err("当前系统暂不支持一键打开本机终端。".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ssh_command_args_include_port_and_target_without_password() {
        let args = ssh_cli_args("203.0.113.10", 2222, "work", None).unwrap();
        assert_eq!(args, vec!["-p", "2222", "work@203.0.113.10"]);
        assert!(ssh_cli_args("bad host", 22, "work", None).is_err());
        assert!(ssh_cli_args("203.0.113.10", 22, "bad\nuser", None).is_err());
    }

    #[test]
    fn ssh_command_args_include_identity_file_with_spaces() {
        let args = ssh_cli_args(
            "203.0.113.10",
            22,
            "ubuntu",
            Some("/tmp/ssh-key-2026-12-19 (1).key"),
        )
        .unwrap();
        assert_eq!(
            args,
            vec![
                "-i",
                "/tmp/ssh-key-2026-12-19 (1).key",
                "-p",
                "22",
                "ubuntu@203.0.113.10"
            ]
        );
        let rendered = join_ssh_command(&args);
        assert!(rendered.contains("\"/tmp/ssh-key-2026-12-19 (1).key\""));
        assert!(!rendered.to_lowercase().contains("password"));
    }
}
