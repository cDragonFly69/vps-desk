import { useState } from "react";
import { buildConnectRequest, validateLoginForm } from "../lib/loginAuth";
import { api } from "../lib/tauri";
import type { ConnectRequest, SavedProfileView, SshAuthMethod } from "../types/api";

interface LoginViewProps {
  profiles: SavedProfileView[];
  connecting: boolean;
  error: string | null;
  onConnect: (req: ConnectRequest) => void;
  onDeleteProfile: (id: string) => void;
}

export function LoginView({
  profiles,
  connecting,
  error,
  onConnect,
  onDeleteProfile,
}: LoginViewProps) {
  const [host, setHost] = useState("");
  const [port, setPort] = useState("22");
  const [username, setUsername] = useState("root");
  const [password, setPassword] = useState("");
  const [rememberPassword, setRememberPassword] = useState(true);
  const [showPassword, setShowPassword] = useState(false);
  const [authMethod, setAuthMethod] = useState<SshAuthMethod>("password");
  const [privateKeyPath, setPrivateKeyPath] = useState("");
  const [privateKeyPassphrase, setPrivateKeyPassphrase] = useState("");
  const [rememberKeyPassphrase, setRememberKeyPassphrase] = useState(false);
  const [showPassphrase, setShowPassphrase] = useState(false);
  const [keyNeedsPassphrase, setKeyNeedsPassphrase] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);
  const [pickingKey, setPickingKey] = useState(false);

  async function inspectSelectedKey(path: string) {
    if (!path.trim()) {
      setKeyNeedsPassphrase(false);
      return;
    }
    try {
      const info = await api.inspectSshPrivateKey(path);
      setKeyNeedsPassphrase(info.needsPassphrase);
    } catch (err) {
      setKeyNeedsPassphrase(false);
      setFormError(String(err));
    }
  }

  async function handlePickKey() {
    setFormError(null);
    setPickingKey(true);
    try {
      const selected = await api.pickSshPrivateKey();
      if (selected) {
        setPrivateKeyPath(selected);
        await inspectSelectedKey(selected);
      }
    } catch (err) {
      setFormError(String(err));
    } finally {
      setPickingKey(false);
    }
  }

  function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    const form = {
      host,
      port,
      username,
      password,
      rememberPassword,
      authMethod,
      privateKeyPath,
      privateKeyPassphrase,
      rememberKeyPassphrase,
    };
    const validationError = validateLoginForm(form);
    if (validationError) {
      setFormError(validationError);
      return;
    }
    if (authMethod === "privateKey" && keyNeedsPassphrase && !privateKeyPassphrase) {
      setFormError("该私钥已加密，请填写私钥密码短语。");
      return;
    }
    setFormError(null);
    onConnect(buildConnectRequest(form));
  }

  function connectSaved(p: SavedProfileView) {
    setHost(p.host);
    setPort(String(p.port));
    setUsername(p.username);
    setAuthMethod(p.authMethod === "privateKey" ? "privateKey" : "password");
    setPrivateKeyPath(p.privateKeyPath || "");
    setFormError(null);

    if (p.authMethod === "privateKey" && p.privateKeyPath) {
      onConnect({
        host: p.host,
        port: p.port,
        username: p.username,
        password: "",
        useSavedPassword: false,
        rememberPassword: false,
        note: p.note,
        authMethod: "privateKey",
        privateKeyPath: p.privateKeyPath,
        privateKeyPassphrase: "",
        useSavedPrivateKey: true,
        useSavedKeyPassphrase: p.hasSavedKeyPassphrase,
        rememberKeyPassphrase: p.hasSavedKeyPassphrase,
      });
      return;
    }

    if (p.hasSavedPassword) {
      onConnect({
        host: p.host,
        port: p.port,
        username: p.username,
        password: "",
        useSavedPassword: true,
        rememberPassword: true,
        note: p.note,
        authMethod: "password",
        privateKeyPath: "",
        privateKeyPassphrase: "",
        useSavedPrivateKey: false,
        useSavedKeyPassphrase: false,
        rememberKeyPassphrase: false,
      });
    }
  }

  const displayError = formError || error;

  return (
    <div className="login-page">
      <div className="login-card">
        <div className="login-brand">
          <div className="brand-mark">VD</div>
          <div>
            <h1>VPS Desk</h1>
            <p>Ubuntu VPS 一键环境部署与安全远程桌面（Windows / macOS）</p>
          </div>
        </div>

        <form onSubmit={handleSubmit} className="login-form">
          <div className="field-row">
            <label className="field grow">
              <span>服务器 IP / 地址</span>
              <input
                type="text"
                value={host}
                onChange={(e) => setHost(e.target.value)}
                placeholder="例如 203.0.113.10"
                required
                disabled={connecting}
              />
            </label>
            <label className="field port-field">
              <span>SSH 端口</span>
              <input
                type="number"
                min={1}
                max={65535}
                value={port}
                onChange={(e) => setPort(e.target.value)}
                disabled={connecting}
              />
            </label>
          </div>

          <label className="field">
            <span>登录用户名</span>
            <input
              type="text"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              placeholder="例如 root 或 ubuntu"
              required
              disabled={connecting}
            />
          </label>

          <div className="auth-method-toggle" role="tablist" aria-label="SSH 登录方式">
            <button
              type="button"
              className={authMethod === "password" ? "auth-method-btn active" : "auth-method-btn"}
              onClick={() => {
                setAuthMethod("password");
                setFormError(null);
              }}
              disabled={connecting}
            >
              密码登录
            </button>
            <button
              type="button"
              className={authMethod === "privateKey" ? "auth-method-btn active" : "auth-method-btn"}
              onClick={() => {
                setAuthMethod("privateKey");
                setFormError(null);
              }}
              disabled={connecting}
            >
              私钥登录
            </button>
          </div>

          {authMethod === "password" ? (
            <>
              <label className="field">
                <span>SSH 登录密码</span>
                <div className="password-input-wrap">
                  <input
                    type={showPassword ? "text" : "password"}
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    placeholder="输入服务器密码"
                    required
                    disabled={connecting}
                  />
                  <button
                    type="button"
                    className="ghost-btn"
                    onClick={() => setShowPassword((v) => !v)}
                  >
                    {showPassword ? "隐藏" : "显示"}
                  </button>
                </div>
              </label>

              <label className="checkbox-row">
                <input
                  type="checkbox"
                  checked={rememberPassword}
                  onChange={(e) => setRememberPassword(e.target.checked)}
                  disabled={connecting}
                />
                <span>将密码安全保存到本机系统钥匙串（Windows 凭据管理器 / macOS Keychain）</span>
              </label>
            </>
          ) : (
            <>
              <label className="field">
                <span>SSH 私钥文件</span>
                <div className="password-input-wrap">
                  <input
                    type="text"
                    value={privateKeyPath}
                    onChange={(e) => {
                      setPrivateKeyPath(e.target.value);
                      setKeyNeedsPassphrase(false);
                    }}
                    onBlur={() => void inspectSelectedKey(privateKeyPath)}
                    placeholder='例如 $HOME/Downloads/ssh-key-2026-12-19 (1).key'
                    disabled={connecting || pickingKey}
                  />
                  <button
                    type="button"
                    className="ghost-btn"
                    onClick={() => void handlePickKey()}
                    disabled={connecting || pickingKey}
                  >
                    {pickingKey ? "选择中…" : "选择文件"}
                  </button>
                </div>
              </label>
              <p className="field-hint">
                支持文件名以 .key 结尾或包含空格的私钥。程序只读取该路径，不会把私钥内容写入应用配置。
              </p>

              <label className="field">
                <span>私钥密码短语{keyNeedsPassphrase ? "（必填）" : "（如有加密请填写）"}</span>
                <div className="password-input-wrap">
                  <input
                    type={showPassphrase ? "text" : "password"}
                    value={privateKeyPassphrase}
                    onChange={(e) => setPrivateKeyPassphrase(e.target.value)}
                    placeholder={keyNeedsPassphrase ? "该私钥已加密，请填写密码短语" : "未加密私钥可留空"}
                    disabled={connecting}
                  />
                  <button
                    type="button"
                    className="ghost-btn"
                    onClick={() => setShowPassphrase((v) => !v)}
                  >
                    {showPassphrase ? "隐藏" : "显示"}
                  </button>
                </div>
              </label>

              <label className="checkbox-row">
                <input
                  type="checkbox"
                  checked={rememberKeyPassphrase}
                  onChange={(e) => setRememberKeyPassphrase(e.target.checked)}
                  disabled={connecting}
                />
                <span>将私钥密码短语保存到本机系统钥匙串（不会保存私钥文件内容）</span>
              </label>
            </>
          )}

          {displayError && <div className="alert error">{displayError}</div>}

          <button type="submit" className="primary-btn full" disabled={connecting}>
            {connecting ? "正在连接并检测服务器…" : "连接服务器"}
          </button>
        </form>

        {profiles.length > 0 && (
          <div className="saved-servers">
            <h2>已保存服务器</h2>
            <div className="saved-list">
              {profiles.map((p) => (
                <div key={p.id} className="saved-item">
                  <button
                    type="button"
                    className="saved-main"
                    disabled={connecting}
                    onClick={() => connectSaved(p)}
                  >
                    <strong>{p.note || p.host}</strong>
                    <small>
                      {p.username}@{p.host}:{p.port}
                      {p.authMethod === "privateKey"
                        ? p.privateKeyPath
                          ? " · 私钥登录"
                          : " · 需选择私钥"
                        : p.hasSavedPassword
                          ? " · 已保存密码"
                          : " · 需输入密码"}
                    </small>
                  </button>
                  <button
                    type="button"
                    className="icon-btn danger"
                    title="移除记录"
                    disabled={connecting}
                    onClick={() => onDeleteProfile(p.id)}
                  >
                    删除
                  </button>
                </div>
              ))}
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
