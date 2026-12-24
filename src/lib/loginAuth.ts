import type { ConnectRequest, SshAuthMethod } from "../types/api";

export interface LoginFormState {
  host: string;
  port: string;
  username: string;
  password: string;
  rememberPassword: boolean;
  authMethod: SshAuthMethod;
  privateKeyPath: string;
  privateKeyPassphrase: string;
  rememberKeyPassphrase: boolean;
}

function stripWrappingQuotes(value: string): string {
  if (value.length >= 2) {
    const first = value[0];
    const last = value[value.length - 1];
    if ((first === '"' && last === '"') || (first === "'" && last === "'")) {
      return value.slice(1, -1).trim();
    }
  }
  return value;
}

export function validateLoginForm(form: LoginFormState): string | null {
  if (!form.host.trim()) {
    return "请填写服务器 IP 或主机地址。";
  }
  const port = Number(form.port);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    return "SSH 端口必须在 1 到 65535 之间。";
  }
  if (!form.username.trim()) {
    return "请填写 SSH 登录用户名。";
  }
  if (form.authMethod === "password") {
    if (!form.password) {
      return "请填写 SSH 登录密码。";
    }
    return null;
  }
  if (!stripWrappingQuotes(form.privateKeyPath.trim())) {
    return "请选择 SSH 私钥文件。";
  }
  return null;
}

export function buildConnectRequest(form: LoginFormState, note = ""): ConnectRequest {
  const parsedPort = Number(form.port) || 22;
  return {
    host: form.host.trim(),
    port: parsedPort,
    username: form.username.trim(),
    password: form.authMethod === "password" ? form.password : "",
    useSavedPassword: false,
    rememberPassword: form.authMethod === "password" ? form.rememberPassword : false,
    note,
    authMethod: form.authMethod,
    privateKeyPath:
      form.authMethod === "privateKey" ? stripWrappingQuotes(form.privateKeyPath.trim()) : "",
    privateKeyPassphrase: form.authMethod === "privateKey" ? form.privateKeyPassphrase : "",
    useSavedPrivateKey: false,
    useSavedKeyPassphrase: false,
    rememberKeyPassphrase:
      form.authMethod === "privateKey" ? form.rememberKeyPassphrase : false,
  };
}
