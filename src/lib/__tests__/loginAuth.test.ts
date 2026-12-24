import { describe, expect, it } from "vitest";
import { buildConnectRequest, validateLoginForm, type LoginFormState } from "../loginAuth";

const base: LoginFormState = {
  host: "203.0.113.10",
  port: "22",
  username: "ubuntu",
  password: "",
  rememberPassword: true,
  authMethod: "password",
  privateKeyPath: "",
  privateKeyPassphrase: "",
  rememberKeyPassphrase: false,
};

describe("loginAuth", () => {
  it("keeps password login validation and request fields", () => {
    expect(validateLoginForm(base)).toBe("请填写 SSH 登录密码。");
    const req = buildConnectRequest({ ...base, password: "secret" });
    expect(req.authMethod).toBe("password");
    expect(req.password).toBe("secret");
    expect(req.username).toBe("ubuntu");
    expect(req.privateKeyPath).toBe("");
    expect(req.rememberPassword).toBe(true);
  });

  it("accepts private key login with ubuntu and filenames that contain spaces", () => {
    const form: LoginFormState = {
      ...base,
      authMethod: "privateKey",
      privateKeyPath: '  "/home/ubuntu/Downloads/ssh-key-2026-12-19 (1).key"  ',
      privateKeyPassphrase: "optional-phrase",
      rememberKeyPassphrase: true,
    };
    expect(validateLoginForm({ ...form, privateKeyPath: "" })).toBe("请选择 SSH 私钥文件。");
    expect(validateLoginForm(form)).toBeNull();

    const req = buildConnectRequest(form);
    expect(req.authMethod).toBe("privateKey");
    expect(req.username).toBe("ubuntu");
    expect(req.password).toBe("");
    expect(req.privateKeyPath).toBe("/home/ubuntu/Downloads/ssh-key-2026-12-19 (1).key");
    expect(req.privateKeyPassphrase).toBe("optional-phrase");
    expect(req.rememberPassword).toBe(false);
    expect(req.rememberKeyPassphrase).toBe(true);
  });
});
