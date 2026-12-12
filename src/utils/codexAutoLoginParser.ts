export interface ParsedAutoLoginInput {
  email: string;
  password: string;
  totpSecret: string;
}

/**
 * 严格校验 `邮箱----密码----2fakey` 格式（分隔符必须严格为四个 `-`），
 * 并自动移除 2fakey 后的无关字符。
 */
export function parseAutoLoginInput(
  raw: string,
): { ok: true; data: ParsedAutoLoginInput } | { ok: false; error: string } {
  const trimmed = raw.trim();
  if (!trimmed) {
    return { ok: false, error: '请输入账号信息（格式：邮箱----密码----2fakey）' };
  }
  const parts = trimmed.split('----');
  if (parts.length !== 3) {
    return {
      ok: false,
      error: '格式错误：必须严格使用四个连字符（----）分隔，格式为 邮箱----密码----2fakey',
    };
  }
  const [emailRaw, passwordRaw, twofaRaw] = parts;
  if (
    emailRaw.endsWith('-') ||
    passwordRaw.startsWith('-') ||
    passwordRaw.endsWith('-') ||
    twofaRaw.startsWith('-')
  ) {
    return { ok: false, error: '格式错误：分隔符必须严格为四个连字符（----）' };
  }
  const email = emailRaw.trim();
  if (!email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    return { ok: false, error: '格式错误：邮箱格式无效' };
  }
  if (!passwordRaw) {
    return { ok: false, error: '格式错误：密码不能为空' };
  }
  const twofaLeadingTrimmed = twofaRaw.trimStart();
  const match = twofaLeadingTrimmed.match(/^[A-Za-z2-7=]+/);
  const cleaned2fa = (match ? match[0] : '').replace(/=+$/g, '').toUpperCase();
  if (!cleaned2fa || cleaned2fa.length < 13) {
    return { ok: false, error: '格式错误：2FA Key 无效（需为有效的 Base32 密钥）' };
  }
  return {
    ok: true,
    data: {
      email,
      password: passwordRaw,
      totpSecret: cleaned2fa,
    },
  };
}
