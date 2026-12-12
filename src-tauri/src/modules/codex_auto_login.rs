//! Automated incognito Chromium (CDP) login for ChatGPT / Codex OAuth.
//!
//! Input format is strictly `email----password----2fakey` (4 hyphens per separator).
//! Launches a local Chromium-family browser in incognito mode with an isolated
//! temporary profile directory, drives the OpenAI OAuth login form (including
//! automatic switching from Email OTP to Password login when prompted), computes
//! 6-digit TOTP codes from the 2FA key, and lets `codex_oauth` capture the
//! loopback callback and save the account to the account list.

use crate::models::codex::CodexAccount;
use crate::modules::{authorization_browser, codex_oauth, logger};
use futures_util::{SinkExt, StreamExt};
use ring::hmac;
use serde::{Deserialize, Serialize};
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tauri::{AppHandle, Emitter};
use tokio_tungstenite::tungstenite::Message;

const AUTO_LOGIN_PROGRESS_EVENT: &str = "codex:auto-login-progress";
const CDP_CONNECT_TIMEOUT: Duration = Duration::from_secs(20);
const AUTO_LOGIN_TIMEOUT: Duration = Duration::from_secs(180);
const POLL_INTERVAL: Duration = Duration::from_millis(550);

static ACTIVE_CANCEL: Mutex<Option<Arc<AtomicBool>>> = Mutex::new(None);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedAutoLoginCredentials {
    pub email: String,
    pub password: String,
    pub totp_secret: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CodexAutoLoginProgressEvent {
    pub stage: String,
    pub message: String,
}

fn emit_progress(app: &AppHandle, stage: &str, message: &str) {
    let _ = app.emit(
        AUTO_LOGIN_PROGRESS_EVENT,
        CodexAutoLoginProgressEvent {
            stage: stage.to_string(),
            message: message.to_string(),
        },
    );
}

/// Parse strict `email----password----2fakey` input.
/// Separator must be exact 4 hyphens (`----`). Trailing irrelevant chars after `2fakey` are stripped.
pub fn parse_credentials(raw: &str) -> Result<ParsedAutoLoginCredentials, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("请输入账号信息（格式：邮箱----密码----2fakey）".to_string());
    }

    let parts: Vec<&str> = trimmed.split("----").collect();
    if parts.len() != 3 {
        return Err("格式错误：必须严格使用四个连字符（----）分隔，格式为 邮箱----密码----2fakey".to_string());
    }

    let email_raw = parts[0];
    let password_raw = parts[1];
    let twofa_raw = parts[2];

    if email_raw.ends_with('-')
        || password_raw.starts_with('-')
        || password_raw.ends_with('-')
        || twofa_raw.starts_with('-')
    {
        return Err("格式错误：分隔符必须严格为四个连字符（----）".to_string());
    }

    let email = email_raw.trim();
    if email.is_empty()
        || !email.contains('@')
        || !email.split('@').nth(1).is_some_and(|domain| domain.contains('.'))
        || email.chars().any(|c| c.is_whitespace())
    {
        return Err("格式错误：邮箱格式无效".to_string());
    }

    if password_raw.is_empty() {
        return Err("格式错误：密码不能为空".to_string());
    }

    let totp_secret = clean_base32_secret(twofa_raw)?;

    Ok(ParsedAutoLoginCredentials {
        email: email.to_string(),
        password: password_raw.to_string(),
        totp_secret,
    })
}

/// Strip leading whitespace and trailing irrelevant characters after the Base32 2FA key.
fn clean_base32_secret(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim_start();
    let token: String = trimmed
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '=')
        .filter(|c| *c != '=')
        .map(|c| c.to_ascii_uppercase())
        .collect();

    if token.is_empty() {
        return Err("格式错误：2FA Key 不能为空".to_string());
    }

    let decoded = decode_base32(&token)?;
    if decoded.len() < 8 {
        return Err("格式错误：2FA Key 长度不足或不是有效的 Base32 密钥".to_string());
    }

    Ok(token)
}

fn decode_base32(input: &str) -> Result<Vec<u8>, String> {
    let mut buffer: u32 = 0;
    let mut bits_left: u8 = 0;
    let mut out = Vec::with_capacity((input.len() * 5) / 8);

    for ch in input.chars() {
        if ch == '=' {
            break;
        }
        let val: u32 = match ch {
            'A'..='Z' => (ch as u32) - ('A' as u32),
            'a'..='z' => (ch as u32) - ('a' as u32),
            '2'..='7' => (ch as u32) - ('2' as u32) + 26,
            _ => {
                return Err(format!("格式错误：2FA Key 包含无效 Base32 字符 '{ch}'"));
            }
        };
        buffer = (buffer << 5) | val;
        bits_left += 5;
        if bits_left >= 8 {
            bits_left -= 8;
            out.push(((buffer >> bits_left) & 0xff) as u8);
        }
    }

    Ok(out)
}

fn generate_totp_at(secret: &str, unix_secs: u64) -> Result<String, String> {
    let key_bytes = decode_base32(secret)?;
    let counter = (unix_secs / 30).to_be_bytes();
    let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, &key_bytes);
    let tag = hmac::sign(&key, &counter);
    let digest = tag.as_ref();
    let offset = (digest[digest.len() - 1] & 0x0f) as usize;
    let binary = (((digest[offset] & 0x7f) as u32) << 24)
        | ((digest[offset + 1] as u32) << 16)
        | ((digest[offset + 2] as u32) << 8)
        | (digest[offset + 3] as u32);
    let code = binary % 1_000_000;
    Ok(format!("{code:06}"))
}

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

struct BrowserGuard {
    child: Child,
    _profile_dir: tempfile::TempDir,
}

impl Drop for BrowserGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn allocate_cdp_port() -> Result<u16, String> {
    let listener = TcpListener::bind(("127.0.0.1", 0))
        .map_err(|e| format!("无法分配本地 CDP 调试端口: {e}"))?;
    let port = listener
        .local_addr()
        .map_err(|e| format!("无法读取本地 CDP 调试端口: {e}"))?
        .port();
    Ok(port)
}

fn launch_incognito_chromium(
    browser_id: &str,
    executable: &PathBuf,
    cdp_port: u16,
    auth_url: &str,
    proxy_url: Option<&str>,
) -> Result<BrowserGuard, String> {
    let profile_dir = tempfile::Builder::new()
        .prefix("cockpit-auto-login-")
        .tempdir()
        .map_err(|e| format!("创建临时无痕浏览器目录失败: {e}"))?;

    let mut cmd = Command::new(executable);
    cmd.arg(format!("--remote-debugging-port={cdp_port}"))
        .arg(format!("--user-data-dir={}", profile_dir.path().display()))
        .arg(if browser_id == "edge" { "--inprivate" } else { "--incognito" })
        .arg("--new-window")
        .arg("--no-first-run")
        .arg("--no-default-browser-check");

    if let Some(proxy) = proxy_url.filter(|p| !p.trim().is_empty()) {
        cmd.arg(format!("--proxy-server={}", proxy.trim()));
    }

    cmd.arg(auth_url)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    let child = cmd
        .spawn()
        .map_err(|e| format!("启动无痕浏览器失败 ({}): {e}", executable.display()))?;

    Ok(BrowserGuard {
        child,
        _profile_dir: profile_dir,
    })
}

#[derive(Debug, Deserialize)]
struct CdpTarget {
    #[serde(default)]
    r#type: String,
    #[serde(default)]
    url: String,
    #[serde(rename = "webSocketDebuggerUrl")]
    web_socket_debugger_url: Option<String>,
}

async fn wait_for_cdp_ws_url(cdp_port: u16, cancel: &AtomicBool) -> Result<String, String> {
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(2))
        .build()
        .map_err(|e| format!("创建本地 CDP 客户端失败: {e}"))?;
    let endpoint = format!("http://127.0.0.1:{cdp_port}/json/list");
    let deadline = Instant::now() + CDP_CONNECT_TIMEOUT;

    while Instant::now() < deadline {
        if cancel.load(Ordering::Relaxed) {
            return Err("已取消自动登录".to_string());
        }
        if let Ok(resp) = client.get(&endpoint).send().await {
            if let Ok(targets) = resp.json::<Vec<CdpTarget>>().await {
                if let Some(ws) = targets
                    .into_iter()
                    .find(|t| t.r#type == "page" && t.web_socket_debugger_url.is_some())
                    .and_then(|t| t.web_socket_debugger_url)
                {
                    return Ok(ws);
                }
            }
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }

    Err("等待无痕浏览器 CDP 调试端口就绪超时".to_string())
}

type CdpWs = tokio_tungstenite::WebSocketStream<
    tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
>;

async fn cdp_eval(
    ws: &mut CdpWs,
    next_id: &mut u64,
    expression: &str,
) -> Result<serde_json::Value, String> {
    *next_id += 1;
    let req_id = *next_id;
    let payload = serde_json::json!({
        "id": req_id,
        "method": "Runtime.evaluate",
        "params": {
            "expression": expression,
            "returnByValue": true,
            "awaitPromise": true,
        }
    });
    ws.send(Message::Text(payload.to_string().into()))
        .await
        .map_err(|e| format!("CDP 发送指令失败: {e}"))?;

    let read_deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < read_deadline {
        let msg = tokio::time::timeout(Duration::from_secs(5), ws.next())
            .await
            .map_err(|_| "CDP 执行脚本超时".to_string())?
            .ok_or_else(|| "无痕浏览器调试连接已断开".to_string())?
            .map_err(|e| format!("CDP 读取响应失败: {e}"))?;

        if let Message::Text(text) = msg {
            if let Ok(val) = serde_json::from_str::<serde_json::Value>(&text) {
                if val.get("id").and_then(|v| v.as_u64()) == Some(req_id) {
                    if let Some(err) = val.get("error") {
                        return Err(format!("CDP 脚本错误: {err}"));
                    }
                    return Ok(val
                        .pointer("/result/result/value")
                        .cloned()
                        .unwrap_or(serde_json::Value::Null));
                }
            }
        }
    }
    Err("CDP 等待脚本返回超时".to_string())
}

#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct PageProbe {
    url: String,
    has_email_input: bool,
    has_password_input: bool,
    has_otp_input: bool,
    has_password_switch: bool,
    has_consent_button: bool,
    has_captcha: bool,
    error_text: Option<String>,
}

const PROBE_JS: &str = r#"(() => {
  const visible = (el) => {
    if (!el) return false;
    const style = window.getComputedStyle(el);
    if (style.display === 'none' || style.visibility === 'hidden' || style.opacity === '0') return false;
    const r = el.getBoundingClientRect();
    return r.width > 0 && r.height > 0;
  };
  const qv = (sel) => Array.from(document.querySelectorAll(sel)).find(visible) || null;
  const emailEl = qv('input[type="email"], input[name="email"], input[name="username"], input[autocomplete="email"], input[autocomplete="username"]');
  const passEl = qv('input[type="password"]');
  const otpEl = qv('input[autocomplete="one-time-code"], input[name="code"], input[inputmode="numeric"], input[id*="code" i]');
  const bodyText = (document.body && document.body.innerText) ? document.body.innerText : '';
  const switchBtn = Array.from(document.querySelectorAll('button, a, [role="button"]')).find((el) => {
    if (!visible(el)) return false;
    const t = (el.innerText || el.textContent || '').trim();
    const tid = el.getAttribute('data-testid') || '';
    return /log\s*in\s*with\s*password|use\s*password|enter\s*password|switch\s*to\s*password|password\s*instead|密码登录|使用密码/i.test(t)
      || /password/i.test(tid);
  });
  const consentBtn = Array.from(document.querySelectorAll('button')).find((el) => {
    if (!visible(el) || el.disabled) return false;
    const t = (el.innerText || el.textContent || '').trim();
    const tid = el.getAttribute('data-testid') || '';
    return /^(allow|authorize|accept|continue|同意|授权|允许|继续)$/i.test(t) || /allow|authorize/i.test(tid);
  });
  const hasCaptcha = Boolean(
    qv('iframe[src*="turnstile"], iframe[src*="arkose"], iframe[src*="recaptcha"], iframe[src*="hcaptcha"], [class*="cf-turnstile"]')
    || /verify you are human|just a moment|checking your browser|人机验证/i.test(bodyText)
  );
  const errEl = qv('[role="alert"], [class*="error" i], [data-testid*="error" i]');
  const errorText = errEl ? (errEl.innerText || '').trim().slice(0, 160) : null;
  return {
    url: window.location.href || '',
    hasEmailInput: Boolean(emailEl),
    hasPasswordInput: Boolean(passEl),
    hasOtpInput: Boolean(otpEl),
    hasPasswordSwitch: Boolean(switchBtn),
    hasConsentButton: Boolean(consentBtn),
    hasCaptcha,
    errorText: errorText || null,
  };
})()"#;

fn build_fill_and_submit_js(kind: &str, value: &str) -> Result<String, String> {
    let val_json = serde_json::to_string(value).map_err(|e| e.to_string())?;
    let selector = match kind {
        "email" => "input[type=\"email\"], input[name=\"email\"], input[name=\"username\"], input[autocomplete=\"email\"], input[autocomplete=\"username\"]",
        "password" => "input[type=\"password\"]",
        "otp" => "input[autocomplete=\"one-time-code\"], input[name=\"code\"], input[inputmode=\"numeric\"], input[id*=\"code\" i]",
        _ => return Err("unknown input kind".to_string()),
    };
    Ok(format!(
        r#"(() => {{
  const visible = (el) => {{
    if (!el) return false;
    const style = window.getComputedStyle(el);
    if (style.display === 'none' || style.visibility === 'hidden') return false;
    const r = el.getBoundingClientRect();
    return r.width > 0 && r.height > 0;
  }};
  const input = Array.from(document.querySelectorAll({sel})).find(visible);
  if (!input) return false;
  input.focus();
  const setter = Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, 'value').set;
  setter.call(input, {val});
  input.dispatchEvent(new Event('input', {{ bubbles: true }}));
  input.dispatchEvent(new Event('change', {{ bubbles: true }}));
  const form = input.closest('form');
  const btn = (form && Array.from(form.querySelectorAll('button[type="submit"], button')).find(b => visible(b) && !b.disabled))
    || Array.from(document.querySelectorAll('button[type="submit"], button')).find(b => visible(b) && !b.disabled && /continue|next|submit|verify|log\s*in|sign\s*in|继续|下一步|登录|验证/i.test((b.innerText || '').trim()));
  if (btn) {{
    btn.click();
  }} else if (form && typeof form.requestSubmit === 'function') {{
    form.requestSubmit();
  }}
  return true;
}})()"#,
        sel = serde_json::to_string(selector).map_err(|e| e.to_string())?,
        val = val_json,
    ))
}

const CLICK_PASSWORD_SWITCH_JS: &str = r#"(() => {
  const visible = (el) => {
    if (!el) return false;
    const style = window.getComputedStyle(el);
    if (style.display === 'none' || style.visibility === 'hidden') return false;
    const r = el.getBoundingClientRect();
    return r.width > 0 && r.height > 0;
  };
  const btn = Array.from(document.querySelectorAll('button, a, [role="button"]')).find((el) => {
    if (!visible(el)) return false;
    const t = (el.innerText || el.textContent || '').trim();
    const tid = el.getAttribute('data-testid') || '';
    return /log\s*in\s*with\s*password|use\s*password|enter\s*password|switch\s*to\s*password|password\s*instead|密码登录|使用密码/i.test(t)
      || /password/i.test(tid);
  });
  if (!btn) return false;
  btn.click();
  return true;
})()"#;

const CLICK_CONSENT_JS: &str = r#"(() => {
  const visible = (el) => {
    if (!el) return false;
    const style = window.getComputedStyle(el);
    if (style.display === 'none' || style.visibility === 'hidden') return false;
    const r = el.getBoundingClientRect();
    return r.width > 0 && r.height > 0;
  };
  const btn = Array.from(document.querySelectorAll('button')).find((el) => {
    if (!visible(el) || el.disabled) return false;
    const t = (el.innerText || el.textContent || '').trim();
    const tid = el.getAttribute('data-testid') || '';
    return /^(allow|authorize|accept|continue|同意|授权|允许|继续)$/i.test(t) || /allow|authorize/i.test(tid);
  });
  if (!btn) return false;
  btn.click();
  return true;
})()"#;

pub fn cancel_auto_login() {
    if let Ok(guard) = ACTIVE_CANCEL.lock() {
        if let Some(flag) = guard.as_ref() {
            flag.store(true, Ordering::Relaxed);
        }
    }
}

pub async fn run_auto_login(
    app: AppHandle,
    raw_credentials: String,
    proxy_url: Option<String>,
) -> Result<(codex_oauth::CodexOAuthCompletion, ParsedAutoLoginCredentials), String> {
    let creds = parse_credentials(&raw_credentials)?;
    let (browser_id, executable) = authorization_browser::find_chromium_browser_executable()
        .ok_or_else(|| "未检测到本机 Chrome / Edge / Brave / Chromium 等浏览器，无法启动无痕自动登录".to_string())?;

    let cancel = Arc::new(AtomicBool::new(false));
    {
        let mut active = ACTIVE_CANCEL.lock().map_err(|_| "自动登录状态锁异常".to_string())?;
        if let Some(prev) = active.replace(cancel.clone()) {
            prev.store(true, Ordering::Relaxed);
        }
    }

    struct CancelReset;
    impl Drop for CancelReset {
        fn drop(&mut self) {
            if let Ok(mut active) = ACTIVE_CANCEL.lock() {
                *active = None;
            }
        }
    }
    let _cancel_reset = CancelReset;

    emit_progress(&app, "starting", "正在启动本地 OAuth 监听与无痕浏览器…");
    let start_res = codex_oauth::start_oauth_login(app.clone(), proxy_url, None).await?;
    let login_id = start_res.login_id.clone();

    struct OAuthCleanup {
        login_id: String,
        completed: bool,
    }
    impl Drop for OAuthCleanup {
        fn drop(&mut self) {
            if !self.completed {
                let _ = codex_oauth::cancel_oauth_flow_for(Some(&self.login_id));
            }
        }
    }
    let mut oauth_cleanup = OAuthCleanup {
        login_id: login_id.clone(),
        completed: false,
    };

    let browser_proxy = codex_oauth::pending_browser_proxy(&login_id)?;
    let cdp_port = allocate_cdp_port()?;
    let mut browser_guard = launch_incognito_chromium(
        &browser_id,
        &executable,
        cdp_port,
        &start_res.auth_url,
        browser_proxy.as_deref(),
    )?;

    let ws_url = wait_for_cdp_ws_url(cdp_port, &cancel).await?;
    let (mut ws, _) = tokio_tungstenite::connect_async(&ws_url)
        .await
        .map_err(|e| format!("连接无痕浏览器 CDP 失败: {e}"))?;

    let mut next_id: u64 = 0;
    let deadline = Instant::now() + AUTO_LOGIN_TIMEOUT;

    let mut email_submitted_at: Option<Instant> = None;
    let mut switch_clicked_at: Option<Instant> = None;
    let mut otp_without_switch_since: Option<Instant> = None;
    let mut password_submitted_at: Option<Instant> = None;
    let mut totp_submitted_at: Option<Instant> = None;
    let mut consent_clicked_at: Option<Instant> = None;
    let mut notified_manual = false;

    while Instant::now() < deadline {
        if cancel.load(Ordering::Relaxed) {
            return Err("已取消自动登录".to_string());
        }
        if codex_oauth::has_callback_code(&login_id) {
            break;
        }
        if let Ok(Some(status)) = browser_guard.child.try_wait() {
            if codex_oauth::has_callback_code(&login_id) {
                break;
            }
            return Err(format!("无痕浏览器在完成授权前已关闭 (exit: {status})"));
        }

        if let Ok(val) = cdp_eval(&mut ws, &mut next_id, PROBE_JS).await {
            if let Ok(probe) = serde_json::from_value::<PageProbe>(val) {
                if probe.has_captcha {
                    if !notified_manual {
                        notified_manual = true;
                        emit_progress(
                            &app,
                            "waiting_manual",
                            "检测到人机验证，请在打开的无痕浏览器窗口中完成验证…",
                        );
                    }
                    tokio::time::sleep(POLL_INTERVAL).await;
                    continue;
                }

                // 1. Email page
                if probe.has_email_input && !probe.has_password_input {
                    let can_submit = email_submitted_at
                        .map_or(true, |t| t.elapsed() > Duration::from_secs(4));
                    if can_submit {
                        emit_progress(&app, "email", "正在自动填入邮箱…");
                        let js = build_fill_and_submit_js("email", &creds.email)?;
                        if cdp_eval(&mut ws, &mut next_id, &js).await.is_ok() {
                            email_submitted_at = Some(Instant::now());
                            notified_manual = false;
                        }
                    }
                }
                // 2. Password page
                else if probe.has_password_input {
                    otp_without_switch_since = None;
                    let can_submit = password_submitted_at
                        .map_or(true, |t| t.elapsed() > Duration::from_secs(5));
                    if can_submit {
                        emit_progress(&app, "password", "正在自动填入密码…");
                        let js = build_fill_and_submit_js("password", &creds.password)?;
                        if cdp_eval(&mut ws, &mut next_id, &js).await.is_ok() {
                            password_submitted_at = Some(Instant::now());
                            notified_manual = false;
                        }
                    }
                }
                // 3. OTP page (either Email OTP before password, or 2FA TOTP after password)
                else if probe.has_otp_input {
                    let on_email_otp = password_submitted_at.is_none()
                        && (probe.has_password_switch || probe.url.contains("email-verification"));
                    if on_email_otp {
                        if probe.has_password_switch {
                            let can_switch = switch_clicked_at
                                .map_or(true, |t| t.elapsed() > Duration::from_secs(3));
                            if can_switch {
                                emit_progress(
                                    &app,
                                    "switching_to_password",
                                    "检测到邮箱验证页，正在自动切换为密码登录…",
                                );
                                if cdp_eval(&mut ws, &mut next_id, CLICK_PASSWORD_SWITCH_JS)
                                    .await
                                    .is_ok()
                                {
                                    switch_clicked_at = Some(Instant::now());
                                }
                            }
                        } else {
                            let since = *otp_without_switch_since.get_or_insert_with(Instant::now);
                            if since.elapsed() > Duration::from_secs(5) && !notified_manual {
                                notified_manual = true;
                                emit_progress(
                                    &app,
                                    "waiting_manual",
                                    "当前邮箱验证页未提供密码登录切换入口，请在无痕窗口中手动完成…",
                                );
                            }
                        }
                    } else {
                        // 2FA TOTP step
                        let can_submit = totp_submitted_at
                            .map_or(true, |t| t.elapsed() > Duration::from_secs(6));
                        if can_submit {
                            let now = current_unix_secs();
                            let remaining = 30 - (now % 30);
                            if remaining <= 2 {
                                tokio::time::sleep(Duration::from_secs(remaining + 1)).await;
                            }
                            let code = generate_totp_at(&creds.totp_secret, current_unix_secs())?;
                            emit_progress(&app, "totp", "正在自动生成并填入 2FA 验证码…");
                            let js = build_fill_and_submit_js("otp", &code)?;
                            if cdp_eval(&mut ws, &mut next_id, &js).await.is_ok() {
                                totp_submitted_at = Some(Instant::now());
                                notified_manual = false;
                            }
                        }
                    }
                }
                // 4. Consent / Authorize screen
                else if probe.has_consent_button
                    && (probe.url.contains("auth.openai.com") || probe.url.contains("chatgpt.com"))
                {
                    let can_click = consent_clicked_at
                        .map_or(true, |t| t.elapsed() > Duration::from_secs(4));
                    if can_click {
                        emit_progress(&app, "consent", "正在确认授权…");
                        if cdp_eval(&mut ws, &mut next_id, CLICK_CONSENT_JS).await.is_ok() {
                            consent_clicked_at = Some(Instant::now());
                        }
                    }
                }

                if let Some(err) = probe.error_text {
                    logger::log_warn(&format!("Codex 自动登录页面提示: {err}"));
                }
            }
        }

        tokio::time::sleep(POLL_INTERVAL).await;
    }

    if !codex_oauth::has_callback_code(&login_id) {
        return Err("自动登录超时，未收到 OpenAI OAuth 回调".to_string());
    }

    emit_progress(&app, "exchanging", "授权成功，正在保存账号到列表…");
    let completion = codex_oauth::complete_oauth_login(&login_id).await?;
    oauth_cleanup.completed = true;
    drop(browser_guard);
    Ok((completion, creds))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_credentials_strict_four_hyphens_and_cleans_trailing_2fa_noise() {
        let parsed = parse_credentials(
            "  alice@example.com----P@ssw0rd!----jbswy3dpehpk3pxp  备注信息 2026\n",
        )
        .unwrap();
        assert_eq!(parsed.email, "alice@example.com");
        assert_eq!(parsed.password, "P@ssw0rd!");
        assert_eq!(parsed.totp_secret, "JBSWY3DPEHPK3PXP");
    }

    #[test]
    fn parse_credentials_rejects_wrong_hyphen_counts_and_extra_segments() {
        for bad in [
            "",
            "alice@example.com---pass----JBSWY3DPEHPK3PXP",
            "alice@example.com-----pass----JBSWY3DPEHPK3PXP",
            "alice@example.com----pass---JBSWY3DPEHPK3PXP",
            "alice@example.com----pass----JBSWY3DPEHPK3PXP----extra",
            "alice@example.com----pass",
            "not-an-email----pass----JBSWY3DPEHPK3PXP",
            "alice@example.com--------JBSWY3DPEHPK3PXP",
            "alice@example.com----pass----INVALID189!",
        ] {
            assert!(parse_credentials(bad).is_err(), "expected error for: {bad}");
        }
    }

    #[test]
    fn generate_totp_matches_rfc6238_sha1_vector() {
        // RFC 6238 test secret "12345678901234567890" in Base32 is GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ
        // At t = 59s (step = 1), 6-digit TOTP is 287082.
        let code = generate_totp_at("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", 59).unwrap();
        assert_eq!(code, "287082");
    }
}
