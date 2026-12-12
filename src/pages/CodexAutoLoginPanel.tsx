import { useEffect, useState } from 'react';
import { listen } from '@tauri-apps/api/event';
import { KeyRound, RefreshCw, ShieldCheck, X } from 'lucide-react';
import * as codexService from '../services/codexService';
import type { CodexAccount } from '../types/codex';
import { parseAutoLoginInput } from '../utils/codexAutoLoginParser';

interface CodexAutoLoginPanelProps {
  disabled?: boolean;
  onSuccess: (account: CodexAccount) => Promise<void>;
  onError: (message: string) => void;
  onStatusClear: () => void;
}

export function CodexAutoLoginPanel({
  disabled = false,
  onSuccess,
  onError,
  onStatusClear,
}: CodexAutoLoginPanelProps) {
  const [rawInput, setRawInput] = useState('');
  const [proxyInput, setProxyInput] = useState('');
  const [running, setRunning] = useState(false);
  const [cancelling, setCancelling] = useState(false);
  const [stageMessage, setStageMessage] = useState('');
  const [stageCode, setStageCode] = useState('');
  const [validationError, setValidationError] = useState<string | null>(null);

  useEffect(() => {
    let disposed = false;
    let unlisten: (() => void) | null = null;
    void listen<codexService.CodexAutoLoginProgressEvent>('codex:auto-login-progress', (event) => {
      if (disposed) return;
      setStageCode(event.payload.stage);
      setStageMessage(event.payload.message);
    }).then((fn) => {
      if (disposed) {
        fn();
      } else {
        unlisten = fn;
      }
    });
    return () => {
      disposed = true;
      if (unlisten) unlisten();
    };
  }, []);

  const handleStart = async () => {
    onStatusClear();
    const parsed = parseAutoLoginInput(rawInput);
    if (!parsed.ok) {
      setValidationError(parsed.error);
      return;
    }
    setValidationError(null);
    setRunning(true);
    setCancelling(false);
    setStageCode('starting');
    setStageMessage('正在启动无痕浏览器…');
    try {
      const account = await codexService.startCodexAutoLogin(
        rawInput,
        proxyInput.trim() || undefined,
      );
      setRawInput('');
      setStageCode('completed');
      setStageMessage(`已成功登录并添加到账号列表：${account.email}`);
      await onSuccess(account);
    } catch (error) {
      const msg = String(error).replace(/^Error:\s*/, '');
      setStageCode('error');
      setStageMessage('');
      onError(msg);
    } finally {
      setRunning(false);
      setCancelling(false);
    }
  };

  const handleCancel = async () => {
    setCancelling(true);
    try {
      await codexService.cancelCodexAutoLogin();
    } catch {
      // ignore cancel errors
    }
  };

  return (
    <div className="add-section">
      <p className="section-desc">
        粘贴 <code>邮箱----密码----2fakey</code>，自动启动本机无痕浏览器完成登录并添加到账号列表（不会自动启动 Codex 客户端）。
      </p>

      <div className="oauth-link">
        <label>账号凭据（邮箱----密码----2fakey）</label>
        <div className="oauth-url-box oauth-manual-input">
          <input
            type="text"
            value={rawInput}
            onChange={(e) => {
              setRawInput(e.target.value);
              if (validationError) setValidationError(null);
            }}
            onKeyDown={(e) => {
              if (e.key === 'Enter' && !running && !disabled) {
                e.preventDefault();
                void handleStart();
              }
            }}
            placeholder="example@domain.com----YourPassword----JBSWY3DPEHPK3PXP"
            disabled={running || disabled}
            autoComplete="off"
            spellCheck={false}
          />
        </div>
        {validationError && (
          <span className="codex-account-note-field-error">{validationError}</span>
        )}
        <small style={{ color: 'var(--text-muted)', fontSize: '12px' }}>
          分隔符必须严格为四个连字符（----）；2FA Key 后的空格或备注字符会自动移除；遇到邮箱验证时会自动尝试切换为密码登录。
        </small>
      </div>

      <div className="oauth-link">
        <label>无痕浏览器代理（可选，例如 http://127.0.0.1:7890 或 socks5://127.0.0.1:7890）</label>
        <div className="oauth-url-box oauth-manual-input">
          <input
            type="text"
            value={proxyInput}
            onChange={(e) => setProxyInput(e.target.value)}
            placeholder="留空则使用系统默认网络"
            disabled={running || disabled}
            autoComplete="off"
            spellCheck={false}
          />
        </div>
      </div>

      {running && stageMessage && (
        <div
          className={`add-feedback ${stageCode === 'waiting_manual' ? 'warning' : 'info'}`}
          style={{ display: 'flex', alignItems: 'center', gap: '8px' }}
        >
          {stageCode === 'waiting_manual' ? (
            <ShieldCheck size={16} />
          ) : (
            <RefreshCw size={16} className="loading-spinner" />
          )}
          <span>{stageMessage}</span>
        </div>
      )}

      <div style={{ display: 'flex', gap: '8px', marginTop: '8px' }}>
        <button
          type="button"
          className="btn btn-primary btn-full"
          onClick={() => void handleStart()}
          disabled={running || disabled || !rawInput.trim()}
        >
          {running ? (
            <RefreshCw size={16} className="loading-spinner" />
          ) : (
            <KeyRound size={16} />
          )}
          {running ? '正在无痕自动登录…' : '确定并自动登录'}
        </button>

        {running && (
          <button
            type="button"
            className="btn btn-secondary"
            onClick={() => void handleCancel()}
            disabled={cancelling}
          >
            <X size={16} />
            {cancelling ? '取消中…' : '取消'}
          </button>
        )}
      </div>
    </div>
  );
}
