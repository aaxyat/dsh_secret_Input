window.__ModuleLoader__.load({
  id: '@local/secure-input',
  factory(require) {
    const React = require('react');
    const h = React.createElement;
    const NS = 'secure-input';

    const en = {
      kicker: 'Secure input',
      titleApprove: 'Approve command',
      kindApiKey: 'API key',
      kindPassword: 'Password',
      kindPrivateKey: 'Private key',
      kindText: 'Sensitive text',
      requestedBy: 'Requested by {requester}',
      queuedMore: '{count} more waiting',
      reasonPrefix: 'Why',
      valueLabel: 'Your secret',
      placeholder: 'Paste or type; stays masked',
      privateKeyNote: 'Private key — masked while typing. Multi-line input is supported.',
      rememberFor: 'Remember for 10 minutes',
      deleteAfterSend: 'Otherwise deleted from Host memory after this action.',
      sendOnce: 'Send once',
      sendAndRemember: 'Send & remember',
      runBadge: 'Run',
      runOnce: 'Run once',
      runAndRemember: 'Run & remember',
      submitting: 'Working…',
      approving: 'Approving…',
      cancel: 'Cancel',
      cancelling: 'Cancelling…',
      emptyError: 'Enter a value first.',
      genericError: 'The secure input request failed. Nothing was saved.',
      pollError: 'Lost connection to the secure input service.',
      leaseExpired: 'A remembered secret expired before approval. Ask the agent to request it again.',
      expired: 'Request expired',
      expiresIn: 'Expires in {time}',
      details: 'Details',
      detailReason: 'Full reason',
      detailCommand: 'Command',
      detailCwd: 'Working directory',
      detailTimeout: 'Timeout',
      detailExposures: 'Secrets provided to this command',
      detailUrl: 'URL',
      detailMethod: 'Method',
      detailHeader: 'Header',
      detailPrefix: 'Prefix',
      detailBody: 'Body',
      detailOrigins: 'Allowed origins if remembered',
      bodyChars: '{count} characters',
      envUse: 'Environment variable {env} uses secret {secret}',
      fileUse: 'Temporary file in {env} uses secret {secret}',
      fileDeleted: 'deletion attempted after the run',
      stdinUse: 'Standard input uses secret {secret}',
      warningHttp: 'Sending grants this request access to the secret. The destination can store or forward it. Returned output masks exact secret values only, not encoded output.',
      warningRun: 'This runs with your user permissions. The process can save or transmit the secret it receives. Returned output masks exact secret values only, not encoded output.',
      memoryNote: 'Remembered leases stay only in DSH Host memory for 10 minutes and are scoped to this Session. The plugin writes a temporary owner-only secret file only for an approved command using files; deletion is attempted after the run.',
      seconds: '{count} seconds',
    };

    const zh = {
      kicker: '安全输入',
      titleApprove: '批准命令',
      kindApiKey: 'API 密钥',
      kindPassword: '密码',
      kindPrivateKey: '私钥',
      kindText: '敏感文本',
      requestedBy: '请求来自 {requester}',
      queuedMore: '还有 {count} 个等待',
      reasonPrefix: '原因',
      valueLabel: '你的密钥',
      placeholder: '粘贴或输入；保持隐藏',
      privateKeyNote: '私钥——输入时保持隐藏，支持多行。',
      rememberFor: '记住 10 分钟',
      deleteAfterSend: '否则在此操作后从主机内存中删除。',
      sendOnce: '发送一次',
      sendAndRemember: '发送并记住',
      runBadge: '运行',
      runOnce: '运行一次',
      runAndRemember: '运行并记住',
      submitting: '处理中…',
      approving: '正在批准…',
      cancel: '取消',
      cancelling: '正在取消…',
      emptyError: '请先输入内容。',
      genericError: '安全输入请求失败，未保存任何内容。',
      pollError: '与安全输入服务的连接已断开。',
      leaseExpired: '批准前已记住的密钥已过期。请让智能体重新请求。',
      expired: '请求已过期',
      expiresIn: '{time} 后过期',
      details: '详情',
      detailReason: '完整原因',
      detailCommand: '命令',
      detailCwd: '工作目录',
      detailTimeout: '超时',
      detailExposures: '提供给此命令的密钥',
      detailUrl: 'URL',
      detailMethod: '方法',
      detailHeader: '请求头',
      detailPrefix: '前缀',
      detailBody: '请求体',
      detailOrigins: '记住后允许的来源',
      bodyChars: '{count} 个字符',
      envUse: '环境变量 {env} 使用密钥 {secret}',
      fileUse: '环境变量 {env} 指向的临时文件使用密钥 {secret}',
      fileDeleted: '运行后尝试删除',
      stdinUse: '标准输入使用密钥 {secret}',
      warningHttp: '发送后，此请求即可访问该密钥；目标服务可以保存或转发它。返回输出只替换精确的字面密钥值，不能拦截经过编码的输出。',
      warningRun: '这将使用你的用户权限运行。该进程可以保存或转发收到的密钥。返回输出只替换精确的字面密钥值，不能拦截经过编码的输出。',
      memoryNote: '记住的租约仅在 DSH 主机内存中保留 10 分钟，并绑定到此会话。只有批准使用临时文件的命令时，插件才会写入仅所有者可读的临时密钥文件；运行后尝试删除。',
      seconds: '{count} 秒',
    };

    const CSS = `
.si-backdrop{position:fixed;inset:0;z-index:10000;display:flex;align-items:center;justify-content:center;padding:14px;box-sizing:border-box;background:color-mix(in srgb,var(--dsw-alias-bg-base) 48%,transparent);backdrop-filter:blur(2px)}
.si-dialog{width:min(460px,100%);max-height:calc(100vh - 28px);overflow:auto;box-sizing:border-box;background:var(--dsw-alias-bg-overlay,var(--dsw-alias-bg-layer-1));color:var(--dsw-alias-label-primary);border:1px solid var(--dsw-alias-border-l2);border-radius:14px;box-shadow:0 14px 44px color-mix(in srgb,var(--dsw-alias-label-primary) 20%,transparent);padding:16px 18px 14px;font-family:inherit;font-size:13.5px;line-height:1.45}
.si-header{display:flex;align-items:center;gap:10px;margin-bottom:10px}
.si-icon{width:34px;height:34px;flex:none;display:flex;align-items:center;justify-content:center;border-radius:10px;background:color-mix(in srgb,var(--dsw-alias-brand-primary) 14%,transparent);color:var(--dsw-alias-brand-primary)}
.si-kicker{font-size:10.5px;letter-spacing:.07em;text-transform:uppercase;color:var(--dsw-alias-label-secondary);line-height:1.3}
.si-title{margin:0;font-size:17px;line-height:1.3;font-weight:600;color:var(--dsw-alias-label-primary);overflow-wrap:anywhere}
.si-subline{margin:0;font-size:11.5px;color:var(--dsw-alias-label-secondary);overflow-wrap:anywhere}
.si-queue{color:var(--dsw-alias-state-warn-primary)}
.si-form{display:flex;flex-direction:column;gap:9px}
.si-stack{display:flex;flex-direction:column;gap:9px}
.si-reason-preview{margin:0;font-size:12.5px;color:var(--dsw-alias-label-secondary);overflow:hidden;display:-webkit-box;-webkit-line-clamp:2;-webkit-box-orient:vertical;overflow-wrap:anywhere}
.si-reason-prefix{color:var(--dsw-alias-label-primary);font-weight:600}
.si-action-preview{background:var(--dsw-alias-bg-layer-1);border:1px solid var(--dsw-alias-border-l1);border-radius:9px;padding:8px 10px;display:flex;flex-direction:column;gap:3px}
.si-action-head{display:flex;align-items:flex-start;gap:6px;min-width:0}
.si-method,.si-badge{font-size:10.5px;line-height:1.5;font-weight:600;letter-spacing:.03em;padding:1px 6px;border-radius:5px;border:1px solid var(--dsw-alias-border-l2);color:var(--dsw-alias-label-secondary);white-space:nowrap;flex:none}
.si-action-url,.si-action-cmd{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12px;line-height:1.45;color:var(--dsw-alias-label-primary);overflow-wrap:anywhere;display:-webkit-box;-webkit-line-clamp:2;-webkit-box-orient:vertical;overflow:hidden;min-width:0}
.si-action-sub{font-size:11.5px;color:var(--dsw-alias-label-secondary);overflow-wrap:anywhere}
.si-field{display:block}
.si-label{display:block;font-size:11.5px;font-weight:600;color:var(--dsw-alias-label-secondary);margin-bottom:3px}
.si-input{display:block;width:100%;box-sizing:border-box;font:inherit;font-size:13.5px;line-height:1.4;color:var(--dsw-alias-label-primary);background:var(--dsw-alias-bg-base);border:1px solid var(--dsw-alias-border-l2);border-radius:9px;padding:8px 10px;outline:none;min-height:38px}
.si-input::placeholder{color:var(--dsw-alias-label-secondary);opacity:.82}
.si-input:focus{border-color:var(--dsw-alias-brand-primary);box-shadow:0 0 0 3px color-mix(in srgb,var(--dsw-alias-brand-primary) 20%,transparent)}
textarea.si-input{min-height:78px;resize:vertical;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12.5px}
.si-masked-textarea{-webkit-text-security:disc;text-security:disc}
.si-hint{margin:4px 0 0;font-size:11.5px;color:var(--dsw-alias-label-secondary)}
.si-check{display:flex;align-items:flex-start;gap:8px;cursor:pointer;user-select:none;padding:1px 0}
.si-check input[type=checkbox]{width:15px;height:15px;margin:2px 0 0;flex:none;accent-color:var(--dsw-alias-brand-primary);cursor:pointer}
.si-check-text{display:flex;flex-direction:column;gap:1px;min-width:0}
.si-check-title{font-size:12.5px;font-weight:550;color:var(--dsw-alias-label-primary)}
.si-check-hint{font-size:11.5px;color:var(--dsw-alias-label-secondary)}
.si-details{border-top:1px solid var(--dsw-alias-border-l1);padding-top:8px}
.si-details>summary{cursor:pointer;font-size:12px;color:var(--dsw-alias-label-secondary);list-style-position:inside;user-select:none}
.si-details>summary:focus-visible{outline:2px solid var(--dsw-alias-brand-primary);outline-offset:2px;border-radius:4px}
.si-details-body{display:flex;flex-direction:column;gap:8px;margin-top:8px}
.si-detail-label{display:block;font-size:11px;font-weight:600;color:var(--dsw-alias-label-secondary);margin-bottom:2px}
.si-detail-text{margin:0;font-size:12px;color:var(--dsw-alias-label-primary);white-space:pre-wrap;overflow-wrap:anywhere}
.si-command{margin:0;background:var(--dsw-alias-bg-base);border:1px solid var(--dsw-alias-border-l1);border-radius:8px;padding:8px 9px;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:11.5px;line-height:1.45;white-space:pre-wrap;overflow-wrap:anywhere;max-height:150px;overflow:auto;color:var(--dsw-alias-label-primary)}
.si-meta{display:grid;grid-template-columns:auto 1fr;gap:3px 10px;margin:0;font-size:12px}
.si-meta dt{color:var(--dsw-alias-label-secondary)}
.si-meta dd{margin:0;overflow-wrap:anywhere;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;color:var(--dsw-alias-label-primary)}
.si-origin-list,.si-exposures{list-style:none;margin:0;padding:0;display:flex;flex-direction:column;gap:4px}
.si-origin{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:11.5px;padding:4px 7px;border-radius:7px;background:var(--dsw-alias-bg-layer-1);border:1px solid var(--dsw-alias-border-l1);overflow-wrap:anywhere}
.si-exposure{display:flex;flex-wrap:wrap;align-items:baseline;gap:3px 5px;padding:5px 7px;border-radius:7px;background:var(--dsw-alias-bg-layer-1);border:1px solid var(--dsw-alias-border-l1);font-size:11.5px;color:var(--dsw-alias-label-primary)}
.si-exposure-note{color:var(--dsw-alias-label-secondary);font-size:11px}
.si-warning{margin:0;font-size:11.5px;line-height:1.5;color:var(--dsw-alias-label-secondary);border-left:2px solid var(--dsw-alias-state-warn-primary);padding-left:8px}
.si-error{margin:0;padding:7px 9px;border-radius:8px;font-size:12px;color:var(--dsw-alias-state-error-primary);border:1px solid color-mix(in srgb,var(--dsw-alias-state-error-primary) 40%,transparent);background:color-mix(in srgb,var(--dsw-alias-state-error-primary) 10%,transparent);overflow-wrap:anywhere}
.si-footer{display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap;margin-top:2px}
.si-countdown{font-size:11px;color:var(--dsw-alias-label-secondary);font-variant-numeric:tabular-nums}
.si-actions{display:flex;justify-content:flex-end;gap:8px;margin-left:auto}
.si-btn{font:inherit;font-size:12.5px;font-weight:550;line-height:1.2;min-height:35px;padding:7px 12px;border-radius:9px;cursor:pointer;border:1px solid var(--dsw-alias-border-l2);background:var(--dsw-alias-bg-layer-1);color:var(--dsw-alias-label-primary);white-space:nowrap}
.si-btn:hover:not(:disabled){background:var(--dsw-alias-bg-layer-2,var(--dsw-alias-bg-layer-1))}
.si-btn:focus-visible,.si-input:focus-visible,.si-check input:focus-visible{outline:2px solid var(--dsw-alias-brand-primary);outline-offset:2px}
.si-btn:disabled{opacity:.5;cursor:default}
.si-btn-primary{background:var(--dsw-alias-label-primary);border-color:var(--dsw-alias-label-primary);color:var(--dsw-alias-bg-base)}
.si-btn-primary:hover:not(:disabled){background:var(--dsw-alias-label-primary);filter:brightness(1.06)}
@media (max-width:480px){.si-dialog{padding:14px 14px 12px}.si-footer{align-items:stretch}.si-actions{width:100%}.si-btn{flex:1}.si-countdown{width:100%}}
`;

    function fmt(template, params) {
      return String(template).replace(/\{(\w+)\}/g, (_, key) => params && params[key] !== undefined ? String(params[key]) : `{${key}}`);
    }

    function makeT(ctx) {
      let bound;
      try {
        bound = ctx.locale.bind(NS);
      } catch {
        bound = null;
      }
      let active = 'en';
      try {
        active = String(ctx.locale.getLocale?.().active ?? ctx.locale.getSnapshot?.().active ?? 'en');
      } catch {
        active = 'en';
      }
      const dict = active.toLowerCase().startsWith('zh') ? zh : en;
      return key => {
        let value;
        try {
          value = bound ? bound(key) : undefined;
        } catch {
          value = undefined;
        }
        return typeof value === 'string' && value !== key && value !== `${NS}.${key}` ? value : (dict[key] ?? en[key] ?? key);
      };
    }

    function apiUrl(route) {
      return new URL(`api/secure-input/${route}`, document.baseURI).toString();
    }

    async function callHost(route, body) {
      let response;
      try {
        response = await fetch(apiUrl(route), {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify(body ?? {}),
          cache: 'no-store',
          credentials: 'same-origin',
          referrerPolicy: 'no-referrer',
        });
      } catch {
        const error = new Error('connection');
        error.code = 'connection';
        throw error;
      }
      let data;
      try {
        data = await response.json();
      } catch {
        const error = new Error(`HTTP ${response.status}`);
        error.code = 'http';
        throw error;
      }
      if (!response.ok || !data || data.ok !== true) {
        const error = new Error(typeof data?.error === 'string' ? data.error : `HTTP ${response.status}`);
        error.code = typeof data?.code === 'string' ? data.code : 'http';
        throw error;
      }
      return data.value;
    }

    function ShieldIcon({ size = 18 }) {
      return h('svg', {
        width: size,
        height: size,
        viewBox: '0 0 24 24',
        fill: 'none',
        stroke: 'currentColor',
        strokeWidth: 1.7,
        strokeLinecap: 'round',
        strokeLinejoin: 'round',
        'aria-hidden': true,
      },
        h('path', { d: 'M12 3l7 3v5.2c0 4.3-2.8 8-7 9.8-4.2-1.8-7-5.5-7-9.8V6l7-3z' }),
        h('circle', { cx: 12, cy: 10.8, r: 2.1 }),
        h('path', { d: 'M12 12.9v3.4' }),
      );
    }

    function formatTime(seconds) {
      const safe = Math.max(0, seconds);
      return `${Math.floor(safe / 60)}:${String(safe % 60).padStart(2, '0')}`;
    }

    function displayArg(arg) {
      return /^[A-Za-z0-9_./:=@%+,-]+$/.test(arg) ? arg : JSON.stringify(arg);
    }

    function formatCommand(command) {
      return [command.program, ...(command.args ?? [])].map(displayArg).join(' ');
    }

    function formatTimeout(timeoutMs, t) {
      return timeoutMs % 1000 === 0 ? fmt(t('seconds'), { count: timeoutMs / 1000 }) : `${timeoutMs} ms`;
    }

    function kindLabel(t, kind) {
      if (kind === 'api_key') return t('kindApiKey');
      if (kind === 'password') return t('kindPassword');
      if (kind === 'private_key') return t('kindPrivateKey');
      return t('kindText');
    }

    function exposuresList(command, t) {
      const exposures = [];
      for (const entry of command.env ?? []) {
        exposures.push(h('li', { key: `env:${entry.envName}`, className: 'si-exposure' },
          h('span', null, fmt(t('envUse'), { env: entry.envName, secret: entry.secretName })),
        ));
      }
      for (const entry of command.files ?? []) {
        exposures.push(h('li', { key: `file:${entry.envName}`, className: 'si-exposure' },
          h('span', null, fmt(t('fileUse'), { env: entry.envName, secret: entry.secretName })),
          h('span', { className: 'si-exposure-note' }, ` · ${t('fileDeleted')}`),
        ));
      }
      if (command.stdin) {
        exposures.push(h('li', { key: 'stdin', className: 'si-exposure' },
          h('span', null, fmt(t('stdinUse'), { secret: command.stdin })),
        ));
      }
      return exposures;
    }

    function commandDetails(command, t, keyPrefix = 'cmd') {
      const nodes = [
        h('div', { key: `${keyPrefix}:command` },
          h('span', { className: 'si-detail-label' }, t('detailCommand')),
          h('pre', { className: 'si-command' }, formatCommand(command)),
        ),
        h('dl', { key: `${keyPrefix}:meta`, className: 'si-meta' },
          h('dt', null, t('detailCwd')),
          h('dd', null, command.cwd),
          h('dt', null, t('detailTimeout')),
          h('dd', null, formatTimeout(command.timeoutMs, t)),
        ),
      ];
      const exposures = exposuresList(command, t);
      if (exposures.length > 0) {
        nodes.push(h('div', { key: `${keyPrefix}:exposures` },
          h('span', { className: 'si-detail-label' }, t('detailExposures')),
          h('ul', { className: 'si-exposures' }, exposures),
        ));
      }
      return nodes;
    }

    function ActionPreview({ pending, t }) {
      if (pending.kind === 'approval') {
        return h('div', { className: 'si-action-preview' },
          h('div', { className: 'si-action-head' },
            h('span', { className: 'si-badge' }, t('runBadge')),
            h('code', { className: 'si-action-cmd' }, formatCommand(pending.command)),
          ),
        );
      }
      const action = pending.action;
      if (action?.type === 'http') {
        return h('div', { className: 'si-action-preview' },
          h('div', { className: 'si-action-head' },
            h('span', { className: 'si-method' }, action.method),
            h('code', { className: 'si-action-url' }, action.url),
          ),
          h('div', { className: 'si-action-sub' }, `${action.header}${action.prefix ? `: ${action.prefix}••••` : ': ••••'}`),
        );
      }
      const command = action?.command;
      return h('div', { className: 'si-action-preview' },
        h('div', { className: 'si-action-head' },
          h('span', { className: 'si-badge' }, t('runBadge')),
          h('code', { className: 'si-action-cmd' }, command ? formatCommand(command) : ''),
        ),
      );
    }

    function Details({ pending, t }) {
      const nodes = [];
      nodes.push(h('div', { key: 'reason' },
        h('span', { className: 'si-detail-label' }, t('detailReason')),
        h('p', { className: 'si-detail-text' }, pending.reason),
      ));
      if (pending.kind === 'approval' || pending.action?.type === 'run') {
        const command = pending.kind === 'approval' ? pending.command : pending.action.command;
        nodes.push(...commandDetails(command, t));
        nodes.push(h('p', { key: 'run-warning', className: 'si-warning' }, t('warningRun')));
      } else {
        const action = pending.action;
        nodes.push(h('div', { key: 'http' },
          h('dl', { className: 'si-meta' },
            h('dt', null, t('detailUrl')),
            h('dd', null, action.url),
            h('dt', null, t('detailMethod')),
            h('dd', null, action.method),
            h('dt', null, t('detailHeader')),
            h('dd', null, action.header),
            ...(action.prefix ? [h('dt', { key: 'prefix-dt' }, t('detailPrefix')), h('dd', { key: 'prefix-dd' }, action.prefix)] : []),
            ...(action.bodyLength > 0 ? [h('dt', { key: 'body-dt' }, t('detailBody')), h('dd', { key: 'body-dd' }, fmt(t('bodyChars'), { count: action.bodyLength }))] : []),
          ),
        ));
        nodes.push(h('div', { key: 'origins' },
          h('span', { className: 'si-detail-label' }, t('detailOrigins')),
          h('ul', { className: 'si-origin-list' }, pending.allowedOrigins.map(origin => h('li', { key: origin, className: 'si-origin' }, origin))),
        ));
        nodes.push(h('p', { key: 'http-warning', className: 'si-warning' }, t('warningHttp')));
      }
      if (pending.kind === 'input') nodes.push(h('p', { key: 'memory', className: 'si-warning' }, t('memoryNote')));
      return h('details', { className: 'si-details' },
        h('summary', null, t('details')),
        h('div', { className: 'si-details-body' }, nodes),
      );
    }

    function Overlay({ ctx }) {
      const [, refreshLocale] = React.useReducer(value => value + 1, 0);
      React.useEffect(() => {
        let unsubscribe;
        try {
          unsubscribe = ctx.locale.subscribe(refreshLocale);
        } catch {
          unsubscribe = undefined;
        }
        return () => {
          try {
            unsubscribe?.();
          } catch {
            // Locale teardown already removed it.
          }
        };
      }, [ctx]);

      const t = makeT(ctx);
      const [pending, setPending] = React.useState(null);
      const [value, setValue] = React.useState('');
      const [remember, setRemember] = React.useState(false);
      const [busy, setBusy] = React.useState(null);
      const [error, setError] = React.useState('');
      const [pollError, setPollError] = React.useState(false);
      const [now, setNow] = React.useState(Date.now());
      const busyRef = React.useRef(null);
      const aliveRef = React.useRef(true);
      const inputRef = React.useRef(null);
      const cancelRef = React.useRef(null);
      const dialogRef = React.useRef(null);
      const pendingId = pending?.id ?? null;

      const setBusyState = next => {
        busyRef.current = next;
        setBusy(next);
      };

      React.useEffect(() => {
        aliveRef.current = true;
        let stopped = false;
        let timer = null;
        const schedule = delay => {
          if (!stopped) timer = setTimeout(poll, delay);
        };
        const poll = async () => {
          if (busyRef.current) {
            schedule(300);
            return;
          }
          try {
            const result = await callHost('pending', {});
            if (stopped || !aliveRef.current) return;
            setPending(result?.pending ?? null);
            setPollError(false);
            schedule(result?.pending ? 400 : 900);
          } catch {
            if (stopped || !aliveRef.current) return;
            setPollError(true);
            schedule(1500);
          }
        };
        poll();
        return () => {
          stopped = true;
          aliveRef.current = false;
          if (timer !== null) clearTimeout(timer);
        };
      }, [ctx]);

      React.useEffect(() => {
        setValue('');
        setRemember(false);
        setError('');
        setBusyState(null);
        if (!pendingId) return undefined;
        const previouslyFocused = document.activeElement;
        const focusTarget = pending?.kind === 'input' ? inputRef.current : cancelRef.current;
        const focusTimer = setTimeout(() => focusTarget?.focus?.(), 0);
        return () => {
          clearTimeout(focusTimer);
          try {
            previouslyFocused?.focus?.();
          } catch {
            // The previous control may have unmounted.
          }
        };
      }, [pendingId]);

      React.useEffect(() => {
        if (!pendingId) return undefined;
        setNow(Date.now());
        const interval = setInterval(() => setNow(Date.now()), 1000);
        return () => clearInterval(interval);
      }, [pendingId]);

      const errorMessage = err => {
        if (err?.code === 'connection') return t('genericError');
        if (err?.code === 'lease_expired') return t('leaseExpired');
        return err?.message || t('genericError');
      };

      const dismissIfGone = err => {
        if (err?.code === 'not_pending' || err?.code === 'not_input_request' || err?.code === 'not_approval') {
          setPending(null);
          setValue('');
        }
      };

      const submitInput = async event => {
        event.preventDefault();
        if (busyRef.current || !pendingId) return;
        if (value.length === 0) {
          setError(t('emptyError'));
          return;
        }
        setBusyState('submit');
        setError('');
        try {
          await callHost('submit', { requestId: pendingId, value, remember });
          setValue('');
          setPending(null);
        } catch (err) {
          setValue('');
          setError(errorMessage(err));
          dismissIfGone(err);
        } finally {
          setBusyState(null);
        }
      };

      const approveCommand = async () => {
        if (busyRef.current || !pendingId) return;
        setBusyState('approve');
        setError('');
        try {
          await callHost('approve', { requestId: pendingId });
          setPending(null);
        } catch (err) {
          setError(errorMessage(err));
          dismissIfGone(err);
        } finally {
          setBusyState(null);
        }
      };

      const cancelPending = async () => {
        if (busyRef.current || !pendingId) return;
        setBusyState('cancel');
        setError('');
        try {
          await callHost('cancel', { requestId: pendingId });
          setValue('');
          setPending(null);
        } catch (err) {
          setError(errorMessage(err));
          dismissIfGone(err);
        } finally {
          setBusyState(null);
        }
      };

      React.useEffect(() => {
        if (!pendingId) return undefined;
        const onKeyDown = event => {
          if (event.key === 'Escape') {
            event.preventDefault();
            event.stopPropagation();
            if (!busyRef.current) cancelPending();
          }
        };
        window.addEventListener('keydown', onKeyDown, true);
        return () => window.removeEventListener('keydown', onKeyDown, true);
      }, [pendingId]);

      if (!pending) return null;

      const onDialogKeyDown = event => {
        if (event.key !== 'Tab') return;
        const root = dialogRef.current;
        if (!root) return;
        const focusable = [...root.querySelectorAll('button:not([disabled]),input:not([disabled]),textarea:not([disabled]),summary,[tabindex="0"]')]
          .filter(node => node.offsetParent !== null);
        if (focusable.length === 0) return;
        const first = focusable[0];
        const last = focusable[focusable.length - 1];
        if (event.shiftKey && (document.activeElement === first || !root.contains(document.activeElement))) {
          event.preventDefault();
          last.focus();
        } else if (!event.shiftKey && document.activeElement === last) {
          event.preventDefault();
          first.focus();
        }
      };

      const remainingSeconds = Math.max(0, Math.ceil((pending.expiresAt - now) / 1000));
      const countdownText = remainingSeconds > 0 ? fmt(t('expiresIn'), { time: formatTime(remainingSeconds) }) : t('expired');
      const errorNode = error ? h('p', { className: 'si-error', role: 'alert' }, error) : null;
      const pollErrorNode = pollError && !error ? h('p', { className: 'si-error', role: 'status' }, t('pollError')) : null;
      const isInput = pending.kind === 'input';
      const title = isInput ? (pending.label || pending.name) : t('titleApprove');
      const subtitleParts = [];
      if (isInput) {
        subtitleParts.push(kindLabel(t, pending.secretKind));
        if (pending.label && pending.label !== pending.name) subtitleParts.push(pending.name);
      }
      const header = h('div', { className: 'si-header' },
        h('div', { className: 'si-icon' }, h(ShieldIcon, { size: 18 })),
        h('div', { style: { minWidth: 0 } },
          h('div', { className: 'si-kicker' }, t('kicker')),
          h('h2', { id: 'si-title', className: 'si-title' }, title),
          h('p', { className: 'si-subline' }, sublineText(pending, t, subtitleParts)),
        ),
      );

      let body;
      if (isInput) {
        const isPrivateKey = pending.secretKind === 'private_key';
        const actionVerb = pending.action?.type === 'run' ? t('runOnce') : t('sendOnce');
        const primaryLabel = busy === 'submit'
          ? t('submitting')
          : remember
            ? (pending.action?.type === 'run' ? t('runAndRemember') : t('sendAndRemember'))
            : actionVerb;
        const input = isPrivateKey
          ? h('textarea', {
            id: 'si-value',
            ref: inputRef,
            className: 'si-input si-masked-textarea',
            style: { WebkitTextSecurity: 'disc' },
            rows: 3,
            value,
            onChange: event => setValue(event.target.value),
            placeholder: t('placeholder'),
            autoComplete: 'off',
            autoCorrect: 'off',
            autoCapitalize: 'off',
            spellCheck: false,
            disabled: busy !== null,
            'aria-describedby': 'si-value-hint',
          })
          : h('input', {
            id: 'si-value',
            ref: inputRef,
            className: 'si-input',
            type: 'password',
            value,
            onChange: event => setValue(event.target.value),
            placeholder: t('placeholder'),
            autoComplete: 'off',
            autoCorrect: 'off',
            autoCapitalize: 'off',
            spellCheck: false,
            disabled: busy !== null,
            'aria-describedby': 'si-value-hint',
          });
        body = h('form', { className: 'si-form', onSubmit: submitInput, noValidate: true },
          h('p', { className: 'si-reason-preview' },
            h('span', { className: 'si-reason-prefix' }, `${t('reasonPrefix')}: `),
            pending.reason,
          ),
          h(ActionPreview, { pending, t }),
          h('label', { className: 'si-field', htmlFor: 'si-value' },
            h('span', { className: 'si-label' }, t('valueLabel')),
            input,
            isPrivateKey ? h('p', { id: 'si-value-hint', className: 'si-hint' }, t('privateKeyNote')) : null,
          ),
          h('label', { className: 'si-check' },
            h('input', {
              type: 'checkbox',
              checked: remember,
              onChange: event => setRemember(event.target.checked),
              disabled: busy !== null,
            }),
            h('span', { className: 'si-check-text' },
              h('span', { className: 'si-check-title' }, t('rememberFor')),
              h('span', { className: 'si-check-hint' }, t('deleteAfterSend')),
            ),
          ),
          h(Details, { pending, t }),
          errorNode || pollErrorNode,
          h('div', { className: 'si-footer' },
            h('span', { className: 'si-countdown' }, countdownText),
            h('div', { className: 'si-actions' },
              h('button', { type: 'button', className: 'si-btn', disabled: busy !== null, onClick: cancelPending }, busy === 'cancel' ? t('cancelling') : t('cancel')),
              h('button', { type: 'submit', className: 'si-btn si-btn-primary', disabled: busy !== null || remainingSeconds <= 0 }, primaryLabel),
            ),
          ),
        );
      } else {
        body = h('div', { className: 'si-stack' },
          h('p', { className: 'si-reason-preview' },
            h('span', { className: 'si-reason-prefix' }, `${t('reasonPrefix')}: `),
            pending.reason,
          ),
          h(ActionPreview, { pending, t }),
          h(Details, { pending, t }),
          errorNode || pollErrorNode,
          h('div', { className: 'si-footer' },
            h('span', { className: 'si-countdown' }, countdownText),
            h('div', { className: 'si-actions' },
              h('button', { type: 'button', ref: cancelRef, className: 'si-btn', disabled: busy !== null, onClick: cancelPending }, busy === 'cancel' ? t('cancelling') : t('cancel')),
              h('button', { type: 'button', className: 'si-btn si-btn-primary', disabled: busy !== null || remainingSeconds <= 0, onClick: approveCommand }, busy === 'approve' ? t('approving') : t('runOnce')),
            ),
          ),
        );
      }

      return h('div', { className: 'si-backdrop' },
        h('div', {
          ref: dialogRef,
          className: 'si-dialog',
          role: 'dialog',
          'aria-modal': 'true',
          'aria-labelledby': 'si-title',
          onKeyDown: onDialogKeyDown,
        },
          h('style', null, CSS),
          header,
          body,
        ),
      );
    }

    function sublineText(pending, t, parts) {
      const requested = fmt(t('requestedBy'), { requester: pending.requester || '…' });
      const queue = pending.queueLength > 1 ? ` · ${fmt(t('queuedMore'), { count: pending.queueLength - 1 })}` : '';
      return `${requested}${parts.length > 0 ? ` · ${parts.join(' · ')}` : ''}${queue}`;
    }

    return {
      inject: ['slots', 'locale'],
      apply(ctx) {
        ctx.effect(() => ctx.locale.register(NS, { en, zh }), 'secure-input: dictionaries');
        ctx.effect(() => ctx.slots.inject('shell.overlay', () => ctx.slots.register({
          name: 'shell.overlay',
          id: 'secure-input',
          order: 1000,
        }, () => h(Overlay, { ctx }))), 'secure-input: overlay dialog');
      },
    };
  },
});
