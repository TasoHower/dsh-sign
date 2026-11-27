/**
 * dsh-sign/client —— 浏览器半边：侧边栏「Secrets」面板。
 *
 * 面板本身不碰密钥箱：所有读写都经 `/api/dsh-sign/*` 回到宿主，宿主再做
 * 权限与审计（见 lib/routes.js）。这里只负责三件事：
 *
 *   1. 让人看见状态：密钥箱是否锁定、有哪些条目、谁在申请、最近发生了什么；
 *   2. 让人做只有人能做的事：改权限、批准申请、查看明文、解锁/上锁；
 *   3. 用宿主主题与常规控件表达这一切，不引入任何 Harness Client 包。
 *
 * 样式只用 `--dsw-alias-*` 令牌；所有会持续存活的东西（定时器、监听）
 * 都挂在 `ctx.effect` 上，插件卸载即清理。
 */
window.__ModuleLoader__.load({
  id: 'dsh-sign',
  factory: (require) => {
    const React = require('react')
    const ReactDOM = require('react-dom')
    const h = React.createElement
    const { useCallback, useEffect, useMemo, useRef, useState } = React
    /** 把弹窗挂到 body 上：面板所在容器可能有 transform/overflow，会把 fixed 困在里面。 */
    const createPortal =
      typeof ReactDOM?.createPortal === 'function'
        ? ReactDOM.createPortal.bind(ReactDOM)
        : (node) => node

    const NS = 'dsh-sign'
    const PANEL_ID = 'dsh-sign'
    const API_DEFAULT = '/api/dsh-sign'

    /* ------------------------------------------------------------ 文案 */

    const zh = {
      title: '密钥箱',
      'tab.entries': '条目',
      'tab.requests': '待授权',
      'tab.audit': '审计',
      'status.locked': '已锁定',
      'status.unlocked': '已解锁',
      'status.empty': '空',
      'status.unavailable': '不可用',
      'status.entries': '{n} 条',
      'status.pending': '{n} 条待授权',
      'protection.keyring': '私钥在系统钥匙串',
      'protection.keyring+passphrase': '钥匙串私钥 + 口令',
      'protection.file-fallback': '私钥回落为本地文件',
      'status.algorithm': 'X25519 · HKDF-SHA256 · AES-256-GCM',
      'action.keyring': '从钥匙串解锁',
      'auth.title': '系统验证',
      'auth.detail': '查看这类密钥需要先由 macOS 确认是你本人（Touch ID 或登录密码）。',
      'auth.pending': '等待系统验证…',
      'auth.failed': '系统验证未通过',
      'auth.retry': '再试一次',
      'auth.approveHint': '批准会触发系统验证',
      'action.lock': '上锁',
      'action.unlock': '解锁',
      'action.relock': '重新上锁',
      'unlock.title': '输入口令解锁密钥箱',
      'unlock.placeholder': '口令',
      'unlock.submit': '解锁',
      'unlock.failed': '解锁失败',
      'provision.title': '密钥箱还没有口令保护',
      'provision.detail':
        '口令模式下数据密钥不落盘：锁定期间 agent 读不到任何条目，查看 deny 条目也要再输一次口令。启用后不可撤销（口令丢失即无法解密）。',
      'provision.placeholder': '设置口令（至少 8 位）',
      'provision.submit': '启用口令保护',
      'empty.entries': '还没有条目。用「新增」保存第一个密码或令牌。',
      'empty.requests': '没有待处理的申请。',
      'empty.audit': '还没有审计记录。',
      'action.add': '新增',
      'action.save': '保存',
      'action.edit': '修改',
      'action.close': '关闭',
      'form.title.add': '新增条目',
      'form.title.edit': '修改条目',
      'form.hint.edit': '权限请在列表里直接改；留空密钥表示保持原值。',
      'field.secret.keep': '留空表示保持原值',
      'action.cancel': '取消',
      'action.delete': '删除',
      'action.reveal': '查看',
      'action.hide': '隐藏',
      'action.copy': '复制',
      'action.copied': '已复制',
      'action.approve': '批准',
      'action.deny': '拒绝',
      'action.refresh': '刷新',
      'field.name': '名称',
      'field.kind': '类型',
      'field.username': '账号',
      'field.url': '地址',
      'field.secret': '密钥值',
      'field.env': '环境变量（每行 NAME=值）',
      'field.note': '说明',
      'field.tags': '标签（逗号分隔）',
      'field.policy': 'agent 权限',
      'policy.auto': '自动取用',
      'policy.ask': '需要批准',
      'policy.deny': '禁止 agent',
      'policy.auto.help': 'agent 需要时直接读取，仍会记录审计。',
      'policy.ask.help': '每次读取要人批准：对话内确认，或在这里排队批准。',
      'policy.deny.help': 'agent 永远读不到，只有你能在这个面板里查看。',
      'kind.password': '密码',
      'kind.token': '令牌',
      'kind.private-key': '私钥',
      'kind.env': '环境变量',
      'kind.note': '备注',
      'kind.policy': '类型',
      'entry.source.agent': '由 agent 保存',
      'entry.used': '最近使用 {time}',
      'entry.never': '尚未被读取',
      'entry.grants': '{n} 条有效授权',
      'request.reason': '用途',
      'request.session': '会话',
      'request.minutes': '批准时长（分钟，0 表示不过期）',
      'request.approved': '已批准',
      'request.denied': '已拒绝',
      'audit.action': '动作',
      'audit.entry': '条目',
      'audit.actor': '发起方',
      'audit.status': '结果',
      'audit.time': '时间',
      'error.load': '读取失败：{message}',
      'error.save': '保存失败：{message}',
      'error.action': '操作失败：{message}',
      'confirm.delete': '删除「{name}」？此操作不可撤销。',
      'passphrase.required': '查看该条目需要再次输入口令',
      'hint.scope': '权限按条目设置；批准只对发起申请的会话有效，选择 0 分钟表示长期有效。',
      'hint.agentdelete': 'agent 侧删除已由配置禁用。',
      'security.keychain':
        '私钥保存在系统钥匙串（macOS 钥匙串 / Windows DPAPI / Linux Secret Service），只有密文与被包裹的数据密钥留在 vault.json：备份、grep、拷走 vault.json 都拿不到明文。但 agent 的进程与宿主同属一个 OS 用户，仍能读同一个钥匙串条目；要挡住它，请再加一道口令。',
    }

    const en = {
      title: 'Secrets',
      'tab.entries': 'Entries',
      'tab.requests': 'Requests',
      'tab.audit': 'Audit',
      'status.locked': 'Locked',
      'status.unlocked': 'Unlocked',
      'status.empty': 'Empty',
      'status.unavailable': 'Unavailable',
      'status.entries': '{n} entries',
      'status.pending': '{n} pending',
      'protection.keyring': 'Private key in the OS keychain',
      'protection.keyring+passphrase': 'Keychain key + passphrase',
      'protection.file-fallback': 'Private key in a local file (fallback)',
      'status.algorithm': 'X25519 · HKDF-SHA256 · AES-256-GCM',
      'action.keyring': 'Unlock with the keychain',
      'auth.title': 'System verification',
      'auth.detail': 'macOS confirms it is you (Touch ID or your login password) before a secret like this is shown.',
      'auth.pending': 'Waiting for system verification…',
      'auth.failed': 'System verification failed',
      'auth.retry': 'Try again',
      'auth.approveHint': 'Approving asks for system verification',
      'action.lock': 'Lock',
      'action.unlock': 'Unlock',
      'action.relock': 'Lock again',
      'unlock.title': 'Enter the passphrase to unlock the vault',
      'unlock.placeholder': 'Passphrase',
      'unlock.submit': 'Unlock',
      'unlock.failed': 'Unlock failed',
      'provision.title': 'This vault has no passphrase yet',
      'provision.detail':
        'With a passphrase the data key is never written to disk: while locked the agent can read nothing, and revealing a deny entry asks for the passphrase again. This cannot be undone (a lost passphrase cannot be recovered).',
      'provision.placeholder': 'Passphrase (at least 8 characters)',
      'provision.submit': 'Turn on passphrase protection',
      'empty.entries': 'No entries yet. Use Add to store the first password or token.',
      'empty.requests': 'No pending requests.',
      'empty.audit': 'No audit rows yet.',
      'action.add': 'Add',
      'action.save': 'Save',
      'action.edit': 'Edit',
      'action.close': 'Close',
      'form.title.add': 'New entry',
      'form.title.edit': 'Edit entry',
      'form.hint.edit': 'Change the policy from the list; leave the secret blank to keep the stored value.',
      'field.secret.keep': 'Leave blank to keep the stored value',
      'action.cancel': 'Cancel',
      'action.delete': 'Delete',
      'action.reveal': 'Reveal',
      'action.hide': 'Hide',
      'action.copy': 'Copy',
      'action.copied': 'Copied',
      'action.approve': 'Approve',
      'action.deny': 'Deny',
      'action.refresh': 'Refresh',
      'field.name': 'Name',
      'field.kind': 'Kind',
      'field.username': 'Account',
      'field.url': 'URL',
      'field.secret': 'Secret value',
      'field.env': 'Environment (one NAME=value per line)',
      'field.note': 'Note',
      'field.tags': 'Tags (comma separated)',
      'field.policy': 'Agent access',
      'policy.auto': 'Automatic',
      'policy.ask': 'Needs approval',
      'policy.deny': 'Never',
      'policy.auto.help': 'The agent reads it whenever it needs to; the read is audited.',
      'policy.ask.help': 'Every read needs your approval: a prompt in the conversation, or queued here.',
      'policy.deny.help': 'The agent can never read it; only you can, in this panel.',
      'kind.password': 'Password',
      'kind.token': 'Token',
      'kind.private-key': 'Private key',
      'kind.env': 'Environment',
      'kind.note': 'Note',
      'kind.policy': 'Kind',
      'entry.source.agent': 'Saved by the agent',
      'entry.used': 'Last read {time}',
      'entry.never': 'Never read',
      'entry.grants': '{n} active grants',
      'request.reason': 'Reason',
      'request.session': 'Session',
      'request.minutes': 'Approve for (minutes, 0 = no expiry)',
      'request.approved': 'Approved',
      'request.denied': 'Denied',
      'audit.action': 'Action',
      'audit.entry': 'Entry',
      'audit.actor': 'Actor',
      'audit.status': 'Result',
      'audit.time': 'Time',
      'error.load': 'Could not load: {message}',
      'error.save': 'Could not save: {message}',
      'error.action': 'Action failed: {message}',
      'confirm.delete': 'Delete "{name}"? This cannot be undone.',
      'passphrase.required': 'Revealing this entry needs the passphrase again',
      'hint.scope': 'Access is per entry. An approval covers only the session that asked; 0 minutes means no expiry.',
      'hint.agentdelete': 'Agent-side deletion is disabled by configuration.',
      'security.keychain':
        'The private key lives in the OS keychain (macOS Keychain / Windows DPAPI / Linux Secret Service); only ciphertext and the wrapped data key stay in vault.json, so backups, greps and a copied vault.json reveal nothing. The agent still runs as the same OS user and can read the same keychain item, so add a passphrase when you need a boundary against it.',
    }

    /* ------------------------------------------------------------ 工具 */

    /**
     * API 前缀按 `document.baseURI` 的目录解析：DSH 被反代挂在子路径下时，
     * 写死根路径会让面板误报「插件未挂载」。
     */
    function resolveApiBase(baseUri) {
      try {
        const url = new URL(baseUri ?? document.baseURI)
        const dir = url.pathname.replace(/[^/]*$/, '')
        const trimmed = dir.endsWith('/') ? dir.slice(0, -1) : dir
        return `${trimmed}${API_DEFAULT}`
      } catch {
        return API_DEFAULT
      }
    }

    /** 统一请求：失败时抛出带服务端原因的 Error。 */
    async function api(base, path, options = {}) {
      const response = await fetch(`${base}${path}`, {
        method: options.body === undefined ? 'GET' : 'POST',
        headers:
          options.body === undefined
            ? { accept: 'application/json' }
            : { accept: 'application/json', 'content-type': 'application/json' },
        ...(options.body === undefined ? {} : { body: JSON.stringify(options.body) }),
      })
      let body
      try {
        body = await response.json()
      } catch {
        throw new Error(`${response.status}：响应不是合法 JSON`)
      }
      if (!response.ok) throw new Error(body?.error ?? `HTTP ${response.status}`)
      return body
    }

    /** 用一次性的样式表把布局限定在本插件前缀下。 */
    const CSS = `
.dssg-root{display:flex;flex-direction:column;height:100%;min-height:0;color:var(--dsw-alias-label-primary);font-size:13px}
.dssg-head{display:flex;align-items:flex-start;gap:12px;padding:16px 20px 12px;border-bottom:1px solid var(--dsw-alias-border-l1);flex-wrap:wrap}
.dssg-title{font-size:16px;font-weight:600;margin:0}
.dssg-meta{font-size:12px;color:var(--dsw-alias-label-secondary);line-height:1.7}
.dssg-badge{display:inline-flex;align-items:center;gap:6px;padding:1px 8px;border-radius:999px;border:1px solid var(--dsw-alias-border-l1);font-size:11px;color:var(--dsw-alias-label-secondary)}
.dssg-dot{width:6px;height:6px;border-radius:50%;background:var(--dsw-alias-state-idle-primary)}
.dssg-dot.on{background:var(--dsw-alias-state-success-primary)}
.dssg-dot.warn{background:var(--dsw-alias-state-warn-primary)}
.dssg-dot.err{background:var(--dsw-alias-state-error-primary)}
.dssg-grow{flex:1 1 auto;min-width:0}
.dssg-tabs{display:flex;gap:4px;padding:0 20px;border-bottom:1px solid var(--dsw-alias-border-l1)}
.dssg-tab{appearance:none;background:none;border:none;border-bottom:2px solid transparent;padding:9px 10px;font:inherit;font-size:13px;color:var(--dsw-alias-label-secondary);cursor:pointer}
.dssg-tab.active{color:var(--dsw-alias-label-primary);border-bottom-color:var(--dsw-alias-brand-primary)}
.dssg-tab-count{margin-left:6px;font-size:11px;color:var(--dsw-alias-label-secondary)}
.dssg-body{flex:1 1 auto;overflow:auto;padding:14px 20px 28px;display:flex;flex-direction:column;gap:10px;min-height:0}
.dssg-btn{appearance:none;font:inherit;font-size:12px;padding:5px 10px;border-radius:6px;border:1px solid var(--dsw-alias-border-l2);background:var(--dsw-alias-bg-layer-1);color:var(--dsw-alias-label-primary);cursor:pointer}
.dssg-btn:hover:not(:disabled){border-color:var(--dsw-alias-brand-primary)}
.dssg-btn:disabled{opacity:.5;cursor:not-allowed}
.dssg-btn.primary{background:var(--dsw-alias-brand-primary);border-color:var(--dsw-alias-brand-primary);color:var(--dsw-alias-bg-base)}
.dssg-btn.danger{color:var(--dsw-alias-state-error-primary);border-color:var(--dsw-alias-border-l1)}
.dssg-btn.link{border:none;background:none;padding:2px 4px;color:var(--dsw-alias-brand-primary)}
.dssg-row{display:flex;gap:8px;align-items:center;flex-wrap:wrap}
.dssg-card{border:1px solid var(--dsw-alias-border-l1);border-radius:8px;background:var(--dsw-alias-bg-layer-1);padding:12px 14px;display:flex;flex-direction:column;gap:8px}
.dssg-card:hover{border-color:var(--dsw-alias-border-l2)}
.dssg-name{font-size:13px;font-weight:600}
.dssg-sub{font-size:12px;color:var(--dsw-alias-label-secondary);word-break:break-all}
.dssg-mono{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12px}
.dssg-value{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12px;padding:8px 10px;border-radius:6px;border:1px dashed var(--dsw-alias-border-l2);background:var(--dsw-alias-bg-layer-2);word-break:break-all;white-space:pre-wrap}
.dssg-field{display:flex;flex-direction:column;gap:4px}
.dssg-label{font-size:12px;color:var(--dsw-alias-label-secondary)}
.dssg-input,.dssg-select,.dssg-area{font:inherit;font-size:13px;padding:6px 8px;border-radius:6px;border:1px solid var(--dsw-alias-border-l1);background:var(--dsw-alias-bg-base);color:var(--dsw-alias-label-primary);width:100%;box-sizing:border-box}
.dssg-area{min-height:64px;resize:vertical;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12px}
.dssg-input:focus,.dssg-select:focus,.dssg-area:focus{outline:2px solid var(--dsw-alias-brand-primary);outline-offset:-1px}
.dssg-error{font-size:12px;color:var(--dsw-alias-state-error-primary);white-space:pre-wrap}
.dssg-note{font-size:12px;color:var(--dsw-alias-label-secondary);line-height:1.7}
.dssg-table{width:100%;border-collapse:collapse;font-size:12px}
.dssg-table th{text-align:left;font-weight:500;color:var(--dsw-alias-label-secondary);padding:6px 8px;border-bottom:1px solid var(--dsw-alias-border-l1)}
.dssg-table td{padding:6px 8px;border-bottom:1px solid var(--dsw-alias-border-l1);vertical-align:top;word-break:break-all}
.dssg-pill{display:inline-block;padding:0 6px;border-radius:4px;font-size:11px;border:1px solid var(--dsw-alias-border-l1);color:var(--dsw-alias-label-secondary)}
.dssg-pill.auto{color:var(--dsw-alias-state-success-primary)}
.dssg-pill.ask{color:var(--dsw-alias-state-warn-primary)}
.dssg-pill.deny{color:var(--dsw-alias-state-error-primary)}
.dssg-growbox{flex:1 1 auto}
.dssg-toolbar{display:flex;gap:8px;align-items:center;flex-wrap:wrap;justify-content:space-between}
.dssg-icon-btn{appearance:none;background:none;border:none;padding:0;cursor:pointer;display:inline-flex;align-items:center;justify-content:center;width:24px;height:24px;color:var(--dsw-alias-label-secondary);border-radius:6px}
.dssg-icon-btn:hover{background:var(--dsw-alias-bg-layer-2);color:var(--dsw-alias-label-primary)}
.dssg-icon-btn.active{color:var(--dsw-alias-brand-primary)}
.dssg-overlay{position:fixed;inset:0;z-index:1200;display:flex;align-items:flex-start;justify-content:center;padding:48px 16px 24px;background:var(--dsw-alias-bg-base);overflow:auto}@supports (background:color-mix(in srgb,red 50%,transparent)){.dssg-overlay{background:color-mix(in srgb,var(--dsw-alias-bg-base) 78%,transparent);backdrop-filter:blur(2px)}}
.dssg-dialog{width:min(640px,100%);max-height:calc(100vh - 96px);display:flex;flex-direction:column;border:1px solid var(--dsw-alias-border-l2);border-radius:12px;background:var(--dsw-alias-bg-overlay);box-shadow:0 18px 48px rgba(0,0,0,.28)}
.dssg-dialog-head{display:flex;align-items:center;gap:12px;padding:14px 18px;border-bottom:1px solid var(--dsw-alias-border-l1)}
.dssg-dialog-title{font-size:14px;font-weight:600;flex:1 1 auto;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.dssg-dialog-body{flex:1 1 auto;overflow:auto;padding:16px 18px;display:flex;flex-direction:column;gap:12px;min-height:0}
.dssg-dialog-foot{display:flex;gap:8px;justify-content:flex-end;padding:12px 18px;border-top:1px solid var(--dsw-alias-border-l1)}
.dssg-close{appearance:none;background:none;border:none;padding:4px;cursor:pointer;color:var(--dsw-alias-label-secondary);border-radius:6px;display:inline-flex}
.dssg-close:hover{background:var(--dsw-alias-bg-layer-2);color:var(--dsw-alias-label-primary)}
`

    /** 键形图标：不依赖任何图标包，也符合「密钥箱」的语义。 */
    function KeyIcon({ size = 18, active = false }) {
      return h(
        'svg',
        {
          width: size,
          height: size,
          viewBox: '0 0 24 24',
          fill: 'none',
          stroke: 'currentColor',
          strokeWidth: 1.7,
          strokeLinecap: 'round',
          strokeLinejoin: 'round',
          'aria-hidden': true,
          style: { display: 'block' },
          ...(active ? { 'data-active': 'true' } : {}),
        },
        h('circle', { cx: 8, cy: 8, r: 4.5 }),
        h('path', { d: 'M11.2 11.2 20 20' }),
        h('path', { d: 'M16.4 16.4 19 13.8' }),
        h('path', { d: 'M14 14 16.2 11.8' }),
      )
    }

    /** 关闭叉号：内联 SVG，不依赖任何图标包。 */
    function CloseIcon({ size = 14 }) {
      return h(
        'svg',
        {
          width: size,
          height: size,
          viewBox: '0 0 16 16',
          fill: 'none',
          stroke: 'currentColor',
          strokeWidth: 1.8,
          strokeLinecap: 'round',
          'aria-hidden': true,
          style: { display: 'block' },
        },
        h('path', { d: 'M4 4 12 12' }),
        h('path', { d: 'M12 4 4 12' }),
      )
    }

    /* ---------------------------------------------------------- 小组件 */

    function Field({ label, hint, children }) {
      return h(
        'label',
        { className: 'dssg-field' },
        h('span', { className: 'dssg-label' }, label),
        children,
        hint === undefined ? null : h('span', { className: 'dssg-note' }, hint),
      )
    }

    /** 把秒级时间戳格式成本地短时间。 */
    function formatTime(value) {
      if (typeof value !== 'number' || value <= 0) return '—'
      const date = new Date(value)
      const pad = (n) => String(n).padStart(2, '0')
      return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())} ${pad(date.getHours())}:${pad(date.getMinutes())}`
    }

    /* ------------------------------------------------------------ 主面板 */

    function SecretsPanel(props) {
      const ctx = props?.ctx
      const t = props?.t ?? ((key) => zh[key] ?? key)
      const [state, setState] = useState({
        loading: true,
        error: null,
        status: null,
        config: null,
        entries: [],
        requests: [],
        audit: [],
      })
      const [tab, setTab] = useState('entries')
      const [busy, setBusy] = useState(false)
      const [actionError, setActionError] = useState(null)
      const [revealed, setRevealed] = useState({})
      const [passphraseFor, setPassphraseFor] = useState(null)
      const [passphrase, setPassphrase] = useState('')
      const [unlockValue, setUnlockValue] = useState('')
      const [provisionValue, setProvisionValue] = useState('')
      const [form, setForm] = useState(null)
      const [grantMinutes, setGrantMinutes] = useState('15')
      // 系统认证是异步且可能持续十几秒的，界面上要说清楚「正在等」。
      const [authPending, setAuthPending] = useState(false)
      const mounted = useRef(true)

      const base = useMemo(() => resolveApiBase(typeof document === 'undefined' ? undefined : document.baseURI), [])

      useEffect(() => {
        mounted.current = true
        return () => {
          mounted.current = false
        }
      }, [])

      /**
       * 对话框打开时的全局行为。
       *
       * Esc 监听挂在 document 上而不是对话框节点上：焦点可能已经跑到
       * 对话框外面（比如用户点了浏览器别处），挂在节点上的 keydown 就收不到。
       * 同时锁住 body 滚动，避免背景跟着滚，关闭时恢复原来的值。
       */
      const dialogOpen = form !== null
      const restoreFocus = useRef(null)
      useEffect(() => {
        if (!dialogOpen) return undefined
        // 记下当前焦点，关闭时还回去。
        restoreFocus.current = typeof document === 'undefined' ? null : document.activeElement
        const onKeyDown = (event) => {
          if (event.key === 'Escape') {
            event.stopPropagation()
            setForm(null)
          }
        }
        document.addEventListener('keydown', onKeyDown, true)
        const previousOverflow = typeof document === 'undefined' ? '' : document.body.style.overflow
        if (typeof document !== 'undefined') document.body.style.overflow = 'hidden'
        return () => {
          document.removeEventListener('keydown', onKeyDown, true)
          if (typeof document !== 'undefined') document.body.style.overflow = previousOverflow
          const target = restoreFocus.current
          restoreFocus.current = null
          if (target !== null && typeof target.focus === 'function') {
            // 关闭后把焦点还给触发它的控件，键盘用户不会掉回页面顶部。
            target.focus()
          }
        }
      }, [dialogOpen])

      const refresh = useCallback(async () => {
        try {
          const [statusBody, entriesBody, requestsBody, auditBody] = await Promise.all([
            api(base, '/status'),
            api(base, '/entries'),
            api(base, '/requests'),
            api(base, '/audit?limit=120'),
          ])
          if (!mounted.current) return
          setState({
            loading: false,
            error: null,
            status: statusBody,
            config: statusBody.config ?? null,
            entries: entriesBody.entries ?? [],
            requests: requestsBody.requests ?? [],
            audit: auditBody.rows ?? [],
          })
        } catch (error) {
          if (!mounted.current) return
          setState((previous) => ({
            ...previous,
            loading: false,
            error: String(error?.message ?? error),
          }))
        }
      }, [base])

      useEffect(() => {
        refresh()
      }, [refresh])

      const run = useCallback(
        async (operation) => {
          setBusy(true)
          setActionError(null)
          try {
            await operation()
            await refresh()
          } catch (error) {
            setActionError(String(error?.message ?? error))
          } finally {
            setBusy(false)
          }
        },
        [refresh],
      )

      const status = state.status
      const locked = status?.vault === 'locked'
      // 口令是第二把锁：只看箱子里有没有 passphraseWrap，而不是看一个枚举值。
      const hasPassphrase = status?.protection === 'keyring+passphrase'
      const keySource = status?.keySource ?? status?.config?.protection
      const pendingCount = state.requests.length

      /* -------- 动作 -------- */

      const unlock = () =>
        run(async () => {
          await api(base, '/unlock', { body: { passphrase: unlockValue } })
          setUnlockValue('')
        })

      const lock = () => run(async () => {
        await api(base, '/lock', { body: {} })
        setRevealed({})
      })

      // 私钥在钥匙串里，所以「解锁」有两条路：让宿主再从钥匙串取一次私钥，
      // 或者再输一次口令（启用口令后必需）。
      const unlockKeyring = () =>
        run(async () => {
          await api(base, '/unlock-keyring', { body: {} })
        })

      const addPassphrase = () =>
        run(async () => {
          await api(base, '/passphrase', { body: { passphrase: provisionValue } })
          setProvisionValue('')
        })

      /**
       * 查看明文。
       *
       * deny 条目会触发系统认证（Touch ID / 登录密码），这一步可能要十几秒，
       * 所以先置一个「等待中」标志，再在失败时把服务端给的原因原样显示出来
       * ——不能只说「失败了」，用户需要知道是取消、超时还是设备不支持。
       */
      const reveal = (entry, pass) =>
        run(async () => {
          setAuthPending(true)
          try {
            const body = { id: entry.id, ...(pass === undefined ? {} : { passphrase: pass }) }
            const result = await api(base, '/entry/reveal', { body })
            setRevealed((previous) => ({ ...previous, [entry.id]: result.entry }))
            setPassphraseFor(null)
            setPassphrase('')
          } finally {
            setAuthPending(false)
          }
        })

      const hide = (id) =>
        setRevealed((previous) => {
          const next = { ...previous }
          delete next[id]
          return next
        })

      const setPolicy = (entry, policy) =>
        run(async () => {
          await api(base, '/entry/policy', { body: { id: entry.id, policy } })
        })

      const remove = (entry) =>
        run(async () => {
          if (typeof window !== 'undefined' && typeof window.confirm === 'function') {
            if (!window.confirm(t('confirm.delete').replace('{name}', entry.name))) return
          }
          await api(base, '/entry/delete', { body: { id: entry.id } })
        })

      const save = () =>
        run(async () => {
          const payload = buildEntryPayload(form)
          await api(base, '/entry/save', { body: { entry: payload } })
          setForm(null)
        })

      const decide = (request, decision) =>
        run(async () => {
          if (decision === 'approve') setAuthPending(true)
          try {
            await api(base, '/request/decide', {
              body: {
                requestId: request.id,
                decision,
                minutes: Number(grantMinutes) || 0,
              },
            })
          } finally {
            setAuthPending(false)
          }
        })

      const copy = (value) => {
        try {
          if (typeof navigator !== 'undefined' && navigator.clipboard?.writeText) {
            navigator.clipboard.writeText(String(value)).catch(() => {})
          }
        } catch {
          // 剪贴板不可用时保持静默：值已经显示在页面上，用户可以自行选择。
        }
      }

      /* -------- 渲染 -------- */

      const header = h(
        'div',
        { className: 'dssg-head' },
        h(
          'div',
          { className: 'dssg-grow' },
          h('h2', { className: 'dssg-title' }, t('title')),
          h(
            'div',
            { className: 'dssg-meta' },
            status === null
              ? '…'
              : [
                  h(
                    'span',
                    { key: 'state', className: 'dssg-badge' },
                    h('span', {
                      className: `dssg-dot ${
                        status.vault === 'unlocked' ? 'on' : status.vault === 'locked' ? 'warn' : 'err'
                      }`,
                    }),
                    status.vault === 'unlocked'
                      ? t('status.unlocked')
                      : status.vault === 'locked'
                        ? t('status.locked')
                        : status.vault === 'empty'
                          ? t('status.empty')
                          : t('status.unavailable'),
                  ),
                  h(
                    'span',
                    { key: 'mode', className: 'dssg-badge' },
                    hasPassphrase || keySource === 'file-fallback'
                      ? t(hasPassphrase ? 'protection.keyring+passphrase' : 'protection.file-fallback')
                      : t('protection.keyring'),
                  ),
                  h(
                    'span',
                    { key: 'count', className: 'dssg-badge' },
                    t('status.entries').replace('{n}', String(status.entryCount ?? 0)),
                  ),
                  h(
                    'span',
                    { key: 'algo', className: 'dssg-badge dssg-mono' },
                    t('status.algorithm'),
                  ),
                  pendingCount > 0
                    ? h(
                        'button',
                        {
                          key: 'pending',
                          type: 'button',
                          className: 'dssg-btn',
                          onClick: () => setTab('requests'),
                        },
                        t('status.pending').replace('{n}', String(pendingCount)),
                      )
                    : null,
                ],
          ),
          status?.lastError === undefined || status?.lastError === null
            ? null
            : h('div', { className: 'dssg-error' }, status.lastError),
        ),
        h(
          'div',
          { className: 'dssg-row' },
          h(
            'button',
            { type: 'button', className: 'dssg-btn', onClick: refresh, disabled: busy },
            t('action.refresh'),
          ),
          locked
            ? h(
                'button',
                { type: 'button', className: 'dssg-btn', onClick: unlockKeyring, disabled: busy },
                t('action.keyring'),
              )
            : h(
                'button',
                { type: 'button', className: 'dssg-btn', onClick: lock, disabled: busy },
                t('action.relock'),
              ),
          h(
            'button',
            {
              type: 'button',
              className: 'dssg-btn primary',
              onClick: () => setForm(emptyForm()),
              disabled: busy || locked,
            },
            t('action.add'),
          ),
        ),
      )

      const unlockCard =
        locked
          ? h(
              'div',
              { className: 'dssg-card' },
              h('div', { className: 'dssg-name' }, t('unlock.title')),
              h(
                'div',
                { className: 'dssg-row' },
                h('input', {
                  className: 'dssg-input',
                  style: { maxWidth: 280 },
                  type: 'password',
                  value: unlockValue,
                  placeholder: t('unlock.placeholder'),
                  onChange: (event) => setUnlockValue(event.target.value),
                  onKeyDown: (event) => {
                    if (event.key === 'Enter') unlock()
                  },
                }),
                h(
                  'button',
                  { type: 'button', className: 'dssg-btn primary', onClick: unlock, disabled: busy || unlockValue === '' },
                  t('unlock.submit'),
                ),
              ),
            )
          : null

      const provisionCard =
        !hasPassphrase && !locked
          ? h(
              'div',
              { className: 'dssg-card' },
              h('div', { className: 'dssg-name' }, t('provision.title')),
              h('div', { className: 'dssg-note' }, t('provision.detail')),
              h(
                'div',
                { className: 'dssg-row' },
                h('input', {
                  className: 'dssg-input',
                  style: { maxWidth: 280 },
                  type: 'password',
                  value: provisionValue,
                  placeholder: t('provision.placeholder'),
                  onChange: (event) => setProvisionValue(event.target.value),
                }),
                h(
                  'button',
                  {
                    type: 'button',
                    className: 'dssg-btn primary',
                    onClick: addPassphrase,
                    disabled: busy || provisionValue.length < 8,
                  },
                  t('provision.submit'),
                ),
              ),
            )
          : null

      const tabs = h(
        'div',
        { className: 'dssg-tabs', role: 'tablist' },
        ...[
          ['entries', t('tab.entries'), state.entries.length],
          ['requests', t('tab.requests'), pendingCount],
          ['audit', t('tab.audit'), 0],
        ].map(([id, label, count]) =>
          h(
            'button',
            {
              key: id,
              type: 'button',
              role: 'tab',
              'aria-selected': tab === id,
              className: `dssg-tab ${tab === id ? 'active' : ''}`,
              onClick: () => setTab(id),
            },
            label,
            count > 0 ? h('span', { className: 'dssg-tab-count' }, String(count)) : null,
          ),
        ),
      )

      let content
      if (state.loading) {
        content = h('div', { className: 'dssg-note' }, '…')
      } else if (state.error !== null) {
        content = h('div', { className: 'dssg-error' }, t('error.load').replace('{message}', state.error))
      } else if (tab === 'entries') {
        content = renderEntries()
      } else if (tab === 'requests') {
        content = renderRequests()
      } else {
        content = renderAudit()
      }

      return h(
        'div',
        { className: 'dssg-root' },
        header,
        tabs,
        h(
          'div',
          { className: 'dssg-body' },
          unlockCard,
          provisionCard,
          authPending
            ? h(
                'div',
                { className: 'dssg-card' },
                h('div', { className: 'dssg-row' },
                  h('span', { className: 'dssg-dot warn' }),
                  h('span', { className: 'dssg-name' }, t('auth.pending')),
                ),
                h('div', { className: 'dssg-note' }, t('auth.detail')),
              )
            : null,
          actionError === null ? null : h('div', { className: 'dssg-error' }, t('error.action').replace('{message}', actionError)),
          content,
          !hasPassphrase && !locked
            ? h('div', { className: 'dssg-note' }, t('security.keychain'))
            : null,
        ),
        // 新增/修改表单是独立窗口：覆盖全屏、可点遮罩关闭、Esc 关闭。
        form === null ? null : createPortal(renderFormDialog(), document.body),
      )

      /* -------- 分页渲染 -------- */

      function renderEntries() {
        if (locked) return h('div', { className: 'dssg-note' }, t('unlock.title'))
        if (state.entries.length === 0) return h('div', { className: 'dssg-note' }, t('empty.entries'))
        return state.entries.map((entry) => {
          const shown = revealed[entry.id]
          const grants = entry.grants ?? []
          return h(
            'div',
            { key: entry.id, className: 'dssg-card' },
            h(
              'div',
              { className: 'dssg-row' },
              h('span', { className: 'dssg-name dssg-grow' }, entry.name),
              h('span', { className: `dssg-pill ${entry.policy}` }, t(`policy.${entry.policy}`)),
              h('span', { className: 'dssg-pill' }, t(`kind.${entry.kind}`)),
            ),
            h(
              'div',
              { className: 'dssg-sub' },
              [
                entry.username === undefined ? null : `${t('field.username')}: ${entry.username}`,
                entry.url ?? null,
                entry.envKeys === undefined || entry.envKeys.length === 0
                  ? null
                  : `env: ${entry.envKeys.join(', ')}`,
                entry.secretPreview ?? null,
              ]
                .filter((part) => part !== null)
                .join(' · '),
            ),
            entry.note === undefined ? null : h('div', { className: 'dssg-sub' }, entry.note),
            h(
              'div',
              { className: 'dssg-sub' },
              entry.lastUsedAt === undefined
                ? t('entry.never')
                : t('entry.used').replace('{time}', formatTime(entry.lastUsedAt)),
              grants.length > 0 ? ` · ${t('entry.grants').replace('{n}', String(grants.length))}` : '',
              entry.source === 'agent' ? ` · ${t('entry.source.agent')}` : '',
            ),
            shown === undefined
              ? null
              : h(
                  'div',
                  { className: 'dssg-value' },
                  [
                    shown.secret === undefined ? null : shown.secret,
                    shown.env === undefined
                      ? null
                      : Object.entries(shown.env)
                          .map(([key, value]) => `${key}=${value}`)
                          .join('\n'),
                  ]
                    .filter((part) => part !== null && part !== '')
                    .join('\n'),
                ),
            passphraseFor === entry.id
              ? h(
                  'div',
                  { className: 'dssg-row' },
                  h('span', { className: 'dssg-note' }, t('passphrase.required')),
                  h('input', {
                    className: 'dssg-input',
                    style: { maxWidth: 220 },
                    type: 'password',
                    value: passphrase,
                    onChange: (event) => setPassphrase(event.target.value),
                    onKeyDown: (event) => {
                      if (event.key === 'Enter') reveal(entry, passphrase)
                    },
                  }),
                  h(
                    'button',
                    { type: 'button', className: 'dssg-btn primary', onClick: () => reveal(entry, passphrase), disabled: busy },
                    t('action.reveal'),
                  ),
                  h(
                    'button',
                    {
                      type: 'button',
                      className: 'dssg-btn',
                      onClick: () => {
                        setPassphraseFor(null)
                        setPassphrase('')
                      },
                    },
                    t('action.cancel'),
                  ),
                )
              : null,
            h(
              'div',
              { className: 'dssg-row' },
              h(
                'select',
                {
                  className: 'dssg-select',
                  style: { maxWidth: 160 },
                  value: entry.policy,
                  disabled: busy,
                  onChange: (event) => setPolicy(entry, event.target.value),
                },
                h('option', { value: 'auto' }, t('policy.auto')),
                h('option', { value: 'ask' }, t('policy.ask')),
                h('option', { value: 'deny' }, t('policy.deny')),
              ),
              shown === undefined
                ? h(
                    'button',
                    {
                      type: 'button',
                      className: 'dssg-btn',
                      disabled: busy,
                      onClick: () => {
                        if (entry.policy === 'deny' && hasPassphrase) setPassphraseFor(entry.id)
                        else reveal(entry)
                      },
                    },
                    t('action.reveal'),
                  )
                : h(
                    'button',
                    { type: 'button', className: 'dssg-btn', onClick: () => hide(entry.id) },
                    t('action.hide'),
                  ),
              shown === undefined || shown.secret === undefined
                ? null
                : h(
                    'button',
                    { type: 'button', className: 'dssg-btn', onClick: () => copy(shown.secret) },
                    t('action.copy'),
                  ),
              h(
                'button',
                {
                  type: 'button',
                  className: 'dssg-btn',
                  disabled: busy,
                  onClick: () => setForm(formFromEntry(entry)),
                },
                t('action.edit'),
              ),
              h(
                'button',
                {
                  type: 'button',
                  className: 'dssg-btn danger',
                  disabled: busy,
                  onClick: () => remove(entry),
                },
                t('action.delete'),
              ),
            ),
          )
        })
      }

      function renderRequests() {
        if (locked) return h('div', { className: 'dssg-note' }, t('unlock.title'))
        if (state.requests.length === 0) return h('div', { className: 'dssg-note' }, t('empty.requests'))
        return [
          h('div', { key: 'hint', className: 'dssg-note' }, t('hint.scope')),
          ...state.requests.map((request) =>
            h(
              'div',
              { key: request.id, className: 'dssg-card' },
              h(
                'div',
                { className: 'dssg-row' },
                h('span', { className: 'dssg-name dssg-grow' }, request.entryName),
                h('span', { className: 'dssg-pill ask' }, formatTime(request.createdAt)),
              ),
              h('div', { className: 'dssg-sub' }, `${t('request.reason')}：${request.reason}`),
              h(
                'div',
                { className: 'dssg-sub dssg-mono' },
                `${t('request.session')}：${request.sessionId}`,
              ),
              h(
                'div',
                { className: 'dssg-row' },
                h('input', {
                  className: 'dssg-input',
                  style: { maxWidth: 110 },
                  type: 'number',
                  min: 0,
                  value: grantMinutes,
                  onChange: (event) => setGrantMinutes(event.target.value),
                  'aria-label': t('request.minutes'),
                  title: t('request.minutes'),
                }),
                h(
                  'button',
                  { type: 'button', className: 'dssg-btn primary', disabled: busy, onClick: () => decide(request, 'approve') },
                  t('action.approve'),
                ),
                h('span', { className: 'dssg-note' }, t('auth.approveHint')),
                h(
                  'button',
                  { type: 'button', className: 'dssg-btn danger', disabled: busy, onClick: () => decide(request, 'deny') },
                  t('action.deny'),
                ),
              ),
            ),
          ),
        ]
      }

      function renderAudit() {
        if (locked) return h('div', { className: 'dssg-note' }, t('unlock.title'))
        if (state.audit.length === 0) return h('div', { className: 'dssg-note' }, t('empty.audit'))
        return h(
          'table',
          { className: 'dssg-table' },
          h(
            'thead',
            null,
            h(
              'tr',
              null,
              h('th', null, t('audit.time')),
              h('th', null, t('audit.action')),
              h('th', null, t('audit.entry')),
              h('th', null, t('audit.actor')),
              h('th', null, t('audit.status')),
            ),
          ),
          h(
            'tbody',
            null,
            ...[...state.audit].reverse().map((row) =>
              h(
                'tr',
                { key: row.id },
                h('td', { className: 'dssg-mono' }, formatTime(row.at)),
                h('td', { className: 'dssg-mono' }, row.action),
                h('td', null, row.entryName ?? '—'),
                h('td', null, row.actor ?? '—'),
                h('td', null, row.status ?? 'ok'),
              ),
            ),
          ),
        )
      }

      /**
       * 新增/修改表单：一个真正的模态窗口。
       *
       * 三个细节按平台惯例来：
       *   - 点遮罩关闭（但点对话框本身不关）；
       *   - Esc 关闭；
       *   - 打开时把焦点放到第一个输入框，关闭后焦点回到触发它的按钮。
       * 之所以要 portal 到 body：面板容器可能带 overflow/transform，
       * 那样 `position: fixed` 会被困在容器里而不是盖住整个窗口。
       */
      function renderFormDialog() {
        const editing = form.id !== undefined
        return h(
          'div',
          {
            className: 'dssg-overlay',
            role: 'presentation',
            onMouseDown: (event) => {
              if (event.target === event.currentTarget) setForm(null)
            },
          },
          h(
            'div',
            {
              className: 'dssg-dialog',
              role: 'dialog',
              'aria-modal': 'true',
              'aria-labelledby': 'dssg-dialog-title',
              onMouseDown: (event) => event.stopPropagation(),
            },
            h(
              'div',
              { className: 'dssg-dialog-head' },
              h('span', { className: 'dssg-dialog-title', id: 'dssg-dialog-title' },
                editing ? `${t('form.title.edit')} · ${form.name}` : t('form.title.add')),
              h(
                'button',
                { type: 'button', className: 'dssg-close', 'aria-label': t('action.close'), onClick: () => setForm(null) },
                h(CloseIcon),
              ),
            ),
            h('div', { className: 'dssg-dialog-body' }, ...renderFormFields()),
            h(
              'div',
              { className: 'dssg-dialog-foot' },
              h('button', { type: 'button', className: 'dssg-btn', onClick: () => setForm(null) }, t('action.cancel')),
              h(
                'button',
                {
                  type: 'button',
                  className: 'dssg-btn primary',
                  disabled: busy || form.name.trim() === '',
                  onClick: save,
                },
                t('action.save'),
              ),
            ),
          ),
        )
      }

      /** 表单字段；新增时才有权限选择（改已有条目的权限走列表里的下拉框）。 */
      function renderFormFields() {
        return [
          h(
            'div',
            { key: 'row-1', className: 'dssg-row' },
            h(
              'div',
              { style: { flex: '1 1 220px' } },
              h(Field, { label: t('field.name') }, h('input', {
                className: 'dssg-input',
                value: form.name,
                autoFocus: true,
                onChange: (event) => setForm({ ...form, name: event.target.value }),
              })),
            ),
            h(
              'div',
              { style: { flex: '0 0 150px' } },
              h(Field, { label: t('field.kind') }, h(
                'select',
                {
                  className: 'dssg-select',
                  value: form.kind,
                  onChange: (event) => setForm({ ...form, kind: event.target.value }),
                },
                h('option', { value: 'password' }, t('kind.password')),
                h('option', { value: 'token' }, t('kind.token')),
                h('option', { value: 'private-key' }, t('kind.private-key')),
                h('option', { value: 'env' }, t('kind.env')),
                h('option', { value: 'note' }, t('kind.note')),
              )),
            ),
          ),
          h(
            'div',
            { key: 'row-2', className: 'dssg-row' },
            h(
              'div',
              { style: { flex: '1 1 200px' } },
              h(Field, { label: t('field.username') }, h('input', {
                className: 'dssg-input',
                value: form.username,
                onChange: (event) => setForm({ ...form, username: event.target.value }),
              })),
            ),
            h(
              'div',
              { style: { flex: '1 1 200px' } },
              h(Field, { label: t('field.url') }, h('input', {
                className: 'dssg-input',
                value: form.url,
                onChange: (event) => setForm({ ...form, url: event.target.value }),
              })),
            ),
          ),
          h(Field, {
            key: 'secret',
            label: t('field.secret'),
            hint: form.id === undefined ? undefined : t('field.secret.keep'),
          }, h('input', {
            className: 'dssg-input',
            type: 'password',
            value: form.secret,
            onChange: (event) => setForm({ ...form, secret: event.target.value }),
          })),
          h(Field, { key: 'env', label: t('field.env') }, h('textarea', {
            className: 'dssg-area',
            value: form.env,
            onChange: (event) => setForm({ ...form, env: event.target.value }),
          })),
          h(
            'div',
            { key: 'row-3', className: 'dssg-row' },
            form.id === undefined
              ? h(
                  'div',
                  { style: { flex: '0 0 170px' } },
                  h(Field, { label: t('field.policy') }, h(
                    'select',
                    {
                      className: 'dssg-select',
                      value: form.policy,
                      onChange: (event) => setForm({ ...form, policy: event.target.value }),
                    },
                    h('option', { value: 'ask' }, t('policy.ask')),
                    h('option', { value: 'auto' }, t('policy.auto')),
                    h('option', { value: 'deny' }, t('policy.deny')),
                  )),
                )
              : null,
            h(
              'div',
              { style: { flex: '1 1 200px' } },
              h(Field, { label: t('field.tags') }, h('input', {
                className: 'dssg-input',
                value: form.tags,
                onChange: (event) => setForm({ ...form, tags: event.target.value }),
              })),
            ),
          ),
          h(Field, { key: 'note', label: t('field.note') }, h('textarea', {
            className: 'dssg-area',
            value: form.note,
            onChange: (event) => setForm({ ...form, note: event.target.value }),
          })),
          h('div', { key: 'hint', className: 'dssg-note' }, form.id === undefined ? t(`policy.${form.policy}.help`) : t('form.hint.edit')),
        ]
      }
    }

    /* ------------------------------------------------------- 表单数据 */

    function emptyForm() {
      return {
        id: undefined,
        name: '',
        kind: 'password',
        username: '',
        url: '',
        secret: '',
        env: '',
        note: '',
        tags: '',
        policy: 'ask',
      }
    }

    function formFromEntry(entry) {
      return {
        ...emptyForm(),
        id: entry.id,
        name: entry.name,
        kind: entry.kind,
        username: entry.username ?? '',
        url: entry.url ?? '',
        note: entry.note ?? '',
        tags: (entry.tags ?? []).join(', '),
        policy: entry.policy,
      }
    }

    /** 表单 → 接口负载：空字段不提交，环境变量按行解析。 */
    function buildEntryPayload(form) {
      const payload = {
        name: form.name.trim(),
        kind: form.kind,
        ...(form.id === undefined ? {} : { id: form.id }),
        ...(form.id === undefined ? { policy: form.policy } : {}),
      }
      const username = form.username.trim()
      if (username !== '') payload.username = username
      const url = form.url.trim()
      if (url !== '') payload.url = url
      const note = form.note.trim()
      if (note !== '') payload.note = note
      const tags = form.tags
        .split(/[,，]/)
        .map((tag) => tag.trim())
        .filter((tag) => tag !== '')
      if (tags.length > 0) payload.tags = tags
      const secret = form.secret
      if (typeof secret === 'string' && secret !== '') payload.secret = secret
      const env = {}
      for (const line of String(form.env ?? '').split('\n')) {
        const trimmed = line.trim()
        if (trimmed === '' || trimmed.startsWith('#')) continue
        const index = trimmed.indexOf('=')
        if (index <= 0) continue
        env[trimmed.slice(0, index).trim()] = trimmed.slice(index + 1)
      }
      if (Object.keys(env).length > 0) payload.env = env
      return payload
    }

    /* ------------------------------------------------------------ 面板壳 */

    /**
     * 侧边栏图标：点一下切到主面板。
     *
     * 该插槽渲染时只传 `{ size, active }`，所以 layout 与文案都从 apply 的
     * 闭包里取，而不是依赖插槽注入的 props。
     */
    function makePanelIcon(ctx, t) {
      return function PanelIcon(props) {
        const { size, active } = props ?? {}
        return h(
          'button',
          {
            type: 'button',
            className: `dssg-icon-btn ${active === true ? 'active' : ''}`,
            'aria-label': t('title'),
            title: t('title'),
            'aria-pressed': active === true,
            onClick: () => {
              try {
                ctx.layout?.selectPanel?.(PANEL_ID)
              } catch {
                // 面板服务不可用时保持静默：图标只是入口，不该炸掉侧边栏。
              }
            },
          },
          h(KeyIcon, { size: typeof size === 'number' ? size : 18, active: active === true }),
        )
      }
    }

    /* ---------------------------------------------------------- 插件入口 */

    const inject = ['slots', 'locale', 'layout']

    function apply(ctx) {
      ctx.effect(() => ctx.locale.register(NS, { zh, en }), 'dsh-sign: 文案')

      // 样式表随插件生命周期挂载/卸载：注册在 effect 上，卸载时移除。
      ctx.effect(() => {
        if (typeof document === 'undefined') return () => {}
        const element = document.createElement('style')
        element.dataset.plugin = 'dsh-sign'
        element.dataset.pluginCss = 'panel'
        element.textContent = CSS
        document.head.appendChild(element)
        return () => {
          element.remove()
        }
      }, 'dsh-sign: 面板样式')

      const t = ctx.locale.bind(NS)

      // 主面板：key 与侧边栏图标切换时使用的 panel id 必须一致。
      ctx.slots.inject('main', () =>
        ctx.slots.register(
          { name: 'main', key: PANEL_ID, locale: NS },
          (props) => h(SecretsPanel, { ...props, ctx, t }),
        ),
      )

      // 侧边栏图标：整列的入口。
      ctx.slots.inject('sidebar.panellist', () =>
        ctx.slots.register(
          {
            name: 'sidebar.panellist',
            id: PANEL_ID,
            order: 24,
            label: () => t('title'),
            locale: NS,
          },
          makePanelIcon(ctx, t),
        ),
      )
    }

    return { inject, apply }
  },
})
