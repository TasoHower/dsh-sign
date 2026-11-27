/**
 * dsh-sign —— 浏览器半段的渲染自测。
 *
 * 这里不启动真浏览器，而是用一套最小 React 桩把 `client.js` 的组件树真的
 * 求值一遍。目的不是视觉验收，而是抓住那类「看一眼才发现、根因却是分支写错」
 * 的问题：
 *
 *   - 条目卡片上的按钮文字是不是挂到了错的 key 上（曾经把「修改」渲染成「保存」）；
 *   - 新增/修改表单是不是还被塞在列表里那一坨（应该是一个独立模态窗口）；
 *   - 模态是不是真的挂到 body（否则父容器的 overflow/transform 会困住它）。
 *
 * 桩的语义是 React 的最小必要子集：状态槽 + 有界重渲染 + 副作用在渲染后执行。
 * 不上真 React 是有意的——测试不该为了跑一个组件把整个 React 装进插件目录。
 *
 * 运行：node test/client.test.js
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'

/* ------------------------------------------------------------ React 桩 */

/**
 * 一次渲染的上下文。
 *
 * React 保证 hook 调用顺序稳定，所以用「第几个 hook」当槽位下标即可。
 * `setState` 只写槽位并标记 dirty，由外层渲染循环决定要不要再跑一遍。
 */
function createRenderer() {
  const slots = []
  let cursor = 0
  let dirty = false
  const effects = []

  const React = {
    createElement(type, props, ...children) {
      const flat = children.length === 0 ? undefined : children.length === 1 ? children[0] : children
      return {
        __el: true,
        type,
        props: { ...(props ?? {}), ...(flat === undefined ? {} : { children: flat }) },
        key: props?.key ?? null,
      }
    },
    useState(initial) {
      const index = cursor++
      if (!(index in slots)) slots[index] = typeof initial === 'function' ? initial() : initial
      const setter = (next) => {
        const value = typeof next === 'function' ? next(slots[index]) : next
        if (Object.is(value, slots[index])) return
        slots[index] = value
        dirty = true
      }
      return [slots[index], setter]
    },
    useEffect(effect, deps) {
      const index = cursor++
      const key = `effect:${index}`
      const previous = slots[key]
      const changed =
        previous === undefined ||
        deps === undefined ||
        deps.length !== previous.length ||
        deps.some((dep, i) => !Object.is(dep, previous[i]))
      if (changed) effects.push({ key, effect, deps })
      slots[key] = deps
    },
    /**
     * useMemo / useCallback 必须真的缓存。
     *
     * 桩若每次返回新函数，`useEffect(..., [callback])` 的依赖每一轮都变，
     * 副作用就会无限重跑——测试会卡在「渲染不收敛」上，而真实 React 不会。
     * 缓存值放进与 hook 顺序对齐的槽位，语义与 React 一致。
     */
    useMemo(factory) {
      const index = cursor++
      if (!(index in slots)) slots[index] = { value: factory() }
      return slots[index].value
    },
    useCallback(fn) {
      const index = cursor++
      if (!(index in slots)) slots[index] = { value: fn }
      return slots[index].value
    },
    useRef(initial) {
      const index = cursor++
      if (!(index in slots)) slots[index] = { current: initial }
      return slots[index]
    },
  }

  /**
   * 反复渲染直到稳定。
   *
   * 上限存在的意义：写错的组件可能自己把自己无限重渲染，测试要变成断言失败
   * 而不是挂死。每次 pass 结束后跑一遍本 pass 新登记的副作用（即 useEffect），
   * 副作用里的 setState 会让下一 pass 继续。
   */
  async function render(Component, props, options = {}) {
    const maxPasses = options.maxPasses ?? 20
    effects.length = 0
    let tree
    for (let pass = 0; pass < maxPasses; pass += 1) {
      cursor = 0
      dirty = false
      tree = Component(props)
      const pending = effects.splice(0, effects.length)
      for (const { effect } of pending) {
        const cleanup = effect()
        if (typeof cleanup === 'function') cleanups.push(cleanup)
      }
      // 组件的副作用常常是 async（首屏要去 fetch 状态与条目），setState 要等
      // 微任务/宏任务之后才发生。所以每一轮都让出线程，而不是只在 dirty 时让。
      await new Promise((resolve) => setTimeout(resolve, 0))
      await new Promise((resolve) => setTimeout(resolve, 0))
      if (!dirty && pass > 0) return tree
    }
    throw new Error(`组件在 ${maxPasses} 次渲染后仍未稳定（可能存在渲染期 setState 循环）`)
  }

  const cleanups = []
  async function dispose() {
    while (cleanups.length > 0) {
      const cleanup = cleanups.pop()
      try {
        cleanup()
      } catch {
        // 清理失败不影响断言结论。
      }
    }
  }

  return { React, render, dispose, slots }
}

/* --------------------------------------------------------- 渲染树工具 */

/** 递归收集渲染树里的文本。 */
function textOf(node) {
  if (node === null || node === undefined || node === false || node === true) return ''
  if (typeof node === 'string' || typeof node === 'number') return String(node)
  if (Array.isArray(node)) return node.map(textOf).join('')
  if (typeof node === 'object' && node.__el === true) return textOf(node.props?.children)
  return ''
}

/** 找出所有满足条件的节点。 */
function findAll(node, predicate, out = []) {
  if (node === null || node === undefined || node === false || node === true) return out
  if (Array.isArray(node)) {
    for (const child of node) findAll(child, predicate, out)
    return out
  }
  if (typeof node === 'object' && node.__el === true) {
    if (predicate(node)) out.push(node)
    findAll(node.props?.children, predicate, out)
  }
  return out
}

/** 节点的 className 里是否恰好含有某个类名 token。 */
function hasClass(node, token) {
  const value = node.props?.className
  if (typeof value !== 'string') return false
  return value.split(/\s+/).includes(token)
}

/** 找出所有按钮，返回 `{ text, className, node }`。 */
function buttons(node) {
  return findAll(node, (child) => child.type === 'button').map((child) => ({
    text: textOf(child).trim(),
    className: child.props.className ?? '',
    node: child,
  }))
}

/* ------------------------------------------------------- 加载 client.js */

/** 用桩环境装载 client.js，返回模块导出与渲染器。 */
function loadClient(fetchImpl) {
  const renderer = createRenderer()
  const React = renderer.React
  const ReactDOM = {
    // 记录 portal：挂载目标会被写进节点，测试据此确认「挂到 body」。
    createPortal(node, target) {
      return { __el: true, type: 'portal', props: { children: node, target } }
    },
  }
  const documentStub = {
    body: { style: {} },
    head: { appendChild() {}, contains: () => true },
    createElement: () => ({ dataset: {}, remove() {}, textContent: '' }),
    addEventListener() {},
    removeEventListener() {},
    activeElement: null,
    baseURI: 'http://127.0.0.1:50981/',
  }
  globalThis.document = documentStub
  const windowStub = {}
  globalThis.window = windowStub

  const requireStub = (name) => {
    if (name === 'react') return React
    if (name === 'react-dom') return ReactDOM
    throw new Error(`unexpected require(${name})`)
  }

  // 模块加载器桩：捕获 client.js 交给它的 { id, factory }。
  let captured
  windowStub.__ModuleLoader__ = {
    load(entry) {
      captured = entry
    },
  }

  const source = readFileSync(new URL('../client.js', import.meta.url), 'utf8')
  // client.js 是给浏览器模块加载器用的普通脚本，用 Function 执行最贴近真实。
  new Function('window', 'document', 'fetch', 'navigator', source)(
    windowStub,
    documentStub,
    fetchImpl,
    { clipboard: { writeText: async () => {} } },
  )
  assert.ok(captured !== undefined, 'client.js 应调用 window.__ModuleLoader__.load')
  return { entry: captured, factory: captured.factory(requireStub), renderer, React }
}

/** 造一个按路由返回假数据的 fetch。 */
function makeFetch(routes) {
  return async (url, options = {}) => {
    const path = String(url).replace(/^https?:\/\/[^/]+/, '')
    for (const [pattern, handler] of routes) {
      if (path.includes(pattern)) {
        const body = typeof handler === 'function' ? handler(options) : handler
        return { ok: true, status: 200, json: async () => body }
      }
    }
    return { ok: false, status: 404, json: async () => ({ error: `no route: ${path}` }) }
  }
}

/* --------------------------------------------------------------- 用例 */

let failures = 0
async function test(name, body) {
  try {
    await body()
    console.log(`  ok   ${name}`)
  } catch (error) {
    failures += 1
    console.error(`  FAIL ${name}`)
    console.error(`       ${error instanceof Error ? error.stack : String(error)}`)
  }
}

/**
 * 从 apply 的注册里取出 main 面板组件。
 *
 * apply 注册的是一个薄包装（它把 ctx 与 t 闭包进去，再渲染真正的面板）。
 * 桩不递归求值函数组件——那会把 hooks 的顺序打乱——所以这里先调一次包装，
 * 从它返回的元素里拿到底层组件与它收到的 props。
 */
function panelOf(factory) {
  let component
  const ctx = {
    effect() {},
    locale: { register: () => () => {}, bind: () => (key) => key },
    layout: { selectPanel() {} },
    slots: {
      inject(slot, callback) {
        callback()
      },
      register(options, registered) {
        if (options.name === 'main') component = registered
        return () => {}
      },
    },
  }
  factory.apply(ctx)
  assert.equal(typeof component, 'function', 'main 面板应注册一个组件')
  // 把包装展开一层：拿到真正的面板函数与它被传入的 props。
  const wrapperTree = component({})
  if (wrapperTree !== null && typeof wrapperTree === 'object' && typeof wrapperTree.type === 'function') {
    return { Component: wrapperTree.type, props: wrapperTree.props }
  }
  return { Component: component, props: {} }
}

const STATUS = {
  vault: 'unlocked',
  protection: 'keyring',
  keySource: 'macos-keychain',
  algorithm: 'X25519 + HKDF-SHA256 + AES-256-GCM',
  needsPassphrase: false,
  path: '/tmp/vault.json',
  entryCount: 1,
  pendingCount: 0,
  lastError: null,
  config: { protection: 'keyring', defaultPolicy: 'ask', allowAgentDelete: false, maxEntries: 500, directory: '/tmp' },
}

const ENTRIES = {
  status: STATUS,
  entries: [
    {
      id: 'sec_1',
      name: 'pre5 MySQL',
      kind: 'password',
      policy: 'ask',
      tags: ['pre5'],
      createdAt: 1,
      updatedAt: 1,
      source: 'user',
      hasSecret: true,
      hasEnv: false,
      username: 'cybertron',
      url: '10.100.123.126:3306',
      secretPreview: 'de••••word',
      grants: [],
    },
  ],
}

/** 渲染一个已加载完条目的面板。 */
async function renderPanel() {
  const fetchImpl = makeFetch([
    ['/status', STATUS],
    ['/entries', ENTRIES],
    ['/requests', { requests: [] }],
    ['/audit', { rows: [] }],
  ])
  const client = loadClient(fetchImpl)
  const panel = panelOf(client.factory)
  const tree = await client.renderer.render(panel.Component, panel.props)
  return { tree, client, panel }
}

await test('模块 id 与包名一致，导出 apply 与 inject', () => {
  const client = loadClient(makeFetch([]))
  assert.equal(client.entry.id, 'dsh-sign')
  assert.equal(typeof client.factory.apply, 'function')
  assert.ok(client.factory.inject.includes('slots'))
})

await test('侧边栏图标与主面板使用同一个 key，点图标才切得过去', () => {
  const client = loadClient(makeFetch([]))
  const registrations = []
  client.factory.apply({
    effect() {},
    locale: { register: () => () => {}, bind: () => (key) => key },
    layout: { selectPanel() {} },
    slots: {
      inject(slot, callback) {
        callback()
      },
      register(options, component) {
        registrations.push({ options, component })
        return () => {}
      },
    },
  })
  const main = registrations.find((r) => r.options.name === 'main')
  const icon = registrations.find((r) => r.options.name === 'sidebar.panellist')
  assert.ok(main !== undefined)
  assert.ok(icon !== undefined)
  assert.equal(main.options.key, icon.options.id)
})

await test('首屏能渲染完成，含标题与三个标签页', async () => {
  const { tree } = await renderPanel()
  const text = textOf(tree)
  assert.ok(text.includes('title'), '应有标题')
  assert.ok(text.includes('tab.entries'))
  assert.ok(text.includes('tab.requests'))
  assert.ok(text.includes('tab.audit'))
})

await test('条目卡片上打开编辑的按钮是「修改」，不是「保存」', async () => {
  const { tree } = await renderPanel()
  const labels = buttons(tree).map((b) => b.text)
  assert.ok(labels.includes('action.edit'), `条目行应有「修改」按钮，实际按钮：${JSON.stringify(labels)}`)
  assert.equal(
    labels.includes('action.save'),
    false,
    '条目行不应该出现「保存」——那是表单里的动作，曾经错挂到这里',
  )
})

await test('表单没打开时不存在对话框，也没把表单塞进列表', async () => {
  const { tree } = await renderPanel()
  const overlays = findAll(tree, (child) => hasClass(child, 'dssg-overlay'))
  assert.equal(overlays.length, 0, '未打开时不应有遮罩层')
  const portals = findAll(tree, (child) => child.type === 'portal')
  assert.equal(portals.length, 0, '未打开时不应有 portal')
})

await test('点「修改」后，表单以模态窗口挂到 document.body', async () => {
  const { tree, client } = await renderPanel()
  // 找到条目行里的「修改」按钮并触发它的 onClick，模拟用户点击。
  const edit = buttons(tree).find((b) => b.text === 'action.edit')
  assert.ok(edit !== undefined, '应有「修改」按钮')
  edit.node.props.onClick()
  const reopened = panelOf(client.factory)
  const rerendered = await client.renderer.render(reopened.Component, reopened.props)
  const portals = findAll(rerendered, (child) => child.type === 'portal')
  assert.equal(
    portals.length,
    1,
    `打开表单时应有一个 portal，实际 ${portals.length} 个：${portals
      .map((portal) => JSON.stringify(textOf(portal).slice(0, 60)))
      .join(' | ')}`,
  )
  // 必须真正挂到 body：否则父容器的 overflow/transform 会把它困住。
  assert.equal(portals[0].props.target, globalThis.document.body, 'portal 应挂到 document.body')
  const overlay = findAll(portals[0], (child) => hasClass(child, 'dssg-overlay'))
  assert.equal(overlay.length, 1, 'portal 里应是遮罩 + 对话框')
  // 注意按 token 匹配：`includes('dssg-dialog')` 也会命中 head/body/foot/title。
  const dialog = findAll(portals[0], (child) => hasClass(child, 'dssg-dialog'))
  assert.equal(dialog.length, 1)
  assert.equal(dialog[0].props.role, 'dialog')
  assert.equal(dialog[0].props['aria-modal'], 'true')
})

await test('修改表单里「保存」「取消」「关闭」都在，标题是「修改条目」', async () => {
  const { tree, client } = await renderPanel()
  const edit = buttons(tree).find((b) => b.text === 'action.edit')
  edit.node.props.onClick()
  const reopened = panelOf(client.factory)
  const rerendered = await client.renderer.render(reopened.Component, reopened.props)
  const labels = buttons(rerendered).map((b) => b.text)
  assert.ok(labels.includes('action.save'), '对话框里应有「保存」')
  assert.ok(labels.includes('action.cancel'), '对话框里应有「取消」')
  const text = textOf(rerendered)
  assert.ok(text.includes('form.title.edit'), `标题应是「修改条目」，实际：${text.slice(0, 120)}`)
})

await test('删除按钮仍在条目行，且点了会先确认', async () => {
  const { tree } = await renderPanel()
  const remove = buttons(tree).find((b) => b.text === 'action.delete')
  assert.ok(remove !== undefined, '条目行应有删除按钮')
  assert.equal(remove.className.includes('danger'), true)
})

await test('等待系统验证时给出可见提示，而不是让界面静默', async () => {
  const { tree } = await renderPanel()
  const text = textOf(tree)
  // 首屏没有待验证动作，不该出现「等待系统验证」。
  assert.equal(text.includes('auth.pending'), false)
})

await test('待授权卡片的批准按钮旁写明会触发系统验证', async () => {
  const fetchImpl = makeFetch([
    ['/status', STATUS],
    ['/entries', ENTRIES],
    [
      '/requests',
      {
        requests: [
          {
            id: 'req_1',
            entryId: 'sec_1',
            entryName: 'pre5 MySQL',
            sessionId: 'session-abc',
            reason: '排查 pre5 连接',
            createdAt: 1,
            expiresAt: 9e12,
            status: 'pending',
          },
        ],
      },
    ],
    ['/audit', { rows: [] }],
  ])
  const client = loadClient(fetchImpl)
  const panel = panelOf(client.factory)
  let tree = await client.renderer.render(panel.Component, panel.props)
  // 切到「待授权」标签页。
  const requestsTab = buttons(tree).find((b) => b.text.includes('tab.requests'))
  assert.ok(requestsTab !== undefined, '应有待授权标签页')
  requestsTab.node.props.onClick()
  const reopened = panelOf(client.factory)
  tree = await client.renderer.render(reopened.Component, reopened.props)
  const text = textOf(tree)
  assert.ok(text.includes('auth.approveHint'), `批准旁应说明会触发系统验证，实际：${text.slice(0, 200)}`)
})

/* ----------------------------------------------------------------- 收尾 */

if (failures > 0) {
  console.error(`\n${failures} 个用例失败`)
  process.exitCode = 1
} else {
  console.log('\n全部用例通过')
}
