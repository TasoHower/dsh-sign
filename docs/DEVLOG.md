# 开发日志

dsh-sign 从零到当前状态的决策与事故记录。写这个不是为了留档好看，是为了让后来的人（包括三个月后的我）
能直接看到**为什么这样设计**、以及**哪些坑已经踩过**，而不用重新推一遍。

每条都标了对应的提交；日期是提交日期。

---

## 2026-11-27 · 初始实现（`b6ed9c6`）

要做的东西：一个像浏览器密码管理器、但**另一个使用者是 agent** 的密钥箱。
Chrome 不需要考虑「读密码的是不是我本人」，这里必须考虑，所以核心不是存储而是**逐条权限**。

第一版定下三件事：

1. **权限只有三档**：`auto`（agent 自己拿）、`ask`（要人批）、`deny`（只有人能看）。
   档位再多会让人懒得配置，而配置成本直接决定这套东西会不会被绕过——比如把密码写回
   `AGENTS.md`。
2. **对 agent 的写权限做减法**：
   - 新建条目一律 `ask`（agent 可以「顺手记录」，但不能自己决定某条从此免审）；
   - 已有条目的 `policy` 不许 agent 改（更新路径沿用旧值）；
   - 默认不许删除（`allowAgentDelete: false`）。
   这三条对应同一个威胁：**自授权限**。一个能提权限的 agent，权限模型就形同虚设。
3. **审计放在同一个加密载荷里**，而不是外部日志。理由是它要能被「拷走整个 vault 就能带走」
   的备份策略一起保护；代价见后面「审计不是防篡改的」那条。

第一版加密是 AES-256-GCM + 数据密钥落在同目录的 `vault.key`（0600）。
**这个决定后来被推翻了**，原因见下一条。

---

## 2026-11-27 · 加密改用椭圆曲线、私钥进系统钥匙串（`48cb8cd`）

推翻上一版的直接理由：`vault.key` 就躺在 `vault.json` 旁边。备份、`grep -r`、
「把整个目录拷到另一台机器」都会把**箱子和钥匙一起**带走，于是「加密」只剩下防截图。

改成 ECIES：

```
数据密钥（32 字节随机）
  ├─ X25519 ECDH（每次包裹新生成一次性密钥对）
  │    → HKDF-SHA256 → AES-256-GCM 包裹      → vault.json 的 wrap
  └─ AES-256-GCM 加密条目/授权/审计            → vault.json 的 payload
```

`vault.json` 里只有**公钥、被包裹的数据密钥、载荷密文**；私钥（X25519 PKCS8）在插件初始化时
写进系统密钥目录：macOS 钥匙串 / Windows DPAPI / Linux Secret Service。

三条纪律定在这里，后面一直被遵守：

- 私钥**不进 argv**（`ps` 看不到）——写入一律走 stdin（`security -i`、`secret-tool store`、PowerShell 读 stdin）；
- 私钥**不进 `vault.json`**；
- 私钥**不进日志**。

顺带得到两个副作用，都是有用的：
- 换机/换用户即失效（私钥不在箱子里）；
- 钥匙串被系统拒绝时（沙箱、无头环境），回落到 `$DSH_HOME/dsh-sign/vault.private.key`（0600），
  **但一定写警告日志、并在面板标成「私钥回落为本地文件」**——不做无声降级。

迁移踩到的坑：v1 → v2 迁移时旧载荷必须用**旧的 AAD**（`dsh-sign:vault:v1`）去解。
第一版迁移代码用了新 AAD，读第一条数据就认证失败；测试用真实 v1 夹具造数据才暴露出来。

---

## 2026-11-27 · 面板 UI 返工（`9da30b8`）

用户反馈两条，都对：

> 查看右边变成「保存」了，但是点击一下打开的是修改页，应该是「修改」，然后现在的修改页
> 就是直接在上面多了个窗口，也太丑了，变更打开新窗口

- 那个按钮只是**打开编辑页**，叫「保存」既说错动作，也让人以为点一下就写回去了 → 改成「修改」。
- 编辑页原来是一张卡片直接插在列表下方，看起来像列表多了一条 → 改成真正的模态窗口。

模态那块有几个不是洁癖的细节：

- **portal 到 `document.body`**：面板容器若带 `overflow` 或 `transform`，`position: fixed`
  会被困在容器里而不是盖住窗口。
- **点遮罩关闭但点对话框不关**：用 `event.target === event.currentTarget` 判断，
  否则拖选文本松手就会误关。
- **Esc 监听挂在 `document` 上**，不挂在对话框节点上——焦点跑到外面时节点收不到 keydown。
- 打开时锁 `body` 滚动，关闭时恢复原值；关闭后把焦点还给触发它的控件。

另外做了一个取舍：改已有条目时**隐藏权限下拉**，改为一行「权限请在列表里直接改」。
权限是唯一只有人能改的字段，两个入口迟早不一致。

这次开始补浏览器半段的自测（`test/client.test.js`）：用一套最小 React 桩把组件真渲染一遍。
桩里踩到两个坑，都是「测试自己的 bug」而不是产品的 bug：
- `includes('dssg-dialog')` 会把 `dssg-dialog-head/-body/-foot` 一起数进去 → 改成按 class token 匹配；
- 桩的 `useCallback` 每次返回新函数，会让 `useEffect` 依赖每轮都变、副作用无限重跑 → 桩必须真缓存。

---

## 2026-11-27 · macOS 系统级身份确认（`02c2e46`）

用户要求：不要让用户随便一点就行，授权后要输入密码或验证指纹。

实现用 `/usr/bin/osascript` 跑 JXA 调 `LAContext`，策略 `LAPolicyDeviceOwnerAuthentication`
（指纹或登录密码二选一）——不引入原生模块，插件仍可直接装进任意 profile。

触发口径（`systemAuth` 配置，默认 `deny`）：

| 动作 | 要系统认证 |
|---|---|
| 查看 `deny` 条目明文 | 要 |
| 对话里点「允许 agent 读取」之后 | 要（点完按钮再验一次） |
| 面板里批准 agent 申请 | 要 |
| 查看 `auto`/`ask` 条目明文 | 不要 |
| 拒绝任何申请 | 不要 |

为什么批完还要再验一次：**点一下按钮的成本太低**。误点、屏幕没锁、别人顺手点，
都足以把一条生产密码交出去。真正的第二因素是系统自己验的那一次。

三条纪律：异步子进程不阻塞事件循环；同一时刻只弹一个（串行队列，否则多个系统弹窗互相盖住）；
超时即拒绝，绝不因为「还没回应」而放行。

**怎么确认它真的在验**（这条很重要，因为「弹了个框」和「真的验了」是两件事）：
把 `interactionNotAllowed` 设为 `true`，系统返回 `code: -1004`。
不允许交互就失败 —— 说明它不是在走过场。

诚实标注：非 macOS 没有等价实现，此时记一条 `sysauth.unavailable` 并放行，**不假装验过**。

---

## 2026-12-02 · 自建插件市场索引（`e168f7d`、`92c4271`）

目标：不发 npm 也能被「发现」页安装。

调研结论（用 `strings` + 实跑确认）：四个 lens 类 CLI 里只有 loglens 支持非明文凭据；
而 DSH 默认那个市场索引（`dsh-plugin-catalog`）里 **288 个版本全是 npm 源，0 个 git**。
所以两条路：进官方精选市场必须发 npm；自建索引可以直接用 git 源。

选了后者，索引由 jsdelivr 直接托管：

```
https://cdn.jsdelivr.net/gh/TasoHower/dsh-sign@main/index.json
```

用真实校验器（`@deepseek-ai/dsh-plugin-market-index` 的 `parseMarketIndex`）做的验证：

- 正向：样例索引通过，install spec 为 `git+https://…#<commit>`，icon 解析成 jsdelivr URL；
- 反向（证明校验器不是走过场）：`format≠1`、`publishTimestamp` 非整数、`source.type` 非法、
  git 缺 commit、包名带大写、http 图标、缺根级 `title`，全部被正确拒绝。

顺手发现两个规则：索引**根级 `title` 是必填的**；图标允许 SVG，但必须 https 或同源。

索引不手写，由 `scripts/make-index.mjs` 从 `package.json` + `git HEAD` 生成。

**这里发现自己脚本的一个设计错误**：第一版 `--check` 拿索引里的 commit 和 `HEAD` 比，
必然永远不一致——发布顺序是「提交代码 → 生成索引 → 提交索引」，提交 `index.json`
本身就会让 HEAD 前移一位。改成校验三件真事：版本号与 `package.json` 一致、
commit 真实存在、且是 HEAD 的祖先。

---

## 2026-12-02 · 面板全部 404（`c86cf6a`）

现象：插件加载正常、`secret_*` 工具都在，但面板所有请求 404，**且没有任何日志指向原因**。
因为服务组合顺序随重启变化，表现为「昨天还好、今天 404」。

根因：路由用 `ctx.get('webServer')` 在 `apply` 里一次性探查。那一刻 `webServer` 若尚未
组合完成就返回 `undefined`，路由便**永远不注册**；而工具走的是插件级 `inject: ['tools']`，
所以工具照常可用，问题只出在路由。

判断的分水岭是同一进程内的对照：

```
/api/dsh-config-manager/status   200 {"ready":true,...}   ← 围栏并不拦回环
/api/dsh-sign/status             401 unauthorized          ← 与下面完全一致
/api/definitely-not-a-route      401 unauthorized
```

「我们的路由」和「根本不存在的路径」返回一模一样，说明请求**从没到达我们的 handler**。
修复后前者变成我们自己 handler 的 JSON，差异立即可见。

修法：`ctx.inject(['webServer'], cb)` 声明依赖，服务就位时才注册，由 `host.effect` 负责回收。

补了 `test/apply.test.js`，用假 ctx 复现「webServer 只在 inject 回调里可用」。
**验证过它真能抓住这个 bug**：把修复临时回退，该用例立刻变红（2 项失败）；恢复后转绿。
一个两种写法都通过的测试是没有价值的。

---

## 未决与已知限制

按重要性排：

1. **lens 侧凭据迁移未完成**。实测能力缺口：loglens 支持 `password: {env|file}`，
   metriclens / opslens / repolens 只接受明文字符串（报 `expected a string` 或
   `暂不支持 env/file 引用`）。loglens 的 `file:` 引用还要求文件权限严格 600。
   要真正单一来源只能改 lens 家族源码，本机没有其源码 checkout。
2. **对话内审批的可见性无法自证**。试读 `ask` 条目时返回 `via: inline:once`，
   但**从工具返回值无法分辨**那个「允许」是人在界面上点的、还是某个默认应答器给的。
   面板侧有系统认证兜底，这条仍值得查 `userQuestions` 的应答链。
3. **审计不是防篡改的**。它在同一个加密载荷里：拿到密钥的进程可以连审计一起改写。
   没有 HMAC 链或外部锚点。
4. **非 macOS 没有系统认证**（见上）。
5. **视觉验证有缺口**。面板的渲染断言能证明结构、文案、挂载点正确，证明不了「好看」；
   多次改动后仍缺一次在真实浏览器里的观感验收。
6. **v3（凭据 Broker）只到愿景，不进实现**。协议与路线已冻结在
   `docs/VISION.md`（总述）、`docs/SECURITY_V3.md`（规范）、`docs/IMPLEMENTATION_PLAN_V3.md`（路线）。
   当前对 agent 的使用是「怎么方便怎么来」，v3 的审批与代理摩擦大于收益，且独立 OS 身份在插件模型里
   做不到（见 `SECURITY_V3.md` §3）。重新评估的触发条件写在 `VISION.md` §5。
