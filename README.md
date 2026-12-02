# dsh-sign · 密钥箱

给 DeepSeek Harness 用的密钥箱：把密码、令牌、私钥、环境变量块和备注存进一个本地加密仓库，
再按「逐条权限」决定 agent 能不能自己取用。形态像浏览器的密码管理器，但多了一个 Chrome
不需要考虑的读者——agent 自己。

## 文档

| 文档 | 内容 |
|---|---|
| [docs/SECURITY.md](docs/SECURITY.md) | **当前发布版（v2）**的安全方案：威胁模型、密钥层级、访问控制、系统认证、残余风险清单、加固清单 |
| [docs/VISION.md](docs/VISION.md) | **未来愿景（不排期、不实现）**：从密钥箱到凭据 Broker——为什么先不做、什么时候才值得做 |
| [docs/SECURITY_V3.md](docs/SECURITY_V3.md) | 愿景附录 A：v3 协议与安全边界（Capability、Credential Proxy、独立 Broker、SQLite、审计链） |
| [docs/IMPLEMENTATION_PLAN_V3.md](docs/IMPLEMENTATION_PLAN_V3.md) | 愿景附录 B：v3 落地路线（Phase 0 探针 → Phase 8 可选真隔离，含验收门与回滚） |
| [docs/DEVLOG.md](docs/DEVLOG.md) | 开发日志：每个版本的决策与理由、踩过的坑、未决事项 |

## 它解决什么问题

排查线上问题时，agent 经常需要一串密码：某套环境的 MySQL、某台堡垒机、某个平台的令牌。
把它们写进 AGENTS.md 或对话里，等于把它们留在了日志、会话记录和代码仓里。

dsh-sign 的做法：

- 密钥只存在一个 AES-256-GCM 加密的 `vault.json` 里（权限 `0600`，原子写），
  而解它的私钥是 **X25519 椭圆曲线密钥**，初始化时就放进系统密钥目录；
- agent 通过工具读，每条密钥有自己的权限；
- 每次读取、保存、批准、拒绝都进审计，事后能回答「agent 有没有看过生产密码」。

## 三条权限

| 权限 | agent 能做什么 | 谁决定 |
|---|---|---|
| `auto` 自动取用 | 需要时直接读，仍记审计 | 你（面板里设置） |
| `ask` 需要批准 | 每次读都要你点头：对话内弹确认，或在面板里排队待批 | 你 |
| `deny` 禁止 agent | 永远读不到；只有你能在面板里看 | 你 |

几点刻意的约束：

- **agent 新建的条目一律是 `ask`**。它可以是「随手把这次找到的环境信息记下来」的作者，
  但不能自己决定某条密钥从此可以免费取用。
- **agent 不能改已有条目的权限，也不能删除条目**（删除需显式打开 `allowAgentDelete`）。
  这两件事都等于自授权限。
- **批准只对发起申请的会话有效**。同一 profile 里的另一个 agent 不会因为前一个被批准而
  顺带获得读取权。

## 安装

### 从插件市场（推荐）

本仓库自带一份插件市场索引（`index.json`，format 1），由 jsdelivr 直接托管：

```
https://cdn.jsdelivr.net/gh/TasoHower/dsh-sign@main/index.json
```

添加方式：**插件页 →「发现」标签 →「添加索引源」**（已在索引列表里时用「管理索引源…」），
把上面的 URL 粘进「索引 URL」，点「添加」。之后在「发现」里搜 `密钥箱` 或 `Secrets`，
点「安装」即可。

索引里的条目指向固定 commit（`source.type: git`），所以装下来的是可复现的某一次提交，
不是浮动分支。首次添加时 DSH 会提示「索引由第三方提供，只添加你信任的来源」——
这份索引就是你自己仓库里的，可以放心。

### 从本地目录

```
插件页 → 添加插件 → 选择本地目录 → 选中本仓库根目录
```

或让 agent 用 `plugin_manager` 的 `install_bundle` 安装。

安装后侧边栏会出现一把钥匙图标，点开就是「密钥箱」面板。

## 发布新版本

索引里的 `version`、`publishTimestamp`、`source.commit` 必须与仓库真实状态一致，
所以**不要手改 `index.json`**，用脚本生成：

```bash
# 1. 改版本号
npm version patch --no-git-tag-version

# 2. 重新生成索引（可选地带 DSH 自己的校验器跑一遍）
DSH_MARKET_INDEX_VALIDATOR=<dsh-plugin-market-index>/lib/index.js npm run market

# 3. 提交并推送
git add package.json index.json && git commit -m "release: x.y.z" && git push
```

`npm run market:check` 只读比对，用来发现「改了版本却忘了重新生成索引」——
建议放进发版前的检查里。

两点注意事项：

- **jsdelivr 有缓存**。`@main` 上的 `index.json` 更新后可能滞后一段时间才生效；
  急着要立刻可用时，把 DSH 里那条索引改成固定 commit 的 URL
  （`https://cdn.jsdelivr.net/gh/TasoHower/dsh-sign@<commit>/index.json`）——固定版本的
  URL 是不可变的，会立即生效。
- **校验需要在 DSH 运行时里做**。`dsh-plugin-market-index` 装在 `app.asar` 内，
  纯 `node` 读不了；跑校验时用 `ELECTRON_RUN_AS_NODE=1` 配 DSH 自带的 Electron 可执行文件，
  或者把该包复制到普通目录再给它路径。

### 关于官方精选市场

DSH 默认配置的那个索引（`dsh-plugin-catalog`）收录的是社区精选列表，条目全是 npm 源。
要进那里需要：先把包发到 npm（注意 `dsh-sign` 这个名字在 npmjs 上已被他人占用，
得换名或改用 scope），再向 `awesome-dsh-plugin/awesome-dsh-plugin` 提 PR 加一个
`data/plugins/<owner>__<repo>.yml`。**自建索引这条路不需要这些**，两条路也可以并行。

## 使用

### 面板

- **条目**：列表显示名称、账号、地址、掩码、权限与最近使用时间；「查看」按权限取明文，
  「复制」取到剪贴板，下拉框直接改权限，「修改」打开一个独立窗口编辑条目。
- **待授权**：agent 排队等你的申请，逐条批准（可设时长）或拒绝。
- **审计**：谁在什么时候读了哪条、结果如何。

### 工具

| 工具 | 作用 |
|---|---|
| `secret_list` | 列出条目元数据（名称、账号、地址、标签、权限、掩码）。从不返回值。 |
| `secret_get` | 读取一条密钥，必须过权限闸门。被拒绝时返回可执行的提示，不抛异常。 |
| `secret_save` | 保存或修正一条密钥。新建强制 `ask`；改备注/地址/账号时不必重传密钥。 |
| `secret_request_access` | 只排队申请，不等待，方便 agent 边等边干别的。 |
| `secret_audit` | 读审计。 |

典型流程：agent 先用 `secret_list` 看有没有现成的；`secret_get` 被拒且返回 `pending` 时，
告诉你「去面板批一下」；你在「待授权」里批准后，它再读一次就拿到了。

## 系统级身份确认（macOS）

光靠「在页面上点一下」不算授权：手一滑、屏幕没锁、别人顺手点，都足以把一条
生产密码交出去。所以最敏感的动作在**服务端**再加一道系统确认——由 macOS
自己弹、自己验，Touch ID、Apple Watch 或登录密码任选其一：

| 动作 | 默认是否要系统验证 |
|---|---|
| 查看 `auto` / `ask` 条目的明文 | 不要（日常使用不被拦） |
| 查看 `deny` 条目的明文 | **要** |
| 在对话里点「允许 agent 读取」 | **要**（点完按钮再验一次） |
| 在面板里批准 agent 的申请 | **要** |
| 拒绝任何申请 | 不要（少一道麻烦没有收益） |

实现用 `/usr/bin/osascript` 的 JXA 调 `LAContext`
（`LAPolicyDeviceOwnerAuthentication`：指纹或登录密码二选一），没有引入任何
原生模块，所以插件仍能直接装进任意 profile。三点纪律：

- **不阻塞事件循环**：认证是异步子进程，宿主照常服务其它会话；
- **同一时刻只弹一个**：并发请求排队，否则多个系统弹窗会互相盖住；
- **超时即拒绝**：没等到结果就当拒绝，绝不因为「还没回应」而放行。

验证过它真的在验：把 `interactionNotAllowed` 设为 `true` 时系统返回
`-1004`（不允许交互就失败），说明它不是在走过场。

口径由 `systemAuth` 配置：`deny`（默认）/ `all`（任何明文都要）/ `off`（不弹，
审计里记 `sysauth.skipped`）。非 macOS 平台目前没有等价实现，会如实记一条
`sysauth.unavailable` 并放行——而不是假装验证过了。

## 加密方案

`vault.json` 里只有三样东西：公钥、被包裹的数据密钥、载荷密文。私钥不在里面。

```
数据密钥（32 字节，随机）
   │  X25519 ECDH（每次包裹新生成一次性密钥对）
   │  HKDF-SHA256 → 32 字节 KEK
   ├─► AES-256-GCM 包裹 → vault.json 的 wrap 字段
   │
   └─► AES-256-GCM 加密条目/授权/审计 → vault.json 的 payload 字段
```

私钥（PKCS8，X25519）在**插件初始化时**写进系统密钥目录：

| 平台 | 存放位置 | 实现 |
|---|---|---|
| macOS | 登录钥匙串（service `dsh-sign`，account `vault-private-key`） | `/usr/bin/security -i`，私钥走 stdin |
| Windows | DPAPI 按当前用户加密，`%LOCALAPPDATA%\dsh-sign\keys` | PowerShell `ConvertFrom-SecureString`，私钥走 stdin |
| Linux | Secret Service（GNOME Keyring / KWallet） | `secret-tool store`，私钥走 stdin |

三条纪律：私钥不进 argv（`ps` 看不到）、不进 `vault.json`、不进日志。

**钥匙串被系统拒绝时**（沙箱、无头环境、策略禁用的钥匙串），插件会写一条
警告日志、把私钥写进 `$DSH_HOME/dsh-sign/vault.private.key`（权限 `0600`），
并在面板上把保护模式标成「私钥回落为本地文件」——不做无声降级。想禁止回退，
把 `allowKeychainFallback` 设成 `false`，那样钥匙串不可用时密钥箱会直接不可用。

### 可选的口令（第二把锁）

在面板里给已有密钥箱设一个口令，就在钥匙串之外再加一层：同一个数据密钥再被
scrypt 派生的密钥包一层，于是解锁必须**同时**具备「钥匙串私钥 + 口令」。
这也是面板查看 `deny` 条目时要求再输一次口令的依据——口令 agent 没有。

### 换机 / 备份

只拷 `vault.json` 是**打不开**的：私钥不在文件里。这是有意的（换用户即失效），
但也意味着迁移必须连私钥一起：`security find-generic-password -s dsh-sign -a vault-private-key -w`
（或对应平台的等价命令）配合 `vault.json` 一起带走。

### 旧版本迁移

v1（数据密钥直接放在 `vault.key`）会在首次加载时自动升级：取出数据密钥、生成
X25519 密钥对、私钥进钥匙串、重新包裹载荷，然后删掉 `vault.key`。迁移失败会留
日志并把密钥箱标成锁定，不会半迁移。

## 威胁模型（摘要）

agent 的工具进程（bash、read……）与宿主是同一个 OS 用户，**能读同一个钥匙串条目**。
所以这套方案买到的是：

- 私钥不随工作目录扩散：备份、`grep -r`、复制 `vault.json`、截图都拿不到明文；
- 换机/换用户即失效（私钥不在箱子里）；
- 对「配合的 agent」的权限控制与审计。

它**挡不住**以你的身份运行的进程。要挡住，只有第二把锁那条路：启用口令后，
解锁需要你没有交给 agent 的那个口令。

## 配置

写在 `cordis.patch.yml` 的行配置里：

```yaml
- insert:
    - id: dsh-sign
      name: dsh-sign
      config:
        protection: keyfile          # keyfile | passphrase
        defaultPolicy: ask           # 新建条目的默认权限
        allowAgentDelete: false      # 是否允许 agent 删除条目
        maxEntries: 500
        auditLimit: 800              # 审计保留条数
        inlineApprovalTtlMs: 120000  # 对话内审批等待上限
        requestTtlMs: 900000         # 面板排队申请的有效期
        lockIdleMinutes: 0           # passphrase 模式空闲自动上锁，0 关闭
        promptNote: true             # 是否向系统提示词加使用说明
        directory: ~/.dsh/dsh-sign   # 密钥箱目录
```

## 数据与接口

- 数据目录：`$DSH_HOME/dsh-sign/`（`vault.json` + `keyfile` 模式下的 `vault.key`）
- 面板接口：`/api/dsh-sign/*`，仅回环、仅同源、逐路由方法白名单
- 卸载插件不会删除 `$DSH_HOME/dsh-sign`；密钥箱文件可自行备份

## 开发

```bash
npm test        # 宿主 + 浏览器 + 装配 + 市场索引 + 文档一致性，五套
```

五套：`test/host.test.js` 覆盖椭圆曲线加密、钥匙串后端、权限判定、授权、
面板接口围栏；`test/client.test.js` 用一套最小 React 桩把面板组件真的渲染一遍，
盯住按钮文案与「表单是独立模态」这类只有看一眼才发现的问题；
`test/apply.test.js` 覆盖装配顺序——特别是「webServer 晚于 apply 就位时路由仍要注册」
（面板 404 的那次事故）；`test/market-index.test.js`：读 `index.json` 并断言它与 `package.json`、
git HEAD 一致，格式符合 format 1；设置 `DSH_MARKET_INDEX_VALIDATOR` 时会用
DSH 官方校验器再验一遍；`test/docs.test.js` 防文档漂移——README 链接有效、
详情页文档仍是「只有一行图片」、SECURITY.md 里的审计动作名在源码里真实存在、
DEVLOG.md 引用的提交真实存在。

测试不依赖 Harness 运行时：用最小的假 `ctx` 驱动真实的 store / crypto / access / routes。
私钥用**内存钥匙串**（接口与真实后端一致），只有一条用例会真的建一个临时钥匙串
验证 macOS 后端的往返，跑完即删。

## 已知限制

- 面板不做密钥的自动生成（密码建议器）与浏览器式自动填充：这里没有「登录表单」可填，
  自动填充要由具体工具自己接线。
- 授权粒度是「会话 × 条目」，没有角色或分组；条目数量到几百条时应改用标签筛选。
- 审计只在密钥箱内保留最近 N 条，不做外部归档。
- 钥匙串写入依赖系统工具（`security` / `secret-tool` / `powershell`）：Linux 上
  没有 `secret-tool` 时会直接走回落文件；Windows 的 DPAPI 路径尚未在真机验证。
