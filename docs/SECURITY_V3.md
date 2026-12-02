# 附录 A：v3 安全架构（未来愿景，暂不实现）

> **状态**：未来愿景 / 协议冻结（2026-12-02）。**不排期、不实施**，内容不随代码演进。
> 当前发布版本仍以 [SECURITY.md](SECURITY.md)（v2）为准；为什么先不做见 [VISION.md](VISION.md)，
> 若将来启动，路线见 [IMPLEMENTATION_PLAN_V3.md](IMPLEMENTATION_PLAN_V3.md)。
>
> 读法与 v2 相同：先看 §1 的结论表。如果你要的保证不在这张表里，这套方案就不满足需求。

---

## 1. 一句话结论

| 你的担心 | v3.0 能防住吗 |
|---|---|
| 备份 / `grep -r` / 截图 / 把整个目录拷到别的机器 | **能**（磁盘只有密文、SQLite 与密钥分离） |
| 换机、换系统用户后别人打开 vault | **能**（私钥不在 vault 里） |
| agent 在上下文/日志/会话记录里看到明文 | **能明显收窄**（默认只走 `execute`，不返回明文；`read` 需人的授权） |
| agent 拿到一次授权后无限使用 | **能**（Capability 绑定会话、条目、操作、次数与有效期） |
| 误点一次就把生产密码交出去 | **能**（面板审批 + 系统认证 + 一次性能力） |
| 事后篡改审计掩盖读取 | **部分**（Hash Chain 可发现普通改动；无法对抗拿到 Broker 控制权的攻击者） |
| **以你的身份运行的进程**（bash / read / 子进程）刻意读私钥、伪造 IPC 请求 | **不能**——v3.0 仍是同一 OS 用户，这不是 bug，见 §3 |
| 有人拿到 vault 文件**和**本机钥匙串条目 | **不能**，除非启用口令（§6） |
| 恶意 Agent 被真正隔离在自己的 OS 身份里 | **v3.2 才可能**（需要管理员部署独立系统用户，见 §3.3） |

**必须先承认的一条**：DSH 插件运行在宿主 Electron 进程里，所有工具（bash / read / 子进程）与插件
**同一个 UID**。因此 v3.0 交付的是「静态加密 + 能力授权 + 不向 Agent 暴露明文 + 可审计」，
而不是「恶意 Agent 隔离」。后者只有 v3.2 的独立 OS 身份部署才能宣称，见 §3.3 与 §14。

---

## 2. 与 v2 的差异（为什么改）

| 维度 | v2（现状） | v3.0（本方案） |
|---|---|---|
| 凭据使用方式 | 只有 `read`：明文交给 Agent | `execute` 优先：Broker 代调，Agent 只拿业务结果 |
| 授权单位 | 条目 × Session 的布尔授权（一次性/限时/限次） | Capability：条目 + 操作 + scope + 次数 + 有效期 + 会话绑定 |
| 执行边界 | 解密与工具在同一个宿主进程 | 独立的 Broker 子进程持有 DK，工具进程只发 IPC |
| 口令 KDF | scrypt(N=16384, r=8, p=1) | Argon2id（64 MiB / 3 遍 / 并行 4，参数版本化） |
| 口令语义 | 第二把锁，包同一个 DK | 设备因子 + 口令因子组合派生，缺一不可 |
| 存储 | 单个 `vault.json`（载荷内含审计） | SQLite：vault / grants / audit 分库，条目密文按 AAD 绑定 |
| 审计 | 与载荷同密文、可被持有密钥者改写 | 独立 audit.db + Hash Chain，检查点（v3.1） |
| 面板接口 | 回环 + 同源 + 方法白名单 | 不变；审批改为「Broker 保存 Pending Request，UI 只展示它」 |
| 系统认证 | Agent 也能触发一次系统弹窗 | 认证结果绑定 challengeId / requestId，一次性 |

**保留不推翻的东西**：X25519 密钥包装、HKDF-SHA256、AES-256-GCM、`auto/ask/deny` 三档语义、
「agent 新建条目强制 ask」「agent 不能改权限/不能删除」这些反自授权限的硬约束。

---

## 3. 平台事实与信任边界

### 3.1 macOS 上的既有事实（2026-12-02 实测）

| 事实 | 证据 |
|---|---|
| 插件跑在 Electron 宿主进程内，与工具同 UID（501） | 本机 `id -u` = 501；插件由 `apply(ctx)` 加载 |
| 运行时可用的 Node 是 Electron 内置 Node 24.21 | `ELECTRON_RUN_AS_NODE=1 ... -e "process.version"` → `v24.21.0` |
| `crypto.argon2Sync` 与 `node:sqlite` 在该运行时可用 | 同一次探测：`argon2Sync function` / `sqlite ok function`；64 MiB/3 遍约 90 ms |
| X25519 私钥在 Node 里只能导出为 PKCS8/JWK，**没有非导出句柄** | `privateKey.export(...)` 成功返回 DER |
| Node 的 Unix Socket 没有 `getpeereid` / `SO_PEERCRED` 封装 | `net` 未暴露 peer credential（Linux 才有 `SO_PEERCRED`） |
| 本机无法以管理员身份安装系统服务（沙箱内 `sudo` 被拒） | `sudo -n true` → Operation not permitted；创建独立用户/LaunchDaemon 需人工授权 |

结论：**v3.0 无法靠 UID 区分 Agent 与 Broker 的客户端**。IPC 的访问控制只能做到
「socket 目录 0700 + socket 文件 0600 + 启动令牌」，属于提高成本，不是信任边界。

### 3.2 三个信任主体（逻辑上，不假设 OS 能区分）

| 主体 | 逻辑职责 | v3.0 的 OS 身份 |
|---|---|---|
| User（人） | 审批、查看明文、改策略 | 交互用户（浏览器里的面板） |
| Agent Runtime | 请求能力、调用工具 | 与插件同进程、同 UID |
| Credential Broker | 持 DK、解密、执行代理、审计 | 独立子进程，**同 UID** |

### 3.3 部署档位（决定能宣称什么）

| 档位 | 形态 | 可宣称的边界 | 前提 |
|---|---|---|---|
| **A：v3.0（默认，插件自管理）** | Broker 作为插件子进程启动，UDS 通信 | 静态加密、能力授权、明文不落 Agent 上下文、审计 | 无，装插件即用 |
| **B：v3.1（同用户服务化）** | Broker 由 launchd LaunchAgent 常驻，插件只连 socket | 同 A，外加「宿主重启不掉线」 | 用户手动装 plist（无需 root） |
| **C：v3.2（真隔离）** | 独立系统用户 + LaunchDaemon + 独立 Keychain 项 | **可以**宣称隔离「同用户恶意进程」 | 需管理员一次性部署脚本；DSH 需支持以独立身份启动 Agent（上游依赖） |

**文档口径纪律**：在 C 档落地前，任何文案不得出现「已隔离恶意 Agent」「Agent 无法冒充 Runtime」。

---

## 4. 密钥层级

| 名称 | 长度 | 生命周期 | 存放 | 用途 |
|---|---|---|---|---|
| SK | 32 B（raw，编码见 §5.1） | 长期 | Broker 独占（受保护存储） | X25519 私钥 |
| PK | 32 B | 长期 | vault 元数据 | X25519 公钥 |
| DK | 32 B | vault 生命周期 | 仅 Broker 内存 | 加密 payload / 条目 |
| KEK | 32 B | 单次包装 | 瞬态内存 | AES-GCM 包裹 DK |
| K_device / K_pass / K_final | 32 B | 单次解锁 | 瞬态内存 | 口令模式组合密钥 |

纪律：

1. SK、DK、KEK **不落明文磁盘**，不进日志，不进 IPC 响应。
2. 每次重新包装 DK 都生成新的临时密钥对、salt、nonce。
3. 所有中间密钥用后 `fill(0)`（尽力而为；JS 无法保证不被 GC 复制，这一点在 §15 如实声明）。
4. **不允许为了兼容静默降级**：缺少 Argon2 运行时、缺少 SQLite、私钥只能落文件时，
   必须报错并标明降级原因，而不是悄悄改用弱算法（ADR-015）。

---

## 5. 信封协议（冻结）

### 5.1 编码

- 公钥/私钥在**协议层**统一使用 **raw 32 字节的 base64url**（无填充）。
  Node 的 KeyObject 通过 JWK 互转（`jwk.x` / `jwk.d`），不把 SPKI/PKCS8 混进协议。
- 所有上下文串都是 UTF-8 文本，字段顺序固定，**不使用 JSON 序列化**（避免键序/转义歧义）。

### 5.2 创建信封（wrap）

```text
输入：recipientPK(raw 32B), vaultId, keyId, keyVersion, DK

(ephSK, ephPK) = X25519.GenerateKeyPair()
shared = X25519(ephSK, recipientPK)

if shared 全零 → 立即终止（低阶点）
salt = CSPRNG(32)

ctx = "dsh-sign/envelope/v3" +
      "|purpose=dek-wrap" +
      "|vaultId=" + vaultId +
      "|keyId=" + keyId +
      "|keyVersion=" + keyVersion +
      "|recipientPub=" + b64url(recipientPK) +
      "|ephemeralPub=" + b64url(ephPK)

KEK = HKDF-SHA256(IKM=shared, salt=salt, info=utf8(ctx), L=32)
nonce = CSPRNG(12)
wrapped = AES-256-GCM(KEK, nonce, plaintext=DK(raw 32B), aad=utf8(ctx))
```

落盘记录（`key_wrap` 表一行）：

```json
{
  "version": 1,
  "method": "x25519-hkdf-sha256-aes256gcm",
  "recipientKeyId": "broker-key-001",
  "ephemeralPublicKey": "<b64url raw 32B>",
  "salt": "<b64url 32B>",
  "nonce": "<b64url 12B>",
  "ciphertext": "<b64url 32B>",
  "tag": "<b64url 16B>"
}
```

### 5.3 打开信封（unwrap）

按记录字段重建同一 ctx，`shared = X25519(SK, ephPK)`，检查全零，HKDF 出 KEK，
AES-GCM 解密并校验 32 字节长度。任一异常（字段缺失、算法不符、tag 失败、长度不符）→ 抛错，
**不返回部分结果、不回退旧算法**。

### 5.4 Payload 与条目加密

```text
payloadCtx = "dsh-sign/payload/v3|vaultId=…|schemaVersion=3|payloadVersion=…"
payload = AES-256-GCM(DK, nonce=CSPRNG(12), aad=utf8(payloadCtx), plaintext=canonical payload)

entryCtx  = "dsh-sign/entry/v3|vaultId=…|entryId=…|field=secret"
entryBuf  = AES-256-GCM(DK, nonce=CSPRNG(12), aad=utf8(entryCtx), plaintext=secret)
```

**条目 AAD 绑定 entryId + field**：把 A 条目的密文挪到 B 条目会认证失败。这样即使第一阶段
仍是 vault 级 DK（未上 Entry DEK），也能防「行交换」。

**nonce 纪律**：只用 96-bit CSPRNG；禁止时间戳、禁止跨进程递增计数器。
`payloadWrites` 计数在元数据里单调递增，达到 `1_000_000` 时强制重新生成 DK 并重包（轮换）。
计数被回退不能作为攻击成功的前提（能改计数的攻击者已经能改 payload 本身）。

---

## 6. 口令双因素（device + passphrase）

只有两个因子都在场才能恢复 DK：

```text
K_device = HKDF-SHA256(IKM=shared, salt=vaultSalt, info=utf8(ctx + "|factor=device"), L=32)

K_pass   = Argon2id(
  message     = passphrase,
  nonce       = passSalt(16B),
  memory      = 65536 KiB,
  passes      = 3,
  parallelism = 4,
  tagLength   = 32
)

K_final  = HKDF-SHA256(IKM=K_device || K_pass, salt=vaultSalt,
                       info=utf8(ctx + "|factor=combined"), L=32)

wrappedDK = AES-256-GCM(K_final, nonce=CSPRNG(12), plaintext=DK, aad=utf8(ctx))
```

- 固定 32+32 字节拼接，无编码歧义。
- `passphraseKdf` 参数**版本化并存在元数据**里（`algorithm/version/memoryKiB/passes/parallelism/salt`），
  升级参数走显式迁移，不允许静默改参数。
- 口令长度下限 12；口令错误只报「口令不正确」。
- **边界说明**：口令保护的是「静态恢复」。Broker 解锁后若进程被控制，双因素不再提供额外保护。

---

## 7. 存储（SQLite v3）

两个库，职责不混：

```text
$DSH_HOME/dsh-sign/
├── vault.db        # 元数据、key wrap、payload、条目、策略、授权、待审批
├── audit.db        # 审计事件 + Hash Chain（独立写入）
├── ipc/broker.sock # UDS（0700 目录 / 0600 文件）
└── vault.v2.json   # 迁移完成后的只读备份（不再被 v3 代码写入）
```

### 7.1 表结构（`packages/vault/schema.js` 与 `migrations/001_initial.sql` 保持一致）

```sql
CREATE TABLE meta (
  key   TEXT PRIMARY KEY,
  value TEXT NOT NULL
); -- format=dsh-sign-v3 / vaultId / schemaVersion / keyId / keyVersion / protection / createdAt / updatedAt / payloadWrites

CREATE TABLE key_wrap (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  version INTEGER NOT NULL,
  method TEXT NOT NULL,
  recipient_key_id TEXT NOT NULL,
  ephemeral_public_key TEXT NOT NULL,
  salt TEXT NOT NULL,
  nonce TEXT NOT NULL,
  ciphertext TEXT NOT NULL,
  tag TEXT NOT NULL,
  kdf_json TEXT,
  created_at INTEGER NOT NULL
);

CREATE TABLE payload (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  payload_version INTEGER NOT NULL,
  nonce TEXT NOT NULL,
  ciphertext TEXT NOT NULL,
  tag TEXT NOT NULL
);

CREATE TABLE entries (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  kind TEXT NOT NULL,
  policy TEXT NOT NULL CHECK (policy IN ('auto','ask','deny')),
  username TEXT, url TEXT, note TEXT, tags_json TEXT,
  secret_nonce TEXT, secret_ciphertext TEXT, secret_tag TEXT,
  env_nonce TEXT, env_ciphertext TEXT, env_tag TEXT,
  source TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  last_used_at INTEGER,
  usage_count INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE grants (
  grant_id TEXT PRIMARY KEY,
  token_hash BLOB NOT NULL UNIQUE,
  entry_id TEXT NOT NULL,
  session_id TEXT NOT NULL,
  runtime_id TEXT NOT NULL,
  operation TEXT NOT NULL CHECK (operation IN ('read','execute')),
  scope_json TEXT NOT NULL,
  issued_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  max_uses INTEGER NOT NULL,
  used_uses INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL CHECK (status IN ('active','revoked','exhausted'))
);

CREATE TABLE requests (
  request_id TEXT PRIMARY KEY,
  entry_id TEXT NOT NULL,
  session_id TEXT NOT NULL,
  reason TEXT,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('pending','approved','denied','expired'))
);

CREATE TABLE idempotency (
  request_id TEXT PRIMARY KEY,
  method TEXT NOT NULL,
  result_json TEXT NOT NULL,
  created_at INTEGER NOT NULL
);
```

`audit.db`：

```sql
CREATE TABLE events (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  event_id TEXT NOT NULL UNIQUE,
  at INTEGER NOT NULL,
  actor_type TEXT NOT NULL,
  actor_id TEXT NOT NULL,
  session_id TEXT, request_id TEXT, grant_id TEXT,
  action TEXT NOT NULL,
  entry_id TEXT,
  result TEXT NOT NULL CHECK (result IN ('success','denied','failed','cancelled')),
  detail TEXT,
  prev_hash BLOB NOT NULL,
  hash BLOB NOT NULL
);
```

### 7.2 一致性纪律

- 一次写入 = 一个 SQLite 事务；`payload` 与 `entries` 同事务提交，避免半更新。
- 授权扣减与操作执行在**同一事务**（§9.3）。
- 审计写失败不阻塞业务（异步、有界队列），但必须记一条 `audit.write_failed` 到 stderr / 宿主日志，
  并在面板显示「审计降级」状态；不允许静默丢审计。
- 文件权限：目录 0700、库文件 0600；`PRAGMA journal_mode=WAL`、`PRAGMA secure_delete=ON`。

---

## 8. IPC 协议

### 8.1 传输

| 平台 | 传输 | 访问控制 |
|---|---|---|
| macOS / Linux | Unix Domain Socket | 目录 0700，socket 0600 |
| Windows | Named Pipe | 仅当前用户 SID 的 DACL |

v3.0 只实现 UDS（本机 macOS 优先）；Windows 命名管道列为 v3.1，接口先抽象。

### 8.2 启动与握手

```text
Plugin(start) → spawn(broker)
   │  fd 3: 一次性启动令牌（32B hex，仅经管道，不进 argv / 不进 env / 不落盘）
   v
Broker: 读 fd 3 → 删除该端点 → 开始 listen(broker.sock, 0600)
   │
Client: connect → {"jsonrpc":"2.0","id":1,"method":"broker.hello","params":{"token":"…"}}
   │  Broker 校验 token（常量时间）→ 返回 serverSessionId，绑定 peer
   v
后续请求带 serverSessionId；Broker 重启 → 全部会话失效
```

**诚实标注**：同 UID 攻击者若能读进程内存或管道，就能拿到令牌。令牌用于阻止「随手连 socket」，
不是身份边界；真边界见 §3.3 C 档。

### 8.3 报文

- JSON-RPC 2.0 风格，单条消息 **≤ 64 KiB**，超出即断开。
- 每连接串行处理；并发由多连接承担。
- 错误码：`-32600` 非法请求、`-32601` 方法不存在、`-32602` 参数非法、`-32001` 未授权、
  `-32002` 未解锁、`-32003` 能力无效/过期、`-32004` 策略拒绝、`-32005` 内部错误。

### 8.4 方法表（v3.0）

| 方法 | 调用方 | 权力 | 说明 |
|---|---|---|---|
| `broker.hello` | client | 建会话 | 校验启动令牌，返回 `sessionId` |
| `vault.status` | agent / UI | 只读 | 状态、条目数、保护模式；不含明文 |
| `vault.unlock` | **UI only** | 敏感 | 口令解锁；必须带 `approvalId`（§11） |
| `vault.lock` | UI only | 敏感 | 丢弃 DK |
| `entry.list` | agent / UI | 只读 | 元数据 + 掩码 |
| `entry.create` | agent / UI | 写 | agent 创建强制 `ask` |
| `entry.update` | agent / UI | 写 | agent 不得改 `policy` |
| `entry.delete` | UI only（默认） | 破坏 | `allowAgentDelete` 可放开 |
| `credential.request` | agent | 申请 | 返回 `pending`/`allow`/`deny` |
| `credential.read` | agent | 揭示 | 需 `read` Capability |
| `credential.execute` | agent | 代调 | 需 `execute` Capability + 白名单操作 |
| `grant.revoke` | UI/agent | 撤销 | agent 只能撤销自己的 |
| `audit.query` | agent / UI | 只读 | 有界条数 |
| `request.*` | UI only | 审批 | 列表 / 批准 / 拒绝 |

**UI only 的判定**：Broker 不接受「我是 UI」的自我声明；它只接受由宿主面板进程持有的
**UI 会话**——该会话由 Broker 在启动时通过受保护的第二个 socket（`broker-ui.sock`）创建，
该 socket 由宿主 Web 进程连接，Agent 工具拿不到宿主面板的 HTTP 同源 cookie（§11）。
这一条是 v3.0 唯一能站住的「人 vs agent」区分机制，必须在实施中验证，不得假设。

### 8.5 幂等

- 所有写方法必须带 `idempotencyKey`（客户端生成，16–64 字符）。
- Broker 在事务内写 `idempotency(request_id, method, result_json)`；重复键直接返回存储结果。
- 查询类方法不需要幂等键。

---

## 9. Capability 授权

### 9.1 决策

```typescript
type PolicyDecision =
  | { action: 'allow'; mode: 'auto' }
  | { action: 'require_approval'; mode: 'ask' }
  | { action: 'deny'; reason: string }
```

优先级：**显式 deny > 条目策略 > scope 限制 > Grant 校验 > auto 放行**。
未知 / 无法验证 → `deny`（fail-closed）。

### 9.2 Grant

```typescript
interface CapabilityGrant {
  grantId: string
  entryId: string
  subject: { runtimeId: string; sessionId: string }
  operation: 'read' | 'execute'
  scope: string[]
  issuedAt: number
  expiresAt: number
  maxUses: number
  usedUses: number
  status: 'active' | 'revoked' | 'exhausted'
}
```

默认值：单次 1 次、临时 5 分钟、最长期限 30 分钟、`maxUses=1`、**禁止跨 Session / 跨 Agent**。
`maxUses=0` 表示不限次，必须用户显式选择，不能是默认。

### 9.3 Token 与原子消费

```text
token = CSPRNG(32 bytes) → base64url，只交给申请方一次
broker 只存 tokenHash = SHA256(token)
```

每次使用：

```sql
BEGIN IMMEDIATE;
UPDATE grants
   SET used_uses = used_uses + 1,
       status = CASE WHEN used_uses + 1 >= max_uses THEN 'exhausted' ELSE 'active' END
 WHERE token_hash = :hash
   AND status = 'active'
   AND expires_at > :now
   AND used_uses < max_uses
   AND session_id = :sessionId
   AND entry_id = :entryId
   AND operation = :operation
RETURNING grant_id;
-- 影响行数为 0 → 拒绝；> 0 → 在同一事务内执行操作（read 解密 / execute 代理）
COMMIT;
```

并发下一次性 Capability 只能被消费一次（唯一索引 + 条件更新，不靠内存锁）。

### 9.4 ask 流程

```text
agent: credential.request
  → Broker 校验会话与 entryId
  → Policy = ask
  → 创建 Pending Request（Broker 保存展示文案，不采用客户端文案）
  → Trusted UI 展示（名称/账号/URL/操作/scope/申请方会话）
  → 用户确认（必要时系统认证）
  → Broker 生成 Capability（绑定 session/entry/operation/scope/TTL）
  → 返回 token（只此一次）
  → agent 用 token 调 read/execute
  → 审计 + 销毁一次性授权
```

**拒绝的路径**必须记审计 `access.deny`，不得静默。

---

## 10. Credential Proxy

### 10.1 操作登记（`packages/proxy/registry.js`，随仓库发布，不允许运行时由 Agent 追加）

```typescript
interface CredentialOperation {
  operationId: string
  credentialType: 'api_key' | 'bearer_token' | 'basic_auth'
  method: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE'
  allowedHosts: string[]
  pathTemplate: string           // /repos/{owner}/{repo}
  allowedScopes: string[]
  maxResponseBytes: number      // ≤ 1 MiB
  timeoutMs: number             // ≤ 10_000
}
```

v3.0 首批只登记 GitHub 三个只读操作（`github.repo.get` / `github.issue.get` / `github.user.get`），
其余走「用户手工登记 allowlist」（存在 vault 里，只有 UI 能改）。

**禁止**任何形如 `execute(url, headers, body)` 的通用出口。路径参数只允许白名单字符集。

### 10.2 出站校验（顺序固定）

1. 操作存在且 `allowedHosts` 含目标 host（精确匹配，禁止后缀通配）。
2. 参数按 `pathTemplate` 填充后做字符白名单校验（`A-Za-z0-9-_.~`），禁止 `/` 逃逸。
3. 用 `dns.promises.lookup(host, { all: true })` 解析，拒绝私网 / 回环 / 链路本地 / 组播 / ULA
   （IPv4 10/8、172.16/12、192.168/16、127/8、169.254/16、100.64/10；IPv6 ::1、fc00::/7、fe80::/10）。
4. 用解析到的 IP 建连（`lookup` 钩子返回已校验 IP，防止二次解析），TLS `servername=host`、
   `rejectUnauthorized: true`，禁用环境代理（`HTTP_PROXY` 等一律不读）。
5. `redirect: 'error'`——v3.0 不跟随重定向。
6. 响应体积超 `maxResponseBytes` 截断并报错；请求总超时 `timeoutMs`。
7. 绝不回显 `Authorization` / cookie；响应若命中凭据前缀（如 `ghp_`）打码并记 `proxy.redacted`。

### 10.3 read 模式

保留但降权：默认 `ask`、`deny` 永不返回 Agent、每次记审计、限制长度（≤ 32 KiB）、
返回内容明确标注「明文已交给 Agent，Broker 无法再控制传播」。

---

## 11. Trusted UI 与系统认证

- Trusted UI = 面板（浏览器），与 Agent 不同源、不同凭据。Agent 工具即使能发 HTTP，
  也缺宿主的同源 cookie，会被 `connection.requestRejection()` 拒绝（v2 已验证该围栏）。
- 审批展示的内容**来自 Broker 的 Pending Request**，不是 Agent 传来的文案。
- 系统认证挑战：Broker 生成 `challengeId`，绑定 `requestId` 与 `expiresAt`（≤ 120 s）；
  面板调宿主 `verifyWithSystem` 后把结果交给 Broker；Broker 校验 challenge 未被使用、未过期、
  结果成功。**一次性**。认证失败、取消、超时一律拒绝。
- 认证成功之后 Policy 仍要再过一遍（认证不等于授权）。
- 非 macOS / 无认证能力：如实记 `sysauth.unavailable`，并按配置放行或拒绝；不假装验过。

---

## 12. 审计

- 事件结构与 v2 相同的字段，但结果只落 `success/denied/failed/cancelled`。
- Hash Chain：`hash = SHA256(prevHash || canonical(event))`，
  canonical = 固定字段顺序 + UTF-8 + 字段间 `\u001f` + 记录间 `\u001e`（不使用普通 JSON 序列化）。
- 检查点（v3.1）：每 N 条（默认 1000）生成 `{seq, chainHead, signature}`，
  Ed25519 由 Broker 独立签名密钥签；检查点写入独立文件并 fsync。
- **局限**：拿到 Broker 控制权的人可以重算整条链。审计的价值是「发现普通改动 + 正常使用可追溯」，
  不是强取证。需要强取证时外置锚点（v3.1+）。

---

## 13. 从 v2 迁移到 v3

### 13.1 原则

1. 保留 v2 只读能力，迁移期间不产生明文落盘。
2. 新 vault 只使用 v3 协议；迁移失败**回滚**，不留半成品。
3. 迁移成功后 v2 文件改名为 `vault.v2.json` 并 `chmod 0400`，v3 代码永不写入它。
4. 旧版本程序必须拒绝打开 v3 的 `vault.db`（检测 `meta.format`），不允许自动降级。

### 13.2 步骤（单事务 + 临时文件 + 原子 rename）

```text
1  取得迁移锁（vault.db.lock，O_EXCL，超时 30 s）
2  读取 v2 vault.json，校验 version=2
3  从系统钥匙串取 v2 私钥，unwrap 出 DK（旧 AAD/info 常量）
4  用旧 AAD 解密 payload，校验 JSON 结构
5  **生成新 Broker 身份 B**（新 X25519 密钥对；旧私钥不迁移——见 §13.3）
6  生成新 DK，重新加密每个条目（entry AAD 绑定 entryId/field）
7  若 v2 有口令，则用 Argon2id 重做组合封装（参数写入元数据）
8  写 vault.db.tmp（WAL 关闭、fsync）
9  重新打开 tmp 并完整解密校验（含条目抽样与计数）
10 rename(vault.db.tmp → vault.db) + fsync 目录
11 vault.json → vault.v2.json（0400）
12 写迁移审计事件（含旧/新 keyId、条目数）
```

任一步失败：删除 tmp、保留 v2 原文件与钥匙串私钥、进程保持 v2 状态。

### 13.3 密钥选择

**采用方案 B（新身份）**：旧 v2 私钥曾与 Agent 同 UID 可读，迁移到新身份比搬文件更有意义。
旧私钥在新 vault 完整校验通过、且用户确认可用后，才由用户在面板点「销毁旧密钥」；
在此之前保留，作为回滚与恢复依据。

### 13.4 回滚

- 迁移失败 → 自动回滚到 v2（原文件未动）。
- 迁移成功但用户要退回 → 只能走「v2 备份 + 旧私钥 + 导出恢复」，**不允许静默降级**。
- v3 一旦产生新写入，就不能简单回滚（会丢新数据）；此约束写进面板提示。

---

## 14. 威胁矩阵（按档位）

| 攻击者 | A 档（v3.0 同 UID） | C 档（v3.2 真隔离） |
|---|---|---|
| A1 文件窃取者（只拿 vault 文件/备份） | 防住 | 防住 |
| A2 配合的 Agent（走工具、不做主动攻击） | 防住（Capability + 不暴露明文） | 防住 |
| A3 恶意 Agent（伪造 IPC、读进程内存） | **防不住**，仅提高成本 | 防住（OS 身份与 socket ACL） |
| A4 同用户恶意进程（读钥匙串、连 socket） | **防不住**，除非启用口令 | 防住 |
| A5 Root / 管理员 | 不承诺 | 不承诺 |

**结论句（必须原样出现在发布文案里）**：

> v3.0 保护的是「静态数据」与「Agent 经过 Broker 的授权路径」，不是「与 Agent 同用户的恶意进程」。
> 真隔离需要独立 OS 身份（v3.2），且需要管理员一次性部署。

---

## 15. 安全验收门（Release Gate）

v3.0 打正式版前，以下项目必须全部通过（测试映射见实施计划）：

| # | 项 | 判定 |
|---|---|---|
| G1 | 信封篡改（epk/salt/nonce/ciphertext/tag/AAD 任一） | 全部解密失败 |
| G2 | 低阶点 / 全零共享秘密 | 中止且不产生文件 |
| G3 | 条目密文跨 entryId 挪动 | 认证失败 |
| G4 | 无 SK 只有 DK 文件 / 无口令只有设备因子 | 均解不开 |
| G5 | Capability 并发消费 | 只成功一次；其余 `exhausted` |
| G6 | Capability 过期 / 跨 Session / 跨条目 | 拒绝 |
| G7 | deny 条目经 `credential.read` / `execute` | 拒绝 |
| G8 | 未登记 operation / 非白名单 host / 私网 IP / 重定向 | 拒绝且不发出请求 |
| G9 | 超大响应 / 超时 | 截断或终止，进程不崩 |
| G10 | 审计链被改一行 | 校验失败并给出断裂 seq |
| G11 | 迁移中断（kill -9 于第 8/9 步） | v2 仍可读，无半成品 v3 |
| G12 | 私钥/口令/明文 | 不出现在日志、IPC 错误、审计 detail |
| G13 | 面板 `requestRejection` 围栏 | 无同源 cookie 的请求被拒 |
| G14 | 32 位随机 nonce 复用检测 | 同一 DK 下 nonce 唯一（测试注入固定 RNG） |

**不能承诺的**：JS 运行时无法保证密钥内存不被复制/交换；A3/A4 见 §14。

---

## 16. 未决决策（实施前需要人定）

| 编号 | 问题 | 建议 |
|---|---|---|
| D1 | v3.0 是否接受 A 档（同 UID）并如实标注，还是必须先做 C 档再发版 | 接受 A 档，C 档作为独立加固包；否则发布链路要引入管理员步骤 |
| D2 | 是否保留现有 `secret_get`（v2 工具名）作为兼容入口 | 保留，但语义降为 `read` Capability；新增 `secret_use` 走 execute |
| D3 | Entry 独立 DEK（ADR-013）放在 v3.1 还是 v3.0 | v3.1（先保证协议与边界，避免一次改两层） |
| D4 | 首批 Proxy 操作只做 GitHub 只读，还是加「用户自登记 allowlist」 | 先 GitHub 三操作 + 自登记（后者只有 UI 能写） |
| D5 | 审计保留量（v2 默认 800）在独立库是否放大 | 放大到 20 000 行 + 90 天，另做导出 |
| D6 | Windows 命名管道与 DPAPI 是否进 v3.0 | 不进；v3.1 补平台适配，接口先抽象 |

---

## 17. 怎么复核（实施后）

```bash
# 库表结构与格式标记
sqlite3 "$HOME/.dsh/dsh-sign/vault.db" "select key,value from meta;"
# 应看到 format=dsh-sign-v3，且没有明文密钥列
sqlite3 "$HOME/.dsh/dsh-sign/vault.db" ".schema entries" | grep -i secret
# 审计链校验（实现后提供 CLI）
node scripts/audit-verify.mjs "$HOME/.dsh/dsh-sign/audit.db"
# 全套测试
npm test
```
