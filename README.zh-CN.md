# nest-secure-channel

基于 NestJS 的安全通信通道，目标是在 HTTPS 之上提供标准 JWE 请求与响应加密、跨实例一次性 nonce 防重放，以及共享限流能力。

项目用于验证和承载安全通信协议，不自研密码学算法，也不将客户端加密描述为绝对防抓包或绝对防爬方案。

> **当前状态**：安全通道、Node.js 参考客户端、登录与创建订单业务示例、基于 Redis 的防重放机制以及单元和集成测试均已实现。下述命令和协议细节均对应当前仓库。

## 安全目标

当前版本已实现：

- 使用 Flattened JWE 加密业务请求和成功响应。
- 使用 `ECDH-ES`、`P-256` 和 `A256GCM`，由 `jose` 管理标准密码学细节。
- 使用 Redis TTL 管理短期 challenge，并通过 Lua 原子比较删除消费一次性 nonce。
- 将 nonce、request ID、HTTP 方法、路径、audience 和密钥指纹绑定到 JWE AAD。
- 在单实例和多实例部署中，保证同一加密请求最多进入业务逻辑一次。
- 使用共享 Redis 限流约束 challenge 发放和消息提交。
- 提供 Node.js 参考客户端和真实 Redis 集成测试。

## 安全边界

应用层加密只能提高抓包、协议逆向和自动化爬取的成本，不能改变客户端需要处理明文这一事实。

- HTTPS 用于认证服务器并保护网络传输，JWE 不能替代 TLS。
- 控制客户端运行环境的人仍可读取加解密前后的数据、修改代码或 hook 客户端函数。
- 爬虫可以执行正常客户端流程，因此防重放不等于防爬。
- JWE 不提供客户端身份认证；实际业务仍需认证、授权、配额和行为风控。
- 加密不会隐藏 IP、时序、路由、报文长度等流量元数据。
- 登录和订单仅是固定凭据与进程内存储的演示，不是生产认证系统，也不提供跨实例业务幂等保证。

## 技术栈

### 现有基础

- NestJS 12
- `@nestjs/platform-node` 与 `NodeAdapter`
- TypeScript 6、ESM、NodeNext
- pnpm
- Vitest 与 Supertest

### 主要依赖

| 依赖                    | 用途                                     |
| ----------------------- | ---------------------------------------- |
| `jose 6.x`              | Flattened JWE、JWK、JWKS、JWK Thumbprint |
| `redis 6.x`             | challenge 存储、原子消费和共享限流       |
| `@nestjs/config`        | 环境配置加载                             |
| `zod 4.x`               | 环境、envelope 和业务 payload 校验       |
| `@nestjs/throttler`     | 路由级限流生命周期                       |
| `helmet`                | 基础 HTTP 安全响应头                     |
| `tsx`                   | 执行本地 TypeScript 客户端和密钥工具     |
| `@testcontainers/redis` | 使用真实 Redis 的集成测试                |

不引入 `node-rsa`、`crypto-js` 或自研 RSA/AES 拼接协议，也不在首版同时维护 HPKE 第二套实现。

## 架构

```text
Node.js 客户端                         NestJS 服务端
      │                                      │
      │  GET /v1/secure-channel/keys          │
      │──────────────────────────────────────>│
      │             公共 JWKS                 │
      │<──────────────────────────────────────│
      │                                      │
      │  POST /v1/secure-channel/challenges   │
      │──────────────────────────────────────>│
      │                        Redis SET NX PX │
      │                                      │
      │       nonce、expiresAt、kid            │
      │<──────────────────────────────────────│
      │                                      │
      │ 生成 request ID 和一次性响应密钥对      │
      │ 构造 AAD 并生成请求 Flattened JWE       │
      │                                      │
      │  POST /v1/secure-channel/messages     │
      │──────────────────────────────────────>│
      │                                      │
      │         challenge 预检                 │
      │         JWE 认证解密                   │
      │         AAD 与 payload 校验            │
      │         Redis Lua 原子消费 nonce       │
      │         业务处理且仅处理一次            │
      │         使用响应公钥生成响应 JWE        │
      │                                      │
      │              响应 Flattened JWE         │
      │<──────────────────────────────────────│
      │                                      │
      │ 使用当次响应私钥解密并核对上下文         │
```

## 协议规范

### HTTP 端点

| 方法   | 路径                            | 说明                                            |
| ------ | ------------------------------- | ----------------------------------------------- |
| `GET`  | `/v1/secure-channel/keys`       | 返回仍被接受的公共 JWKS，可短时缓存             |
| `POST` | `/v1/secure-channel/challenges` | 创建短期一次性 challenge，响应禁止缓存          |
| `POST` | `/v1/secure-channel/messages`   | 提交加密 envelope，成功响应为新的 Flattened JWE |

challenge 使用 `POST`，因为它会在 Redis 创建有状态记录。首版消息路由固定且不接收查询参数，避免 URL 规范化差异。

### 随机值与有效期

- nonce 由 `node:crypto` 生成 32 字节随机数，并使用 Base64URL 编码。
- Redis key 使用 nonce 的 SHA-256 摘要，而不是明文 nonce。
- request ID 由客户端生成至少 16 字节随机数，并使用 Base64URL 编码。
- challenge 默认 TTL 为 60 秒，配置上限为 120 秒，以 Redis TTL 为准且不可续期。
- nonce 只用于防重放，绝不用作 AES-GCM IV。
- CEK、ECDH 临时密钥和 IV 均由 `jose` 生成。

### 请求 envelope

外层 JSON 固定包含：

| 字段          | 说明                                      |
| ------------- | ----------------------------------------- |
| `nonce`       | 服务端签发的一次性 nonce                  |
| `requestId`   | 客户端为本次请求生成的随机 ID             |
| `responseKey` | 客户端为本次请求生成的 P-256 响应公钥 JWK |
| `jwe`         | 使用服务端公钥加密的 Flattened JWE JSON   |

`responseKey` 只能包含公开字段。对应私钥仅保存在当前客户端调用的内存中，不写磁盘、Cookie 或持久存储。

请求 JWE 的 protected header 固定包含：

- `alg=ECDH-ES`
- `enc=A256GCM`
- 服务端 `kid`
- 协议版本

禁止 JWE 压缩、未知 `crit`、未保护业务头和多接收者形式。

### 请求 AAD

请求 AAD 使用以下固定顺序数组的 UTF-8 JSON 编码：

```text
[
  'nest-secure-channel/request',
  1,
  audience,
  nonce,
  requestId,
  'POST',
  '/v1/secure-channel/messages',
  serverKid,
  responseKeyThumbprint
]
```

服务端从 challenge 记录、实际路由和 envelope 重建预期 AAD。JWE 认证解密后，必须严格比较返回的 `additionalAuthenticatedData` 与预期字节，再验证明文 schema。

解密前的外层字段只用于候选密钥查找和廉价预检，不视为可信数据。

### 响应加密

不能复用请求 JWE 内部生成的 `epk` 来加密响应：客户端没有该内部临时密钥对应的私钥。

服务端使用请求 envelope 中已由 AAD 绑定的一次性 `responseKey`，独立执行一次 `ECDH-ES + A256GCM` 加密。响应 AAD 为：

```text
[
  'nest-secure-channel/response',
  1,
  audience,
  nonce,
  requestId,
  'POST',
  '/v1/secure-channel/messages'
]
```

客户端使用当次响应私钥解密，并核对算法、AAD、nonce 和 request ID。请求与响应不复用 CEK、IV 或自研密钥派生规则。

### 防重放顺序

消息处理必须遵循唯一顺序：

```text
body/schema 预检
  → challenge 预检
  → JWE 认证解密
  → AAD 与 payload 校验
  → Redis Lua 原子消费 nonce
  → 业务处理且仅处理一次
  → 生成新的响应 JWE
```

关键约束：

- 无效密文、错误 AAD 或非法 payload 不消费 challenge。
- 只有原子消费成功的实例可以执行后续业务。
- nonce 在业务副作用前消费，业务失败后不得恢复。
- Redis 故障或消费结果不确定时返回 `503`，不降级为内存存储，也不盲目重试。
- 有副作用的真实业务需要独立幂等键，不能把一次性 nonce 当作长期幂等机制。

### 错误协议

安全通道错误使用 `application/problem+json`，返回稳定错误码、通用说明和服务端 request ID，不暴露底层 JOSE 异常。

| HTTP 状态 | 错误码                       | 场景                                         |
| --------- | ---------------------------- | -------------------------------------------- |
| `400`     | `INVALID_ENVELOPE`           | 外层结构或字段非法                           |
| `400`     | `INVALID_ENCRYPTED_REQUEST`  | JWE、AAD 或上下文认证失败                    |
| `400`     | `CHALLENGE_INVALID`          | challenge 不存在、过期、已消费或上下文不匹配 |
| `413`     | 由 body parser 处理          | 请求体超过限制                               |
| `429`     | `RATE_LIMITED`               | challenge 或消息请求超过配额                 |
| `503`     | `SECURE_CHANNEL_UNAVAILABLE` | Redis 不可用或消费结果不确定                 |
| `403`     | `HTTPS_REQUIRED`             | 生产环境请求未通过 HTTPS 到达                |

## 配置

`.env.example` 只提供配置名称和无敏感值示例。真实私钥通过本地未跟踪环境文件或部署平台 Secret 注入。

| 环境变量                             | 默认值或示例             | 说明                                             |
| ------------------------------------ | ------------------------ | ------------------------------------------------ |
| `NODE_ENV`                           | `development`            | 运行环境                                         |
| `PORT`                               | `3000`                   | HTTP 监听端口                                    |
| `REDIS_URL`                          | `redis://127.0.0.1:6379` | Redis 连接 地址                                  |
| `SECURE_CHANNEL_PRIVATE_KEYS_JSON`   | 无                       | 当前及上一 代 P-256 私钥 JWK 集合                |
| `SECURE_CHANNEL_ACTIVE_KID`          | 无                       | 新 challenge 使用的活动密钥 ID                   |
| `SECURE_CHANNEL_AUDIENCE`            | `nest-secure-channel`    | 环境与用途 隔离标识                              |
| `SECURE_CHANNEL_CHALLENGE_TTL_MS`    | `60000`                  | challenge TTL，最大 `120000`                     |
| `SECURE_CHANNEL_BODY_LIMIT`          | `64kb`                   | 外层 JSON 请求体上限                             |
| `SECURE_CHANNEL_MAX_PLAINTEXT_BYTES` | `16384`                  | 解密明文字 节数上限                              |
| `CHALLENGE_LIMIT`                    | `10`                     | 限流窗口内 每个被跟踪 IP 的 challenge 请求配额   |
| `MESSAGE_LIMIT`                      | `20`                     | 限流窗口内 每个被跟踪 IP 的消息请求配额          |
| `RATE_LIMIT_WINDOW_MS`               | `60000`                  | 共享限流窗 口                                    |
| `TRUST_PROXY`                        | 无                       | 实际代理地 址或网段，例如受控环境使用 `loopback` |

限流使用基于 Redis 的命名桶和 IPv6 `/64` 聚合。应根据真实负载和 NAT 场景调整配额，不要将客户端提供的设备标识视为可信身份。

以下情况必须拒绝启动：

- 私钥缺失或格式非法。
- 密钥不是 EC P-256。
- `kid` 重复或活动 `kid` 不存在。
- TTL、报文上限或限流参数超出允许范围。

任何环境都不会静默生成并使用临时主密钥；本地密钥始终通过显式手动命令生成。

## 本地开发

### 环境要求

- Node.js 20.19 或更新版本（包括当前 Node.js 版本）
- pnpm 12 或更新版本
- Redis 8，可通过 Docker、外部 `REDIS_URL` 或本地 `redis-server` 提供
- e2e 测试不强制要求 Docker：Docker 可用时使用 Testcontainers，否则回退到隔离的本地 Redis 进程

### 安装与配置

复制示例环境文件，生成本地密钥，并将命令输出的密钥配置写入 `.env`：

```bash
pnpm install
cp .env.example .env
pnpm key:generate
```

密钥工具会将私钥材料打印到终端，仅供本地配置使用。请保护该输出，切勿提交 `.env`、私钥、证书或本地日志。

### 启动 Redis 和应用

使用 Docker：

```bash
docker compose up -d redis
pnpm start:dev
```

也可以将 `REDIS_URL` 指向任意可访问的 Redis 8 实例。在另一个终端运行参考客户端：

```bash
pnpm client:exchange -- "Hello over the secure channel"
```

客户端仅对显式指定的回环开发 URL 允许 HTTP。服务端未监听 `http://127.0.0.1:3000` 时，请设置 `SECURE_CHANNEL_URL`。

使用 `docker compose down` 停止由 Docker 管理的 Redis。

### 业务请求示例

启动服务端后运行：

```bash
pnpm client:business
```

该命令依次完成“登录”和“登录后创建订单”两个完整的加密业务请求。客户端实现位于 `clients/node/business-examples.ts`，服务端演示逻辑位于 `src/examples/business-example.service.ts`。

#### 1. 登录

登录沿用旧文章《密码加密方案》中的演示邮箱和密码，但不再手工拆分 RSA TOKEN、AES 密码和时间戳字段。整个业务对象统一作为 JWE 明文加密，HTTPS 仍是必需的传输底座：

```json
{
  "action": "login",
  "email": "changjunhao@meimiao.net",
  "password": "Life.like.summer.flowers"
}
```

服务端校验演示凭据后返回五分钟有效的随机 `accessToken`、`tokenType=Bearer` 和 `expiresIn`。CLI 不打印密码或访问令牌。

#### 2. 创建订单

第二个请求使用上一步解密得到的令牌，并携带独立的 UUID 幂等键：

```json
{
  "action": "create-order",
  "accessToken": "<登录响应中的令牌>",
  "idempotencyKey": "4d4ba1a9-fcf6-45f0-a967-ced7e655f2d2",
  "amount": 12900,
  "currency": "CNY"
}
```

`amount` 使用最小货币单位，`12900` 表示 129.00 CNY。成功响应包含 `orderId`、`status=created`、金额、币种、创建时间和 `idempotentReplay`。

一次性 nonce 只能阻止同一份 JWE 被重放。网络结果不确定后，如果需要重试创建订单，应获取新的 challenge 并重新加密，同时复用相同 `idempotencyKey` 和业务内容。演示服务会返回原订单号并标记 `idempotentReplay=true`；相同幂等键对应不同金额或币种时返回 `409 IDEMPOTENCY_CONFLICT`。

> **演示边界**：固定凭据、会话和订单均保存在单个进程内存中，重启即丢失，多实例之间不共享。生产系统应使用真实身份认证、密码哈希、持久化会话或标准令牌，以及数据库唯一约束和事务实现业务幂等；不要照搬该内存实现。

## 测试与质量检查

现有脚本：

```bash
# 单元测试
pnpm test

# 监听模式
pnpm test:watch

# 覆盖率
pnpm test:cov

# e2e 测试
pnpm run test:e2e

# 类型检查
pnpm typecheck

# 格式化源码、测试、客户端和脚本
pnpm format

# 构建
pnpm build

# lint
pnpm lint
```

集成测试在 Docker 可用时使用 Testcontainers；没有 Docker 时启动隔离的本地 `redis-server`。也可设置 `E2E_REDIS_URL` 使用外部 Redis 实例。所有方式都执行相同的真实 Redis 和 Lua 路径。

> **注意**：e2e 测试会清空所选 Redis 数据库。`E2E_REDIS_URL` 只能指向专用的隔离测试实例，绝不能指向开发或生产数据库。

完整验证：

```bash
pnpm install --frozen-lockfile
pnpm typecheck
pnpm lint
pnpm test
pnpm run test:e2e
pnpm build
```

集成测试覆盖：

- 使用真实 Node.js 客户端完成双向 JWE 交换。
- 登录与创建订单业务请求均经过真实 JWE 加密和响应解密。
- 使用新 challenge 和相同业务幂等键重试订单时返回同一订单。
- 相同 JWE 顺序重放只有第一次成功。
- 至少 32 个并发重放请求中恰好一个成功，业务处理器只执行一次。
- 两个 NestJS 实例共享 Redis 时仍只能消费 nonce 一次。
- challenge 到期、错误上下文、密文/AAD/tag 篡改均被拒绝。
- 无效请求不消费合法 challenge。
- Redis 断开时返回 `503`，不存在内存降级路径。
- challenge 和 messages 限流返回 `429`。
- 公共 JWKS 不包含 `d` 等私有字段。
- 日志不包含明文、nonce、完整 JWE、私钥或原始密码学异常。
- 所有 e2e 显式使用 `NodeAdapter`，避免测试意外回落到 Express。
- 现有 `GET /` 行为保持不变。

## 部署与密钥轮换

### HTTPS 与代理

生产环境必须由受信反向代理或负载均衡器提供：

- TLS 1.2/1.3。
- 有效证书及自动更新。
- HTTP 到 HTTPS 跳转。
- HSTS。
- 边缘请求大小和超时限制。

NestJS 应用端口不得绕过代理直接暴露公网。`NodeAdapter` 的 `trustProxy` 只能配置实际代理地址或网段，禁止无条件信任所有代理，也不能使用其不支持的数字跳数。

本地开发和测试仅允许显式配置的 loopback HTTP。

### 密钥轮换

轮换顺序固定为：

1. 所有应用实例获得新私钥的解密能力。
2. 发布包含新公钥的 JWKS。
3. 将新 challenge 切换到新的活动 `kid`。
4. 保留旧私钥，等待旧 challenge 最大 TTL 和在途请求结束。
5. 移除旧私钥，旧 `kid` 永不复用。

紧急撤销可以主动使未消费 challenge 失败，但不能继续信任已经撤销的密钥。

### 日志与缓存

- challenge 和消息响应设置 `Cache-Control: no-store`。
- 日志只记录 request ID、事件名、状态码、耗时和必要的非敏感 `kid`。
- 不记录请求体、响应体、解密明文、私钥、nonce 或完整 JWE。
- 每个应用进程复用同一个 Redis 客户端，禁止每请求创建连接。
- Redis 安全命令禁用 offline queue，避免故障恢复后重复发送非幂等命令。

## 项目结构

```text
nest-secure-channel/
├── clients/node/
│   ├── business-examples.ts
│   ├── exchange.ts
│   ├── secure-channel-client.ts
│   └── secure-channel-client.spec.ts
├── scripts/
│   └── generate-local-key.ts
├── src/
│   ├── config/
│   ├── examples/
│   │   ├── business-example.schemas.ts
│   │   └── business-example.service.ts
│   ├── redis/
│   │   ├── redis.module.ts
│   │   ├── redis.service.ts
│   │   └── redis-throttler.storage.ts
│   ├── secure-channel/
│   │   ├── challenge/
│   │   ├── crypto/
│   │   ├── keys/
│   │   ├── secure-channel.controller.ts
│   │   ├── secure-channel.errors.ts
│   │   ├── secure-channel.filter.ts
│   │   ├── secure-channel.module.ts
│   │   ├── secure-channel.schemas.ts
│   │   ├── secure-channel.service.ts
│   │   ├── secure-channel.types.ts
│   │   └── secure-transport.guard.ts
│   ├── app.module.ts
│   └── main.ts
├── test/
│   ├── helpers/
│   ├── app.e2e-spec.ts
│   ├── secure-channel.e2e-spec.ts
│   └── secure-channel.multi-instance.e2e-spec.ts
├── .env.example
├── compose.yaml
└── package.json
```
