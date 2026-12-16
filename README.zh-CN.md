# nest-secure-channel

基于 NestJS 的请求安全层：**默认使用明文 JSON + 请求头 HMAC-SHA256 签名**，只对显式标记的敏感接口加密请求体，响应一律明文 JSON；在 HTTPS 之上提供跨实例防重放、共享限流和 Node.js 参考客户端。

项目用于验证和承载通信协议，不自研密码学算法，也不将应用层签名或加密描述为绝对防抓包或绝对防爬方案。

> **当前状态**：协议 v2 已实现：分档签名/加密请求、明文响应、基于 Redis 的共享 nonce 防重放、共享限流、Node.js 参考客户端、登录与订单业务示例，以及单元和集成测试。下述命令和协议细节均对应当前仓库。

## 安全目标

当前版本已实现：

- 默认档（`signed`）：明文 JSON 请求 + HMAC-SHA256 签名，覆盖方法、原始请求目标、audience、kid、时间戳、nonce 和原始请求体摘要。
- 敏感档（`encrypted`）：登录等敏感接口的请求体使用 Flattened JWE（`ECDH-ES`、`P-256`、`A256GCM`）加密，仍必须携带合法签名头。
- 响应一律明文 JSON（受保护路由设置 `Cache-Control: no-store`），不再加密响应，也不需要客户端一次性响应密钥对。
- 防重放：时间戳窗口 + 客户端 nonce + Redis `SET NX PX` 原子一次性消费；nonce TTL 由 `2 × 容差` 推导；单实例和多实例有效。
- 公开发现端点（`/v1/secure-channel/keys`）返回服务端公钥、活动加密 kid、接受的签名 kid、audience 和签名版本。
- 共享 Redis 限流，使用独立的 `signed` 与 `sealed` 命名桶。
- 提供 Node.js 参考客户端和真实 Redis 集成测试。

## 安全边界

应用层签名和加密只能提高抓包、重放、协议逆向和自动化脚本的成本，不能改变客户端需要处理明文这一事实。

- HTTPS 用于认证服务器并保护网络传输，应用层签名或 JWE 不能替代 TLS。
- `signed` 档**不隐藏**请求体与响应体：TLS 终止层、代理、日志和浏览器 DevTools 仍可读取明文；`encrypted` 档只隐藏请求体。
- 内嵌在客户端（浏览器 bundle、移动 App、共享 HMAC 密钥）的密钥可被提取。签名**不是**客户端身份认证；真正的授权仍由 Bearer/会话凭据、配额和行为风控承担，不得用验签结果做权限判定。
- 防重放阻止抓包重放与改包，但爬虫可以执行正常客户端流程；限流、认证和风控仍是主要防滥用手段。
- 签名与加密都不隐藏 IP、时序、路由、报文长度等流量元数据。
- 登录和订单仅是固定凭据与进程内存储的演示，不是生产认证系统，也不提供跨实例业务幂等保证。

## 技术栈

### 现有基础

- NestJS 12
- `@nestjs/platform-node` 与 `NodeAdapter`
- TypeScript 6、ESM、NodeNext
- pnpm
- Vitest 与 Supertest

### 主要依赖

| 依赖                    | 用途                                       |
| ----------------------- | ------------------------------------------ |
| `jose 6.x`              | Flattened JWE、JWK、JWKS、JWK Thumbprint   |
| `redis 6.x`             | nonce 防重放存储、原子 `SET NX PX` 和共享限流 |
| `@nestjs/config`        | 环境配置加载                               |
| `zod 4.x`               | 环境、签名头、JWE 和业务 payload 校验       |
| `@nestjs/throttler`     | 路由级限流生命周期                         |
| `helmet`                | 基础 HTTP 安全响应头                       |
| `tsx`                   | 执行本地 TypeScript 客户端和密钥工具       |
| `@testcontainers/redis` | 使用真实 Redis 的集成测试                  |

不引入 `node-rsa`、`crypto-js` 或自研 RSA/AES 拼接协议；HMAC 与 SHA-256 使用 `node:crypto`。

## 架构

```text
Node.js 客户端                                    NestJS 服务端
      │                                                │
      │  GET /v1/secure-channel/keys（可缓存 60 秒）    │
      │───────────────────────────────────────────────>│
      │  discovery：keys、activeKid、signingKids、      │
      │             audience、signatureVersion          │
      │<───────────────────────────────────────────────│
      │                                                │
      │  POST /v1/examples/orders（签名档）             │
      │  x-sc-kid / x-sc-timestamp / x-sc-nonce /       │
      │  x-sc-signature    +    明文 JSON 请求体         │
      │───────────────────────────────────────────────>│
      │              SecureTransportGuard（HTTPS）      │
      │              ThrottlerGuard（signed 桶）         │
      │              ChannelSecurityGuard：             │
      │                验签（不触碰 Redis）              │
      │                nonce 原子消费（SET NX PX）       │
      │                业务处理                         │
      │<───────────────────────────────────────────────│
      │                 明文 JSON 响应                  │
      │                                                │
      │  POST /v1/examples/login（加密档）              │
      │  签名头  +  Flattened JWE 请求体                 │
      │───────────────────────────────────────────────>│
      │              验签                               │
      │              JWE 解密 + 明文 Schema 校验         │
      │              nonce 原子消费                     │
      │              业务处理                           │
      │<───────────────────────────────────────────────│
      │                 明文 JSON 响应                  │
```

## 协议规范

### HTTP 端点

| 方法   | 路径                      | 档位        | 说明                                                       |
| ------ | ------------------------- | ----------- | ---------------------------------------------------------- |
| `GET`  | `/v1/secure-channel/keys` | `public`    | 发现文档：公钥、`activeKid`、`signingKids`、`audience` 和签名版本 |
| `POST` | `/v1/examples/login`      | `encrypted` | 敏感示例：JWE 请求体，明文登录响应                          |
| `POST` | `/v1/examples/orders`     | `signed`    | 订单示例：明文请求体 + `Authorization` 中的 Bearer 令牌     |
| `POST` | `/v1/examples/messages`   | `signed`    | 消息回执示例：明文请求和响应                                |
| `GET`  | `/v1/examples/catalog`    | `signed`    | 带空 body 摘要的签名 GET 示例                               |

发现文档字段：

- `keys`：用于请求体加密的服务端公共 JWKS（永不包含 `d` 等私有字段）。
- `activeKid`：新加密请求使用的服务端加密密钥 ID。
- `signingKids`：当前接受的 HMAC 签名密钥 ID（永不发布 secret）。
- `audience` 与 `signatureVersion`。

### 分档与路由装饰器

| 档位        | 请求体                             | 典型场景                                         |
| ----------- | ---------------------------------- | ------------------------------------------------ |
| `signed`    | 明文 JSON + 4 个签名请求头          | 默认用于大多数业务接口；凭据放 `Authorization` 头 |
| `encrypted` | Flattened JWE + 4 个签名请求头       | 登录密码、支付、证件、密钥等敏感请求体            |
| `public`    | 明文，不验签                       | `GET /` 与发现端点                               |

`@SignedChannel()`、`@EncryptedChannel()`、`@PublicChannel()` 设置档位元数据并绑定 `SecureTransportGuard`、`ThrottlerGuard`、`ChannelSecurityGuard`（公开档只绑定 `SecureTransportGuard`）。挂在 `ChannelSecurityGuard` 下但未声明档位的路由默认按 `signed` 处理（fail-closed）。

因为装饰器会绑定 Guard，请**每条路由只使用一个通道装饰器**：同一控制器所有路由档位一致时放在类上，否则逐方法声明。不要把类级装饰器与方法级覆盖叠加使用，否则 NestJS 会执行两遍 Guard 链（重复验签和重复计费限流）。

限流使用 `signed`（`SIGNED_LIMIT`，默认 60）和 `sealed`（`SEALED_LIMIT`，默认 20）命名桶，窗口为 `RATE_LIMIT_WINDOW_MS`，IPv6 按 `/64` 聚合。验签失败与重放尝试同样受限流保护。

### 签名请求头（固定 4 个）

| 请求头           | 格式                                                     |
| ---------------- | -------------------------------------------------------- |
| `x-sc-kid`       | 签名密钥 id，`[A-Za-z0-9_-]{1,64}`                       |
| `x-sc-timestamp` | 13 位 Unix 毫秒时间戳（`Date.now()`）                    |
| `x-sc-nonce`     | 16 字节随机数 Base64URL（22 字符）                       |
| `x-sc-signature` | HMAC-SHA256 Base64URL（43 字符）                         |

请求目标包含方法与路径/查询串且不做规范化；响应不再加密，因此不需要 request ID。

### 规范化签名串

规范化签名为以下固定顺序数组的 UTF-8 JSON 编码：

```text
[
  'nest-secure-channel/signature',
  1,
  audience,
  kid,
  timestamp,          // 十进制字符串
  nonce,
  method,             // 大写 HTTP 方法
  target,             // 原始 request-target：pathname + search，不做规范化
  bodyDigest          // base64url(sha256(rawBodyBytes))；空 body 为 sha256(空)
]
```

- `target`：客户端使用 `url.pathname + url.search`；服务端使用 `req.originalUrl`（原始请求目标，不解码、不去前缀）。
- `bodyDigest`：基于实际发送/接收的原始字节计算。客户端对将要发送的字符串/Buffer 求摘要；服务端使用 `req.rawBody`，绝不基于重新序列化后的 JSON 计算。
- 签名：`HMAC-SHA256(secret, canonical)` 后 Base64URL 编码，使用 `crypto.timingSafeEqual` 比较（长度不等立即失败）。
- 字段顺序、域分隔符和版本号属于线协议，修改必须双端同步升级。

### 校验顺序与防重放

`ChannelSecurityGuard` 中的唯一校验流水线：

```text
解析签名头（结构/长度校验）
  → 时间戳窗口检查（|now - timestamp| <= tolerance；不触碰 Redis）
  → 按 kid 查找签名密钥
  → 计算 body 摘要 + canonical + HMAC，常量时间比较
  → 仅加密档：JWE 解密 + 明文 Schema 校验
  → Redis SET NX PX 原子消费 nonce（首个写入者获胜）
  → 业务处理（仅处理一次）
```

铁律：

- 验签失败不解密；解密失败不消费；任一校验失败的请求都不触碰 Redis。
- nonce 消费先于业务副作用，业务失败后不回滚。
- 无效请求不能消耗其他请求的 nonce。
- 真正有副作用的业务仍需独立幂等键；一次性 nonce 不是长期幂等机制。

防重放细节：

- `SECURE_CHANNEL_TIMESTAMP_TOLERANCE_MS`：默认 `60000`（范围 5000–120000）。
- nonce TTL 推导为 `2 × tolerance`（覆盖完整新鲜窗口），不提供独立 TTL 配置以免配错。
- Redis key：`secure-channel:nonce:{audience}:{sha256Base64url(nonce)}`；命令：`SET key '1' NX PX ttlMs`。只有返回 `'OK'` 的首次写入成功；重复请求返回 `401 SIGNATURE_INVALID`。
- Redis 故障经 `RedisService.execute` 返回 `503 SECURE_CHANNEL_UNAVAILABLE`，无内存降级、无盲目重试。
- 生产 Redis **必须**配置 `maxmemory-policy noeviction`（或使用独立实例/数据库存放 nonce）；nonce key 被驱逐会静默破坏防重放。

### 加密档（仅请求体）

- 请求体直接是 Flattened JWE JSON（`flattenedJweSchema`）；没有外层 `nonce/requestId/responseKey` 信封，也不使用 JWE AAD。
- 保护头要求 `alg=ECDH-ES`、`enc=A256GCM`、服务端加密 `kid`、`v=2` 与 `epk`；拒绝 `zip`、未知 `crit`、未保护头与多接收者形式；`maxDecompressedLength: 0` 防压缩炸弹；明文长度受 `SECURE_CHANNEL_MAX_PLAINTEXT_BYTES` 限制。
- 方法、目标、时间戳、nonce、签名 kid、audience 与 JWE 原始字节的上下文绑定由必选的签名头覆盖；加密档拒绝无签名请求。
- Guard 解密后把 `req.body` 替换为明文 payload，让 NestJS 管道校验真实业务请求体。
- 客户端使用发现文档中的 `activeKid` 选择服务端公钥（缓存 60 秒）。

### 错误协议

错误使用 `application/problem+json`，包含稳定 `code`、通用标题/状态和由服务端生成的 `requestId`；不暴露底层密码学或存储异常。

| HTTP 状态 | 错误码                       | 场景                                                       |
| --------- | ---------------------------- | ---------------------------------------------------------- |
| `401`     | `SIGNATURE_REQUIRED`         | 缺失或结构非法的签名请求头                                  |
| `401`     | `SIGNATURE_INVALID`          | 未知 kid、HMAC 不符或 nonce 重放/已使用                      |
| `401`     | `SIGNATURE_EXPIRED`          | 时间戳超出允许窗口                                          |
| `400`     | `INVALID_ENCRYPTED_REQUEST`  | 加密档 JWE、保护头或明文校验失败                             |
| `429`     | `RATE_LIMITED`               | 签名档或加密档请求超过配额                                  |
| `503`     | `SECURE_CHANNEL_UNAVAILABLE` | Redis 不可用或命令结果不确定                                |
| `403`     | `HTTPS_REQUIRED`             | 生产环境请求未通过 HTTPS 到达                               |
| `413`     | 由 body parser 处理          | 请求体超过 `SECURE_CHANNEL_BODY_LIMIT`                      |

## 配置

`.env.example` 只提供配置名称和无敏感值示例。真实私钥与签名密钥通过本地未跟踪环境文件或部署平台 Secret 注入。

| 环境变量                                 | 默认值或示例             | 说明                                                              |
| ---------------------------------------- | ------------------------ | ----------------------------------------------------------------- |
| `NODE_ENV`                               | `development`            | 运行环境                                                          |
| `PORT`                                   | `3000`                   | HTTP 监听端口                                                     |
| `REDIS_URL`                              | `redis://127.0.0.1:6379` | Redis 连接地址                                                    |
| `SECURE_CHANNEL_PRIVATE_KEYS_JSON`       | 无                       | 请求体 JWE 使用的当前及上一代 P-256 私钥 JWK 集合                  |
| `SECURE_CHANNEL_ACTIVE_KID`              | 无                       | 活动加密密钥 ID，发布为 `activeKid`                                |
| `SECURE_CHANNEL_SIGNING_KEYS_JSON`       | 无                       | HMAC 签名密钥环：`{ kid, secret }` JSON 数组（secret 解码后 ≥32 字节 Base64URL） |
| `SECURE_CHANNEL_AUDIENCE`                | `nest-secure-channel`    | 写入签名的环境/用途隔离标识                                        |
| `SECURE_CHANNEL_TIMESTAMP_TOLERANCE_MS`  | `60000`                  | 允许的时间戳偏差；nonce TTL 推导为 `2 × tolerance`                 |
| `SECURE_CHANNEL_BODY_LIMIT`              | `64kb`                   | 外层 JSON 请求体上限                                              |
| `SECURE_CHANNEL_MAX_PLAINTEXT_BYTES`     | `16384`                  | 解密明文字节数上限                                                |
| `SIGNED_LIMIT`                           | `60`                     | 限流窗口内每个被跟踪 IP 的签名档请求配额                           |
| `SEALED_LIMIT`                           | `20`                     | 限流窗口内每个被跟踪 IP 的加密档请求配额                           |
| `RATE_LIMIT_WINDOW_MS`                   | `60000`                  | 共享限流窗口                                                      |
| `TRUST_PROXY`                            | 无                       | 实际代理地址或网段，例如受控环境使用 `loopback`                    |

以下情况必须拒绝启动：

- 私钥缺失、格式非法或不是 EC P-256。
- `kid` 重复或活动加密 `kid` 不存在。
- `SECURE_CHANNEL_SIGNING_KEYS_JSON` 缺失、格式非法、`kid` 重复，或某个 secret 解码后不足 32 字节。
- 时间戳容差、报文上限或限流参数超出允许范围。

任何环境都不会静默生成并使用临时主密钥或签名密钥；本地密钥始终通过显式手动命令生成。

## 本地开发

### 环境要求

- Node.js 20.19 或更新版本（包括当前 Node.js 版本）
- pnpm 12 或更新版本
- Redis 8，可通过 Docker、外部 `REDIS_URL` 或本地 `redis-server` 提供
- e2e 测试不强制要求 Docker：Docker 可用时使用 Testcontainers，否则回退到隔离的本地 Redis 进程

### 安装与配置

复制示例环境文件，生成本地密钥，并将命令输出的配置写入 `.env`：

```bash
pnpm install
cp .env.example .env
pnpm key:generate
```

密钥工具会将私钥材料、服务端签名密钥环和 Node 客户端签名环境变量提示打印到终端，仅供本地配置使用。请保护该输出，切勿提交 `.env`、私钥、签名密钥、证书或本地日志。

### 启动 Redis 和应用

使用 Docker：

```bash
docker compose up -d redis
pnpm start:dev
```

也可以将 `REDIS_URL` 指向任意可访问的 Redis 8 实例。在另一个终端配置客户端签名密钥后运行：

```bash
export SECURE_CHANNEL_SIGNING_KID='<本地签名 kid>'
export SECURE_CHANNEL_SIGNING_SECRET='<本地签名 secret>'
pnpm client:exchange -- "Hello over the secure channel"
```

客户端仅对显式指定的回环开发 URL 允许 HTTP。服务端未监听 `http://127.0.0.1:3000` 时请设置 `SECURE_CHANNEL_URL`。

### 业务请求示例

启动服务端并配置签名环境变量后运行：

```bash
pnpm client:business
```

该命令依次完成两个完整业务请求：加密档登录和默认签名档创建订单。客户端实现位于 `clients/node/business-examples.ts`，服务端演示逻辑位于 `src/examples/business-example.service.ts` 与 `src/examples/channel-example.controller.ts`。

#### 1. 登录（`encrypted` 档）

登录请求体使用发现文档中的 `activeKid` 公钥加密为 JWE，并与其他请求一样携带签名头；响应为明文 JSON：

```json
{
  "action": "login",
  "email": "changjunhao@meimiao.net",
  "password": "Life.like.summer.flowers"
}
```

服务端校验演示凭据后返回五分钟有效的随机 `accessToken`、`tokenType=Bearer` 和 `expiresIn`。CLI 不打印密码或访问令牌。

#### 2. 创建订单（`signed` 档）

第二个请求使用明文签名档；访问令牌放在 `Authorization: Bearer <token>` 中，不出现在明文请求体里：

```json
{
  "action": "create-order",
  "idempotencyKey": "4d4ba1a9-fcf6-45f0-a967-ced7e655f2d2",
  "amount": 12900,
  "currency": "CNY"
}
```

`amount` 使用最小货币单位，`12900` 表示 129.00 CNY。成功响应包含 `orderId`、`status=created`、金额、币种、创建时间和 `idempotentReplay`。

一次性 nonce 只能阻止同一份签名请求被重放。网络结果不确定后，如需重试创建订单，应构造新请求（新的时间戳/nonce/签名），同时复用相同 `idempotencyKey` 和业务内容。演示服务会返回原订单号并标记 `idempotentReplay=true`；相同幂等键对应不同金额或币种时返回 `409 IDEMPOTENCY_CONFLICT`。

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

集成测试在 Docker 可用时使用 Testcontainers；没有 Docker 时启动隔离的本地 `redis-server`。也可设置 `E2E_REDIS_URL` 使用外部 Redis 实例。所有方式都执行相同的真实 Redis 路径。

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

集成与单元测试覆盖：

- 使用真实 Node.js 客户端完成明文签名交换并解析明文响应。
- 加密档登录 + 签名档创建订单（`Authorization` 头与业务幂等）。
- 发现文档只含公钥（无 `d`）、接受的签名 kid，且不含签名密钥。
- 缺失、畸形与未知 kid 签名头返回稳定错误码。
- 篡改 body/target 的请求被拒绝且不消费 nonce；重放被拒绝。
- 同一签名请求 32 路并发恰好一个成功。
- 超窗时间戳返回 `SIGNATURE_EXPIRED`。
- 签名 GET 支持查询串与空 body 摘要。
- 加密档拒绝无签名和明文请求；解密失败不消费 nonce；重放被拒绝。
- 生产环境强制 HTTPS（`403 HTTPS_REQUIRED`）。
- `signed` 与 `sealed` 分别限流返回 `429`。
- 超过 parser 上限的请求体返回 `413`。
- 两个 NestJS 实例共享 Redis：跨实例消费、32 路并发、共享限流，Redis 停止时 `503` 且无内存降级。
- 现有 `GET /` 行为不变；所有 e2e 显式使用 `NodeAdapter`。

## 部署与密钥轮换

### HTTPS、代理与部署要求

生产环境必须由受信反向代理或负载均衡器提供：

- TLS 1.2/1.3。
- 有效证书及自动更新。
- HTTP 到 HTTPS 跳转。
- HSTS。
- 边缘请求大小和超时限制。

NestJS 应用端口不得绕过代理直接暴露公网。`NodeAdapter` 的 `trustProxy` 只能配置实际代理地址或网段，禁止无条件信任所有代理，也不能使用其不支持的数字跳数。

签名校验的额外要求：

- 受保护路由上的网关/代理必须原样透传原始请求目标和 JSON body 字节，不得重写路径或重新序列化 JSON。
- `src/main.ts` 与测试辅助已开启 `rawBody: true`，使 `req.rawBody` 保存客户端签名的原始字节。
- 客户端时钟需基本准确（NTP）；超出容差的请求会被拒绝。
- Redis 必须使用 `maxmemory-policy noeviction`（或隔离 nonce keys），避免防重放 token 被提前驱逐。
- 浏览器跨源调用时需允许请求头 `x-sc-kid`、`x-sc-timestamp`、`x-sc-nonce`、`x-sc-signature`，并把 `Access-Control-Max-Age` 配大以摊薄 CORS 预检；同源调用无额外预检。
- 本地开发和测试仅允许显式配置的 loopback HTTP。

### 密钥轮换

签名密钥（HMAC）：

1. 在所有实例的 `SECURE_CHANNEL_SIGNING_KEYS_JSON` 中加入新 `kid`/secret，同时保留旧密钥（密钥环容量 4）。
2. 分发新 secret 给客户端并切换到新 `kid`。
3. 等待至少 `2 × SECURE_CHANNEL_TIMESTAMP_TOLERANCE_MS`。
4. 移除旧密钥，旧 `kid` 永不复用。紧急吊销就是从密钥环中移除该 `kid`。

加密密钥（请求体 JWE）：

1. 所有应用实例获得新私钥的解密能力。
2. 发布包含新公钥的发现文档。
3. 将活动 `kid` 切换到新密钥。
4. 保留旧私钥，等待在途请求结束。
5. 移除旧私钥，旧 `kid` 永不复用。

### 日志与缓存

- 受保护示例响应设置 `Cache-Control: no-store`；发现文档设置 `Cache-Control: public, max-age=60`。
- 日志只记录请求标识、事件名、状态码、耗时和必要的非敏感 `kid`。
- 不记录请求体、响应体、解密明文、签名密钥、私钥、nonce 或完整 JWE。
- 每个应用进程复用同一个 Redis 客户端，禁止每请求创建连接。
- Redis 安全命令保持 `disableOfflineQueue`，避免故障恢复后重复发送非幂等命令。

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
│   │   ├── business-example.service.ts
│   │   ├── channel-example.controller.ts
│   │   └── business-example.service.spec.ts
│   ├── redis/
│   │   ├── redis.module.ts
│   │   ├── redis.service.ts
│   │   └── redis-throttler.storage.ts
│   ├── secure-channel/
│   │   ├── crypto/
│   │   │   ├── jwe-codec.service.ts
│   │   │   └── jwe-codec.service.spec.ts
│   │   ├── keys/
│   │   ├── policy/
│   │   │   ├── channel-tier.ts
│   │   │   └── channel-tier.decorator.ts
│   │   ├── replay/
│   │   │   ├── nonce.store.ts
│   │   │   ├── redis-nonce.store.ts
│   │   │   └── replay-protection.service.ts
│   │   ├── signing/
│   │   │   ├── signature.ts
│   │   │   ├── signing-key.service.ts
│   │   │   └── request-signature.service.ts
│   │   ├── channel-security.guard.ts
│   │   ├── secure-channel.controller.ts
│   │   ├── secure-channel.errors.ts
│   │   ├── secure-channel.filter.ts
│   │   ├── secure-channel.module.ts
│   │   ├── secure-channel.schemas.ts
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
