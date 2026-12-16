/*
 * 用途：依次执行加密档登录和默认签名档创建订单，演示短期令牌、Authorization 头与独立业务幂等键。
 * Purpose: Run encrypted-tier login and default signed-tier order creation in sequence, demonstrating a short-lived token, Authorization header, and separate business idempotency key.
 * 运行位置：Node.js CLI；先启动服务端，再执行 `pnpm client:business`。
 * Runtime: A Node.js CLI; start the server first, then run `pnpm client:business`.
 */
import { randomUUID } from 'node:crypto';
import {
  DEMO_EMAIL,
  DEMO_PASSWORD,
} from '../../src/examples/business-example.service.js';
import { SecureChannelClient } from './secure-channel-client.js';

/**
 * 从环境变量读取本地签名密钥配置。
 * Read local signing key configuration from environment variables.
 * @returns 签名密钥数组。/ Array of signing keys.
 * @throws 缺少必要环境变量时抛出错误。/ Throws when required environment variables are missing.
 */
function signingKeysFromEnv() {
  const kid = process.env.SECURE_CHANNEL_SIGNING_KID;
  const secret = process.env.SECURE_CHANNEL_SIGNING_SECRET;
  if (!kid || !secret) {
    throw new Error(
      'Set SECURE_CHANNEL_SIGNING_KID and SECURE_CHANNEL_SIGNING_SECRET',
    );
  }
  return [{ kid, secret }];
}

const client = new SecureChannelClient({
  baseUrl: process.env.SECURE_CHANNEL_URL ?? 'http://127.0.0.1:3000',
  allowInsecureHttp: true,
  signingKeys: signingKeysFromEnv(),
});

const login = await client.login(DEMO_EMAIL, DEMO_PASSWORD);
const order = await client.createOrder({
  accessToken: login.accessToken,
  idempotencyKey: randomUUID(),
  amount: 12_900,
  currency: 'CNY',
});

// 不打印密码或访问令牌；控制台只展示非敏感登录元数据和订单结果。
// Do not print the password or access token; only non-sensitive login metadata and the order result are shown.
console.log(
  JSON.stringify(
    {
      login: {
        action: login.action,
        tokenType: login.tokenType,
        expiresIn: login.expiresIn,
      },
      order,
    },
    null,
    2,
  ),
);
