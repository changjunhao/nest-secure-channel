/*
 * 用途：依次执行加密登录和加密创建订单，演示短期令牌及独立业务幂等键。
 * Purpose: Run encrypted login and order creation in sequence, demonstrating a short-lived token and a separate business idempotency key.
 * 运行位置：Node.js CLI；先启动服务端，再执行 `pnpm client:business`。
 * Runtime: A Node.js CLI; start the server first, then run `pnpm client:business`.
 */
import { randomUUID } from 'node:crypto';
import {
  DEMO_EMAIL,
  DEMO_PASSWORD,
} from '../../src/examples/business-example.service.js';
import { SecureChannelClient } from './secure-channel-client.js';

const client = new SecureChannelClient({
  baseUrl: process.env.SECURE_CHANNEL_URL ?? 'http://127.0.0.1:3000',
  allowInsecureHttp: true,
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
