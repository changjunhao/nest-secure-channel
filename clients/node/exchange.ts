/*
 * 用途：从命令行发送一条明文签名消息，并打印服务端返回的明文回执。
 * Purpose: Send one plaintext signed message from the command line and print the plaintext receipt returned by the server.
 * 运行位置：Node.js CLI；先启动服务端，再执行 `pnpm client:exchange -- "your message"`。
 * Runtime: A Node.js CLI; start the server first, then run `pnpm client:exchange -- "your message"`.
 */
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

// 默认连接本机开发服务；allowInsecureHttp 只允许回环地址，远程 URL 仍必须使用 HTTPS。
// Connect to a local development server by default; allowInsecureHttp applies only to loopback addresses, while remote URLs still require HTTPS.
const client = new SecureChannelClient({
  baseUrl: process.env.SECURE_CHANNEL_URL ?? 'http://127.0.0.1:3000',
  allowInsecureHttp: true,
  signingKeys: signingKeysFromEnv(),
});
// 顶层 await 等待完整交换完成；第一个命令行参数可作为自定义消息。
// Top-level await waits for the full exchange; the first CLI argument can supply a custom message.
const receipt = await client.sendMessage(
  process.argv[2] ?? 'Hello over the secure channel',
);
console.log(JSON.stringify(receipt, null, 2));
