/*
 * 用途：从命令行发送一条安全通道消息，并打印客户端解密服务端加密回执后得到的明文。
 * Purpose: Send one secure-channel message from the command line and print the receipt plaintext obtained by decrypting the server response.
 * 运行位置：Node.js CLI；先启动服务端，再执行 `pnpm client:exchange -- "your message"`。
 * Runtime: A Node.js CLI; start the server first, then run `pnpm client:exchange -- "your message"`.
 */
import { SecureChannelClient } from './secure-channel-client.js';

// 默认连接本机开发服务；allowInsecureHttp 只允许回环地址，远程 URL 仍必须使用 HTTPS。
// Connect to a local development server by default; allowInsecureHttp applies only to loopback addresses, while remote URLs still require HTTPS.
const client = new SecureChannelClient({
  baseUrl: process.env.SECURE_CHANNEL_URL ?? 'http://127.0.0.1:3000',
  allowInsecureHttp: true,
});
// 顶层 await 等待完整交换完成；第一个命令行参数可作为自定义消息。
// Top-level await waits for the full exchange; the first CLI argument can supply a custom message.
const receipt = await client.sendMessage(
  process.argv[2] ?? 'Hello over the secure channel',
);
console.log(JSON.stringify(receipt, null, 2));
