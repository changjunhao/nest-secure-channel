/*
 * 用途：生成一组本地开发用 P-256 私钥及 kid，并打印可放入 .env 的单行配置。
 * Purpose: Generate a local-development P-256 private key and kid, then print single-line values suitable for .env.
 * 运行位置：Node.js 本地 CLI，通过 `pnpm key:generate` 执行。
 * Runtime: A local Node.js CLI invoked with `pnpm key:generate`.
 * 安全警告：stdout 会有意包含私钥字段 d；真实输出不得提交、公开粘贴或用于生产。
 * Security warning: stdout intentionally contains the private field d; never commit or publicly paste real output, and do not use it for production.
 */
import { randomBytes } from 'node:crypto';
import { calculateJwkThumbprint, exportJWK, generateKeyPair } from 'jose';

const { privateKey } = await generateKeyPair('ECDH-ES', {
  crv: 'P-256',
  extractable: true,
});
// 仅本地生成脚本使用可提取私钥，因为目标就是把配置交给开发者；服务端导入时会设为不可提取。
// Only this local generator needs an extractable private key because it hands configuration to the developer; server import makes it unextractable.
const privateJwk = await exportJWK(privateKey);
const kid = await calculateJwkThumbprint(privateJwk, 'sha256');
// kid 是 JWK 指纹，alg/use 明确限定密钥用于 ECDH-ES 加密。
// kid is the JWK thumbprint, while alg/use explicitly restrict the key to ECDH-ES encryption.
const configuredJwk = {
  ...privateJwk,
  kid,
  alg: 'ECDH-ES',
  use: 'enc',
};

console.log('Add these values to .env (single-line JSON):');
console.log(
  `SECURE_CHANNEL_PRIVATE_KEYS_JSON='${JSON.stringify([configuredJwk])}'`,
);
console.log(`SECURE_CHANNEL_ACTIVE_KID='${kid}'`);

// 生成签名档 HMAC-SHA256 共享密钥；仅用于本地开发，不得提交真实值。
// Generate a signed-tier HMAC-SHA256 shared key; local development only, never commit real values.
const signingKey = {
  kid: 'local-signing-1',
  secret: randomBytes(32).toString('base64url'),
};
console.log(
  `SECURE_CHANNEL_SIGNING_KEYS_JSON='${JSON.stringify([signingKey])}'`,
);
console.log(`# Node client: SECURE_CHANNEL_SIGNING_KID='${signingKey.kid}'`);
console.log(
  `# Node client: SECURE_CHANNEL_SIGNING_SECRET='${signingKey.secret}'`,
);
