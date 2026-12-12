import { SecureChannelClient } from './secure-channel-client.js';

const client = new SecureChannelClient({
  baseUrl: process.env.SECURE_CHANNEL_URL ?? 'http://127.0.0.1:3000',
  allowInsecureHttp: true,
});
const receipt = await client.sendMessage(
  process.argv[2] ?? 'Hello over the secure channel',
);
console.log(JSON.stringify(receipt, null, 2));
