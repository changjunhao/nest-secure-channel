import { calculateJwkThumbprint, exportJWK, generateKeyPair } from 'jose';

const { privateKey } = await generateKeyPair('ECDH-ES', {
  crv: 'P-256',
  extractable: true,
});
const privateJwk = await exportJWK(privateKey);
const kid = await calculateJwkThumbprint(privateJwk, 'sha256');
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
