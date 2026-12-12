import { calculateJwkThumbprint, exportJWK, generateKeyPair } from 'jose';

const { privateKey } = await generateKeyPair('ECDH-ES', {
  crv: 'P-256',
  extractable: true,
});
const publicJwk = await exportJWK(privateKey);
const kid = await calculateJwkThumbprint(publicJwk, 'sha256');
const privateJwk = {
  ...publicJwk,
  d: publicJwk.d,
  kid,
  alg: 'ECDH-ES',
  use: 'enc',
};

console.log('Add these values to .env (single-line JSON):');
console.log(
  `SECURE_CHANNEL_PRIVATE_KEYS_JSON='${JSON.stringify([privateJwk])}'`,
);
console.log(`SECURE_CHANNEL_ACTIVE_KID='${kid}'`);
