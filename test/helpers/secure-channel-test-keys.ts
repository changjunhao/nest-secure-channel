import { calculateJwkThumbprint, exportJWK, generateKeyPair, JWK } from 'jose';

export interface TestKey {
  kid: string;
  jwk: JWK & {
    kty: 'EC';
    crv: 'P-256';
    x: string;
    y: string;
    d: string;
    kid: string;
    alg: 'ECDH-ES';
    use: 'enc';
  };
}

export async function generateTestKey(): Promise<TestKey> {
  const { privateKey } = await generateKeyPair('ECDH-ES', {
    crv: 'P-256',
    extractable: true,
  });
  const exported = await exportJWK(privateKey);
  const kid = await calculateJwkThumbprint(exported, 'sha256');
  const jwk = {
    ...exported,
    kid,
    alg: 'ECDH-ES',
    use: 'enc',
  } as TestKey['jwk'];

  return { kid, jwk };
}
