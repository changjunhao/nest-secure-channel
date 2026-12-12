import { beforeEach, describe, expect, it, vi } from 'vitest';
import { ChallengeService } from './challenge/challenge.service.js';
import {
  DecryptedRequest,
  JweCodecService,
} from './crypto/jwe-codec.service.js';
import {
  secureEnvelopeSchema,
  SecureRequestEnvelope,
} from './secure-channel.schemas.js';
import { SecureChannelService } from './secure-channel.service.js';
import { StoredChallenge } from './secure-channel.types.js';

function envelope(): SecureRequestEnvelope {
  return secureEnvelopeSchema.parse({
    nonce: 'A'.repeat(43),
    requestId: 'B'.repeat(22),
    responseKey: { kty: 'EC', crv: 'P-256', x: 'CA', y: 'DA' },
    jwe: {
      protected: 'AA',
      iv: 'BA',
      ciphertext: 'CA',
      tag: 'DA',
      aad: 'EA',
    },
  });
}

describe('SecureChannelService', () => {
  const findValid = vi.fn();
  const consume = vi.fn();
  const readRequestKeyId = vi.fn();
  const decryptRequest = vi.fn();
  const encryptResponse = vi.fn();
  let service: SecureChannelService;
  let stored: StoredChallenge;
  let decrypted: DecryptedRequest;

  beforeEach(() => {
    vi.clearAllMocks();
    stored = { key: 'key', raw: 'raw' } as StoredChallenge;
    decrypted = {
      payload: { message: 'secret' },
      responseContext: {
        audience: 'nest-secure-channel',
        nonce: 'A'.repeat(43),
        requestId: 'B'.repeat(22),
      },
    } as DecryptedRequest;
    findValid.mockResolvedValue(stored);
    consume.mockResolvedValue(undefined);
    readRequestKeyId.mockReturnValue('key-1');
    decryptRequest.mockResolvedValue(decrypted);
    encryptResponse.mockResolvedValue({ ciphertext: 'encrypted' });
    service = new SecureChannelService(
      { findValid, consume } as unknown as ChallengeService,
      {
        readRequestKeyId,
        decryptRequest,
        encryptResponse,
      } as unknown as JweCodecService,
    );
  });

  it('consumes only after authenticated decryption and before the response', async () => {
    await service.exchange(envelope(), false);

    expect(decryptRequest).toHaveBeenCalledWith(expect.any(Object), stored);
    expect(consume).toHaveBeenCalledWith(stored);
    expect(decryptRequest.mock.invocationCallOrder[0]).toBeLessThan(
      consume.mock.invocationCallOrder[0],
    );
    expect(consume.mock.invocationCallOrder[0]).toBeLessThan(
      encryptResponse.mock.invocationCallOrder[0],
    );
  });

  it('does not encrypt a response when atomic consumption fails', async () => {
    consume.mockRejectedValue(new Error('replay'));

    await expect(service.exchange(envelope(), false)).rejects.toThrow('replay');
    expect(encryptResponse).not.toHaveBeenCalled();
  });

  it('rejects query strings before cryptographic processing', async () => {
    await expect(service.exchange(envelope(), true)).rejects.toMatchObject({
      status: 400,
    });
    expect(readRequestKeyId).not.toHaveBeenCalled();
  });
});
