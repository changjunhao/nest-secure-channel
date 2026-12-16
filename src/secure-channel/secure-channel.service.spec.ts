/*
 * 用途：用 mock 协作者验证消息交换的安全调用顺序、消费失败不加密响应，以及查询字符串在密码学处理前被拒绝。
 * Purpose: Use mocked collaborators to verify safe exchange ordering, no response encryption after consumption failure, and query-string rejection before cryptography.
 * 运行位置：Vitest 单元测试进程，不执行真实 JWE 或 Redis 操作。
 * Runtime: The Vitest unit-test process; no real JWE or Redis operations are performed.
 */
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { BusinessExampleService } from '../examples/business-example.service.js';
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

/**
 * 创建满足外层 Schema 的占位信封；真实密码学结果由 mock 提供。
 * Create a placeholder envelope satisfying the outer schema; cryptographic results are supplied by mocks.
 * @returns 可用于编排测试的请求信封。/ Request envelope suitable for orchestration tests.
 */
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
  const handleBusiness = vi.fn();
  let service: SecureChannelService;
  let stored: StoredChallenge;
  let decrypted: DecryptedRequest;

  // 重置调用顺序记录，并为一次合法交换准备默认成功的协作者。
  // Reset call-order history and configure collaborators to succeed by default for a valid exchange.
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
      { handle: handleBusiness } as unknown as BusinessExampleService,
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

  it('dispatches business payloads after consumption and before encryption', async () => {
    decrypted.payload = {
      action: 'login',
      email: 'changjunhao@meimiao.net',
      password: 'secret',
    };
    const loginResponse = {
      action: 'login',
      accessToken: 'C'.repeat(43),
      tokenType: 'Bearer',
      expiresIn: 300,
    };
    handleBusiness.mockReturnValue(loginResponse);

    await service.exchange(envelope(), false);

    expect(handleBusiness).toHaveBeenCalledWith(decrypted.payload);
    expect(encryptResponse).toHaveBeenCalledWith(loginResponse, decrypted);
    expect(consume.mock.invocationCallOrder[0]).toBeLessThan(
      handleBusiness.mock.invocationCallOrder[0],
    );
    expect(handleBusiness.mock.invocationCallOrder[0]).toBeLessThan(
      encryptResponse.mock.invocationCallOrder[0],
    );
  });

  it('rejects query strings before cryptographic processing', async () => {
    await expect(service.exchange(envelope(), true)).rejects.toMatchObject({
      status: 400,
    });
    expect(readRequestKeyId).not.toHaveBeenCalled();
  });
});
