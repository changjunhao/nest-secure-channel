import { Injectable } from '@nestjs/common';
import { FlattenedJWE } from 'jose';
import { ChallengeService } from './challenge/challenge.service.js';
import { JweCodecService } from './crypto/jwe-codec.service.js';
import { invalidEnvelope } from './secure-channel.errors.js';
import {
  secureEnvelopeSchema,
  SecureRequestEnvelope,
} from './secure-channel.schemas.js';
import { MessageReceipt } from './secure-channel.types.js';

@Injectable()
export class SecureChannelService {
  constructor(
    private readonly challenges: ChallengeService,
    private readonly codec: JweCodecService,
  ) {}

  async exchange(
    input: SecureRequestEnvelope,
    hasQueryString: boolean,
  ): Promise<FlattenedJWE> {
    if (hasQueryString) {
      throw invalidEnvelope();
    }
    const parsed = secureEnvelopeSchema.safeParse(input);
    if (!parsed.success) {
      throw invalidEnvelope();
    }

    const envelope = parsed.data;
    const kid = this.codec.readRequestKeyId(envelope);
    const challenge = await this.challenges.findValid(envelope.nonce, kid);
    const request = await this.codec.decryptRequest(envelope, challenge);
    await this.challenges.consume(challenge);
    const receipt = this.handleMessage();
    return this.codec.encryptResponse(receipt, request);
  }

  private handleMessage(): MessageReceipt {
    return { accepted: true, receivedAt: new Date().toISOString() };
  }
}
