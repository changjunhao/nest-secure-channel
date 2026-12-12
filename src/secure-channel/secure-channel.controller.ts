import {
  Body,
  Controller,
  Get,
  Header,
  HttpCode,
  Post,
  Req,
  UseFilters,
  UseGuards,
} from '@nestjs/common';
import { SkipThrottle, ThrottlerGuard } from '@nestjs/throttler';
import { NodeRequest } from '@nestjs/platform-node';
import { ChallengeService } from './challenge/challenge.service.js';
import { KeyProviderService } from './keys/key-provider.service.js';
import { secureEnvelopeSchema } from './secure-channel.schemas.js';
import type { SecureRequestEnvelope } from './secure-channel.schemas.js';
import { SecureChannelFilter } from './secure-channel.filter.js';
import { SecureChannelService } from './secure-channel.service.js';
import { SecureTransportGuard } from './secure-transport.guard.js';

@Controller('/v1/secure-channel')
@UseFilters(SecureChannelFilter)
@UseGuards(SecureTransportGuard)
export class SecureChannelController {
  constructor(
    private readonly keys: KeyProviderService,
    private readonly challenges: ChallengeService,
    private readonly channel: SecureChannelService,
  ) {}

  @Get('keys')
  @Header('Cache-Control', 'public, max-age=60')
  getKeys() {
    return this.keys.getJwks();
  }

  @Post('challenges')
  @HttpCode(200)
  @UseGuards(ThrottlerGuard)
  @SkipThrottle({ messages: true })
  @Header('Cache-Control', 'no-store')
  createChallenge() {
    return this.challenges.create();
  }

  @Post('messages')
  @HttpCode(200)
  @UseGuards(ThrottlerGuard)
  @SkipThrottle({ challenge: true })
  @Header('Cache-Control', 'no-store')
  @Header('Content-Type', 'application/jose+json')
  exchange(
    @Body({ schema: secureEnvelopeSchema }) body: SecureRequestEnvelope,
    @Req() request: NodeRequest,
  ) {
    return this.channel.exchange(body, request.url?.includes('?') ?? false);
  }
}
