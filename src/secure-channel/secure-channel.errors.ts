import { BadRequestException } from '@nestjs/common';

export function invalidChallenge(): BadRequestException {
  return new BadRequestException({
    code: 'CHALLENGE_INVALID',
    message: 'Challenge is invalid, expired, or already consumed',
  });
}

export function invalidEncryptedRequest(): BadRequestException {
  return new BadRequestException({
    code: 'INVALID_ENCRYPTED_REQUEST',
    message: 'Encrypted request could not be authenticated',
  });
}

export function invalidEnvelope(): BadRequestException {
  return new BadRequestException({
    code: 'INVALID_ENVELOPE',
    message: 'Request envelope is invalid',
  });
}
