import {
  SECURE_CHANNEL_MESSAGE_METHOD,
  SECURE_CHANNEL_MESSAGE_PATH,
} from '../secure-channel.types.js';

export interface RequestAadContext {
  audience: string;
  nonce: string;
  requestId: string;
  serverKid: string;
  responseKeyThumbprint: string;
}

export interface ResponseAadContext {
  audience: string;
  nonce: string;
  requestId: string;
}

export function createRequestAad(context: RequestAadContext): Uint8Array {
  return new TextEncoder().encode(
    JSON.stringify([
      'nest-secure-channel/request',
      1,
      context.audience,
      context.nonce,
      context.requestId,
      SECURE_CHANNEL_MESSAGE_METHOD,
      SECURE_CHANNEL_MESSAGE_PATH,
      context.serverKid,
      context.responseKeyThumbprint,
    ]),
  );
}

export function createResponseAad(context: ResponseAadContext): Uint8Array {
  return new TextEncoder().encode(
    JSON.stringify([
      'nest-secure-channel/response',
      1,
      context.audience,
      context.nonce,
      context.requestId,
      SECURE_CHANNEL_MESSAGE_METHOD,
      SECURE_CHANNEL_MESSAGE_PATH,
    ]),
  );
}

export function bytesEqual(
  actual: Uint8Array | undefined,
  expected: Uint8Array,
): boolean {
  if (!actual || actual.length !== expected.length) {
    return false;
  }
  return actual.every((value, index) => value === expected[index]);
}
