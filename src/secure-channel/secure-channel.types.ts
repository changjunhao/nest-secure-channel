export const SECURE_CHANNEL_PROTOCOL_VERSION = 1;
export const SECURE_CHANNEL_MESSAGE_METHOD = 'POST';
export const SECURE_CHANNEL_MESSAGE_PATH = '/v1/secure-channel/messages';

export interface ChallengeRecord {
  kid: string;
  audience: string;
  method: typeof SECURE_CHANNEL_MESSAGE_METHOD;
  path: typeof SECURE_CHANNEL_MESSAGE_PATH;
  issuedAt: number;
  expiresAt: number;
}

export interface StoredChallenge {
  key: string;
  raw: string;
  record: ChallengeRecord;
}

export interface ChallengeResponse {
  nonce: string;
  expiresAt: number;
  kid: string;
  audience: string;
  alg: 'ECDH-ES';
  enc: 'A256GCM';
}

export interface MessagePayload {
  message: string;
}

export interface MessageReceipt {
  accepted: true;
  receivedAt: string;
}
