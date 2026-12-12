import {
  Injectable,
  OnModuleDestroy,
  OnModuleInit,
  ServiceUnavailableException,
} from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { createClient, RedisClientType } from 'redis';
import { Environment } from '../config/environment.js';

@Injectable()
export class RedisService implements OnModuleInit, OnModuleDestroy {
  private readonly client: RedisClientType;

  constructor(config: ConfigService<Environment, true>) {
    this.client = createClient({
      url: config.getOrThrow('REDIS_URL'),
      disableOfflineQueue: true,
      socket: {
        connectTimeout: 1_000,
        reconnectStrategy: (retries) => Math.min(1_000, (retries + 1) * 100),
      },
    });
    this.client.on('error', () => undefined);
  }

  getClient(): RedisClientType {
    return this.client;
  }

  async execute<T>(operation: () => Promise<T>): Promise<T> {
    try {
      return await operation();
    } catch {
      throw new ServiceUnavailableException({
        code: 'SECURE_CHANNEL_UNAVAILABLE',
        message: 'Secure channel is temporarily unavailable',
      });
    }
  }

  async onModuleInit(): Promise<void> {
    if (!this.client.isOpen) {
      try {
        await this.client.connect();
      } catch {
        throw new Error('Redis connection failed');
      }
    }
  }

  async onModuleDestroy(): Promise<void> {
    if (this.client.isOpen) {
      await this.client.close();
    }
  }
}
