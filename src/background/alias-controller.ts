/**
 * Thin background Email Alias controller composing the merged cores:
 * - `src/core/alias.ts` (`plusAddressed`, `catchAll`, `randomWordEmail`)
 * - `src/background/alias.ts` (`createProviderAlias` for `simplelogin`, `addyio`, `relay`)
 *
 * Security invariants:
 * - Local alias generation is strictly zero-network (default path).
 * - External providers require explicit `confirmedNetworkOptIn === true` AND a sealed/session API key.
 * - API keys are never stored plaintext, never returned, and never echoed in errors or logs.
 * - `reset()` wipes any in-memory session key cache on lock/sign-out/reset.
 */

import {
  catchAll,
  plusAddressed,
  randomWordEmail,
} from '../core/alias.js';
import type { RandomBytesProvider } from '../core/generator.js';
import {
  createProviderAlias,
  type AliasProvider,
  type ProviderAliasErrorReason,
} from './alias.js';

export type AliasControllerErrorCode =
  | 'network_opt_in_required'
  | 'api_key_missing'
  | ProviderAliasErrorReason;

export class AliasControllerError extends Error {
  constructor(readonly code: AliasControllerErrorCode) {
    super(code);
    this.name = 'AliasControllerError';
  }
}

export interface AliasControllerDeps {
  fetch?: typeof fetch;
  getRandomBytes?: RandomBytesProvider;
  /** Opens a sealed/session-protected API key for a provider. Must never expose plaintext at rest. */
  openApiKey?(provider: AliasProvider): Promise<string | null>;
  /** Seals and persists a provider API key (encrypted or session-only). */
  sealApiKey?(provider: AliasProvider, apiKey: string): Promise<void>;
  /** Removes a stored provider API key. */
  deleteApiKey?(provider: AliasProvider): Promise<void>;
}

export interface ProviderAliasRequest {
  provider: AliasProvider;
  confirmedNetworkOptIn: boolean;
  baseUrl?: string;
  note?: string;
  domain?: string;
  timeoutMs?: number;
}

export interface AliasController {
  generatePlus(baseEmail: string, label?: string): string;
  generateCatchAll(domain: string, prefix?: string): string;
  generateWords(domain: string, words?: number, wordlist?: readonly string[]): string;
  saveApiKey(provider: AliasProvider, apiKey: string): Promise<void>;
  removeApiKey(provider: AliasProvider): Promise<void>;
  createProviderAlias(req: ProviderAliasRequest): Promise<{ provider: AliasProvider; alias: string }>;
  reset(): void;
}

export function createAliasController(deps: AliasControllerDeps = {}): AliasController {
  const sessionKeys = new Map<AliasProvider, string>();

  async function saveApiKey(provider: AliasProvider, apiKey: string): Promise<void> {
    const clean = typeof apiKey === 'string' ? apiKey.trim() : '';
    if (!clean) {
      throw new AliasControllerError('api_key_missing');
    }
    if (deps.sealApiKey) {
      await deps.sealApiKey(provider, clean);
    } else {
      sessionKeys.set(provider, clean);
    }
  }

  async function removeApiKey(provider: AliasProvider): Promise<void> {
    sessionKeys.delete(provider);
    if (deps.deleteApiKey) {
      await deps.deleteApiKey(provider);
    }
  }

  async function resolveApiKey(provider: AliasProvider): Promise<string | null> {
    if (deps.openApiKey) {
      const opened = await deps.openApiKey(provider).catch(() => null);
      return typeof opened === 'string' && opened.trim().length > 0 ? opened.trim() : null;
    }
    return sessionKeys.get(provider) ?? null;
  }

  async function executeProviderAlias(
    req: ProviderAliasRequest,
  ): Promise<{ provider: AliasProvider; alias: string }> {
    if (!req || req.confirmedNetworkOptIn !== true) {
      throw new AliasControllerError('network_opt_in_required');
    }
    const apiKey = await resolveApiKey(req.provider);
    if (!apiKey) {
      throw new AliasControllerError('api_key_missing');
    }
    const result = await createProviderAlias(
      req.provider,
      {
        apiKey,
        baseUrl: req.baseUrl,
        note: req.note,
        domain: req.domain,
      },
      {
        optIn: true,
        fetchFn: deps.fetch,
        timeoutMs: req.timeoutMs,
      },
    );
    if (!result.ok) {
      throw new AliasControllerError(result.reason);
    }
    return { provider: result.provider, alias: result.alias };
  }

  return {
    generatePlus: (baseEmail, label) => plusAddressed(baseEmail, label, deps.getRandomBytes),
    generateCatchAll: (domain, prefix) => catchAll(domain, prefix, deps.getRandomBytes),
    generateWords: (domain, words, wordlist) =>
      randomWordEmail(domain, words, wordlist, deps.getRandomBytes),
    saveApiKey,
    removeApiKey,
    createProviderAlias: executeProviderAlias,
    reset: () => {
      sessionKeys.clear();
    },
  };
}
