import type {
  CopyValueTarget,
  LoginItemDetail,
  RawCipher,
  UnwrappedUserKey,
  VaultCoreItem,
} from './vault.js';

export type SharedProblem =
  | 'account-key'
  | 'organisation-unavailable'
  | 'organisation-key'
  | 'unknown-organisation'
  | 'unknown-protection'
  | 'not-allowed'
  | 'not-a-login'
  | 'unreadable'
  | 'closed';

export class SharedLoginError extends Error {
  constructor(readonly problem: SharedProblem) {
    super(`Shared login refused: ${problem}`);
    this.name = 'SharedLoginError';
  }
}

const todo = (): never => {
  throw new Error('Not built yet');
};

export function isSharedCipher(_cipher: RawCipher): boolean {
  return todo();
}

export class SharedLogins {
  static async open(_profile: unknown, _userKey: UnwrappedUserKey): Promise<SharedLogins> {
    return todo();
  }
  organisations(): Array<{ id: string; name: string; problem: SharedProblem | null }> {
    return todo();
  }
  async listForCore(_ciphers: RawCipher[]): Promise<VaultCoreItem[]> {
    return todo();
  }
  async detail(_cipher: RawCipher): Promise<LoginItemDetail & { organisation: string }> {
    return todo();
  }
  async value(_cipher: RawCipher, _target: CopyValueTarget): Promise<string | null> {
    return todo();
  }
  async totpKey(_cipher: RawCipher): Promise<string | null> {
    return todo();
  }
  close(): void {
    todo();
  }
}
