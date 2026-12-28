export type AccountSignatureProblem =
  | 'mixed'
  | 'malformed'
  | 'algorithm'
  | 'key_id'
  | 'namespace'
  | 'content_type'
  | 'signature'
  | 'version'
  | 'public_key';

export class AccountSignatureError extends Error {
  readonly problem: AccountSignatureProblem;
  constructor(problem: AccountSignatureProblem) {
    super('The server’s proof for this account isn’t valid.');
    this.name = 'AccountSignatureError';
    this.problem = problem;
  }
}

/** Account key fields as the server sends them. Untrusted, so nothing about them is assumed. */
export interface AccountKeyFields {
  wrappedPrivateKey?: unknown;
  publicKey?: unknown;
  signedPublicKey?: unknown;
  wrappedSigningKey?: unknown;
  verifyingKey?: unknown;
  securityState?: unknown;
  securityVersion?: unknown;
}

export interface VerifiedV2Account {
  /** Standard Base64 of the verifying key, to recognise it next time. */
  verifyingKey: string;
  securityVersion: number;
}

export function verifyAccountKeys(_fields: AccountKeyFields): VerifiedV2Account | null {
  throw new Error('Not built yet');
}
