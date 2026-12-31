export const EXPECTED_LOGIN: string;
export const EXPECTED_USER_TYPE: string;
export const EXPECTED_EMAIL: string;

export interface ParsedArgs {
  dryRun: boolean;
  json: boolean;
  help: boolean;
  title?: string;
  body?: string;
  bodyFile?: string;
  base: string;
  head?: string;
}

export interface CommitRecord {
  sha: string;
  authorName: string;
  authorEmail: string;
  committerName: string;
  committerEmail: string;
  message: string;
}

export interface CheckResult {
  ok: boolean;
  detail?: string;
  reason?: string;
  nextStep?: string;
}

export interface BranchCheckResult extends CheckResult {
  status?: 'pass' | 'warn';
  warnings: string[];
}

export interface PrAuthorCheckResult extends CheckResult {
  author?: {
    login: string;
    is_bot: boolean;
  };
}

export function makeRunId(branch: string, now?: Date): string;
export function parseArgs(argv: string[]): ParsedArgs;
export function validateUser(user: unknown): CheckResult;
export function parseCommitLog(raw: string): CommitRecord[];
export function findCommitTrailerViolation(message: string): string | null;
export function validateCommits(commits: CommitRecord[], base?: string): CheckResult;
export function validateBranchState(state: {
  clean: boolean;
  head: string;
  localSha: string;
  remoteSha: string;
  dryRun: boolean;
}): BranchCheckResult;
export function validatePrAuthor(pr: unknown): PrAuthorCheckResult;
