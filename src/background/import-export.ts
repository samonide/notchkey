/**
 * Background Import/Export controller wrapping `src/crypto/export.ts` and
 * `src/core/import-parsers.ts` (T2 #5).
 *
 * Security invariants:
 * - Encrypted JSON export enforces >= 12 char passphrase.
 * - Plaintext CSV export hard-refuses unless `allowPlaintextCsv === true` and reports `formulaRiskCount`.
 * - Dry-run import preview never mutates vault data and flags exact URL+user+password duplicates.
 * - Batched import commit never silently deletes existing items and reports zero secret plaintext in failures.
 */

import {
  import1PasswordCsv,
  importBitwardenCsv,
  importBitwardenJson,
  importChromeCsv,
  importLastPassCsv,
  previewImportDuplicates,
  type DuplicatePreviewResult,
  type ImportedLoginDraft,
  type ImportFormat,
} from '../core/import-parsers.js';
import {
  decryptExportJson,
  encryptExportJson,
  exportPlaintextCsv,
  type EncryptedExportEnvelope,
  type PlaintextCsvExportRow,
} from '../crypto/export.js';

export const IMPORT_DEFAULT_CONCURRENCY = 4;
export const IMPORT_MAX_CONCURRENCY = 8;

export interface ImportCommitFailure {
  index: number;
  reason: 'create_failed' | 'folder_failed';
}

export interface ImportPreviewSummary {
  format: ImportFormat;
  totalParsed: number;
  uniqueCount: number;
  duplicateCount: number;
  skippedCount: number;
  malformedCount: number;
  folders: string[];
  preview: DuplicatePreviewResult;
}

export interface ImportCommitResult {
  createdCount: number;
  skippedDuplicateCount: number;
  failedCount: number;
  folderCreatedCount: number;
  failures: ImportCommitFailure[];
}

export interface ImportExportControllerDeps {
  createFolder?(name: string): Promise<{ id: string }>;
  createItem?(item: ImportedLoginDraft, folderId: string | null): Promise<{ id: string }>;
  now?: () => number;
}

export interface ImportExportController {
  exportEncryptedJson(params: {
    payload: unknown;
    password: string;
  }): Promise<{
    envelope: EncryptedExportEnvelope;
    serialized: string;
    metadata: { format: string; version: number; byteLength: number; exportedAt: number };
  }>;
  decryptEncryptedJson(envelope: unknown, password: string): Promise<unknown>;
  exportPlaintextCsv(params: {
    rows: readonly PlaintextCsvExportRow[];
    allowPlaintextCsv: boolean;
  }): { csv: string; formulaRiskCount: number };
  previewImport(params: {
    format: ImportFormat;
    raw: string;
    existingItems?: readonly ImportedLoginDraft[];
  }): ImportPreviewSummary;
  commitImport(params: {
    preview: ImportPreviewSummary;
    includeDuplicates?: boolean;
    concurrency?: number;
  }): Promise<ImportCommitResult>;
}

function parseByFormat(format: ImportFormat, raw: string) {
  switch (format) {
    case 'bitwarden-json':
      return importBitwardenJson(raw);
    case 'bitwarden-csv':
      return importBitwardenCsv(raw);
    case 'lastpass-csv':
      return importLastPassCsv(raw);
    case 'chrome-csv':
      return importChromeCsv(raw);
    case '1password-csv':
      return import1PasswordCsv(raw);
  }
}

export function createImportExportController(
  deps: ImportExportControllerDeps = {},
): ImportExportController {
  const nowFn = deps.now ?? Date.now;

  async function exportEncryptedJson(params: { payload: unknown; password: string }) {
    const envelope = await encryptExportJson(params.payload, params.password);
    const serialized = JSON.stringify(envelope);
    return {
      envelope,
      serialized,
      metadata: {
        format: envelope.format,
        version: envelope.v,
        byteLength: new TextEncoder().encode(serialized).byteLength,
        exportedAt: nowFn(),
      },
    };
  }

  function previewImport(params: {
    format: ImportFormat;
    raw: string;
    existingItems?: readonly ImportedLoginDraft[];
  }): ImportPreviewSummary {
    const parsed = parseByFormat(params.format, params.raw);
    const preview = previewImportDuplicates(parsed.items, params.existingItems ?? []);
    return {
      format: parsed.format,
      totalParsed: parsed.items.length,
      uniqueCount: preview.unique.length,
      duplicateCount: preview.duplicateCount,
      skippedCount: parsed.skippedCount,
      malformedCount: parsed.malformedCount,
      folders: parsed.folders,
      preview,
    };
  }

  async function commitImport(params: {
    preview: ImportPreviewSummary;
    includeDuplicates?: boolean;
    concurrency?: number;
  }): Promise<ImportCommitResult> {
    if (!deps.createItem) {
      throw new Error('createItem dependency is required to commit imports');
    }
    const itemsToCreate = params.includeDuplicates
      ? [
          ...params.preview.preview.unique,
          ...params.preview.preview.duplicates.map((d) => d.item),
        ]
      : params.preview.preview.unique;
    const skippedDuplicateCount = params.includeDuplicates
      ? 0
      : params.preview.duplicateCount;

    const folderMap = new Map<string, string>();
    const failures: ImportCommitFailure[] = [];
    let folderCreatedCount = 0;

    if (deps.createFolder) {
      for (let i = 0; i < params.preview.folders.length; i++) {
        const folderName = params.preview.folders[i]!;
        try {
          const created = await deps.createFolder(folderName);
          folderMap.set(folderName, created.id);
          folderCreatedCount++;
        } catch {
          failures.push({ index: i, reason: 'folder_failed' });
        }
      }
    }

    const limit = Math.max(
      1,
      Math.min(
        IMPORT_MAX_CONCURRENCY,
        Math.floor(params.concurrency ?? IMPORT_DEFAULT_CONCURRENCY),
      ),
    );
    let cursor = 0;
    let createdCount = 0;

    const worker = async () => {
      while (true) {
        const idx = cursor++;
        if (idx >= itemsToCreate.length) return;
        const item = itemsToCreate[idx]!;
        const folderId = item.folder ? (folderMap.get(item.folder) ?? null) : null;
        try {
          await deps.createItem!(item, folderId);
          createdCount++;
        } catch {
          // Fixed non-secret reason only — never echo item passwords or upstream errors.
          failures.push({ index: idx, reason: 'create_failed' });
        }
      }
    };

    const workers: Array<Promise<void>> = [];
    const workerCount = Math.min(limit, Math.max(1, itemsToCreate.length));
    for (let i = 0; i < workerCount; i++) {
      workers.push(worker());
    }
    await Promise.all(workers);

    return {
      createdCount,
      skippedDuplicateCount,
      failedCount: failures.length,
      folderCreatedCount,
      failures,
    };
  }

  return {
    exportEncryptedJson,
    decryptEncryptedJson: (envelope, password) => decryptExportJson(envelope, password),
    exportPlaintextCsv: ({ rows, allowPlaintextCsv }) =>
      exportPlaintextCsv(rows, { allowPlaintextCsv }),
    previewImport,
    commitImport,
  };
}
