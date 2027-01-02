import { ext } from '../platform/ext.js';
import { AUTOSAVE_PORT, type BgAutoSaveRequest } from '../types/autosave.js';
import { INLINE_PORT, type BgInlineRequest } from '../types/inline.js';
import { PASSKEY_PORT } from '../passkeys/protocol.js';
import {
  FILL_PORT,
  type BgCoreRequest,
  type BgGeneratorRequest,
  type BgItemRequest,
  type BgPasskeyPopupRequest,
  type BgRequest,
  type BgSaveRequest,
  type BgSaveItemsRequest,
  type BgToolRequest,
  type BgVaultOpsRequest,
} from '../types/messages.js';
import { createBackgroundController } from './controller.js';
import { BackgroundGenerator, createGeneratorAssetLoader } from './generator.js';
import { handleInstalled } from './install.js';
import { isAllowedSender } from './security.js';

const ITEM_REQUEST_TYPES = new Set([
  'getItemDetail',
  'revealItemSecret',
  'getItemTotp',
  'copyItemValue',
  'recordRecent',
  'verifyReprompt',
  'clearReprompt',
]);

const SAVE_REQUEST_TYPES = new Set([
  'openForm',
  'putDraft',
  'generateIntoDraft',
  'save',
  'checkSave',
  'saveStatus',
  'discardForm',
  'draftLostSeen',
  'draftToNew',
]);

const INLINE_REQUEST_TYPES = new Set([
  'getInlineState',
  'setInlineSettings',
  'setInlineSitePaused',
]);

const AUTOSAVE_REQUEST_TYPES = new Set([
  'getSaveNever',
  'removeSaveNever',
  'consumeAutoSaveEdit',
]);

const TOOL_REQUEST_TYPES = new Set([
  'healthAudit',
  'healthHibpCheck',
  'aliasGenerateLocal',
  'aliasSaveApiKey',
  'aliasRemoveApiKey',
  'aliasListProviders',
  'aliasCreateProvider',
  'exportEncryptedJson',
  'exportPlaintextCsv',
  'importPreview',
  'importCommit',
  'hygieneScanDuplicates',
  'hygienePreviewMerge',
  'hygieneExecuteMerge',
  'hygieneListArchived',
  'hygieneSetArchived',
  'hygieneClassifyLogins',
  'iconSet',
  'iconGet',
  'iconRemove',
  'iconQuota',
  'iconPruneOrphans',
]);

const VAULT_OPS_REQUEST_TYPES = new Set([
  'vaultTrashCipher',
  'vaultRestoreCipher',
  'vaultPermanentDeleteCipher',
  'vaultListTrash',
  'vaultListFolders',
  'vaultCreateFolder',
  'vaultRenameFolder',
  'vaultDeleteFolder',
  'vaultSetCipherMeta',
  'vaultSaveCustomFields',
  'vaultMatchItemUris',
  'vaultCreateOrgLogin',
  'vaultEditOrgLogin',
]);

const SAVE_ITEMS_REQUEST_TYPES = new Set([
  'vaultCreateItem',
  'vaultEditItem',
  'fillCardItem',
  'fillIdentityItem',
]);

const PASSKEY_REQUEST_TYPES = new Set([
  'getPasskeySettings',
  'setPasskeySettings',
  'getPendingPasskeyPrompt',
  'resolvePasskeyPrompt',
]);

const generator = new BackgroundGenerator(createGeneratorAssetLoader(ext));
const controller = createBackgroundController(ext, undefined, { generate: (options) => generator.generate(options) });
void controller.ensureTrustedSessionAccess();
void controller.resumeSaves().catch(() => {});
void controller.reconcileInlineRegistration().catch(() => {});
void controller.reconcilePasskeyRegistration().catch(() => {});
void controller.sweepAutoSavePending().catch(() => {});
void controller.syncIdleWatcher().catch(() => {});
controller.attachMenus();
controller.attachCommands();
void controller.syncMenus().catch(() => {});

ext.runtime.onInstalled?.addListener((details) => {
  handleInstalled(ext, details);
  void controller.reconcileInlineRegistration().catch(() => {});
  void controller.reconcilePasskeyRegistration().catch(() => {});
  void controller.syncMenus().catch(() => {});
});

ext.runtime.onStartup?.addListener(() => {
  void controller.clearReloadMark();
  void controller.reconcileInlineRegistration().catch(() => {});
  void controller.reconcilePasskeyRegistration().catch(() => {});
  void controller.syncMenus().catch(() => {});
});

ext.alarms.onAlarm.addListener((alarm) => {
  void controller.handleAlarm(alarm.name);
});

ext.runtime.onConnect?.addListener((port) => {
  if (port.name === FILL_PORT && isAllowedSender(port.sender, ext.runtime.id, ext.runtime.getURL(''))) {
    controller.handleFillPort(port);
  } else if (port.name === INLINE_PORT) {
    // Strictly validated (top frame, HTTP(S), tab origin match) inside handleInlinePort.
    controller.handleInlinePort(port);
  } else if (port.name === AUTOSAVE_PORT) {
    // Strictly validated (top frame, HTTP(S), tab origin match) inside handleAutoSavePort.
    controller.handleAutoSavePort(port);
  } else if (port.name === PASSKEY_PORT) {
    // Strictly validated (top frame, HTTP(S), tab origin match) inside handlePasskeyPort.
    controller.handlePasskeyPort(port);
  } else {
    port.disconnect();
  }
});

ext.runtime.onMessage.addListener((message, sender, sendResponse) => {
  // H4: fail-closed check — allow only our own extension ID and known extension pages.
  if (!isAllowedSender(sender, ext.runtime.id, ext.runtime.getURL(''))) {
    return false;
  }
  const req = message as BgRequest | BgCoreRequest | BgItemRequest | BgGeneratorRequest | BgSaveRequest;
  if (!req || typeof req !== 'object' || typeof req.type !== 'string') {
    return false;
  }
  // Always answer: the popup treats an empty reply as interrupted and checks the real state.
  const pending =
    req.type === 'queryCore'
      ? controller.handleCoreQuery(req as BgCoreRequest)
      : req.type === 'generatePassword'
        ? generator.generate((req as BgGeneratorRequest).options)
        : ITEM_REQUEST_TYPES.has(req.type)
          ? controller.handleItemMessage(req as BgItemRequest)
          : SAVE_REQUEST_TYPES.has(req.type)
            ? controller.handleSaveMessage(req as BgSaveRequest)
            : INLINE_REQUEST_TYPES.has(req.type)
              ? controller.handleInlineMessage(req as unknown as BgInlineRequest)
              : AUTOSAVE_REQUEST_TYPES.has(req.type)
                ? controller.handleAutoSaveMessage(req as unknown as BgAutoSaveRequest)
                : TOOL_REQUEST_TYPES.has(req.type)
                  ? controller.handleToolMessage(req as unknown as BgToolRequest)
                  : VAULT_OPS_REQUEST_TYPES.has(req.type)
                    ? controller.handleVaultOpsMessage(req as unknown as BgVaultOpsRequest)
                    : SAVE_ITEMS_REQUEST_TYPES.has(req.type)
                      ? controller.handleSaveItemsMessage(req as unknown as BgSaveItemsRequest)
                      : PASSKEY_REQUEST_TYPES.has(req.type)
                        ? controller.handlePasskeyMessage(req as unknown as BgPasskeyPopupRequest)
                        : controller.handleMessage(req as BgRequest);
  if (req.type === 'unlock' || req.type === 'unlockWithPin') {
    void pending.then(() => controller.resumeSaves()).catch(() => {});
  }
  void pending.then(sendResponse, () => sendResponse(undefined));
  return true;
});
