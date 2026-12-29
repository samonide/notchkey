import { ext } from '../platform/ext.js';
import {
  FILL_PORT,
  type BgCoreRequest,
  type BgGeneratorRequest,
  type BgItemRequest,
  type BgRequest,
} from '../types/messages.js';
import { createBackgroundController } from './controller.js';
import { BackgroundGenerator, createGeneratorAssetLoader } from './generator.js';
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

const controller = createBackgroundController(ext);
const generator = new BackgroundGenerator(createGeneratorAssetLoader(ext));
void controller.ensureTrustedSessionAccess();

ext.runtime.onStartup?.addListener(() => {
  void controller.clearReloadMark();
});

ext.alarms.onAlarm.addListener((alarm) => {
  void controller.handleAlarm(alarm.name);
});

ext.runtime.onConnect?.addListener((port) => {
  if (port.name === FILL_PORT && isAllowedSender(port.sender, ext.runtime.id, ext.runtime.getURL(''))) {
    controller.handleFillPort(port);
  } else {
    port.disconnect();
  }
});

ext.runtime.onMessage.addListener((message, sender, sendResponse) => {
  // H4: fail-closed check — allow only our own extension ID and known extension pages.
  if (!isAllowedSender(sender, ext.runtime.id, ext.runtime.getURL(''))) {
    return false;
  }
  const req = message as BgRequest | BgCoreRequest | BgItemRequest | BgGeneratorRequest;
  if (!req || typeof req !== 'object' || typeof req.type !== 'string') {
    return false;
  }
  if ((req as { type: string }).type === '__spikeTiming') {
    sendResponse(controller.getLastGetStateTiming());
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
          : controller.handleMessage(req as BgRequest);
  void pending.then(sendResponse, () => sendResponse(undefined));
  return true;
});
