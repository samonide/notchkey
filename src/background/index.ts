import { ext } from '../platform/ext.js';
import type { BgCoreRequest, BgRequest } from '../types/messages.js';
import { createBackgroundController } from './controller.js';
import { isAllowedSender } from './security.js';

const controller = createBackgroundController(ext);
void controller.ensureTrustedSessionAccess();

ext.runtime.onStartup?.addListener(() => {
  void controller.clearReloadMark();
});

ext.alarms.onAlarm.addListener((alarm) => {
  void controller.handleAlarm(alarm.name);
});

ext.runtime.onMessage.addListener((message, sender, sendResponse) => {
  // H4: fail-closed check — allow only our own extension ID and known extension pages.
  if (!isAllowedSender(sender, ext.runtime.id, ext.runtime.getURL(''))) {
    return false;
  }
  const req = message as BgRequest | BgCoreRequest;
  if (!req || typeof req !== 'object' || typeof req.type !== 'string') {
    return false;
  }
  // Always answer: the popup treats an empty reply as interrupted and checks the real state.
  const pending =
    req.type === 'queryCore'
      ? controller.handleCoreQuery(req)
      : controller.handleMessage(req);
  void pending.then(sendResponse, () => sendResponse(undefined));
  return true;
});
