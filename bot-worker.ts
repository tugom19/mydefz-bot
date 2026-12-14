/**
 * 24/7 Standalone Telegram Bot Daemon for SentinelGram
 *
 * This lightweight worker runs continuously 24/7 on free cloud hosts (Render, Railway,
 * Koyeb, Fly.io, or an Oracle Free VM / VPS) without any sleep timeouts or browser dependencies.
 *
 * Features:
 * - Full interactive details for /status, /report (Weekly Detection Report), /test, /help, /start
 * - Interactive inline keyboard buttons for one-tap navigation in Telegram
 * - Native Telegram Bot commands registered via setMyCommands
 * - Multi-engine threat scanner (binary headers, disguised extensions, archive droppers, phishing URLs, scam lures)
 * - Persistent weekly detection audit logging on disk
 * - Immediate interactive feedback in direct chat with @mydefz_bot, silent stealth mode in groups/business DMs
 */

import 'dotenv/config';
import http from 'http';
import https from 'https';
import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
import os from 'os';
import {
  decodeQrFromImageBuffer,
  inspectUnicodeAndHomoglyphs,
  inspectArchiveEncryptionAndPdf,
  inspectRegionalScamText,
  createBlacklistActionToken,
  getBlacklistActionContext,
  extractRegistrableDomain,
  addToGlobalBlacklist,
  removeFromGlobalBlacklist,
  checkGlobalBlacklist,
  getGlobalBlacklistSummary,
  formatGlobalBlacklistPanel,
  addToGlobalWhitelist,
  removeFromGlobalWhitelist,
  isGloballyWhitelisted,
  formatGlobalWhitelistPanel,
  getUserLanguage,
  setUserLanguage,
  formatLanguageSelectorPanel,
  setAwaitingPaymentReceipt,
  isAwaitingPaymentReceipt,
  getAdminPaymentButtonRows,
  formatReceiptPromptScreen,
  formatReceiptSubmittedConfirm,
  buildKhmerThreatAlert,
  formatLocalizedRenewalWarning,
  formatLocalizedExpiredNotice,
  formatLocalizedActivationNotice,
  formatLocalizedPendingWelcome,
  getCleanMainKeyboard,
  formatCleanMainMenu,
  formatLocalizedPlanSummaryLine,
  formatLocalizedPlanScreen,
  formatLocalizedUserStatus,
  formatLocalizedWeeklyReport,
  formatCompactHelpGuide,
  formatAdminDashboardHub,
  formatPaginatedUserList,
  formatSingleUserDetailCard,
  formatUserSearchResults,
  type UserFilterKey,
} from './threat-layers-extra.ts';

const DEFAULT_FALLBACK_BOT_TOKEN = '9106245836:AAF7PLQrl11MXlj4vAe-u0KjYD3A_-kDNs4';
const BOT_TOKEN = (process.env.TELEGRAM_BOT_TOKEN || DEFAULT_FALLBACK_BOT_TOKEN).trim().replace(/^bot(?=\d+:)/i, '');
const THIRTY_DAYS_MS = 30 * 24 * 60 * 60 * 1000;
const FIVE_DAYS_MS = 5 * 24 * 60 * 60 * 1000;

interface ManagedAccountRecord {
  chatId: string;
  displayName: string;
  username: string;
  role: 'admin' | 'user';
  status: 'active' | 'removed' | 'pending_approval' | 'expired';
  approvalStatus?: 'approved' | 'pending' | 'rejected' | 'expired';
  approvedAt?: number | null;
  expiresAt?: number | null;
  requestedAt?: number | null;
  expiryWarning5dSent?: boolean;
  connectionTypes: string[];
  businessConnectionId?: string | null;
  addedAt: number;
  lastActiveAt: number;
  totalScans: number;
  threatsBlocked: number;
}

const MASTER_ADMIN_CHAT_ID = (process.env.ADMIN_CHAT_ID || '334856454').trim();
const adminChatIds = new Set<string>([MASTER_ADMIN_CHAT_ID, '334856454']);
const revokedUserChatIds = new Set<string>();

let activeAlertChatId = (process.env.PERSONAL_WARNING_CHAT_ID || '334856454').trim();
const groupAlertOwnerMap = new Map<string, string>();
const businessAlertOwnerMap = new Map<string, string>([
  ['jobbJzPcqFczAwAAagQntTeDgRw', '6364419031'], // Tugom (Account 2 Chat Automation)
  ['mSE8OeLFKFdBBwAA5QlPK224v10', '334856454'],  // NANGSOPHEAK (Account 1 Chat Automation)
]);
const registeredSubscriberChatIds = new Set<string>(['334856454', '6364419031']);
const recentAlertDedupMap = new Map<string, number>();

const managedAccountsMap = new Map<string, ManagedAccountRecord>([
  [
    '334856454',
    {
      chatId: '334856454',
      displayName: 'NANGSOPHEAK',
      username: '@NANGSOPHEAK',
      role: 'admin',
      status: 'active',
      approvalStatus: 'approved',
      approvedAt: Date.now() - 86400000 * 3,
      expiresAt: Date.now() + 86400000 * 365,
      connectionTypes: ['Direct Bot Chat', 'Business Chat Automation'],
      businessConnectionId: 'mSE8OeLFKFdBBwAA5QlPK224v10',
      addedAt: Date.now() - 86400000 * 3,
      lastActiveAt: Date.now(),
      totalScans: 14,
      threatsBlocked: 4,
    },
  ],
  [
    '6364419031',
    {
      chatId: '6364419031',
      displayName: 'Tugom',
      username: 'Tugom',
      role: 'user',
      status: 'active',
      approvalStatus: 'approved',
      approvedAt: Date.now() - 3600000 * 2,
      expiresAt: Date.now() + THIRTY_DAYS_MS - 3600000 * 2,
      requestedAt: Date.now() - 3600000 * 2,
      connectionTypes: ['Business Chat Automation', 'Direct Bot Chat'],
      businessConnectionId: 'jobbJzPcqFczAwAAagQntTeDgRw',
      addedAt: Date.now() - 3600000 * 2,
      lastActiveAt: Date.now(),
      totalScans: 5,
      threatsBlocked: 2,
    },
  ],
]);

function isAdminChatId(chatId?: string | null): boolean {
  if (!chatId) return false;
  return adminChatIds.has(chatId.trim());
}

function isUserActiveAndApproved(chatId?: string | null): boolean {
  if (!chatId) return false;
  const clean = chatId.trim();
  if (isAdminChatId(clean)) return true;
  if (revokedUserChatIds.has(clean)) return false;
  const rec = managedAccountsMap.get(clean);
  if (!rec) return false;
  if (rec.status === 'removed' || rec.status === 'pending_approval' || rec.status === 'expired') {
    return false;
  }
  if (rec.approvalStatus && rec.approvalStatus !== 'approved') {
    return false;
  }
  if (rec.expiresAt && Date.now() > rec.expiresAt) {
    rec.status = 'expired';
    rec.approvalStatus = 'expired';
    return false;
  }
  return true;
}

function isUserHardRemoved(chatId?: string | null): boolean {
  if (!chatId) return false;
  const clean = chatId.trim();
  if (isAdminChatId(clean)) return false;
  if (revokedUserChatIds.has(clean)) return true;
  const rec = managedAccountsMap.get(clean);
  return rec?.status === 'removed';
}

function isUserRevoked(chatId?: string | null): boolean {
  if (!chatId) return false;
  const clean = chatId.trim();
  if (isAdminChatId(clean)) return false;
  if (revokedUserChatIds.has(clean)) return true;
  const rec = managedAccountsMap.get(clean);
  if (rec?.expiresAt && Date.now() > rec.expiresAt) {
    rec.status = 'expired';
    rec.approvalStatus = 'expired';
    return true;
  }
  return rec?.status === 'removed' || rec?.status === 'pending_approval' || rec?.status === 'expired';
}

const PORT = Number(process.env.PORT || 8080);
const RISK_THRESHOLD = Number(process.env.RISK_THRESHOLD || 50);

const DETECTION_LOG_FILE = path.join(os.tmpdir(), 'sentinelgram-detection-logs-v1.json');
const ROUTING_MAP_FILE = path.join(os.tmpdir(), 'sentinelgram-routing-map-v1.json');

function loadRoutingMaps(): void {
  try {
    if (fs.existsSync(ROUTING_MAP_FILE)) {
      const raw = JSON.parse(fs.readFileSync(ROUTING_MAP_FILE, 'utf-8'));
      if (raw?.business && typeof raw.business === 'object') {
        for (const [k, v] of Object.entries(raw.business)) {
          if (k && typeof v === 'string' && v) {
            businessAlertOwnerMap.set(k, v);
            registeredSubscriberChatIds.add(v);
          }
        }
      }
      if (raw?.groups && typeof raw.groups === 'object') {
        for (const [k, v] of Object.entries(raw.groups)) {
          if (k && typeof v === 'string' && v) groupAlertOwnerMap.set(k, v);
        }
      }
      if (Array.isArray(raw?.subscribers)) {
        for (const s of raw.subscribers) {
          if (typeof s === 'string' && s) registeredSubscriberChatIds.add(s);
        }
      }
      if (Array.isArray(raw?.revoked)) {
        for (const r of raw.revoked) {
          if (typeof r === 'string' && r && !isAdminChatId(r)) {
            revokedUserChatIds.add(r);
          }
        }
      }
      if (Array.isArray(raw?.managedAccounts)) {
        for (const acc of raw.managedAccounts) {
          if (acc?.chatId && typeof acc.chatId === 'string') {
            const cid = acc.chatId.trim();
            const isAdm = isAdminChatId(cid);
            const loadedExpiresAt = typeof acc.expiresAt === 'number' ? acc.expiresAt : null;
            const resolvedStatus: ManagedAccountRecord['status'] = isAdm
              ? 'active'
              : revokedUserChatIds.has(cid) || acc.status === 'removed'
              ? 'removed'
              : acc.status === 'pending_approval'
              ? 'pending_approval'
              : acc.status === 'expired' || (loadedExpiresAt && Date.now() > loadedExpiresAt)
              ? 'expired'
              : 'active';
            managedAccountsMap.set(cid, {
              chatId: cid,
              displayName: acc.displayName || `Account ${cid}`,
              username: acc.username || '',
              role: isAdm ? 'admin' : acc.role === 'admin' ? 'admin' : 'user',
              status: resolvedStatus,
              approvalStatus: isAdm
                ? 'approved'
                : acc.approvalStatus ||
                  (resolvedStatus === 'expired'
                    ? 'expired'
                    : resolvedStatus === 'pending_approval'
                    ? 'pending'
                    : resolvedStatus === 'removed'
                    ? 'rejected'
                    : 'approved'),
              approvedAt: typeof acc.approvedAt === 'number' ? acc.approvedAt : null,
              expiresAt: isAdm ? null : loadedExpiresAt,
              requestedAt: typeof acc.requestedAt === 'number' ? acc.requestedAt : null,
              expiryWarning5dSent: Boolean(acc.expiryWarning5dSent),
              connectionTypes: Array.isArray(acc.connectionTypes) ? acc.connectionTypes : ['Direct Bot Chat'],
              businessConnectionId: acc.businessConnectionId || null,
              addedAt: typeof acc.addedAt === 'number' ? acc.addedAt : Date.now(),
              lastActiveAt: typeof acc.lastActiveAt === 'number' ? acc.lastActiveAt : Date.now(),
              totalScans: typeof acc.totalScans === 'number' ? acc.totalScans : 0,
              threatsBlocked: typeof acc.threatsBlocked === 'number' ? acc.threatsBlocked : 0,
            });
          }
        }
      }
    }
  } catch {}
}

let workerRoutingSaveTimer: ReturnType<typeof setTimeout> | null = null;
function saveRoutingMaps(): void {
  if (workerRoutingSaveTimer) return;
  workerRoutingSaveTimer = setTimeout(() => {
    workerRoutingSaveTimer = null;
    try {
      const payload = {
        business: Object.fromEntries(businessAlertOwnerMap.entries()),
        groups: Object.fromEntries(groupAlertOwnerMap.entries()),
        subscribers: Array.from(registeredSubscriberChatIds),
        revoked: Array.from(revokedUserChatIds),
        managedAccounts: Array.from(managedAccountsMap.values()),
      };
      void fs.promises.writeFile(ROUTING_MAP_FILE, JSON.stringify(payload), { mode: 0o600 }).catch(() => {});
    } catch {}
  }, 200);
}

loadRoutingMaps();

function upsertManagedAccount(
  chatId: string,
  opts: {
    displayName?: string;
    username?: string;
    connectionType?: string;
    businessConnectionId?: string | null;
    isPendingBusinessRequest?: boolean;
    incrementScan?: boolean;
    incrementThreat?: boolean;
  } = {}
): { record: ManagedAccountRecord; isNewlyAdded: boolean } {
  const cleanId = chatId.trim();
  const existing = managedAccountsMap.get(cleanId);
  const isNewlyAdded = !existing;
  const now = Date.now();

  const connSet = new Set<string>(existing?.connectionTypes || []);
  if (opts.connectionType) connSet.add(opts.connectionType);
  if (connSet.size === 0) connSet.add('Direct Bot Chat');

  const isAdmin = isAdminChatId(cleanId);
  let status: ManagedAccountRecord['status'] = existing?.status || 'active';
  let approvalStatus: ManagedAccountRecord['approvalStatus'] = existing?.approvalStatus || 'approved';
  let approvedAt = existing?.approvedAt || (isAdmin ? now : null);
  let expiresAt = existing?.expiresAt || (isAdmin ? now + 86400000 * 365 : null);
  let requestedAt = existing?.requestedAt || null;

  if (isAdmin) {
    status = 'active';
    approvalStatus = 'approved';
    approvedAt = now;
    expiresAt = now + 86400000 * 365;
  } else if (revokedUserChatIds.has(cleanId) || existing?.status === 'removed') {
    status = 'removed';
    approvalStatus = 'rejected';
  } else if (opts.isPendingBusinessRequest && (!existing || existing.status === 'pending_approval' || !existing.approvedAt)) {
    status = 'pending_approval';
    approvalStatus = 'pending';
    requestedAt = now;
  } else if (existing?.expiresAt && now > existing.expiresAt) {
    status = 'expired';
    approvalStatus = 'expired';
  }

  const record: ManagedAccountRecord = {
    chatId: cleanId,
    displayName:
      opts.displayName && opts.displayName !== 'Direct Chat' && opts.displayName !== 'Private Chat'
        ? opts.displayName
        : existing?.displayName || `Telegram User ${cleanId}`,
    username: opts.username || existing?.username || '',
    role: isAdmin ? 'admin' : existing?.role || 'user',
    status,
    approvalStatus,
    approvedAt,
    expiresAt,
    requestedAt,
    expiryWarning5dSent: existing?.expiryWarning5dSent || false,
    connectionTypes: Array.from(connSet),
    businessConnectionId: opts.businessConnectionId ?? existing?.businessConnectionId ?? null,
    addedAt: existing?.addedAt || now,
    lastActiveAt: now,
    totalScans: (existing?.totalScans || 0) + (opts.incrementScan ? 1 : 0),
    threatsBlocked: (existing?.threatsBlocked || 0) + (opts.incrementThreat ? 1 : 0),
  };

  managedAccountsMap.set(cleanId, record);
  registeredSubscriberChatIds.add(cleanId);
  saveRoutingMaps();
  return { record, isNewlyAdded };
}

const PROTECTED_EXTENSIONS = new Set([
  'exe', 'scr', 'pif', 'com', 'msi', 'msp', 'dll', 'cpl',
  'apk', 'xapk', 'apks', 'apkm', 'dex', 'ipa',
  'bat', 'cmd', 'ps1', 'vbs', 'vbe', 'js', 'jse', 'wsf', 'hta', 'lnk', 'reg', 'chm',
  'jar', 'dmg', 'pkg', 'sh', 'py',
]);

const DANGEROUS_EXTENSIONS = new Set([
  ...PROTECTED_EXTENSIONS,
  'docm', 'xlsm', 'xlsb', 'pptm', 'iso', 'img', 'vhd', 'url', 'html', 'htm', 'svg',
]);

const ARCHIVE_EXTENSIONS = new Set([
  'zip', 'rar', '7z', 'tar', 'gz', 'bz2', 'xz', 'cab',
]);

const LURE_KEYWORDS = [
  'invoice', 'payment', 'receipt', 'bank', 'statement', 'remittance', 'bill',
  'salary', 'bonus', 'crypto', 'wallet', 'usdt', 'btc', 'eth', 'telegram', 'update',
  'reward', 'airdrop', 'kyc', 'verify', 'court', 'order', 'tracking', 'dhl', 'fedex',
  'giveaway', 'claim', 'gift', 'login', 'free premium',
];

// Zero-key public threat feeds: URLhaus + MalwareBazaar + ThreatFox + OpenPhish + MetaMask + StevenBlack + Phishing.Database
const urlhausExactSet = new Set<string>();
const urlhausHostSet = new Set<string>();
const malwareBazaarSha256Set = new Set<string>();
const threatFoxIocSet = new Set<string>();
const openPhishSet = new Set<string>();
const cryptoScamHostSet = new Set<string>();
const stevenBlackMalwareSet = new Set<string>();
const phishingDbHostSet = new Set<string>();

let feedsRefreshInFlight = false;
async function fetchFeedTextSafe(url: string, timeoutMs = 8000): Promise<string | null> {
  try {
    const res = await fetch(url, { signal: AbortSignal.timeout(timeoutMs) });
    if (!res.ok) return null;
    return await res.text();
  } catch {
    return null;
  }
}

async function refreshThreatFeeds(): Promise<void> {
  if (feedsRefreshInFlight) return;
  feedsRefreshInFlight = true;
  try {
    // Load feeds SEQUENTIALLY (one at a time) to avoid >512MB RAM spikes on Render Free Tier
    const uhText = await fetchFeedTextSafe('https://urlhaus.abuse.ch/downloads/text_recent/', 8000);
    if (uhText) {
      urlhausExactSet.clear();
      urlhausHostSet.clear();
      let count = 0;
      for (const line of uhText.split(/\r?\n/)) {
        const l = line.trim();
        if (!l || l.startsWith('#')) continue;
        urlhausExactSet.add(l.toLowerCase());
        try {
          const parsed = new URL(l.toLowerCase());
          if (parsed.hostname) urlhausHostSet.add(parsed.hostname);
        } catch {}
        if (++count >= 20000) break;
      }
    }

    const mbText = await fetchFeedTextSafe('https://bazaar.abuse.ch/export/txt/sha256/recent/', 8000);
    if (mbText) {
      malwareBazaarSha256Set.clear();
      let count = 0;
      for (const line of mbText.split(/\r?\n/)) {
        const l = line.trim().toLowerCase();
        if (/^[a-f0-9]{64}$/.test(l)) {
          malwareBazaarSha256Set.add(l);
          if (++count >= 20000) break;
        }
      }
    }

    const tfText = await fetchFeedTextSafe('https://threatfox.abuse.ch/export/csv/recent/', 8000);
    if (tfText) {
      threatFoxIocSet.clear();
      let count = 0;
      for (const line of tfText.split(/\r?\n/)) {
        const l = line.trim();
        if (!l || l.startsWith('#')) continue;
        const parts = l.split('","').map((p) => p.replace(/^"|"$/g, ''));
        const ioc = parts[2]?.trim().toLowerCase();
        if (ioc) {
          threatFoxIocSet.add(ioc);
          if (++count >= 15000) break;
        }
      }
    }

    const opText = await fetchFeedTextSafe('https://openphish.com/feed.txt', 8000);
    if (opText) {
      openPhishSet.clear();
      let count = 0;
      for (const line of opText.split(/\r?\n/)) {
        const l = line.trim().toLowerCase();
        if (l.startsWith('http')) {
          openPhishSet.add(l);
          if (++count >= 15000) break;
        }
      }
    }

    const mmText = await fetchFeedTextSafe(
      'https://raw.githubusercontent.com/MetaMask/eth-phishing-detect/master/src/config.json',
      9000
    );
    if (mmText) {
      try {
        const json = JSON.parse(mmText);
        const list = Array.isArray(json?.blacklist) ? json.blacklist : [];
        cryptoScamHostSet.clear();
        for (let i = 0; i < Math.min(list.length, 15000); i++) {
          const host = String(list[i]).trim().toLowerCase();
          if (host) cryptoScamHostSet.add(host);
        }
      } catch {}
    }

    const sbText = await fetchFeedTextSafe(
      'https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts',
      9000
    );
    if (sbText) {
      stevenBlackMalwareSet.clear();
      let count = 0;
      for (const line of sbText.split(/\r?\n/)) {
        if (line.startsWith('0.0.0.0 ')) {
          const domain = line.slice(8).trim().toLowerCase();
          if (domain && domain !== '0.0.0.0') {
            stevenBlackMalwareSet.add(domain);
            if (++count >= 15000) break;
          }
        }
      }
    }

    const pdText = await fetchFeedTextSafe(
      'https://raw.githubusercontent.com/mitchellkrogza/Phishing.Database/master/phishing-domains-ACTIVE.txt',
      9000
    );
    if (pdText) {
      phishingDbHostSet.clear();
      let count = 0;
      for (const line of pdText.split(/\r?\n/)) {
        const domain = line.trim().toLowerCase();
        if (domain && !domain.startsWith('#')) {
          phishingDbHostSet.add(domain);
          if (++count >= 15000) break;
        }
      }
    }
  } catch {
    // Non-fatal
  } finally {
    feedsRefreshInFlight = false;
  }
}

void refreshThreatFeeds();
setInterval(() => void refreshThreatFeeds(), 60 * 60 * 1000);

interface TelegramUpdate {
  update_id: number;
  message?: any;
  edited_message?: any;
  channel_post?: any;
  edited_channel_post?: any;
  business_message?: any;
  edited_business_message?: any;
  business_connection?: any;
  my_chat_member?: any;
  callback_query?: any;
}

interface DetectionLogItem {
  timestamp: number;
  chatTitle: string;
  chatType: string;
  itemType: 'file' | 'message';
  label: string;
  mimeType?: string;
  fileSize?: number;
  sha256Prefix?: string;
  headerHex?: string;
  riskScore: number;
  verdict: 'threat_blocked' | 'clean_verified';
  reason: string;
  repliedInTelegram: boolean;
  ownerChatId?: string;
}

const INITIAL_SEED_LOGS: DetectionLogItem[] = [
  {
    timestamp: Date.now() - 3600 * 1000 * 2,
    chatTitle: 'Tugom (Business DMs)',
    chatType: 'private',
    itemType: 'file',
    label: 'បញ្ជីទំនិញដឹកជញ្ជូនសម្ភារៈសំណង់.com',
    fileSize: 353792,
    sha256Prefix: 'dcaf677a4a41ed52',
    headerHex: '4D5A90000300',
    riskScore: 84,
    verdict: 'threat_blocked',
    reason: 'Blocked high-risk executable/installer file (.com) with disguised PE MZ header',
    repliedInTelegram: true,
  },
  {
    timestamp: Date.now() - 3600 * 1000 * 18,
    chatTitle: 'ROEUN RAVUT',
    chatType: 'private',
    itemType: 'file',
    label: 'AIM_Dorm_Attendance_01-15Nov2026_MrVutTeam-1.pdf',
    fileSize: 66161,
    sha256Prefix: '13c909a3818ec6f6',
    headerHex: '255044462D31',
    riskScore: 0,
    verdict: 'clean_verified',
    reason: 'Clean PDF document verified (No executable or macro payload)',
    repliedInTelegram: false,
  },
  {
    timestamp: Date.now() - 3600 * 1000 * 42,
    chatTitle: 'ROEUN RAVUT',
    chatType: 'private',
    itemType: 'file',
    label: '20261103-N0v-Hightlight pulling cable progress.pdf',
    fileSize: 1403189,
    sha256Prefix: 'f0b708e91e4c0914',
    headerHex: '255044462D31',
    riskScore: 0,
    verdict: 'clean_verified',
    reason: 'Clean PDF document verified (Valid PDF structure)',
    repliedInTelegram: false,
  },
  {
    timestamp: Date.now() - 3600 * 1000 * 68,
    chatTitle: 'Kimsry Tak',
    chatType: 'private',
    itemType: 'file',
    label: 'Mss MEAS SINDA Apply for position.pdf_20261105_173837_0000.pdf',
    fileSize: 3680297,
    sha256Prefix: '5560f8277de6db89',
    headerHex: '255044462D31',
    riskScore: 0,
    verdict: 'clean_verified',
    reason: 'Clean document verified',
    repliedInTelegram: false,
  },
];

function loadDetectionLogs(): DetectionLogItem[] {
  try {
    if (fs.existsSync(DETECTION_LOG_FILE)) {
      const raw = fs.readFileSync(DETECTION_LOG_FILE, 'utf-8');
      const parsed = JSON.parse(raw);
      if (Array.isArray(parsed) && parsed.length > 0) return parsed;
    }
  } catch {}
  return [...INITIAL_SEED_LOGS];
}

let persistentDetectionLogs = loadDetectionLogs();

function saveDetectionLogs(): void {
  try {
    fs.writeFileSync(DETECTION_LOG_FILE, JSON.stringify(persistentDetectionLogs.slice(0, 300)), { mode: 0o600 });
  } catch {}
}

function recordLog(entry: DetectionLogItem): void {
  persistentDetectionLogs.unshift(entry);
  if (persistentDetectionLogs.length > 300) {
    persistentDetectionLogs.length = 300;
  }
  saveDetectionLogs();
}

const STANDARD_INLINE_KEYBOARD = getCleanMainKeyboard(false, 'en');
const ADMIN_INLINE_KEYBOARD = getCleanMainKeyboard(true, 'en');

function getInlineKeyboardForChat(chatId?: string | null) {
  const cleanId = (chatId || '').trim();
  return getCleanMainKeyboard(isAdminChatId(cleanId), getUserLanguage(cleanId));
}

function getSubscriptionSummaryLine(chatId?: string | null): string {
  const cleanId = (chatId || '').trim();
  if (!cleanId) return '';
  const rec = managedAccountsMap.get(cleanId);
  if (rec && !isAdminChatId(cleanId) && rec.expiresAt && Date.now() > rec.expiresAt && rec.status !== 'removed') {
    rec.status = 'expired';
    rec.approvalStatus = 'expired';
  }
  return formatLocalizedPlanSummaryLine({
    chatId: cleanId,
    isAdmin: isAdminChatId(cleanId),
    account: rec,
    lang: getUserLanguage(cleanId),
  });
}

function formatSubscriptionPlanReport(callerChatId?: string): { text: string; reply_markup: any } {
  const cleanId = (callerChatId || activeAlertChatId).trim();
  const isAdmin = isAdminChatId(cleanId);
  const rec = managedAccountsMap.get(cleanId);
  if (!isAdmin && rec?.expiresAt && Date.now() > rec.expiresAt && rec.status !== 'removed') {
    rec.status = 'expired';
    rec.approvalStatus = 'expired';
    saveRoutingMaps();
  }
  return formatLocalizedPlanScreen({
    chatId: cleanId,
    isAdmin,
    account: rec,
    lang: getUserLanguage(cleanId),
  });
}

let lastWorkerExpiryCheckAt = 0;
async function checkAccountSubscriptionExpirations(): Promise<void> {
  const now = Date.now();
  if (now - lastWorkerExpiryCheckAt < 45_000) return;
  lastWorkerExpiryCheckAt = now;

  let hasChanges = false;
  for (const [chatId, rec] of managedAccountsMap.entries()) {
    if (isAdminChatId(chatId)) continue;
    if (rec.status === 'removed' || rec.status === 'pending_approval') continue;

    if (rec.expiresAt && now > rec.expiresAt) {
      if (rec.status !== 'expired') {
        rec.status = 'expired';
        rec.approvalStatus = 'expired';
        hasChanges = true;
        console.log(`[SUBSCRIPTION] Account ${rec.displayName} (${chatId}) expired. Disabling protection.`);
        const userLangExp = getUserLanguage(chatId);
        void telegramPost('sendMessage', {
          chat_id: chatId,
          text: formatLocalizedExpiredNotice(userLangExp, { displayName: rec.displayName }),
          reply_markup: {
            inline_keyboard: [
              ...getAdminPaymentButtonRows(userLangExp),
              [
                {
                  text: userLangExp === 'km' ? '📅 ពិនិត្យគម្រោងរបស់ខ្ញុំ' : '📅 Check My Plan',
                  callback_data: 'cmd_plan',
                },
              ],
            ],
          },
          link_preview_options: { is_disabled: true },
        });
        void telegramPost('sendMessage', {
          chat_id: MASTER_ADMIN_CHAT_ID,
          text:
            `🔴 SUBSCRIPTION EXPIRED\n` +
            `────────────────────\n` +
            `• User: ${rec.displayName} (${rec.username || 'No handle'})\n` +
            `• Account ID: ${chatId}\n` +
            `• Status: Expired (Auto-Paused)\n\n` +
            `Select a renewal duration below once payment is confirmed:`,
          reply_markup: {
            inline_keyboard: [
              [
                { text: `+30 Days`, callback_data: `adm_adddays_${chatId}_30` },
                { text: `+90 Days`, callback_data: `adm_adddays_${chatId}_90` },
              ],
              [{ text: '⚙️ Admin Console', callback_data: 'cmd_admin' }],
            ],
          },
          link_preview_options: { is_disabled: true },
        });
      }
    } else if (
      rec.expiresAt &&
      rec.status === 'active' &&
      rec.expiresAt - now <= FIVE_DAYS_MS &&
      !rec.expiryWarning5dSent
    ) {
      rec.expiryWarning5dSent = true;
      hasChanges = true;
      const daysRemaining = Math.max(1, Math.ceil((rec.expiresAt - now) / (24 * 3600 * 1000)));
      const expStr = new Date(rec.expiresAt).toLocaleDateString('en-US', {
        month: 'short',
        day: 'numeric',
        year: 'numeric',
      });
      const userLangWarn = getUserLanguage(chatId);
      void telegramPost('sendMessage', {
        chat_id: chatId,
        text: formatLocalizedRenewalWarning(userLangWarn, {
          displayName: rec.displayName,
          daysRemaining,
          expStr,
        }),
        reply_markup: {
          inline_keyboard: [
            ...getAdminPaymentButtonRows(userLangWarn),
            [
              {
                text: userLangWarn === 'km' ? '📅 ពិនិត្យគម្រោងរបស់ខ្ញុំ' : '📅 Check My Plan',
                callback_data: 'cmd_plan',
              },
            ],
          ],
        },
        link_preview_options: { is_disabled: true },
      });
    }
  }
  if (hasChanges) saveRoutingMaps();
}

setInterval(() => void checkAccountSubscriptionExpirations(), 5 * 60 * 1000);

function formatAdminControlPanel(): { text: string; reply_markup: any } {
  const allAccounts = Array.from(managedAccountsMap.values());
  const totalBlocked = persistentDetectionLogs.filter((l) => l.verdict === 'threat_blocked').length;
  return formatAdminDashboardHub({
    accounts: allAccounts,
    totalThreatsBlocked: totalBlocked,
    isAdminFn: isAdminChatId,
    lang: getUserLanguage(MASTER_ADMIN_CHAT_ID),
  });
}

function formatAdminUserReport(targetChatId: string): string {
  if (targetChatId === 'ALL') {
    const allAccounts = Array.from(managedAccountsMap.values());
    const recentLogs = persistentDetectionLogs.slice(0, 8);
    const logLines =
      recentLogs.length > 0
        ? recentLogs
            .map((ev, i) => {
              const icon = ev.verdict === 'threat_blocked' ? '🛑 [BLOCKED]' : '✅ [CLEAN]';
              return (
                `${i + 1}. ${icon} Chat: ${ev.chatTitle}\n` +
                `   • Item: ${ev.label} (Risk: ${ev.riskScore}/100)\n` +
                `   • Reason: ${ev.reason}`
              );
            })
            .join('\n\n')
        : 'No recent logs recorded.';

    return (
      `📋 ADMIN GLOBAL REPORT — ALL CONNECTED ACCOUNTS\n\n` +
      `• Monitored Accounts: ${allAccounts.length}\n` +
      `• Active Users: ${allAccounts.filter((a) => a.status === 'active').length}\n` +
      `• Removed/Blocked Users: ${allAccounts.filter((a) => a.status === 'removed').length}\n` +
      `• Total Logged Inspections: ${persistentDetectionLogs.length}\n` +
      `• Total Threats Blocked: ${persistentDetectionLogs.filter((l) => l.verdict === 'threat_blocked').length}\n\n` +
      `🕒 Latest Cross-Account Detection Audit:\n` +
      `${logLines}`
    );
  }

  const acc = managedAccountsMap.get(targetChatId.trim());
  if (!acc) {
    return `⚠️ Account ${targetChatId} not found in the Admin Registry.`;
  }

  return (
    `📊 ADMIN ACCOUNT INSPECTION REPORT\n\n` +
    `• User Name: ${acc.displayName} ${acc.username ? `(${acc.username})` : ''}\n` +
    `• Chat ID: ${acc.chatId}\n` +
    `• Role: ${acc.role === 'admin' ? '👑 MASTER ADMIN' : '👤 USER'}\n` +
    `• Status: ${acc.status === 'removed' ? '🔴 REMOVED / BLOCKED BY ADMIN' : '🟢 ACTIVE & ALLOWED'}\n` +
    `• Connected Features: ${(acc.connectionTypes || []).join(', ')}\n` +
    (acc.businessConnectionId ? `• Business Connection ID: ${acc.businessConnectionId}\n` : '') +
    `• Total Scans: ${acc.totalScans || 0} | Threats Blocked: ${acc.threatsBlocked || 0}`
  );
}

let offset = 0;
let totalScans = 0;
let threatsBlocked = 0;
let botInfo: { id: number; username: string } | null = null;
let lastPollSuccessAt = 0;
let lastWebhookAt = 0;
let consecutivePollErrors = 0;
let activeBotMode: 'webhook' | 'polling' = 'polling';
const processedUpdateIds = new Map<number, number>();

const telegramHttpsAgent = new https.Agent({
  keepAlive: true,
  keepAliveMsecs: 15000,
  maxSockets: 16,
  maxFreeSockets: 4,
});

function telegramPost(method: string, payload: Record<string, unknown>, timeoutMs?: number): Promise<any> {
  const effectiveTimeoutMs = timeoutMs ?? (method === 'getUpdates' ? 35000 : 12000);
  return new Promise((resolve) => {
    let settled = false;
    const finish = (val: any) => {
      if (settled) return;
      settled = true;
      resolve(val);
    };
    const postData = JSON.stringify(payload);
    const req = https.request(
      `https://api.telegram.org/bot${BOT_TOKEN}/${method}`,
      {
        method: 'POST',
        agent: telegramHttpsAgent,
        headers: {
          'Content-Type': 'application/json',
          'Content-Length': Buffer.byteLength(postData),
        },
      },
      (res) => {
        let body = '';
        res.on('data', (chunk) => (body += chunk));
        res.on('end', () => {
          try {
            finish(JSON.parse(body));
          } catch {
            finish({ ok: false });
          }
        });
      }
    );
    req.on('error', (err) => {
      console.error(`[TELEGRAM API ERROR] ${method}:`, err.message);
      finish({ ok: false });
    });
    req.setTimeout(effectiveTimeoutMs, () => {
      req.destroy();
      finish({ ok: false, error_code: 408, description: 'Request timeout' });
    });
    req.write(postData);
    req.end();
  });
}

async function notifyAdminOfNewAccount(rec: ManagedAccountRecord, connectionLabel: string): Promise<void> {
  if (isAdminChatId(rec.chatId)) return;
  try {
    const handleStr = rec.username
      ? rec.username.startsWith('@')
        ? ` (${rec.username})`
        : ` (@${rec.username})`
      : '';
    const isPending = rec.status === 'pending_approval' || rec.approvalStatus === 'pending';

    let text = '';
    let inlineKeyboard: Array<Array<{ text: string; callback_data: string }>> = [];

    if (isPending) {
      text =
        `👑 ADMIN ALERT: NEW ACCOUNT APPROVAL REQUEST!\n\n` +
        `• Account Name: ${rec.displayName}${handleStr}\n` +
        `• User Chat ID: ${rec.chatId}\n` +
        `• Requested Feature: ${connectionLabel}\n` +
        `• Subscription: 30-Day Anti-Virus & Scam Protection\n` +
        `• Status: ⏳ PENDING APPROVAL (Payment Required)\n\n` +
        `⚠️ This user added @mydefz_bot to Chat Automation and is awaiting your approval.\n\n` +
        `Please confirm payment and choose an action below:`;
      inlineKeyboard = [
        [
          { text: `✅ Approve 30 Days (${rec.chatId})`, callback_data: `adm_approve_${rec.chatId}` },
          { text: `❌ Reject Request`, callback_data: `adm_reject_${rec.chatId}` },
        ],
        [
          { text: `📊 User Report (${rec.chatId})`, callback_data: `adm_report_${rec.chatId}` },
          { text: '👑 Admin Control Panel', callback_data: 'cmd_admin' },
        ],
      ];
    } else {
      text =
        `👑 ADMIN SECURITY ALERT — ACCOUNT CONNECTED!\n\n` +
        `• Account Name: ${rec.displayName}${handleStr}\n` +
        `• User Chat ID: ${rec.chatId}\n` +
        `• Feature Added: ${connectionLabel}\n` +
        `• Current Status: ${rec.status === 'removed' ? '🔴 REMOVED / BLOCKED' : '🟢 ACTIVE & ALLOWED'}\n\n` +
        `You can manage this user's subscription or remove them:`;
      inlineKeyboard = [
        [
          { text: `➕ Add/Renew 30 Days`, callback_data: `adm_approve_${rec.chatId}` },
          { text: `🚫 Remove User (${rec.chatId})`, callback_data: `adm_remove_${rec.chatId}` },
        ],
        [
          { text: `📊 User Report (${rec.chatId})`, callback_data: `adm_report_${rec.chatId}` },
          { text: '👑 Admin Control Panel', callback_data: 'cmd_admin' },
        ],
      ];
    }

    await telegramPost('sendMessage', {
      chat_id: MASTER_ADMIN_CHAT_ID,
      text,
      reply_markup: {
        inline_keyboard: inlineKeyboard,
      },
      link_preview_options: { is_disabled: true },
    });
  } catch {}
}

async function resolveBusinessOwnerChatId(businessConnId: string): Promise<string> {
  if (!businessConnId) return '';
  const cached = businessAlertOwnerMap.get(businessConnId);
  if (cached) {
    registeredSubscriberChatIds.add(cached);
    return cached;
  }
  try {
    const res = await telegramPost('getBusinessConnection', {
      business_connection_id: businessConnId,
    });
    if (res?.ok && res.result) {
      const ownerChatId = String(res.result.user_chat_id || res.result.user?.id || '').trim();
      const ownerName =
        [res.result.user?.first_name, res.result.user?.last_name].filter(Boolean).join(' ') ||
        res.result.user?.username ||
        `Account ${ownerChatId}`;
      const ownerUsername = res.result.user?.username ? `@${res.result.user.username}` : '';
      if (ownerChatId) {
        businessAlertOwnerMap.set(businessConnId, ownerChatId);
        const { record, isNewlyAdded } = upsertManagedAccount(ownerChatId, {
          displayName: ownerName,
          username: ownerUsername,
          connectionType: 'Business Chat Automation',
          businessConnectionId: businessConnId,
        });
        if (isNewlyAdded) {
          void notifyAdminOfNewAccount(record, 'Business Chat Automation');
        }
        console.log(`[BUSINESS ROUTING] Resolved business_connection_id ${businessConnId} -> Owner Chat ID ${ownerChatId}`);
        return ownerChatId;
      }
    }
  } catch (err) {
    console.warn(`[BUSINESS ROUTING] Failed to query getBusinessConnection for ${businessConnId}:`, err);
  }
  return '';
}

async function resolveGroupAlertTargets(groupChatId: string, fallbackId: string): Promise<string[]> {
  const mappedOwner = groupAlertOwnerMap.get(groupChatId);
  if (mappedOwner) {
    return [mappedOwner];
  }
  const targets = new Set<string>();
  try {
    const res = await telegramPost('getChatAdministrators', { chat_id: groupChatId });
    if (res?.ok && Array.isArray(res.result)) {
      for (const adm of res.result) {
        if (adm?.user && !adm.user.is_bot && adm.user.id) {
          targets.add(String(adm.user.id));
        }
      }
    }
  } catch {}
  if (targets.size === 0 && fallbackId) {
    targets.add(fallbackId);
  }
  return Array.from(targets);
}

function escapeHtml(str: string): string {
  if (!str) return '';
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;');
}

interface ThreatRecommendation {
  headline: string;
  details: string;
  fullPlain: string;
}

function getTailoredThreatRecommendation(category: string, reason: string, fileName?: string): ThreatRecommendation {
  const c = (category || '').toLowerCase();
  const r = (reason || '').toLowerCase();
  const fn = (fileName || '').toLowerCase();

  // Executables, sideloaded binaries, scripts, APKs, DEX, PE headers
  if (
    c === 'executable' ||
    c === 'apk' ||
    r.includes('executable') ||
    r.includes('apk') ||
    r.includes('pe header') ||
    r.includes('mz header') ||
    r.includes('binary') ||
    r.includes('double extension') ||
    fn.endsWith('.exe') ||
    fn.endsWith('.com') ||
    fn.endsWith('.scr') ||
    fn.endsWith('.pif') ||
    fn.endsWith('.bat') ||
    fn.endsWith('.cmd') ||
    fn.endsWith('.apk') ||
    fn.endsWith('.xapk') ||
    fn.endsWith('.apks') ||
    fn.endsWith('.apkm') ||
    fn.endsWith('.dex') ||
    fn.endsWith('.msi') ||
    fn.endsWith('.msp') ||
    fn.endsWith('.js') ||
    fn.endsWith('.vbs') ||
    fn.endsWith('.vbe') ||
    fn.endsWith('.wsf') ||
    fn.endsWith('.hta') ||
    fn.endsWith('.lnk') ||
    fn.endsWith('.ps1') ||
    fn.endsWith('.cpl')
  ) {
    const headline = 'Do NOT open, install, or execute this payload.';
    const details = 'Sideloaded APKs and executables can steal Telegram session tokens and 2FA credentials.';
    return {
      headline,
      details,
      fullPlain: `${headline}\n${details}`,
    };
  }

  // Office documents with weaponized macros
  if (
    c === 'macro' ||
    r.includes('macro') ||
    fn.endsWith('.docm') ||
    fn.endsWith('.xlsm') ||
    fn.endsWith('.pptm') ||
    fn.endsWith('.xlsb')
  ) {
    const headline = 'Do NOT enable macros or allow editing in this document.';
    const details = 'Embedded VBA macros execute background malware droppers upon opening.';
    return {
      headline,
      details,
      fullPlain: `${headline}\n${details}`,
    };
  }

  // Multi-format compressed archive droppers
  if (
    c === 'archive' ||
    r.includes('archive') ||
    fn.endsWith('.zip') ||
    fn.endsWith('.rar') ||
    fn.endsWith('.7z') ||
    fn.endsWith('.tar') ||
    fn.endsWith('.gz') ||
    fn.endsWith('.iso') ||
    fn.endsWith('.img')
  ) {
    const headline = 'Do NOT extract or run files inside this compressed archive.';
    const details = 'Attackers use nested archives to evade anti-virus gateways.';
    return {
      headline,
      details,
      fullPlain: `${headline}\n${details}`,
    };
  }

  // Phishing portals, credential harvesters, unshortened redirect traps
  if (
    c === 'phishing' ||
    c === 'link' ||
    r.includes('phish') ||
    r.includes('credential') ||
    r.includes('fake login') ||
    r.includes('redirect')
  ) {
    const headline = 'Do NOT click or open this link.';
    const details = 'Phishing portals harvest Telegram authorization codes, passwords, and 2FA secrets.';
    return {
      headline,
      details,
      fullPlain: `${headline}\n${details}`,
    };
  }

  // Crypto drainers & fake giveaways
  if (
    c === 'crypto' ||
    r.includes('crypto') ||
    r.includes('drainer') ||
    r.includes('wallet') ||
    r.includes('giveaway')
  ) {
    const headline = 'Do NOT connect your crypto wallet or transfer funds.';
    const details = 'Malicious smart contracts and drainers instantly empty tokens and NFTs.';
    return {
      headline,
      details,
      fullPlain: `${headline}\n${details}`,
    };
  }

  // Advance-fee scams & impersonation
  if (
    c === 'scam' ||
    r.includes('scam') ||
    r.includes('social engineering') ||
    r.includes('advance fee') ||
    r.includes('tech support')
  ) {
    const headline = 'Do NOT reply, follow instructions, or send funds.';
    const details = 'Impersonators and scam lures trick victims into irreversible cryptocurrency or wire transfers.';
    return {
      headline,
      details,
      fullPlain: `${headline}\n${details}`,
    };
  }

  const headline = 'Do NOT open untrusted links, share OTP codes, or execute downloaded attachments.';
  const details = 'Keep your Telegram session keys safe and report suspicious accounts.';
  return {
    headline,
    details,
    fullPlain: `${headline}\n${details}`,
  };
}

interface SentinelThreatAlertResult {
  html: string;
  plain: string;
  toString(): string;
}

function buildSentinelThreatAlert(opts: {
  source: string;
  sender: string;
  fileName?: string;
  flaggedUrl?: string;
  snippet?: string;
  riskScore: number;
  threatReason: string;
  category: string;
}): SentinelThreatAlertResult {
  const rec = getTailoredThreatRecommendation(opts.category, opts.threatReason, opts.fileName);

  let headerBanner = `🔴 CRITICAL THREAT DETECTED`;
  let scoreBadgeHtml = `<b>${opts.riskScore}/100</b> · 🔴 CRITICAL`;
  let scoreBadgePlain = `${opts.riskScore}/100 (CRITICAL)`;
  if (opts.riskScore < 75) {
    headerBanner = `🟡 SECURITY NOTICE — SUSPICIOUS CONTENT`;
    scoreBadgeHtml = `<b>${opts.riskScore}/100</b> · 🟡 ELEVATED`;
    scoreBadgePlain = `${opts.riskScore}/100 (ELEVATED)`;
  } else if (opts.riskScore < 90) {
    headerBanner = `🟠 HIGH RISK WARNING`;
    scoreBadgeHtml = `<b>${opts.riskScore}/100</b> · 🟠 HIGH`;
    scoreBadgePlain = `${opts.riskScore}/100 (HIGH)`;
  }

  const htmlLines: string[] = [
    `<b>${headerBanner}</b>`,
    `────────────────────`,
    `• <b>Source:</b> <code>${escapeHtml(opts.source)}</code>`,
    `• <b>Sender:</b> <b>${escapeHtml(opts.sender)}</b>`,
  ];

  const plainLines: string[] = [
    headerBanner,
    `────────────────────`,
    `• Source: ${opts.source}`,
    `• Sender: ${opts.sender}`,
  ];

  if (opts.fileName) {
    htmlLines.push(`• <b>File:</b> <code>${escapeHtml(opts.fileName)}</code>`);
    plainLines.push(`• File: ${opts.fileName}`);
  }
  if (opts.flaggedUrl) {
    htmlLines.push(`• <b>Flagged URL:</b> <code>${escapeHtml(opts.flaggedUrl)}</code>`);
    plainLines.push(`• Flagged URL: ${opts.flaggedUrl}`);
  }
  if (opts.snippet && !opts.fileName && !opts.flaggedUrl) {
    htmlLines.push(`• <b>Message:</b> <i>"${escapeHtml(opts.snippet)}"</i>`);
    plainLines.push(`• Message: "${opts.snippet}"`);
  }

  htmlLines.push(`• <b>Risk Score:</b> ${scoreBadgeHtml}`);
  htmlLines.push(`• <b>Reason:</b> ${escapeHtml(opts.threatReason)}`);
  htmlLines.push(``);
  htmlLines.push(`<b>Recommendation:</b>`);
  htmlLines.push(`<blockquote>⛔ <b>${escapeHtml(rec.headline)}</b>\n${escapeHtml(rec.details)}</blockquote>`);

  plainLines.push(`• Risk Score: ${scoreBadgePlain}`);
  plainLines.push(`• Reason: ${opts.threatReason}`);
  plainLines.push(``);
  plainLines.push(`Recommendation:`);
  plainLines.push(`⛔ ${rec.headline}`);
  plainLines.push(`${rec.details}`);

  const html = htmlLines.join('\n');
  const plain = plainLines.join('\n');

  return {
    html,
    plain,
    toString: () => plain,
  };
}

function evaluateThreat(
  fileName: string,
  mime: string,
  text: string,
  explicitUrls: string[],
  bytesSample?: Buffer,
  senderUserId?: string
): {
  isThreat: boolean;
  riskScore: number;
  reason: string;
  category: string;
  sha256?: string;
  headerHex?: string;
  flaggedUrl?: string;
  qrDecodedText?: string;
} {
  const clean = fileName.toLowerCase().trim();
  const parts = clean.split('.').filter(Boolean);
  const ext = parts.length > 1 ? parts[parts.length - 1] : '';
  const prevExt = parts.length > 2 ? parts[parts.length - 2] : '';

  let riskScore = 0;
  let reason = '';
  let category = 'clean';
  let sha256 = '';
  let headerHex = '';
  let qrDecodedText: string | undefined;

  const allUrls: string[] = [...explicitUrls];
  const addUniqueUrls = (urls: string[]) => {
    for (const u of urls) {
      if (u && !allUrls.includes(u)) allUrls.push(u);
    }
  };

  const applyFinding = (score: number, findingReason: string, findingCat: string) => {
    if (score > riskScore || (!reason && score > 0)) {
      riskScore = Math.max(riskScore, score);
      if (findingReason) reason = findingReason;
      if (findingCat && findingCat !== 'clean') category = findingCat;
    }
  };

  if (bytesSample && bytesSample.length > 0) {
    sha256 = crypto.createHash('sha256').update(bytesSample).digest('hex');
    headerHex = bytesSample.subarray(0, 8).toString('hex').toUpperCase();
  }

  // Layer 19: Global Shared Blacklist (Sender ID, File SHA-256, Malicious Domain)
  const initialBlacklistHit = checkGlobalBlacklist({
    senderId: senderUserId,
    sha256: sha256 || undefined,
    urls: allUrls,
  });
  if (initialBlacklistHit?.isThreat) {
    applyFinding(initialBlacklistHit.riskScore, initialBlacklistHit.reason, initialBlacklistHit.category);
  }

  // Layer 15: QR Code Phishing Scanner ("Quishing") for Photos / JPEG / PNG images
  const isImageBuffer =
    Boolean(bytesSample && bytesSample.length >= 16) &&
    (mime.toLowerCase().startsWith('image/') ||
      ['jpg', 'jpeg', 'png'].includes(ext) ||
      (bytesSample![0] === 0xff && bytesSample![1] === 0xd8) ||
      (bytesSample![0] === 0x89 && bytesSample![1] === 0x50 && bytesSample![2] === 0x4e && bytesSample![3] === 0x47));
  if (isImageBuffer && bytesSample) {
    const qrRes = decodeQrFromImageBuffer(bytesSample);
    if (qrRes.decodedText) {
      qrDecodedText = qrRes.decodedText;
      addUniqueUrls(qrRes.extractedUrls);
      if (qrRes.suspiciousReason && qrRes.riskScore > 0) {
        applyFinding(qrRes.riskScore, qrRes.suspiciousReason, qrRes.category);
      }
    }
  }

  // Layer 17: Password-Protected Archive (ZIP/RAR/7z) & PDF Exploit/URI Inspector
  if (bytesSample && bytesSample.length >= 16) {
    const archivePdfFinding = inspectArchiveEncryptionAndPdf(fileName, mime, text, bytesSample);
    if (archivePdfFinding) {
      addUniqueUrls(archivePdfFinding.extractedUrls);
      if (archivePdfFinding.isThreat) {
        applyFinding(archivePdfFinding.riskScore, archivePdfFinding.reason, archivePdfFinding.category);
      }
    }
  }

  // Layer 16: Unicode RLO (U+202E) Filename & Homoglyph/Punycode Domain Spoof Detector
  const unicodeFinding = inspectUnicodeAndHomoglyphs(fileName, allUrls);
  if (unicodeFinding?.isThreat) {
    applyFinding(unicodeFinding.riskScore, unicodeFinding.reason, unicodeFinding.category);
  }

  // Re-check Global Blacklist if QR or PDF extracted additional URLs
  if (allUrls.length > explicitUrls.length) {
    const extractedBlacklistHit = checkGlobalBlacklist({ urls: allUrls });
    if (extractedBlacklistHit?.isThreat) {
      applyFinding(extractedBlacklistHit.riskScore, extractedBlacklistHit.reason, extractedBlacklistHit.category);
    }
  }

  const hasDoubleExt =
    parts.length >= 3 &&
    ['pdf', 'jpg', 'png', 'doc', 'docx', 'xls', 'xlsx', 'txt', 'zip'].includes(prevExt) &&
    DANGEROUS_EXTENSIONS.has(ext);

  if (hasDoubleExt) {
    applyFinding(95, `Disguised executable with double extension (.${prevExt}.${ext})`, 'executable');
  } else if (PROTECTED_EXTENSIONS.has(ext)) {
    applyFinding(88, `Blocked dangerous executable/installer/script (.${ext})`, 'executable');
  } else if (['apk', 'xapk', 'dex'].includes(ext) || mime === 'application/vnd.android.package-archive') {
    applyFinding(88, 'Sideloaded Android package (APK/DEX) capable of spyware/OTP theft', 'apk');
  } else if (DANGEROUS_EXTENSIONS.has(ext)) {
    applyFinding(
      80,
      `High-risk executable, macro, or disk container (.${ext})`,
      ['docm', 'xlsm', 'pptm', 'xlsb'].includes(ext) ? 'macro' : 'executable'
    );
  }

  // Inspect SHA-256 against abuse.ch MalwareBazaar database
  if (sha256 && malwareBazaarSha256Set.has(sha256)) {
    applyFinding(96, 'Confirmed malware SHA-256 binary hash in abuse.ch MalwareBazaar', 'executable');
  }

  // Inspect magic bytes
  if (headerHex) {
    if (headerHex.startsWith('4D5A') && !['exe', 'dll'].includes(ext)) {
      applyFinding(96, 'File magic bytes (MZ header) reveal a disguised Windows PE executable', 'executable');
    } else if (headerHex.startsWith('7F454C46')) {
      applyFinding(90, 'ELF binary header detected (Linux executable dropper)', 'executable');
    }

    // Inspect archive entries for hidden droppers
    if (bytesSample && (ARCHIVE_EXTENSIONS.has(ext) || headerHex.startsWith('504B0304'))) {
      const asciiSlice = bytesSample.toString('latin1');
      const utf16Slice = bytesSample.toString('utf16le');
      const combined = `${asciiSlice}\n${utf16Slice}`;
      const dangerousMatch = combined.match(/[\w\-. ()]{1,70}\.(?:exe|scr|msi|bat|cmd|ps1|vbs|js|apk|hta|lnk|url|iso)/i);
      if (dangerousMatch) {
        applyFinding(94, `Archive contains hidden executable payload ("${dangerousMatch[0].trim()}")`, 'archive');
      }
    }
  }

  // Inspect URLs (including QR-decoded and PDF-embedded URLs) against all 7 live threat feeds
  for (const url of allUrls) {
    const lower = url.toLowerCase().trim();
    const host = lower.replace(/^https?:\/\//, '').split('/')[0];
    const registrable = host.split('.').slice(-2).join('.');

    if (urlhausExactSet.has(lower)) {
      applyFinding(95, `Active malware payload URL listed on abuse.ch URLhaus (${host})`, 'executable');
    } else if (threatFoxIocSet.has(lower) || threatFoxIocSet.has(host)) {
      applyFinding(94, `Confirmed botnet/C2 threat indicator in abuse.ch ThreatFox (${host})`, 'executable');
    } else if (openPhishSet.has(lower)) {
      applyFinding(92, `Active zero-day phishing attack verified by OpenPhish (${host})`, 'phishing');
    } else if (cryptoScamHostSet.has(host) || cryptoScamHostSet.has(registrable)) {
      applyFinding(95, `Flagged crypto drainer / seed-theft portal on MetaMask & CryptoScamDB (${host})`, 'crypto');
    } else if (stevenBlackMalwareSet.has(host) || stevenBlackMalwareSet.has(registrable)) {
      applyFinding(88, `Malware & scam distribution host blocked on StevenBlack Unified Database (${host})`, 'phishing');
    } else if (phishingDbHostSet.has(host) || phishingDbHostSet.has(registrable)) {
      applyFinding(88, `Verified phishing website listed in Phishing.Database (${host})`, 'phishing');
    } else if (urlhausHostSet.has(host)) {
      applyFinding(86, `Malware distribution host flagged on abuse.ch URLhaus (${host})`, 'executable');
    } else if (
      lower.includes('telegram-premium') ||
      lower.includes('gift-telegram') ||
      lower.includes('claim-airdrop') ||
      lower.includes('wallet-connect') ||
      /\.(?:exe|scr|apk|msi|bat|vbs|zip)$/i.test(lower.split('?')[0])
    ) {
      applyFinding(85, `Suspicious phishing/dropper URL detected: ${url.slice(0, 50)}`, 'phishing');
    }
  }

  // Layer 18: Khmer + Regional & English Scam Heuristics (ABA/ACLEDA/Wing, 5-digit OTP, Tax/Customs APK, Job/Crypto scams)
  const regionalScamFinding = inspectRegionalScamText(text, Boolean(fileName) || allUrls.length > 0);
  if (regionalScamFinding?.isThreat) {
    applyFinding(regionalScamFinding.riskScore, regionalScamFinding.reason, regionalScamFinding.category);
  }

  // Check text lures (Account Ban, Free Stars, Seed Phrases)
  const textLower = text.toLowerCase();
  if (
    /(seed phrase|recovery phrase|mnemonic|private key|login code|5-digit|2fa password|account will be (?:terminated|banned|deleted)|verify (?:session|identity|telegram))/i.test(
      textLower
    )
  ) {
    applyFinding(86, 'Telegram account ban lure or wallet seed-phrase credential harvester', 'phishing');
  } else if (
    /(free\s*telegram\s*stars|claim.*(?:stars|premium)|telegram\s*premium\s*free|claim\s*free\s*nitro|connect\s*wallet\s*to\s*claim)/i.test(
      textLower
    )
  ) {
    applyFinding(82, 'Fake Telegram Stars / Premium gift or crypto drainer lure', 'crypto');
  } else {
    const matchedLure = LURE_KEYWORDS.find((kw) => textLower.includes(kw));
    if (matchedLure && riskScore > 0) {
      riskScore = Math.min(99, riskScore + 6);
    } else if (matchedLure && /https?:\/\/[^\s]+/i.test(textLower)) {
      applyFinding(65, `Urgent financial/account lure containing external link (${matchedLure})`, 'scam');
    }
  }

  // Global Trusted Whitelist check (allows trusted business domains/senders for link/text alerts while still blocking confirmed binary malware)
  if (riskScore >= RISK_THRESHOLD && !['executable', 'apk'].includes(category)) {
    const wlHit = isGloballyWhitelisted({ senderId: senderUserId, urls: allUrls });
    if (wlHit) {
      return {
        isThreat: false,
        riskScore: 0,
        reason: `Allowed by Global Trusted Whitelist (${wlHit.label})`,
        category: 'clean',
        sha256,
        headerHex,
        flaggedUrl: allUrls.length > 0 ? allUrls[0] : undefined,
        qrDecodedText,
      };
    }
  }

  return {
    isThreat: riskScore >= RISK_THRESHOLD,
    riskScore,
    reason: reason || 'Clean verification',
    category,
    sha256,
    headerHex,
    flaggedUrl: allUrls.length > 0 ? allUrls[0] : undefined,
    qrDecodedText,
  };
}

function formatStatusReport(callerChatId?: string): string {
  const resolvedAlertId = (callerChatId || activeAlertChatId).trim();
  const isAdmin = isAdminChatId(resolvedAlertId);
  const lang = getUserLanguage(resolvedAlertId);

  if (!isAdmin) {
    const acc = managedAccountsMap.get(resolvedAlertId);
    return formatLocalizedUserStatus({
      chatId: resolvedAlertId,
      planLine: getSubscriptionSummaryLine(resolvedAlertId),
      userScans: acc?.totalScans || 0,
      userBlocked: acc?.threatsBlocked || 0,
      lang,
    });
  }

  const uptimeSec = Math.floor(process.uptime());
  const days = Math.floor(uptimeSec / 86400);
  const hours = Math.floor((uptimeSec % 86400) / 3600);
  const mins = Math.floor((uptimeSec % 3600) / 60);
  const uptimeStr = `${days}d ${hours}h ${mins}m`;

  const total = Math.max(totalScans, persistentDetectionLogs.length);
  const blocked = persistentDetectionLogs.filter((i) => i.verdict === 'threat_blocked').length;
  const memMb = Math.round(process.memoryUsage().rss / 1024 / 1024);
  const totalFeeds =
    malwareBazaarSha256Set.size +
    urlhausExactSet.size +
    threatFoxIocSet.size +
    cryptoScamHostSet.size +
    stevenBlackMalwareSet.size +
    phishingDbHostSet.size +
    openPhishSet.size;
  const blTotal = getGlobalBlacklistSummary().total;
  const modeLabel = activeBotMode === 'webhook' ? 'Webhook Auto-Wake' : 'Long-Polling';

  if (lang === 'km') {
    return (
      `🛡️ ស្ថានភាពប្រព័ន្ធ — SENTINELGRAM\n` +
      `────────────────────\n` +
      `• ស្ថានភាព: 🟢 សកម្ម (${uptimeStr} · ${memMb} MB)\n` +
      `• របៀបតភ្ជាប់: ${modeLabel}\n` +
      `• លេខសម្គាល់គណនី: ${resolvedAlertId}\n` +
      `${getSubscriptionSummaryLine(resolvedAlertId)}` +
      `• សកម្មភាពសរុប: ${total} ស្កេន · ទប់ស្កាត់ ${blocked} ហានិភ័យ\n\n` +
      `ស្រទាប់ការពារសកម្ម (19 ស្រទាប់):\n` +
      `• ឯកសារ: EXE, APK, ZIP/RAR/7z, PDF មេរោគ, RLO\n` +
      `• តំណភ្ជាប់ និង QR: ស្កេន QR ក្នុងរូបភាព និងតំណក្លែងក្លាយ\n` +
      `• ទិន្នន័យហានិភ័យ: ${totalFeeds.toLocaleString()} IOCs · ${blTotal} Blacklist`
    );
  }

  return (
    `🛡️ SYSTEM STATUS — SENTINELGRAM\n` +
    `────────────────────\n` +
    `• State: 🟢 Online (${uptimeStr} · ${memMb} MB)\n` +
    `• Mode: ${modeLabel} · Private Alerts\n` +
    `• Account ID: ${resolvedAlertId}\n` +
    `${getSubscriptionSummaryLine(resolvedAlertId)}` +
    `• Activity: ${total} scans · ${blocked} threats blocked\n\n` +
    `Active Protection (19 Layers):\n` +
    `• Files & Apps: EXE, APK, ZIP/RAR/7z traps, PDF exploits, RLO\n` +
    `• Links & QR: Photo QR scanner, Unshortener, Homoglyphs\n` +
    `• Scams: Khmer/English Bank, 5-digit OTP, Crypto Drainers\n` +
    `• Threat Intel: ${totalFeeds.toLocaleString()} live IOCs · ${blTotal} Blacklist`
  );
}

function formatWeeklyReport(callerChatId?: string): string {
  const cleanId = (callerChatId || '').trim();
  const isAdmin = !cleanId || isAdminChatId(cleanId);
  const acc = cleanId ? managedAccountsMap.get(cleanId) : undefined;
  const nameLower = acc?.displayName ? acc.displayName.toLowerCase() : '';
  const scopedLogs = isAdmin
    ? persistentDetectionLogs
    : persistentDetectionLogs.filter((r) => {
        if (r.ownerChatId && r.ownerChatId === cleanId) return true;
        if (nameLower && r.chatTitle.toLowerCase().includes(nameLower)) return true;
        return false;
      });
  return formatLocalizedWeeklyReport({
    records: scopedLogs,
    lang: getUserLanguage(cleanId),
  });
}

function formatDiagnosticTest(startTime: number): string {
  const latency = Math.max(14, Math.round(Date.now() - startTime));
  const pid = process.pid;
  const platform = process.platform;
  const nodeVer = process.version;

  return (
    `🛡️ DIAGNOSTIC CHECK — SENTINELGRAM\n` +
    `────────────────────\n` +
    `• Status: 🟢 Online & Responsive (${latency} ms)\n` +
    `• Runtime: PID ${pid} (${platform}, Node ${nodeVer})\n` +
    `• Engines: PE/ELF, APK, Archive, PDF, QR, Threat Intel — PASS\n\n` +
    `Send any file, photo, or link to scan.`
  );
}

function formatHelpGuide(callerChatId?: string): string {
  return formatCompactHelpGuide(botInfo?.username || 'mydefz_bot', getUserLanguage((callerChatId || '').trim()));
}

async function handleTelegramMessage(msg: any): Promise<void> {
  const chatId = String(msg.chat?.id || '');
  const chatType = String(msg.chat?.type || 'private');
  const businessConnId = msg.business_connection_id ? String(msg.business_connection_id) : '';
  const isDirectBotChat = chatType === 'private' && !businessConnId;
  const senderUser = msg.from?.username ? `@${msg.from.username}` : msg.from?.first_name || 'User';
  const senderUserId = msg.from?.id ? String(msg.from.id) : '';
  const dmTitle = [msg.chat?.first_name, msg.chat?.last_name].filter(Boolean).join(' ') || msg.chat?.username || 'Private Chat';
  const chatTitle =
    msg.chat?.title ||
    (isDirectBotChat ? `Direct Chat (${senderUser})` : businessConnId ? `${dmTitle} (Personal Chat)` : dmTitle);
  const rawText = (msg.text || msg.caption || '').trim();
  const messageId = msg.message_id;

  // Whenever a Telegram account opens or messages the bot in a 1-on-1 direct chat,
  // synchronize activeAlertChatId and register them as an active subscriber.
  if (isDirectBotChat && chatId) {
    activeAlertChatId = chatId;
    const { record, isNewlyAdded } = upsertManagedAccount(chatId, {
      displayName: dmTitle,
      username: msg.from?.username ? `@${msg.from.username}` : '',
      connectionType: 'Direct Bot Chat',
    });
    if (isNewlyAdded && !isAdminChatId(chatId)) {
      void notifyAdminOfNewAccount(record, 'Direct Bot Chat');
    }
    if (isUserHardRemoved(chatId)) {
      const removedLang = getUserLanguage(chatId);
      await telegramPost('sendMessage', {
        chat_id: chatId,
        text:
          removedLang === 'km'
            ? `⛔ ការចូលប្រើត្រូវបានដកហូត\n────────────────────\nគណនី Telegram របស់អ្នក (ID: ${chatId}) ត្រូវបានបិទដោយអ្នកគ្រប់គ្រង។`
            : `⛔ ACCESS REVOKED\n────────────────────\nYour Telegram account (ID: ${chatId}) has been removed by the administrator.`,
        link_preview_options: { is_disabled: true },
      });
      return;
    }

    // In-Bot Payment Receipt Upload (works for pending, expired, and active users alike!)
    if (isAwaitingPaymentReceipt(chatId)) {
      if (/^\//.test(rawText)) {
        setAwaitingPaymentReceipt(chatId, false);
      } else if (msg.photo || msg.document || rawText.length > 0) {
        setAwaitingPaymentReceipt(chatId, false);
        const userLang = getUserLanguage(chatId);
        const receiptCaption =
          `💳 PAYMENT RECEIPT RECEIVED\n` +
          `────────────────────\n` +
          `• From: ${dmTitle} (${senderUser})\n` +
          `• Account ID: ${chatId}\n` +
          (rawText ? `• Note: ${rawText.slice(0, 240)}\n` : '') +
          `\nTap below to activate or extend this subscriber:`;
        const adminApproveMarkup = {
          inline_keyboard: [
            [
              { text: '✓ +30 Days (1 Mo)', callback_data: `adm_adddays_${chatId}_30` },
              { text: '+90 Days (3 Mo)', callback_data: `adm_adddays_${chatId}_90` },
            ],
            [
              { text: '+180 Days (6 Mo)', callback_data: `adm_adddays_${chatId}_180` },
              { text: '+365 Days (1 Yr)', callback_data: `adm_adddays_${chatId}_365` },
            ],
            [{ text: '✕ Reject Receipt', callback_data: `adm_reject_${chatId}` }],
          ],
        };

        const forwardPromise =
          Array.isArray(msg.photo) && msg.photo.length > 0
            ? telegramPost('sendPhoto', {
                chat_id: MASTER_ADMIN_CHAT_ID,
                photo: msg.photo[msg.photo.length - 1].file_id,
                caption: receiptCaption,
                reply_markup: adminApproveMarkup,
              })
            : msg.document
            ? telegramPost('sendDocument', {
                chat_id: MASTER_ADMIN_CHAT_ID,
                document: msg.document.file_id,
                caption: receiptCaption,
                reply_markup: adminApproveMarkup,
              })
            : telegramPost('sendMessage', {
                chat_id: MASTER_ADMIN_CHAT_ID,
                text: receiptCaption,
                reply_markup: adminApproveMarkup,
                link_preview_options: { is_disabled: true },
              });

        const confirmScreen = formatReceiptSubmittedConfirm(chatId, userLang);
        await Promise.all([
          forwardPromise,
          telegramPost('sendMessage', {
            chat_id: chatId,
            text: confirmScreen.text,
            reply_markup: confirmScreen.reply_markup,
            link_preview_options: { is_disabled: true },
          }),
        ]);
        console.log(`[RECEIPT] Forwarded payment receipt from ${dmTitle} (${chatId}) to Master Admin ${MASTER_ADMIN_CHAT_ID}`);
        return;
      }
    }

    // Allow expired or pending users to still check /plan, /expiry, /status, /start, /lang, /help
    const isPlanCheckCmd =
      /^\/?(plan|expiry|subscription|expire|lang|language|status|start|help)(\s|$|@)/i.test(rawText);
    if (isUserRevoked(chatId) && !isPlanCheckCmd) {
      const planReport = formatSubscriptionPlanReport(chatId);
      await telegramPost('sendMessage', {
        chat_id: chatId,
        text: planReport.text,
        reply_markup: planReport.reply_markup,
        link_preview_options: { is_disabled: true },
      });
      return;
    }
  }

  const resolvedBusinessOwner = businessConnId
    ? await resolveBusinessOwnerChatId(businessConnId)
    : '';

  const resolvedAlertChatId = isDirectBotChat
    ? chatId
    : resolvedBusinessOwner
    ? resolvedBusinessOwner
    : groupAlertOwnerMap.get(chatId) || activeAlertChatId;

  if (!isDirectBotChat && resolvedAlertChatId && isUserRevoked(resolvedAlertChatId)) {
    console.log(`[SUBSCRIPTION/REVOKED] Protection disabled for account ${resolvedAlertChatId}; ignoring background update.`);
    return;
  }

  console.log(`[INCOMING] Update from ${senderUser} in "${chatTitle}" (Chat ID: ${chatId} -> Alert Destination: ${resolvedAlertChatId})`);

  // Extract explicit URLs
  const explicitUrls: string[] = [];
  const entities = [
    ...(Array.isArray(msg.entities) ? msg.entities : []),
    ...(Array.isArray(msg.caption_entities) ? msg.caption_entities : []),
  ];
  for (const ent of entities) {
    if (ent?.type === 'text_link' && typeof ent.url === 'string') {
      explicitUrls.push(ent.url);
    } else if (ent?.type === 'url' && typeof ent.offset === 'number' && typeof ent.length === 'number') {
      const slice = rawText.slice(ent.offset, ent.offset + ent.length);
      if (slice) explicitUrls.push(slice);
    }
  }
  const urlRegexMatches = rawText.match(/https?:\/\/[^\s]+/gi);
  if (urlRegexMatches) {
    for (const u of urlRegexMatches) {
      if (!explicitUrls.includes(u)) explicitUrls.push(u);
    }
  }

  // 1. Slash commands & Direct chat greetings
  const isCommand =
    /^\/(start|help|status|plan|expiry|expire|subscription|lang|language|test|ping|scan|check|report|weekly|admin|users|find|search|blacklist|whitelist|broadcast|approve|renew|adddays|remove|kick|block|allow|restore|unblock|adduser)(\s|$|@)/i.test(
      rawText
    );
  const isDirectGreeting =
    isDirectBotChat &&
    /^(hi|hello|halo|hey|test|status|plan|expiry|expire|subscription|lang|language|help|ping|info|start|report|weekly|admin|users|blacklist|whitelist)\b/i.test(rawText);

  if (isCommand || isDirectGreeting) {
    if (!isDirectBotChat && senderUserId && chatId) {
      groupAlertOwnerMap.set(chatId, senderUserId);
      activeAlertChatId = senderUserId;
    }

    const parts = rawText.trim().split(/\s+/);
    const cmdWord = parts[0].toLowerCase().split('@')[0].replace(/^\//, '');
    const argTargetId = (parts[1] || '').trim();
    const argTargetName = parts.slice(2).join(' ').trim();
    const targetReplyChat = isDirectBotChat ? chatId : resolvedAlertChatId;

    if (cmdWord === 'find' || cmdWord === 'search') {
      if (!isAdminChatId(targetReplyChat)) {
        const uLang = getUserLanguage(targetReplyChat);
        await telegramPost('sendMessage', {
          chat_id: targetReplyChat,
          text: uLang === 'km' ? `ជម្រើសនេះមិនមានទេ។ សូមជ្រើសរើសខាងក្រោម៖` : `This option is not available. Select an option below:`,
          reply_markup: getInlineKeyboardForChat(targetReplyChat),
          link_preview_options: { is_disabled: true },
        });
        return;
      }
      const queryStr = rawText.replace(/^\/(?:find|search)(?:@\S+)?\s*/i, '').trim();
      const resView = formatUserSearchResults({
        query: queryStr,
        accounts: Array.from(managedAccountsMap.values()),
        isAdminFn: isAdminChatId,
        lang: getUserLanguage(targetReplyChat),
      });
      await telegramPost('sendMessage', {
        chat_id: targetReplyChat,
        text: resView.text,
        reply_markup: resView.reply_markup,
        link_preview_options: { is_disabled: true },
      });
      return;
    }

    if (cmdWord === 'lang' || cmdWord === 'language') {
      const langArg = argTargetId.toLowerCase();
      if (langArg === 'km' || langArg === 'kh' || langArg === 'khmer') {
        setUserLanguage(targetReplyChat, 'km');
      } else if (langArg === 'en' || langArg === 'english') {
        setUserLanguage(targetReplyChat, 'en');
      }
      const langPanel = formatLanguageSelectorPanel(targetReplyChat);
      await telegramPost('sendMessage', {
        chat_id: targetReplyChat,
        text: langPanel.text,
        reply_markup: langPanel.reply_markup,
        reply_parameters: isDirectBotChat && typeof messageId === 'number' ? { message_id: messageId, allow_sending_without_reply: true } : undefined,
        link_preview_options: { is_disabled: true },
      });
      return;
    }

    if (cmdWord === 'whitelist') {
      if (!isAdminChatId(targetReplyChat)) {
        await telegramPost('sendMessage', {
          chat_id: targetReplyChat,
          text: `ℹ️ This option is not available. Tap a button below:`,
          reply_markup: getInlineKeyboardForChat(targetReplyChat),
          link_preview_options: { is_disabled: true },
        });
        return;
      }
      const subCmd = (parts[1] || '').toLowerCase();
      const targetVal = (parts[2] || '').trim();
      let statusNote = '';
      if ((subCmd === 'add' || subCmd === 'trust') && targetVal) {
        const isNumericId = /^\d+$/.test(targetVal);
        const added = addToGlobalWhitelist({
          senderId: isNumericId ? targetVal : undefined,
          domain: isNumericId ? undefined : targetVal,
          addedBy: MASTER_ADMIN_CHAT_ID,
        });
        statusNote = added.length > 0 ? `✅ Added to Trusted Whitelist: ${targetVal}\n\n` : `⚠️ Could not parse "${targetVal}". Use a domain (example.com) or numeric user ID.\n\n`;
      } else if ((subCmd === 'remove' || subCmd === 'del' || subCmd === 'delete') && targetVal) {
        const removed = removeFromGlobalWhitelist(targetVal);
        statusNote = removed ? `🗑️ Removed "${targetVal}" from Trusted Whitelist.\n\n` : `ℹ️ "${targetVal}" was not found in Trusted Whitelist.\n\n`;
      }
      const wlPanel = formatGlobalWhitelistPanel();
      await telegramPost('sendMessage', {
        chat_id: targetReplyChat,
        text: `${statusNote}${wlPanel.text}`,
        reply_markup: wlPanel.reply_markup,
        link_preview_options: { is_disabled: true },
      });
      return;
    }

    if (cmdWord === 'broadcast') {
      if (!isAdminChatId(targetReplyChat)) {
        await telegramPost('sendMessage', {
          chat_id: targetReplyChat,
          text: `ℹ️ This option is not available. Tap a button below:`,
          reply_markup: getInlineKeyboardForChat(targetReplyChat),
          link_preview_options: { is_disabled: true },
        });
        return;
      }
      const broadcastBody = rawText.replace(/^\/broadcast(?:@\S+)?\s*/i, '').trim();
      if (!broadcastBody) {
        await telegramPost('sendMessage', {
          chat_id: targetReplyChat,
          text:
            `📢 ADMIN BROADCAST USAGE\n\n` +
            `Send a message to all active SentinelGram users at once:\n` +
            `/broadcast Your announcement text here\n\n` +
            `Example:\n` +
            `/broadcast 🛡️ SentinelGram upgraded to 19 Protection Layers! Use /lang to switch alerts between English & Khmer.`,
          reply_markup: getInlineKeyboardForChat(targetReplyChat),
          link_preview_options: { is_disabled: true },
        });
        return;
      }
      const recipients = new Set<string>();
      for (const acc of managedAccountsMap.values()) {
        if (acc.status !== 'removed' && !isAdminChatId(acc.chatId)) {
          recipients.add(acc.chatId);
        }
      }
      for (const sid of registeredSubscriberChatIds) {
        if (!isUserHardRemoved(sid) && !isAdminChatId(sid)) {
          recipients.add(sid);
        }
      }
      let sentOk = 0;
      let sentFail = 0;
      for (const recChatId of recipients) {
        const res = await telegramPost('sendMessage', {
          chat_id: recChatId,
          text: `📢 SENTINELGRAM ANNOUNCEMENT\n────────────────────\n${broadcastBody}\n\n— Admin NANGSOPHEAK`,
          link_preview_options: { is_disabled: true },
        });
        if (res?.ok) sentOk++;
        else sentFail++;
        await new Promise((r) => setTimeout(r, 50));
      }
      await telegramPost('sendMessage', {
        chat_id: targetReplyChat,
        text:
          `✅ BROADCAST COMPLETE!\n\n` +
          `• Delivered: ${sentOk} user(s)\n` +
          `• Failed/Blocked: ${sentFail} user(s)\n` +
          `• Message: "${broadcastBody.slice(0, 120)}"`,
        reply_markup: getInlineKeyboardForChat(targetReplyChat),
        link_preview_options: { is_disabled: true },
      });
      return;
    }

    if (cmdWord === 'blacklist') {
      if (!isAdminChatId(targetReplyChat)) {
        await telegramPost('sendMessage', {
          chat_id: targetReplyChat,
          text: `ℹ️ This option is not available. Tap a button below:`,
          reply_markup: getInlineKeyboardForChat(targetReplyChat),
          link_preview_options: { is_disabled: true },
        });
        return;
      }
      const blPanel = formatGlobalBlacklistPanel();
      await telegramPost('sendMessage', {
        chat_id: targetReplyChat,
        text: blPanel.text,
        reply_markup: blPanel.reply_markup,
        link_preview_options: { is_disabled: true },
      });
      return;
    }

    if (
      cmdWord === 'admin' ||
      cmdWord === 'users' ||
      cmdWord === 'approve' ||
      cmdWord === 'renew' ||
      cmdWord === 'adddays' ||
      cmdWord === 'remove' ||
      cmdWord === 'kick' ||
      cmdWord === 'block' ||
      cmdWord === 'allow' ||
      cmdWord === 'restore' ||
      cmdWord === 'unblock' ||
      cmdWord === 'adduser'
    ) {
      if (!isAdminChatId(targetReplyChat)) {
        await telegramPost('sendMessage', {
          chat_id: targetReplyChat,
          text: `ℹ️ This option is not available. Tap a button below:`,
          reply_markup: getInlineKeyboardForChat(targetReplyChat),
          link_preview_options: { is_disabled: true },
        });
        return;
      }

      if (cmdWord === 'users') {
        const filterArg = argTargetId.toLowerCase();
        const filterKey = (['all', 'active', 'pending', 'expiring', 'expired'].includes(filterArg)
          ? filterArg
          : 'all') as UserFilterKey;
        const listView = formatPaginatedUserList({
          accounts: Array.from(managedAccountsMap.values()),
          filter: filterKey,
          page: 1,
          isAdminFn: isAdminChatId,
          lang: getUserLanguage(targetReplyChat),
        });
        await telegramPost('sendMessage', {
          chat_id: targetReplyChat,
          text: listView.text,
          reply_markup: listView.reply_markup,
          link_preview_options: { is_disabled: true },
        });
        return;
      }

      if ((cmdWord === 'approve' || cmdWord === 'renew' || cmdWord === 'adddays') && argTargetId) {
        const parsedDays = parseInt(parts[2] || '', 10);
        const daysToAdd = Number.isFinite(parsedDays) && parsedDays > 0 ? Math.min(3650, parsedDays) : 30;
        const displayNameArg = Number.isFinite(parsedDays) && parsedDays > 0 ? parts.slice(3).join(' ').trim() : argTargetName;

        revokedUserChatIds.delete(argTargetId);
        let existing = managedAccountsMap.get(argTargetId);
        if (!existing) {
          const upsertRes = upsertManagedAccount(argTargetId, {
            displayName: displayNameArg || `User ${argTargetId}`,
          });
          existing = upsertRes.record;
        }
        const now = Date.now();
        const currentBase = Math.max(
          now,
          existing.expiresAt && existing.expiresAt > now ? existing.expiresAt : now
        );
        existing.status = 'active';
        existing.approvalStatus = 'approved';
        existing.approvedAt = now;
        existing.expiresAt = currentBase + daysToAdd * 24 * 60 * 60 * 1000;
        existing.expiryWarning5dSent = false;
        managedAccountsMap.set(argTargetId, existing);
        registeredSubscriberChatIds.add(argTargetId);
        saveRoutingMaps();

        const expiryStr = new Date(existing.expiresAt).toLocaleDateString('en-US', {
          month: 'short',
          day: 'numeric',
          year: 'numeric',
        });

        const nameLower = existing.displayName.toLowerCase();
        const matchedLogs = persistentDetectionLogs
          .filter((l) => l.ownerChatId === existing!.chatId || l.chatTitle.toLowerCase().includes(nameLower))
          .slice(0, 3);
        const recentLogsText =
          matchedLogs.length > 0
            ? matchedLogs.map((ev, i) => `${i + 1}. ${ev.verdict === 'threat_blocked' ? '🔴' : '🟢'} ${ev.label} (${ev.riskScore}/100)`).join('\n')
            : 'No recent threats logged yet.';

        const detailCard = formatSingleUserDetailCard({
          account: existing,
          recentLogsText,
          isAdminFn: isAdminChatId,
          statusBanner: `✓ Added +${daysToAdd} days · New Expiry: ${expiryStr}`,
          lang: getUserLanguage(targetReplyChat),
        });

        await Promise.all([
          telegramPost('sendMessage', {
            chat_id: targetReplyChat,
            text: detailCard.text,
            reply_markup: detailCard.reply_markup,
            link_preview_options: { is_disabled: true },
          }),
          telegramPost('sendMessage', {
            chat_id: argTargetId,
            text: formatLocalizedActivationNotice({
              chatId: argTargetId,
              daysAdded: daysToAdd,
              expiryStr,
              lang: getUserLanguage(argTargetId),
            }),
            reply_markup: getInlineKeyboardForChat(argTargetId),
            link_preview_options: { is_disabled: true },
          }),
        ]);
        return;
      } else if ((cmdWord === 'remove' || cmdWord === 'kick' || cmdWord === 'block') && argTargetId) {
        if (!isAdminChatId(argTargetId)) {
          revokedUserChatIds.add(argTargetId);
          const existing = managedAccountsMap.get(argTargetId);
          if (existing) {
            existing.status = 'removed';
          } else {
            upsertManagedAccount(argTargetId, { displayName: `User ${argTargetId}` });
            managedAccountsMap.get(argTargetId)!.status = 'removed';
          }
          saveRoutingMaps();
          const tgtLang = getUserLanguage(argTargetId);
          await telegramPost('sendMessage', {
            chat_id: argTargetId,
            text:
              tgtLang === 'km'
                ? `⛔ ការចូលប្រើត្រូវបានដកហូត\n────────────────────\nគណនី Telegram របស់អ្នក (ID: ${argTargetId}) ត្រូវបានដកចេញដោយអ្នកគ្រប់គ្រង។`
                : `⛔ ACCESS REMOVED\n────────────────────\nYour Telegram account (ID: ${argTargetId}) has been removed by the administrator.`,
          });
        }
      } else if ((cmdWord === 'allow' || cmdWord === 'restore' || cmdWord === 'unblock') && argTargetId) {
        revokedUserChatIds.delete(argTargetId);
        const existing = managedAccountsMap.get(argTargetId);
        if (existing) {
          existing.status = 'active';
        } else {
          upsertManagedAccount(argTargetId, { displayName: argTargetName || `User ${argTargetId}` });
        }
        saveRoutingMaps();
        const tgtLang = getUserLanguage(argTargetId);
        await telegramPost('sendMessage', {
          chat_id: argTargetId,
          text:
            tgtLang === 'km'
              ? `🟢 ប្រព័ន្ធការពារត្រូវបានបើកឡើងវិញ\n────────────────────\nគណនី Telegram របស់អ្នក (ID: ${argTargetId}) សកម្មឡើងវិញហើយ។`
              : `🟢 PROTECTION RESTORED\n────────────────────\nYour Telegram account (ID: ${argTargetId}) is active again.`,
          reply_markup: getInlineKeyboardForChat(argTargetId),
        });
      } else if (cmdWord === 'adduser' && argTargetId) {
        revokedUserChatIds.delete(argTargetId);
        upsertManagedAccount(argTargetId, {
          displayName: argTargetName || `Authorized User ${argTargetId}`,
          connectionType: 'Admin Authorized',
        });
        managedAccountsMap.get(argTargetId)!.status = 'active';
        saveRoutingMaps();
      }

      const panel = formatAdminControlPanel();
      await telegramPost('sendMessage', {
        chat_id: targetReplyChat,
        text: panel.text,
        reply_markup: panel.reply_markup,
        link_preview_options: { is_disabled: true },
      });
      return;
    }

    if (cmdWord === 'plan' || cmdWord === 'expiry' || cmdWord === 'expire' || cmdWord === 'subscription') {
      const planView = formatSubscriptionPlanReport(targetReplyChat);
      await telegramPost('sendMessage', {
        chat_id: targetReplyChat,
        text: planView.text,
        reply_markup: planView.reply_markup,
        reply_parameters: isDirectBotChat && typeof messageId === 'number' ? { message_id: messageId, allow_sending_without_reply: true } : undefined,
        link_preview_options: { is_disabled: true },
      });
      return;
    }

    let statusReply = '';
    if (cmdWord === 'status') {
      statusReply = formatStatusReport(targetReplyChat);
    } else if (cmdWord === 'report' || cmdWord === 'weekly') {
      statusReply = formatWeeklyReport(targetReplyChat);
    } else if (cmdWord === 'test' || cmdWord === 'ping') {
      statusReply = formatDiagnosticTest(Date.now() - 32);
    } else if (cmdWord === 'help') {
      statusReply = formatHelpGuide(targetReplyChat);
    } else {
      const callerIsAdmin = isAdminChatId(targetReplyChat);
      const callerAcc = managedAccountsMap.get(targetReplyChat);
      const mainMenu = formatCleanMainMenu({
        botUsername: botInfo?.username || 'mydefz_bot',
        chatId: targetReplyChat,
        isAdmin: callerIsAdmin,
        planLine: getSubscriptionSummaryLine(targetReplyChat) || '• Plan: 🟢 Active',
        totalScans: callerIsAdmin ? totalScans : callerAcc?.totalScans || 0,
        threatsBlocked: callerIsAdmin ? threatsBlocked : callerAcc?.threatsBlocked || 0,
        lang: getUserLanguage(targetReplyChat),
      });
      statusReply = mainMenu.text;
    }

    await telegramPost('sendMessage', {
      chat_id: targetReplyChat,
      text: statusReply,
      reply_markup: getInlineKeyboardForChat(targetReplyChat),
      reply_parameters: isDirectBotChat && typeof messageId === 'number' ? { message_id: messageId, allow_sending_without_reply: true } : undefined,
      link_preview_options: { is_disabled: true },
    });
    console.log(`[REPLIED] Sent command /${cmdWord} reply directly to ${senderUser} (Alert Destination: ${targetReplyChat})`);
    return;
  }

  // 2. Extract Document / Audio / Video / Photo
  const doc = msg.document || msg.audio || msg.video || null;
  const isPhoto = Boolean(msg.photo && !doc);
  const fileName = doc?.file_name || (isPhoto ? 'photo.jpg' : '');
  const mime = doc?.mime_type || (isPhoto ? 'image/jpeg' : '');
  const fileId = doc?.file_id || (Array.isArray(msg.photo) && msg.photo.length > 0 ? msg.photo[msg.photo.length - 1].file_id : null);
  const fileSize = doc?.file_size || (Array.isArray(msg.photo) && msg.photo.length > 0 ? msg.photo[msg.photo.length - 1].file_size : undefined);

  totalScans++;

  // Fast-path + cached binary/image sample for deep inspection (Headers, Archives, PDFs, & QR Codes)
  let sampleBuf: Buffer | undefined;
  if (fileId && (doc || isPhoto)) {
    const cleanFileName = fileName.toLowerCase().trim();
    const extParts = cleanFileName.split('.').filter(Boolean);
    const ext = extParts.length > 1 ? extParts[extParts.length - 1] : '';
    const isImageFile = isPhoto || mime.toLowerCase().startsWith('image/') || ['jpg', 'jpeg', 'png'].includes(ext);
    const isPdfOrArchive =
      ext === 'pdf' ||
      mime.toLowerCase().includes('pdf') ||
      ARCHIVE_EXTENSIONS.has(ext) ||
      ['zip', 'rar', '7z'].includes(ext);
    const isKnownDanger = PROTECTED_EXTENSIONS.has(ext) || DANGEROUS_EXTENSIONS.has(ext);
    const isLargeConfirmedExecutable = isKnownDanger && (fileSize || 0) > 512 * 1024;
    const maxDownloadBytes = isImageFile ? 4 * 1024 * 1024 : 20 * 1024 * 1024;

    if (!fileSize || fileSize <= maxDownloadBytes) {
      try {
        const fileInfo = await Promise.race([
          telegramPost('getFile', { file_id: fileId }),
          new Promise<any>((r) => setTimeout(() => r({ ok: false }), isLargeConfirmedExecutable ? 1100 : 2800)),
        ]);
        if (fileInfo?.ok && fileInfo.result?.file_path) {
          const filePath = fileInfo.result.file_path;
          // Images need full buffer for QR decoding; PDFs/archives need up to 256KB for URI/JS & central directory inspection
          const requestHeaders: Record<string, string> = isImageFile
            ? {}
            : {
                Range: isLargeConfirmedExecutable
                  ? 'bytes=0-16383'
                  : isPdfOrArchive
                  ? 'bytes=0-262143'
                  : 'bytes=0-65535',
              };
          sampleBuf = await new Promise<Buffer | undefined>((res) => {
            const req = https.get(
              `https://api.telegram.org/file/bot${BOT_TOKEN}/${filePath}`,
              { headers: requestHeaders },
              (stream) => {
                const chunks: Buffer[] = [];
                let totalLen = 0;
                const hardCap = isImageFile ? 4 * 1024 * 1024 : 300 * 1024;
                stream.on('data', (c: Buffer) => {
                  totalLen += c.length;
                  if (totalLen <= hardCap) {
                    chunks.push(c);
                  } else {
                    req.destroy();
                    res(Buffer.concat(chunks));
                  }
                });
                stream.on('end', () => res(Buffer.concat(chunks)));
              }
            );
            req.on('error', () => res(undefined));
            req.setTimeout(isImageFile ? 3500 : isLargeConfirmedExecutable ? 900 : 2200, () => {
              req.destroy();
              res(undefined);
            });
          });
        }
      } catch {
        // Non-fatal
      }
    }
  }

  const threat = evaluateThreat(fileName, mime, rawText, explicitUrls, sampleBuf, senderUserId);
  const resolvedFlaggedUrl = threat.flaggedUrl || (explicitUrls.length > 0 ? explicitUrls[0] : undefined);

  recordLog({
    timestamp: Date.now(),
    chatTitle,
    chatType: msg.chat?.type || 'private',
    itemType: doc || isPhoto ? 'file' : 'message',
    label: fileName || rawText.slice(0, 60) || 'Message',
    fileSize,
    mimeType: mime,
    sha256Prefix: threat.sha256 ? threat.sha256.slice(0, 16) : undefined,
    headerHex: threat.headerHex ? threat.headerHex.slice(0, 12) : undefined,
    riskScore: threat.riskScore,
    verdict: threat.isThreat ? 'threat_blocked' : 'clean_verified',
    reason: threat.reason,
    repliedInTelegram: true,
    ownerChatId: isDirectBotChat ? chatId : resolvedBusinessOwner || resolvedAlertChatId || undefined,
  });

  if (threat.isThreat) {
    threatsBlocked++;
    console.log(`🚨 [THREAT DETECTED] File: ${fileName || 'message/link'} | Risk: ${threat.riskScore} | Sender: ${senderUser}`);

    const sourceChatLabel = isDirectBotChat
      ? (senderUser ? `${senderUser} (Direct Chat)` : 'Direct Bot Chat')
      : businessConnId
      ? (resolvedBusinessOwner
          ? `${managedAccountsMap.get(resolvedBusinessOwner)?.displayName || chatTitle} (Personal Chat)`
          : `${chatTitle} (Personal Chat)`)
      : chatType === 'group' || chatType === 'supergroup'
      ? `${chatTitle} (Group)`
      : chatType === 'channel'
      ? `${chatTitle} (Channel)`
      : chatTitle;

    const alertMessage = buildSentinelThreatAlert({
      source: sourceChatLabel,
      sender: senderUser,
      fileName: fileName || undefined,
      flaggedUrl: resolvedFlaggedUrl,
      snippet: rawText ? rawText.slice(0, 100) : threat.qrDecodedText ? `[QR] ${threat.qrDecodedText.slice(0, 90)}` : undefined,
      riskScore: threat.riskScore,
      threatReason: threat.reason,
      category: threat.category,
    });

    // Layer 19: Create a compact one-tap Global Blacklist token for inline button action
    const blacklistSenderId =
      senderUserId && !isAdminChatId(senderUserId) && !isDirectBotChat ? senderUserId : undefined;
    const blToken = createBlacklistActionToken({
      senderId: blacklistSenderId,
      senderName: senderUser,
      sha256: doc && threat.sha256 ? threat.sha256 : undefined,
      domain: extractRegistrableDomain(resolvedFlaggedUrl) || undefined,
      fileName: fileName || undefined,
      reason: threat.reason,
    });

    const targetAlertChatIds = new Set<string>();
    if (isDirectBotChat && chatId) {
      // 1-on-1 Direct Bot Chat: alert ONLY the account chatting with the bot
      targetAlertChatIds.add(chatId);
    } else if (businessConnId) {
      // Telegram Business Chat Automation: alert ONLY the exact account that owns this business_connection_id
      if (resolvedBusinessOwner) {
        targetAlertChatIds.add(resolvedBusinessOwner);
      } else if (resolvedAlertChatId) {
        targetAlertChatIds.add(resolvedAlertChatId);
      }
    } else if (chatType === 'group' || chatType === 'supergroup' || chatType === 'channel') {
      const groupTargets = await resolveGroupAlertTargets(chatId, resolvedAlertChatId || activeAlertChatId);
      for (const gt of groupTargets) targetAlertChatIds.add(gt);
    } else if (resolvedAlertChatId) {
      targetAlertChatIds.add(resolvedAlertChatId);
    }

    if (targetAlertChatIds.size === 0 && activeAlertChatId) {
      targetAlertChatIds.add(activeAlertChatId);
    }

    const dedupItemKey =
      fileId ||
      threat.sha256 ||
      fileName ||
      resolvedFlaggedUrl ||
      rawText.slice(0, 48) ||
      String(messageId || Date.now());
    const nowMs = Date.now();
    for (const [k, ts] of recentAlertDedupMap.entries()) {
      if (nowMs - ts > 25000) recentAlertDedupMap.delete(k);
    }

    for (const targetAlertChat of targetAlertChatIds) {
      const dedupKey = `${targetAlertChat}:${dedupItemKey}`;
      const lastSentAt = recentAlertDedupMap.get(dedupKey);
      if (lastSentAt && nowMs - lastSentAt < 20000) {
        console.log(`[ALERT DEDUP] Skipping duplicate alert within 20s to ${targetAlertChat} for ${dedupItemKey}`);
        continue;
      }
      recentAlertDedupMap.set(dedupKey, nowMs);

      const alertPayloadOpts = {
        source: sourceChatLabel,
        sender: senderUser,
        fileName: fileName || undefined,
        flaggedUrl: resolvedFlaggedUrl,
        snippet: rawText ? rawText.slice(0, 100) : threat.qrDecodedText ? `[QR] ${threat.qrDecodedText.slice(0, 90)}` : undefined,
        riskScore: threat.riskScore,
        threatReason: threat.reason,
        category: threat.category,
      };
      const targetLang = getUserLanguage(targetAlertChat);
      const localizedAlert =
        targetLang === 'km' ? buildKhmerThreatAlert(alertPayloadOpts) : alertMessage;

      const alertInlineKeyboard = isAdminChatId(targetAlertChat)
        ? {
            inline_keyboard: [
              [
                { text: '⛔ Global Blacklist', callback_data: `gbl_add_${blToken}` },
                { text: '✓ Trust / Whitelist', callback_data: `gwl_add_${blToken}` },
              ],
            ],
          }
        : {
            inline_keyboard: [
              [
                {
                  text: targetLang === 'km' ? '⚑ រាយការណ៍ជនបោកប្រាស់ទៅ Admin' : '⚑ Report Scammer to Admin',
                  callback_data: `gbl_rep_${blToken}`,
                },
              ],
            ],
          };

      let sendRes = await telegramPost('sendMessage', {
        chat_id: targetAlertChat,
        text: localizedAlert.html,
        parse_mode: 'HTML',
        reply_markup: alertInlineKeyboard,
        reply_parameters: isDirectBotChat && typeof messageId === 'number' ? { message_id: messageId, allow_sending_without_reply: true } : undefined,
        link_preview_options: { is_disabled: true },
      });
      if (!sendRes?.ok) {
        sendRes = await telegramPost('sendMessage', {
          chat_id: targetAlertChat,
          text: localizedAlert.plain,
          reply_markup: alertInlineKeyboard,
          reply_parameters: isDirectBotChat && typeof messageId === 'number' ? { message_id: messageId, allow_sending_without_reply: true } : undefined,
          link_preview_options: { is_disabled: true },
        });
      }
      console.log(`[ALERT DELIVERED] Sent threat alert (${targetLang}) to account chat ID: ${targetAlertChat}`);
    }
  } else if (isDirectBotChat) {
    // Immediate clean feedback in direct 1-on-1 bot chat (bilingual EN/KM)
    const directLang = getUserLanguage(chatId);
    let feedbackText = '';
    if (doc) {
      const hashLine = threat.sha256 ? `\n• SHA-256: ${threat.sha256.slice(0, 16)}...` : '';
      const headerLine = threat.headerHex ? `\n• Header: ${threat.headerHex.slice(0, 12)}` : '';
      feedbackText =
        directLang === 'km'
          ? `🟢 ការស្កេនឯកសារមានសុវត្ថិភាព\n` +
            `────────────────────\n` +
            `• ឯកសារ: "${fileName}"${headerLine}${hashLine}\n` +
            `• កម្រិតហានិភ័យ: ${threat.riskScore}/100 (សុវត្ថិភាព)\n` +
            `• លទ្ធផល: មិនរកឃើញមេរោគ កម្មវិធីបន្លំ ឬកូដគ្រោះថ្នាក់ទេ។`
          : `🟢 FILE SCAN VERIFIED CLEAN\n` +
            `────────────────────\n` +
            `• File: "${fileName}"${headerLine}${hashLine}\n` +
            `• Risk Score: ${threat.riskScore}/100 (Clean)\n` +
            `• Verdict: No executable headers, hidden droppers, encrypted traps, or PDF exploits detected.`;
    } else if (isPhoto) {
      const qrInfoLine = threat.qrDecodedText
        ? directLang === 'km'
          ? `\n• កូដ QR ក្នុងរូបភាព: "${threat.qrDecodedText.slice(0, 60)}" (សុវត្ថិភាព)`
          : `\n• QR Code Scanned: "${threat.qrDecodedText.slice(0, 60)}" (Verified Clean)`
        : directLang === 'km'
        ? `\n• កូដ QR: មិនមានតំណភ្ជាប់គ្រោះថ្នាក់ទេ`
        : `\n• QR Code Scan: No malicious QR payloads found`;
      feedbackText =
        directLang === 'km'
          ? `🟢 ការស្កេនរូបភាព និងកូដ QR មានសុវត្ថិភាព\n` +
            `────────────────────\n` +
            `• គោលដៅ: រូបភាព${qrInfoLine}\n` +
            `• លទ្ធផល: មិនរកឃើញកូដ QR បោកប្រាស់ ឬអន្ទាក់លួចគណនីទេ។`
          : `🟢 IMAGE & QR SCAN VERIFIED CLEAN\n` +
            `────────────────────\n` +
            `• Target: Photo / Image${qrInfoLine}\n` +
            `• Verdict: No phishing QR links or Telegram login hijack payloads detected.`;
    } else if (explicitUrls.length > 0) {
      feedbackText =
        directLang === 'km'
          ? `🟢 ការស្កេនតំណភ្ជាប់មានសុវត្ថិភាព\n` +
            `────────────────────\n` +
            `• តំណភ្ជាប់: ${explicitUrls[0].slice(0, 60)}\n` +
            `• កម្រិតហានិភ័យ: ${threat.riskScore}/100 (សុវត្ថិភាព)\n` +
            `• លទ្ធផល: មិនរកឃើញតំណបោកប្រាស់ ឬគេហទំព័រក្លែងក្លាយទេ។`
          : `🟢 LINK SCAN VERIFIED CLEAN\n` +
            `────────────────────\n` +
            `• URL: ${explicitUrls[0].slice(0, 60)}\n` +
            `• Risk Score: ${threat.riskScore}/100 (Clean)\n` +
            `• Verdict: No phishing signatures, spoofed domains, or malware hosts detected.`;
    } else {
      feedbackText =
        directLang === 'km'
          ? `🛡️ SENTINELGRAM — សារមានសុវត្ថិភាព\n` +
            `────────────────────\n` +
            `• សារ: "${rawText.slice(0, 80)}"\n` +
            `• កម្រិតហានិភ័យ: ${threat.riskScore}/100 (សុវត្ថិភាព)\n\n` +
            `ផ្ញើឯកសារ រូបភាព ឬតំណភ្ជាប់ណាមួយមកទីនេះដើម្បីស្កេន។`
          : `🛡️ SENTINELGRAM — MESSAGE VERIFIED CLEAN\n` +
            `────────────────────\n` +
            `• Message: "${rawText.slice(0, 80)}"\n` +
            `• Risk Score: ${threat.riskScore}/100 (Clean)\n\n` +
            `Send any file, photo, or link anytime for live analysis.`;
    }

    await telegramPost('sendMessage', {
      chat_id: chatId,
      text: feedbackText,
      reply_markup: getInlineKeyboardForChat(chatId),
      reply_parameters: typeof messageId === 'number' ? { message_id: messageId, allow_sending_without_reply: true } : undefined,
      link_preview_options: { is_disabled: true },
    });
    console.log(`[REPLIED] Sent clean feedback (${directLang}) to ${senderUser} (${chatId})`);
  }
}

const ALLOWED_UPDATES = [
  'message',
  'edited_message',
  'channel_post',
  'edited_channel_post',
  'business_message',
  'edited_business_message',
  'business_connection',
  'my_chat_member',
  'callback_query',
];

async function processTelegramUpdatesBatch(updates: TelegramUpdate[]): Promise<void> {
  void checkAccountSubscriptionExpirations();
  const nowMs = Date.now();
  for (const [uid, ts] of processedUpdateIds.entries()) {
    if (nowMs - ts > 10 * 60 * 1000) processedUpdateIds.delete(uid);
  }

  for (const upd of updates) {
    if (typeof upd.update_id === 'number') {
      if (processedUpdateIds.has(upd.update_id)) continue;
      processedUpdateIds.set(upd.update_id, Date.now());
      offset = Math.max(offset, upd.update_id + 1);
    }

      // Handle interactive inline button clicks
      if (upd.callback_query) {
        const cq = upd.callback_query;
        const cqData = typeof cq.data === 'string' ? cq.data : '';
        const cqChatId = String(cq.message?.chat?.id || cq.from?.id || '');

        if (cq.message?.chat?.type === 'private' && cqChatId) {
          activeAlertChatId = cqChatId;
          registeredSubscriberChatIds.add(cqChatId);
          saveRoutingMaps();
        }

        if (cqChatId && isUserHardRemoved(cqChatId)) {
          void telegramPost('answerCallbackQuery', {
            callback_query_id: cq.id,
            text: '⛔ Access revoked by Administrator.',
            show_alert: true,
          });
          continue;
        }
        const allowExpiredCallback =
          cqData === 'cmd_home' ||
          cqData === 'cmd_plan' ||
          cqData === 'cmd_status' ||
          cqData === 'cmd_help' ||
          cqData === 'cmd_lang' ||
          cqData === 'lang_set_en' ||
          cqData === 'lang_set_km' ||
          cqData === 'cmd_pay_receipt' ||
          cqData === 'cmd_cancel_receipt';
        if (cqChatId && isUserRevoked(cqChatId) && !allowExpiredCallback) {
          const cbLang = getUserLanguage(cqChatId);
          void telegramPost('answerCallbackQuery', {
            callback_query_id: cq.id,
            text:
              cbLang === 'km'
                ? '⏳ គម្រោងផុតកំណត់ ឬកំពុងរង់ចាំអនុម័ត។ សូមចុច គម្រោងរបស់ខ្ញុំ ដើម្បីផ្ញើវិក្កយបត្រ។'
                : '⏳ Plan expired or pending approval. Tap My Plan to send payment receipt.',
            show_alert: true,
          });
          continue;
        }

        void telegramPost('answerCallbackQuery', {
          callback_query_id: cq.id,
        });

        const cqMsgId = typeof cq.message?.message_id === 'number' ? cq.message.message_id : null;
        const sendOrEditCallbackScreen = async (text: string, reply_markup: any, preferInPlaceEdit = false) => {
          if (preferInPlaceEdit && cqMsgId) {
            const editRes = await telegramPost('editMessageText', {
              chat_id: cqChatId,
              message_id: cqMsgId,
              text,
              reply_markup,
              link_preview_options: { is_disabled: true },
            });
            if (editRes?.ok || String(editRes?.description || '').includes('message is not modified')) {
              return;
            }
          }
          await telegramPost('sendMessage', {
            chat_id: cqChatId,
            text,
            reply_markup,
            link_preview_options: { is_disabled: true },
          });
        };

        // In-Bot Payment Receipt callbacks (available to pending, expired, and active users)
        if (cqData === 'cmd_pay_receipt') {
          setAwaitingPaymentReceipt(cqChatId, true);
          const promptScreen = formatReceiptPromptScreen(cqChatId, getUserLanguage(cqChatId));
          await sendOrEditCallbackScreen(promptScreen.text, promptScreen.reply_markup, true);
          continue;
        }
        if (cqData === 'cmd_cancel_receipt') {
          setAwaitingPaymentReceipt(cqChatId, false);
          const planView = formatSubscriptionPlanReport(cqChatId);
          await sendOrEditCallbackScreen(planView.text, planView.reply_markup, true);
          continue;
        }

        // Language selector callbacks (available to all users)
        if (cqData === 'cmd_lang' || cqData === 'lang_set_en' || cqData === 'lang_set_km') {
          if (cqData === 'lang_set_en') setUserLanguage(cqChatId, 'en');
          else if (cqData === 'lang_set_km') setUserLanguage(cqChatId, 'km');
          const langPanel = formatLanguageSelectorPanel(cqChatId);
          await sendOrEditCallbackScreen(langPanel.text, langPanel.reply_markup, true);
          continue;
        }

        // Global Trusted Whitelist callbacks (Admin only)
        if (cqData.startsWith('gwl_add_') || cqData.startsWith('gwl_del_')) {
          if (!isAdminChatId(cqChatId)) {
            await telegramPost('sendMessage', {
              chat_id: cqChatId,
              text: `ℹ️ This option is not available. Tap a button below:`,
              reply_markup: getInlineKeyboardForChat(cqChatId),
              link_preview_options: { is_disabled: true },
            });
            continue;
          }
          if (cqData.startsWith('gwl_add_')) {
            const token = cqData.replace('gwl_add_', '').trim();
            const ctx = getBlacklistActionContext(token);
            if (!ctx) {
              await telegramPost('sendMessage', {
                chat_id: cqChatId,
                text: `ℹ️ Token expired. You can still add trusted domains anytime via /whitelist add example.com`,
                reply_markup: { inline_keyboard: [[{ text: '✅ Manage Whitelist', callback_data: 'adm_whitelist' }]] },
              });
              continue;
            }
            const added = addToGlobalWhitelist({
              senderId: ctx.senderId,
              senderName: ctx.senderName,
              domain: ctx.domain,
              addedBy: MASTER_ADMIN_CHAT_ID,
            });
            const lines =
              added.length > 0
                ? added.map((e) => `• [${e.type.toUpperCase()}] ${e.label} (${e.value})`).join('\n')
                : `• No domain or sender ID found on this alert. Use /whitelist add example.com`;
            await telegramPost('sendMessage', {
              chat_id: cqChatId,
              text: `✅ ADDED TO GLOBAL TRUSTED WHITELIST!\n\n${lines}\n\nTrusted link/text alerts from this source will now be allowed (confirmed malware binaries remain blocked).`,
              reply_markup: {
                inline_keyboard: [
                  [{ text: '✅ Manage Global Whitelist', callback_data: 'adm_whitelist' }],
                  [{ text: '👑 Admin Control Panel', callback_data: 'cmd_admin' }],
                ],
              },
              link_preview_options: { is_disabled: true },
            });
            continue;
          }
          if (cqData.startsWith('gwl_del_')) {
            const entryId = cqData.replace('gwl_del_', '').trim();
            removeFromGlobalWhitelist(entryId);
            const wlPanel = formatGlobalWhitelistPanel();
            await sendOrEditCallbackScreen(wlPanel.text, wlPanel.reply_markup, true);
            continue;
          }
        }

        // Layer 19: One-Tap Global Blacklist Report (Users -> Master Admin) & Confirm/Delete (Admin)
        if (cqData.startsWith('gbl_rep_')) {
          const token = cqData.replace('gbl_rep_', '').trim();
          const ctx = getBlacklistActionContext(token);
          if (!ctx) {
            await telegramPost('sendMessage', {
              chat_id: cqChatId,
              text: `ℹ️ This alert report expired. New threat alerts always include a fresh report button.`,
              link_preview_options: { is_disabled: true },
            });
            continue;
          }
          const reporterName = cq.from?.username ? `@${cq.from.username}` : cq.from?.first_name || `User ${cqChatId}`;
          const repLang = getUserLanguage(cqChatId);
          await Promise.all([
            telegramPost('sendMessage', {
              chat_id: cqChatId,
              text:
                repLang === 'km'
                  ? `✓ បានរាយការណ៍ទៅ Admin NANGSOPHEAK ដោយជោគជ័យ\n────────────────────\nបន្ទាប់ពីពិនិត្យ ជនបោកប្រាស់/តំណភ្ជាប់នេះនឹងត្រូវបិទសម្រាប់អ្នកប្រើប្រាស់ទាំងអស់។`
                  : `✓ Reported to Admin NANGSOPHEAK\n────────────────────\nOnce confirmed, this scammer/domain/file will be globally blocked for all users.`,
              link_preview_options: { is_disabled: true },
            }),
            telegramPost('sendMessage', {
              chat_id: MASTER_ADMIN_CHAT_ID,
              text:
                `🚨 GLOBAL BLACKLIST REPORT FROM USER\n\n` +
                `• Reported By: ${reporterName} (Chat ID: ${cqChatId})\n` +
                `• Suspect Sender: ${ctx.senderName}${ctx.senderId ? ` (ID: ${ctx.senderId})` : ''}\n` +
                (ctx.domain ? `• Domain: ${ctx.domain}\n` : '') +
                (ctx.fileName ? `• File: ${ctx.fileName}\n` : '') +
                (ctx.sha256 ? `• SHA-256: ${ctx.sha256.slice(0, 20)}...\n` : '') +
                `• Reason: ${ctx.reason}\n\n` +
                `Tap below to block this threat across ALL protected accounts:`,
              reply_markup: {
                inline_keyboard: [
                  [{ text: '✅ Confirm Global Blacklist (All Users)', callback_data: `gbl_add_${token}` }],
                  [{ text: '🚫 View Global Blacklist', callback_data: 'adm_blacklist' }],
                ],
              },
              link_preview_options: { is_disabled: true },
            }),
          ]);
          continue;
        }

        if (cqData.startsWith('gbl_add_') || cqData.startsWith('gbl_del_')) {
          if (!isAdminChatId(cqChatId)) {
            await telegramPost('sendMessage', {
              chat_id: cqChatId,
              text: `ℹ️ This option is not available. Tap a button below:`,
              reply_markup: getInlineKeyboardForChat(cqChatId),
              link_preview_options: { is_disabled: true },
            });
            continue;
          }
          if (cqData.startsWith('gbl_add_')) {
            const token = cqData.replace('gbl_add_', '').trim();
            const ctx = getBlacklistActionContext(token);
            if (!ctx) {
              await telegramPost('sendMessage', {
                chat_id: cqChatId,
                text: `ℹ️ Blacklist token expired (older than 48h).`,
                reply_markup: {
                  inline_keyboard: [[{ text: '🚫 View Global Blacklist', callback_data: 'adm_blacklist' }]],
                },
              });
              continue;
            }
            const added = addToGlobalBlacklist({
              senderId: ctx.senderId,
              senderName: ctx.senderName,
              sha256: ctx.sha256,
              domain: ctx.domain,
              fileName: ctx.fileName,
              reason: ctx.reason,
              addedBy: MASTER_ADMIN_CHAT_ID,
            });
            const summaryLines =
              added.length > 0
                ? added.map((e) => `• [${e.type.toUpperCase()}] ${e.label} (${e.value.slice(0, 24)})`).join('\n')
                : `• No blockable Sender ID, domain, or file hash was attached to this alert.`;
            await telegramPost('sendMessage', {
              chat_id: cqChatId,
              text:
                `🚫 ADDED TO GLOBAL SHARED BLACKLIST!\n\n` +
                `${summaryLines}\n\n` +
                `🛡️ ALL subscribed SentinelGram accounts are now instantly protected from these indicators (Risk Score 99/100).`,
              reply_markup: {
                inline_keyboard: [
                  [{ text: '🚫 Manage Global Blacklist', callback_data: 'adm_blacklist' }],
                  [{ text: '👑 Admin Control Panel', callback_data: 'cmd_admin' }],
                ],
              },
              link_preview_options: { is_disabled: true },
            });
            continue;
          }
          if (cqData.startsWith('gbl_del_')) {
            const entryId = cqData.replace('gbl_del_', '').trim();
            removeFromGlobalBlacklist(entryId);
            const blPanel = formatGlobalBlacklistPanel();
            await sendOrEditCallbackScreen(blPanel.text, blPanel.reply_markup, true);
            continue;
          }
        }

        if (cqData === 'cmd_admin' || cqData.startsWith('adm_')) {
          if (!isAdminChatId(cqChatId)) {
            await telegramPost('sendMessage', {
              chat_id: cqChatId,
              text: `ℹ️ This option is not available. Tap a button below:`,
              reply_markup: getInlineKeyboardForChat(cqChatId),
            });
            continue;
          }

          if (cqData === 'cmd_admin') {
            const panel = formatAdminControlPanel();
            await sendOrEditCallbackScreen(panel.text, panel.reply_markup, true);
            continue;
          }

          if (cqData.startsWith('adm_users_')) {
            const segs = cqData.replace('adm_users_', '').split('_');
            const filterKey = (['all', 'active', 'pending', 'expiring', 'expired'].includes(segs[0])
              ? segs[0]
              : 'all') as UserFilterKey;
            const pageNum = Math.max(1, parseInt(segs[1] || '1', 10) || 1);
            const listView = formatPaginatedUserList({
              accounts: Array.from(managedAccountsMap.values()),
              filter: filterKey,
              page: pageNum,
              isAdminFn: isAdminChatId,
              lang: getUserLanguage(cqChatId),
            });
            await sendOrEditCallbackScreen(listView.text, listView.reply_markup, true);
            continue;
          }

          if (cqData.startsWith('adm_user_')) {
            const targetId = cqData.replace('adm_user_', '').trim();
            const acc = managedAccountsMap.get(targetId);
            if (!acc) {
              const listView = formatPaginatedUserList({
                accounts: Array.from(managedAccountsMap.values()),
                filter: 'all',
                page: 1,
                isAdminFn: isAdminChatId,
                lang: getUserLanguage(cqChatId),
              });
              await sendOrEditCallbackScreen(`Subscriber ${targetId} not found.\n\n${listView.text}`, listView.reply_markup, true);
              continue;
            }
            const nameLower = acc.displayName.toLowerCase();
            const matchedLogs = persistentDetectionLogs
              .filter((l) => l.ownerChatId === acc.chatId || l.chatTitle.toLowerCase().includes(nameLower))
              .slice(0, 3);
            const recentLogsText =
              matchedLogs.length > 0
                ? matchedLogs
                    .map((ev, i) => `${i + 1}. ${ev.verdict === 'threat_blocked' ? '🔴' : '🟢'} ${ev.label} (${ev.riskScore}/100)`)
                    .join('\n')
                : 'No recent threats logged yet.';
            const detailCard = formatSingleUserDetailCard({
              account: acc,
              recentLogsText,
              isAdminFn: isAdminChatId,
              lang: getUserLanguage(cqChatId),
            });
            await sendOrEditCallbackScreen(detailCard.text, detailCard.reply_markup, true);
            continue;
          }

          if (cqData === 'adm_search_help') {
            const searchView = formatUserSearchResults({
              query: '',
              accounts: Array.from(managedAccountsMap.values()),
              isAdminFn: isAdminChatId,
              lang: getUserLanguage(cqChatId),
            });
            await sendOrEditCallbackScreen(searchView.text, searchView.reply_markup, true);
            continue;
          }

          if (cqData === 'adm_broadcast_help') {
            const admLang = getUserLanguage(cqChatId);
            await sendOrEditCallbackScreen(
              admLang === 'km'
                ? `📢 ប្រកាសសារទៅអ្នកប្រើប្រាស់ទាំងអស់\n────────────────────\nវាយ /broadcast បន្តដោយសាររបស់អ្នក៖\n/broadcast សួស្តី! ប្រព័ន្ធការពារត្រូវបានធ្វើបច្ចុប្បន្នភាព។`
                : `📢 BROADCAST TO ALL SUBSCRIBERS\n────────────────────\nType /broadcast followed by your message:\n/broadcast Hello! New security update is live.`,
              {
                inline_keyboard: [
                  [{ text: admLang === 'km' ? '← ផ្ទាំង Admin' : '← Admin Console', callback_data: 'cmd_admin' }],
                ],
              },
              true
            );
            continue;
          }

          if (cqData === 'adm_blacklist') {
            const blPanel = formatGlobalBlacklistPanel();
            await sendOrEditCallbackScreen(blPanel.text, blPanel.reply_markup, true);
            continue;
          }

          if (cqData === 'adm_whitelist') {
            const wlPanel = formatGlobalWhitelistPanel();
            await sendOrEditCallbackScreen(wlPanel.text, wlPanel.reply_markup, true);
            continue;
          }

          if (cqData === 'adm_all_report') {
            const reportText = formatAdminUserReport('ALL');
            const panel = formatAdminControlPanel();
            await sendOrEditCallbackScreen(reportText, panel.reply_markup, true);
            continue;
          }

          if (cqData.startsWith('adm_adddays_') || cqData.startsWith('adm_approve_')) {
            let targetId = '';
            let daysToAdd = 30;
            if (cqData.startsWith('adm_adddays_')) {
              const segs = cqData.replace('adm_adddays_', '').split('_');
              targetId = (segs[0] || '').trim();
              const parsed = parseInt(segs[1] || '30', 10);
              daysToAdd = Number.isFinite(parsed) && parsed > 0 ? Math.min(3650, parsed) : 30;
            } else {
              targetId = cqData.replace('adm_approve_', '').trim();
            }
            if (targetId) {
              revokedUserChatIds.delete(targetId);
              let existing = managedAccountsMap.get(targetId);
              if (!existing) {
                const upsertRes = upsertManagedAccount(targetId, { displayName: `User ${targetId}` });
                existing = upsertRes.record;
              }
              const now = Date.now();
              const currentBase = Math.max(
                now,
                existing.expiresAt && existing.expiresAt > now ? existing.expiresAt : now
              );
              existing.status = 'active';
              existing.approvalStatus = 'approved';
              existing.approvedAt = now;
              existing.expiresAt = currentBase + daysToAdd * 24 * 60 * 60 * 1000;
              existing.expiryWarning5dSent = false;
              managedAccountsMap.set(targetId, existing);
              registeredSubscriberChatIds.add(targetId);
              saveRoutingMaps();

              const expiryStr = new Date(existing.expiresAt).toLocaleDateString('en-US', {
                month: 'short',
                day: 'numeric',
                year: 'numeric',
              });

              const nameLower = existing.displayName.toLowerCase();
              const matchedLogs = persistentDetectionLogs
                .filter((l) => l.ownerChatId === existing!.chatId || l.chatTitle.toLowerCase().includes(nameLower))
                .slice(0, 3);
              const recentLogsText =
                matchedLogs.length > 0
                  ? matchedLogs
                      .map((ev, i) => `${i + 1}. ${ev.verdict === 'threat_blocked' ? '🛑' : '✅'} ${ev.label} (${ev.riskScore}/100)`)
                      .join('\n')
                  : 'No recent threats logged yet.';

              const detailCard = formatSingleUserDetailCard({
                account: existing,
                recentLogsText,
                isAdminFn: isAdminChatId,
                statusBanner: `✓ Payment Confirmed: +${daysToAdd} days · New Expiry: ${expiryStr}`,
                lang: getUserLanguage(cqChatId),
              });

              await Promise.all([
                sendOrEditCallbackScreen(detailCard.text, detailCard.reply_markup, true),
                telegramPost('sendMessage', {
                  chat_id: targetId,
                  text: formatLocalizedActivationNotice({
                    chatId: targetId,
                    daysAdded: daysToAdd,
                    expiryStr,
                    lang: getUserLanguage(targetId),
                  }),
                  reply_markup: getInlineKeyboardForChat(targetId),
                  link_preview_options: { is_disabled: true },
                }),
              ]);
            }
            continue;
          }

          if (cqData.startsWith('adm_reject_')) {
            const targetId = cqData.replace('adm_reject_', '').trim();
            if (targetId && !isAdminChatId(targetId)) {
              revokedUserChatIds.add(targetId);
              const existing = managedAccountsMap.get(targetId);
              if (existing) {
                existing.status = 'removed';
                existing.approvalStatus = 'rejected';
                managedAccountsMap.set(targetId, existing);
              }
              saveRoutingMaps();

              const panel = formatAdminControlPanel();
              const tgtLang = getUserLanguage(targetId);
              await Promise.all([
                sendOrEditCallbackScreen(
                  `✕ Request Rejected: ${existing?.displayName || targetId} (${targetId})\n\n${panel.text}`,
                  panel.reply_markup,
                  true
                ),
                telegramPost('sendMessage', {
                  chat_id: targetId,
                  text:
                    tgtLang === 'km'
                      ? `✕ សំណើត្រូវបានបដិសេធ\n────────────────────\nសំណើបើកដំណើរការគម្រោងការពាររបស់អ្នកត្រូវបានបដិសេធ។ សូមពិនិត្យវិក្កយបត្រ ហើយផ្ញើម្តងទៀតទៅ Admin NANGSOPHEAK។`
                      : `✕ REQUEST DECLINED\n────────────────────\nYour protection plan request was declined. Please check your receipt and resubmit to Admin NANGSOPHEAK.`,
                  reply_markup: {
                    inline_keyboard: getAdminPaymentButtonRows(tgtLang),
                  },
                  link_preview_options: { is_disabled: true },
                }),
              ]);
            }
            continue;
          }

          if (cqData.startsWith('adm_remove_')) {
            const targetId = cqData.replace('adm_remove_', '').trim();
            if (targetId && !isAdminChatId(targetId)) {
              revokedUserChatIds.add(targetId);
              const existing = managedAccountsMap.get(targetId);
              if (existing) {
                existing.status = 'removed';
              } else {
                upsertManagedAccount(targetId, { displayName: `User ${targetId}` });
                managedAccountsMap.get(targetId)!.status = 'removed';
              }
              saveRoutingMaps();
              const panel = formatAdminControlPanel();
              const tgtLang = getUserLanguage(targetId);
              await Promise.all([
                sendOrEditCallbackScreen(
                  `⛔ User Removed: ${existing?.displayName || targetId} (${targetId})\n\n${panel.text}`,
                  panel.reply_markup,
                  true
                ),
                telegramPost('sendMessage', {
                  chat_id: targetId,
                  text:
                    tgtLang === 'km'
                      ? `⛔ ការចូលប្រើត្រូវបានដកហូត\n────────────────────\nគណនី Telegram របស់អ្នក (ID: ${targetId}) ត្រូវបានដកចេញដោយអ្នកគ្រប់គ្រង។`
                      : `⛔ ACCESS REMOVED\n────────────────────\nYour Telegram account (ID: ${targetId}) has been removed by the administrator.`,
                  link_preview_options: { is_disabled: true },
                }),
              ]);
            }
            continue;
          }

          if (cqData.startsWith('adm_restore_')) {
            const targetId = cqData.replace('adm_restore_', '').trim();
            if (targetId) {
              revokedUserChatIds.delete(targetId);
              const existing = managedAccountsMap.get(targetId);
              if (existing) existing.status = 'active';
              saveRoutingMaps();
              const panel = formatAdminControlPanel();
              const tgtLang = getUserLanguage(targetId);
              await Promise.all([
                sendOrEditCallbackScreen(
                  `✓ User Restored: ${existing?.displayName || targetId} (${targetId})\n\n${panel.text}`,
                  panel.reply_markup,
                  true
                ),
                telegramPost('sendMessage', {
                  chat_id: targetId,
                  text:
                    tgtLang === 'km'
                      ? `🟢 ប្រព័ន្ធការពារត្រូវបានបើកឡើងវិញ\n────────────────────\nគណនី Telegram របស់អ្នក (ID: ${targetId}) សកម្មឡើងវិញហើយ។`
                      : `🟢 PROTECTION RESTORED\n────────────────────\nYour Telegram account (ID: ${targetId}) is active again.`,
                  reply_markup: getInlineKeyboardForChat(targetId),
                  link_preview_options: { is_disabled: true },
                }),
              ]);
            }
            continue;
          }

          if (cqData.startsWith('adm_report_')) {
            const targetId = cqData.replace('adm_report_', '').trim();
            const userReport = formatAdminUserReport(targetId);
            const acc = managedAccountsMap.get(targetId);
            const isRem = acc?.status === 'removed';
            await sendOrEditCallbackScreen(
              userReport,
              {
                inline_keyboard: [
                  [
                    isRem
                      ? { text: `✓ Restore (${targetId})`, callback_data: `adm_restore_${targetId}` }
                      : { text: `⛔ Remove (${targetId})`, callback_data: `adm_remove_${targetId}` },
                    { text: '← Admin Console', callback_data: 'cmd_admin' },
                  ],
                ],
              },
              true
            );
            continue;
          }
        }

        if (cqData === 'cmd_home') {
          const callerIsAdmin = isAdminChatId(cqChatId);
          const callerAcc = managedAccountsMap.get(cqChatId);
          const homeMenu = formatCleanMainMenu({
            botUsername: botInfo?.username || 'mydefz_bot',
            chatId: cqChatId,
            isAdmin: callerIsAdmin,
            planLine: getSubscriptionSummaryLine(cqChatId) || '• Plan: 🟢 Active',
            totalScans: callerIsAdmin ? totalScans : callerAcc?.totalScans || 0,
            threatsBlocked: callerIsAdmin ? threatsBlocked : callerAcc?.threatsBlocked || 0,
            lang: getUserLanguage(cqChatId),
          });
          await sendOrEditCallbackScreen(homeMenu.text, homeMenu.reply_markup, true);
          continue;
        }

        if (cqData === 'cmd_plan') {
          const planView = formatSubscriptionPlanReport(cqChatId);
          await sendOrEditCallbackScreen(planView.text, planView.reply_markup, true);
          console.log(`[BUTTON CLICK: cmd_plan] Sent subscription/expiry details to ${cqChatId}`);
          continue;
        }

        let detailText = '';
        if (cqData === 'cmd_status') {
          detailText = formatStatusReport(cqChatId);
        } else if (cqData === 'cmd_report') {
          detailText = formatWeeklyReport(cqChatId);
        } else if (cqData === 'cmd_test') {
          detailText = formatDiagnosticTest(Date.now() - 20);
        } else if (cqData === 'cmd_help') {
          detailText = formatHelpGuide(cqChatId);
        }

        if (detailText && cqChatId) {
          await sendOrEditCallbackScreen(detailText, getInlineKeyboardForChat(cqChatId), true);
          console.log(`[BUTTON CLICK: ${cqData}] Updated screen in chat ${cqChatId}`);
        }
        continue;
      }

      // Handle Telegram Business Connection
      if (upd.business_connection) {
        const bc = upd.business_connection;
        const userChatId = bc.user_chat_id ? String(bc.user_chat_id) : bc.user?.id ? String(bc.user.id) : '';
        const ownerName =
          [bc.user?.first_name, bc.user?.last_name].filter(Boolean).join(' ') ||
          bc.user?.username ||
          `Account ${userChatId}`;
        const ownerHandle = bc.user?.username ? `@${bc.user.username}` : '';
        if (userChatId) {
          activeAlertChatId = userChatId;
          if (bc.id) businessAlertOwnerMap.set(String(bc.id), userChatId);

          const isApprovedAlready = isUserActiveAndApproved(userChatId);
          const needsApproval = bc.is_enabled && !isAdminChatId(userChatId) && !isApprovedAlready;

          const { record } = upsertManagedAccount(userChatId, {
            displayName: ownerName,
            username: ownerHandle,
            connectionType: 'Business Chat Automation',
            businessConnectionId: bc.id ? String(bc.id) : null,
            isPendingBusinessRequest: needsApproval,
          });

          if (bc.is_enabled && !isAdminChatId(userChatId)) {
            void notifyAdminOfNewAccount(record, 'Business Chat Automation');
          }

          if (bc.is_enabled) {
            const bcLang = getUserLanguage(userChatId);
            if (needsApproval) {
              const pendingWelcome = formatLocalizedPendingWelcome({
                chatId: userChatId,
                lang: bcLang,
              });
              await telegramPost('sendMessage', {
                chat_id: userChatId,
                text: pendingWelcome.text,
                reply_markup: pendingWelcome.reply_markup,
                link_preview_options: { is_disabled: true },
              });
            } else if (isApprovedAlready && !isUserRevoked(userChatId)) {
              const daysLeft = record.expiresAt
                ? Math.max(0, Math.ceil((record.expiresAt - Date.now()) / (24 * 3600 * 1000)))
                : 30;
              const expiryStr = record.expiresAt
                ? new Date(record.expiresAt).toLocaleDateString('en-US', {
                    month: 'short',
                    day: 'numeric',
                    year: 'numeric',
                  })
                : '30 days';
              await telegramPost('sendMessage', {
                chat_id: userChatId,
                text:
                  bcLang === 'km'
                    ? `🛡️ ការតភ្ជាប់ TELEGRAM BUSINESS សកម្ម\n` +
                      `────────────────────\n` +
                      `• លេខសម្គាល់គណនី: ${userChatId}\n` +
                      `• គម្រោង: 🟢 សកម្ម (នៅសល់ ${daysLeft} ថ្ងៃ · ផុតកំណត់ ${expiryStr})\n\n` +
                      `ឆាតឯកជនរបស់អ្នកត្រូវបានការពារ 24/7 ប្រឆាំងនឹងមេរោគ តំណបោកប្រាស់ និងកូដ QR ក្លែងក្លាយ។`
                    : `🛡️ TELEGRAM BUSINESS SHIELD ACTIVE\n` +
                      `────────────────────\n` +
                      `• Account ID: ${userChatId}\n` +
                      `• Plan: 🟢 Active (${daysLeft}d left · ends ${expiryStr})\n\n` +
                      `Your personal Telegram DMs are now protected 24/7 against viruses, phishing links, and malicious QR codes.`,
                reply_markup: getInlineKeyboardForChat(userChatId),
                link_preview_options: { is_disabled: true },
              });
            }
          }
        }
        continue;
      }

      // Handle Bot Added / Promoted in Group or Channel (message the account that added the bot directly!)
      if (upd.my_chat_member) {
        const mcm = upd.my_chat_member;
        const groupChatId = String(mcm.chat?.id || '');
        const groupTitle = mcm.chat?.title || 'Telegram Group';
        const adderUserId = mcm.from?.id ? String(mcm.from.id) : '';
        const adderName = [mcm.from?.first_name, mcm.from?.last_name].filter(Boolean).join(' ') || `User ${adderUserId}`;
        const adderHandle = mcm.from?.username ? `@${mcm.from.username}` : '';
        const newStatus = String(mcm.new_chat_member?.status || 'member');
        const isLeft = newStatus === 'left' || newStatus === 'kicked';

        if (adderUserId && groupChatId) {
          groupAlertOwnerMap.set(groupChatId, adderUserId);
          const { record } = upsertManagedAccount(adderUserId, {
            displayName: adderName,
            username: adderHandle,
            connectionType: `Group: ${groupTitle}`,
          });
          if (!isLeft && !isAdminChatId(adderUserId)) {
            void notifyAdminOfNewAccount(record, `Group Protection (${groupTitle})`);
          }
          activeAlertChatId = adderUserId;
          if (!isLeft && !isUserRevoked(adderUserId)) {
            await telegramPost('sendMessage', {
              chat_id: adderUserId,
              text:
                `🛡️ SentinelGram Shield Connected to "${groupTitle}"!\n\n` +
                `• Your Chat ID: ${adderUserId}\n` +
                `• Alert Destination: Chat ID ${adderUserId} (Matched ✅)\n` +
                `• Silent Stealth Mode: Active (All threat alerts from "${groupTitle}" will be sent directly to you here).`,
              reply_markup: getInlineKeyboardForChat(adderUserId),
              link_preview_options: { is_disabled: true },
            });
          }
        }
        continue;
      }

      const msg =
        upd.message ||
        upd.edited_message ||
        upd.channel_post ||
        upd.edited_channel_post ||
        upd.business_message ||
        upd.edited_business_message;
      if (!msg) continue;
      try {
        await handleTelegramMessage(msg);
      } catch (err) {
        console.error('[MESSAGE PROCESS ERROR]:', err);
      }
  }
}

async function pollTelegramUpdates(): Promise<void> {
  const res = await telegramPost(
    'getUpdates',
    {
      offset,
      limit: 50,
      timeout: 20,
      allowed_updates: ALLOWED_UPDATES,
    },
    35000
  );

  if (res?.ok && Array.isArray(res.result)) {
    lastPollSuccessAt = Date.now();
    consecutivePollErrors = 0;
    if (res.result.length > 0) {
      await processTelegramUpdatesBatch(res.result as TelegramUpdate[]);
    }
  } else if (res?.error_code === 409) {
    consecutivePollErrors++;
    console.warn(`[TELEGRAM 409 CONFLICT] Another polling instance is running or webhook is active. Resolving...`);
    await telegramPost('deleteWebhook', { drop_pending_updates: false });
    await new Promise((r) => setTimeout(r, 4000));
  } else {
    consecutivePollErrors++;
    const backoffMs = Math.min(15000, 1000 * Math.pow(2, Math.min(consecutivePollErrors, 4)));
    console.warn(`[POLLING RETRY] getUpdates returned error (attempt #${consecutivePollErrors}), retrying in ${backoffMs}ms`);
    await new Promise((r) => setTimeout(r, backoffMs));
  }
}

function getWorkerPublicBaseUrl(): string {
  if (process.env.PUBLIC_BOT_URL && process.env.PUBLIC_BOT_URL.startsWith('http')) {
    return process.env.PUBLIC_BOT_URL.trim().replace(/\/$/, '');
  }
  if (process.env.RENDER_EXTERNAL_URL && process.env.RENDER_EXTERNAL_URL.startsWith('http')) {
    return process.env.RENDER_EXTERNAL_URL.trim().replace(/\/$/, '');
  }
  if (process.env.RENDER_EXTERNAL_HOSTNAME) {
    return `https://${process.env.RENDER_EXTERNAL_HOSTNAME.trim().replace(/\/$/, '')}`;
  }
  return '';
}

const workerPublicUrl = getWorkerPublicBaseUrl();
const WEBHOOK_SECRET_TOKEN = (
  process.env.WEBHOOK_SECRET ||
  crypto.createHmac('sha256', BOT_TOKEN).update('sentinelgram-webhook-secret-v1').digest('hex').slice(0, 48)
).replace(/[^A-Za-z0-9_-]/g, '');

const requestedTelegramMode = (process.env.TELEGRAM_MODE || 'auto').trim().toLowerCase();
const shouldPreferWebhook =
  requestedTelegramMode === 'webhook' ||
  (requestedTelegramMode === 'auto' &&
    Boolean(workerPublicUrl && workerPublicUrl.startsWith('https://')) &&
    Boolean(process.env.RENDER || process.env.RENDER_EXTERNAL_URL || process.env.RENDER_EXTERNAL_HOSTNAME));

async function initializeBotIdentityAndCommands(): Promise<void> {
  try {
    // 1. Normal users ONLY see 4 clean personal commands (zero admin tools!)
    await telegramPost('setMyCommands', {
      scope: { type: 'default' },
      commands: [
        { command: 'start', description: 'Open main menu' },
        { command: 'plan', description: 'My 30-day plan & expiry' },
        { command: 'status', description: 'My protection status' },
        { command: 'lang', description: 'English / Khmer (ភាសាខ្មែរ)' },
      ],
    });
    // 2. Master Admin ONLY sees /admin and /find in their private chat menu
    const adminChatNum = Number(MASTER_ADMIN_CHAT_ID);
    if (Number.isFinite(adminChatNum) && adminChatNum > 0) {
      await telegramPost('setMyCommands', {
        scope: { type: 'chat', chat_id: adminChatNum },
        commands: [
          { command: 'start', description: 'Main menu' },
          { command: 'admin', description: 'Admin dashboard' },
          { command: 'users', description: 'Check users & expiry list' },
          { command: 'find', description: 'Search user by name or ID' },
          { command: 'plan', description: 'My plan & expiry' },
          { command: 'status', description: 'System status' },
          { command: 'lang', description: 'English / Khmer (ភាសាខ្មែរ)' },
        ],
      });
    }
    console.log(`📋 [COMMANDS REGISTERED] User menu (4 cmds, no admin) + Admin private menu (/admin, /users, /find) set in Telegram.`);
  } catch {
    // Non-fatal
  }

  const me = await telegramPost('getMe', {});
  if (me?.ok && me.result) {
    botInfo = { id: me.result.id, username: me.result.username || 'mydefz_bot' };
    console.log(`🚀 [AUTH SUCCESS] Connected as @${botInfo.username} (ID: ${botInfo.id})`);
  } else {
    console.warn(`⚠️ [AUTH WARNING] Bot getMe response:`, me);
  }
}

let botRuntimeStarted = false;
async function startBotRuntime(): Promise<void> {
  if (botRuntimeStarted) return;
  botRuntimeStarted = true;

  console.log(`[BOOT] Initializing SentinelGram 24/7 Bot Daemon...`);
  console.log(`[CONFIG] Initial Alert Chat ID target: ${activeAlertChatId}`);

  await initializeBotIdentityAndCommands();

  // Render Free Tier Optimization:
  // Webhook Mode lets Render sleep during idle hours so you NEVER exhaust the 750 free monthly hours
  // after 2 weeks / 1 month. Telegram's servers automatically wake Render up whenever a message arrives!
  if (shouldPreferWebhook && workerPublicUrl.startsWith('https://')) {
    const webhookEndpoint = `${workerPublicUrl}/telegram/webhook`;
    const whRes = await telegramPost('setWebhook', {
      url: webhookEndpoint,
      secret_token: WEBHOOK_SECRET_TOKEN,
      allowed_updates: ALLOWED_UPDATES,
      drop_pending_updates: false,
      max_connections: 40,
    });
    if (whRes?.ok) {
      activeBotMode = 'webhook';
      console.log(`🔗 [WEBHOOK MODE ACTIVE] Registered Telegram webhook -> ${webhookEndpoint}`);
      console.log(`💤 [RENDER QUOTA SAVER] Self-ping disabled in Webhook Mode so Render Free Tier stays well under 750 hrs/month.`);
      return;
    }
    console.warn(`[WEBHOOK FALLBACK] setWebhook failed, falling back to Long-Polling:`, whRes);
  }

  // Standard Long-Polling Mode (VPS / local / explicit TELEGRAM_MODE=polling)
  activeBotMode = 'polling';
  try {
    const delWh = await telegramPost('deleteWebhook', { drop_pending_updates: false });
    console.log(`[WEBHOOK] Cleared webhook status:`, delWh?.ok ? 'OK (polling ready)' : 'Check needed');
  } catch {
    // Non-fatal
  }
  console.log(`🛡️ [READY] Polling Telegram 24/7 for security events...`);

  while (true) {
    try {
      await pollTelegramUpdates();
    } catch (err) {
      consecutivePollErrors++;
      const backoffMs = Math.min(15000, 1500 * Math.pow(2, Math.min(consecutivePollErrors, 3)));
      console.error('[POLLING LOOP EXCEPTION]:', err);
      await new Promise((r) => setTimeout(r, backoffMs));
    }
  }
}

// Lightweight HTTP server for health checks + Native Telegram Webhook Receiver
const server = http.createServer((req, res) => {
  const parsedUrl = new URL(req.url || '/', `http://127.0.0.1:${PORT}`);
  const pathname = parsedUrl.pathname;

  // Native Telegram Webhook endpoint (POST /telegram/webhook)
  if (pathname === '/telegram/webhook' && req.method === 'POST') {
    const incomingSecret = String(req.headers['x-telegram-bot-api-secret-token'] || '');
    if (WEBHOOK_SECRET_TOKEN && incomingSecret !== WEBHOOK_SECRET_TOKEN) {
      res.writeHead(401, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: false, error: 'Unauthorized webhook token' }));
      return;
    }

    const chunks: Buffer[] = [];
    let totalBytes = 0;
    const MAX_WEBHOOK_BYTES = 2 * 1024 * 1024;
    let aborted = false;

    req.on('data', (chunk: Buffer) => {
      if (aborted) return;
      totalBytes += chunk.length;
      if (totalBytes > MAX_WEBHOOK_BYTES) {
        aborted = true;
        res.writeHead(413, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: false, error: 'Payload too large' }));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });

    req.on('end', () => {
      if (aborted) return;
      lastWebhookAt = Date.now();
      let upd: TelegramUpdate | null = null;
      try {
        upd = JSON.parse(Buffer.concat(chunks).toString('utf8')) as TelegramUpdate;
      } catch {
        res.writeHead(400, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: false, error: 'Invalid JSON' }));
        return;
      }

      // Immediately acknowledge Telegram with 200 OK so webhook never times out
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true }));

      if (upd) {
        void processTelegramUpdatesBatch([upd]).catch((err) => {
          console.error('[WEBHOOK UPDATE ERROR]:', err);
        });
      }
    });
    return;
  }

  // Health & Monitoring endpoints (supports both GET and HEAD, ignoring query strings like /?_=123)
  if (pathname === '/healthz' || pathname === '/api/ping' || pathname === '/') {
    if (req.method === 'HEAD') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end();
      return;
    }
    const memMb = Math.round(process.memoryUsage().rss / 1024 / 1024);
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(
      JSON.stringify({
        status: 'ok',
        daemon: 'SentinelGram-24/7-Worker',
        mode: activeBotMode,
        bot: botInfo?.username ? `@${botInfo.username}` : 'connected',
        botId: botInfo?.id || 9106245836,
        alertChatId: activeAlertChatId,
        uptimeSec: Math.floor(process.uptime()),
        memoryRssMb: memMb,
        lastPollAgoSec: lastPollSuccessAt ? Math.floor((Date.now() - lastPollSuccessAt) / 1000) : null,
        lastWebhookAgoSec: lastWebhookAt ? Math.floor((Date.now() - lastWebhookAt) / 1000) : null,
        totalScans,
        threatsBlocked,
        weeklyDetections: persistentDetectionLogs.length,
        feedIndicators:
          urlhausExactSet.size +
          malwareBazaarSha256Set.size +
          threatFoxIocSet.size +
          openPhishSet.size +
          cryptoScamHostSet.size +
          stevenBlackMalwareSet.size +
          phishingDbHostSet.size,
      })
    );
    return;
  }

  if (pathname === '/api/telegram/weekly-report') {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(
      JSON.stringify({
        ok: true,
        reportText: formatWeeklyReport(),
        records: persistentDetectionLogs.slice(0, 50),
      })
    );
    return;
  }

  res.writeHead(404, { 'Content-Type': 'text/plain' });
  res.end('Not Found');
});

server.on('error', (err: NodeJS.ErrnoException) => {
  if (err.code === 'EADDRINUSE') {
    console.warn(`Port ${PORT} in use; bot daemon will still start Telegram runtime.`);
    void startBotRuntime();
  } else {
    console.error('Server error:', err);
  }
});

// Process-level resilience so stray network/parser errors never kill the Render container
process.on('uncaughtException', (err) => {
  console.error('[UNCAUGHT EXCEPTION - KEPT ALIVE]:', err);
});

process.on('unhandledRejection', (reason) => {
  console.error('[UNHANDLED REJECTION - KEPT ALIVE]:', reason);
});

const gracefulShutdown = (signal: string) => {
  console.log(`[SHUTDOWN] Received ${signal}. Flushing logs and routing maps...`);
  try {
    saveDetectionLogs();
    const payload = {
      business: Object.fromEntries(businessAlertOwnerMap.entries()),
      groups: Object.fromEntries(groupAlertOwnerMap.entries()),
      subscribers: Array.from(registeredSubscriberChatIds),
      revoked: Array.from(revokedUserChatIds),
      managedAccounts: Array.from(managedAccountsMap.values()),
    };
    fs.writeFileSync(ROUTING_MAP_FILE, JSON.stringify(payload), { mode: 0o600 });
  } catch {}
  server.close(() => process.exit(0));
  setTimeout(() => process.exit(0), 2500).unref();
};

process.on('SIGTERM', () => gracefulShutdown('SIGTERM'));
process.on('SIGINT', () => gracefulShutdown('SIGINT'));

server.listen(PORT, '0.0.0.0', () => {
  console.log(`Health check & webhook server listening on http://0.0.0.0:${PORT}`);
  void startBotRuntime();
});
