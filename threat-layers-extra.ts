/**
 * SentinelGram Advanced Free Protection Layers (Layers 15 - 19)
 * 100% Free, Zero API Keys, Render 512MB RAM Safe.
 *
 * Layer 15: QR Code Phishing Scanner ("Quishing") - JPEG/PNG pure-JS decoding via jsqr
 * Layer 16: Unicode RLO (U+202E) Filename & Homoglyph/Punycode Domain Spoof Detector
 * Layer 17: Password-Protected Archive (ZIP/RAR/7z) & PDF Exploit/URI Inspector
 * Layer 18: Khmer + Regional & English Social Engineering / Bank / Job / OTP Heuristics
 * Layer 19: One-Tap Shared Global Blacklist (Sender IDs, File SHA-256 Hashes, Domains)
 */

import fs from 'fs';
import os from 'os';
import path from 'path';
import crypto from 'crypto';
import jsQR from 'jsqr';
import jpeg from 'jpeg-js';
import { PNG } from 'pngjs';

export interface ExtraLayerFinding {
  isThreat: boolean;
  riskScore: number;
  reason: string;
  category: 'executable' | 'apk' | 'macro' | 'archive' | 'phishing' | 'crypto' | 'scam' | 'clean';
  extractedUrls: string[];
  qrPayload?: string;
}

// ============================================================================
// LAYER 15: QR CODE PHISHING SCANNER ("QUISHING")
// ============================================================================

const MAX_QR_IMAGE_BYTES = 5 * 1024 * 1024; // 5MB cap for Render 512MB RAM safety
const MAX_QR_IMAGE_PIXELS = 2500 * 2500;

export function decodeQrFromImageBuffer(buf: Buffer): {
  decodedText: string | null;
  extractedUrls: string[];
  suspiciousReason: string | null;
  riskScore: number;
  category: ExtraLayerFinding['category'];
} {
  if (!buf || buf.length < 16 || buf.length > MAX_QR_IMAGE_BYTES) {
    return { decodedText: null, extractedUrls: [], suspiciousReason: null, riskScore: 0, category: 'clean' };
  }

  let rgba: Uint8ClampedArray | null = null;
  let width = 0;
  let height = 0;

  try {
    const isJpeg = buf[0] === 0xff && buf[1] === 0xd8;
    const isPng =
      buf[0] === 0x89 &&
      buf[1] === 0x50 &&
      buf[2] === 0x4e &&
      buf[3] === 0x47;

    if (isJpeg) {
      const decoded = jpeg.decode(buf, {
        useTArray: true,
        formatAsRGBA: true,
        maxMemoryUsageInMB: 64,
        maxResolutionInMP: 8,
      });
      if (decoded && decoded.width > 0 && decoded.height > 0 && decoded.width * decoded.height <= MAX_QR_IMAGE_PIXELS) {
        width = decoded.width;
        height = decoded.height;
        rgba = new Uint8ClampedArray(decoded.data.buffer, decoded.data.byteOffset, decoded.data.byteLength);
      }
    } else if (isPng) {
      const decoded = PNG.sync.read(buf);
      if (decoded && decoded.width > 0 && decoded.height > 0 && decoded.width * decoded.height <= MAX_QR_IMAGE_PIXELS) {
        width = decoded.width;
        height = decoded.height;
        rgba = new Uint8ClampedArray(decoded.data.buffer, decoded.data.byteOffset, decoded.data.byteLength);
      }
    }
  } catch {
    return { decodedText: null, extractedUrls: [], suspiciousReason: null, riskScore: 0, category: 'clean' };
  }

  if (!rgba || !width || !height) {
    return { decodedText: null, extractedUrls: [], suspiciousReason: null, riskScore: 0, category: 'clean' };
  }

  let qrText = '';
  try {
    const qrResult = jsQR(rgba, width, height, { inversionAttempts: 'attemptBoth' });
    if (qrResult?.data) {
      qrText = qrResult.data.trim();
    }
  } catch {
    return { decodedText: null, extractedUrls: [], suspiciousReason: null, riskScore: 0, category: 'clean' };
  }

  if (!qrText) {
    return { decodedText: null, extractedUrls: [], suspiciousReason: null, riskScore: 0, category: 'clean' };
  }

  const extractedUrls: string[] = [];
  const urlMatches = qrText.match(/https?:\/\/[^\s"'<>]+/gi);
  if (urlMatches) {
    for (const u of urlMatches) {
      if (!extractedUrls.includes(u)) extractedUrls.push(u);
    }
  }

  const lower = qrText.toLowerCase();

  // Direct Telegram QR Login hijack (scammers send their own tg://login QR code to hijack victim sessions!)
  if (lower.startsWith('tg://login') || lower.includes('tg://login?token=')) {
    return {
      decodedText: qrText,
      extractedUrls,
      suspiciousReason:
        'QR Code contains a Telegram Session Login hijack token (tg://login) — scanning this gives the attacker full control of your Telegram account',
      riskScore: 98,
      category: 'phishing',
    };
  }

  // QR code pointing straight to executable / APK download
  if (/\.(?:apk|xapk|exe|msi|scr|com|bat|ps1|vbs|zip|rar)(?:$|\?)/i.test(lower)) {
    return {
      decodedText: qrText,
      extractedUrls,
      suspiciousReason: `QR Code hides a direct download link to a dangerous executable/package (${qrText.slice(0, 64)})`,
      riskScore: 93,
      category: 'executable',
    };
  }

  // QR code pointing to crypto wallet connect / drainer URI
  if (/^(?:wc:|ton:\/\/transfer|tron:|ethereum:.*(?:approve|setapprovalforall)|solana:)/i.test(lower) ||
      /(?:wallet-?connect|claim-?airdrop|free-?usdt|telegram-?stars|ton-?gift|verify-?wallet)/i.test(lower)) {
    return {
      decodedText: qrText,
      extractedUrls,
      suspiciousReason: `QR Code embeds a suspicious crypto wallet drainer or fake airdrop link (${qrText.slice(0, 64)})`,
      riskScore: 90,
      category: 'crypto',
    };
  }

  // QR code pointing to URL shorteners or phishing login patterns
  if (
    extractedUrls.length > 0 &&
    /(?:bit\.ly|tinyurl\.com|t\.co|rb\.gy|cutt\.ly|is\.gd|shorturl\.at|ngrok|trycloudflare\.com|login|verify|account-?suspend|web-?telegram|aba-?verify|acleda-?verify|wing-?verify)/i.test(
      lower
    )
  ) {
    return {
      decodedText: qrText,
      extractedUrls,
      suspiciousReason: `QR Code hides a disguised/shortened phishing URL (${extractedUrls[0].slice(0, 64)})`,
      riskScore: 86,
      category: 'phishing',
    };
  }

  return {
    decodedText: qrText,
    extractedUrls,
    suspiciousReason: null,
    riskScore: 0,
    category: 'clean',
  };
}

// ============================================================================
// LAYER 16: UNICODE RLO (U+202E) & HOMOGLYPH / PUNYCODE SPOOF DETECTOR
// ============================================================================

const BIDI_OVERRIDE_REGEX = /[\u202A-\u202E\u2066-\u2069\u200E\u200F\u061C]/;

const CYRILLIC_OR_GREEK_CONFUSABLES: Record<string, string> = {
  '\u0430': 'a', // а
  '\u0435': 'e', // е
  '\u043e': 'o', // о
  '\u0440': 'p', // р
  '\u0441': 'c', // с
  '\u0443': 'y', // у
  '\u0445': 'x', // х
  '\u0456': 'i', // і
  '\u0458': 'j', // ј
  '\u04bb': 'h', // һ
  '\u0455': 's', // ѕ
  '\u03b1': 'a', // α
  '\u03b5': 'e', // ε
  '\u03bf': 'o', // ο
  '\u03c1': 'p', // ρ
  '\u03ba': 'k', // κ
  '\u03bd': 'v', // ν
  '\u03b9': 'i', // ι
};

const HIGH_VALUE_BRANDS = [
  'telegram',
  'fragment',
  'binance',
  'metamask',
  'trustwallet',
  'coinbase',
  'okx',
  'bybit',
  'ababank',
  'acledabank',
  'wingbank',
  'canadiabank',
  'bakong',
  'paypal',
  'google',
  'apple',
  'microsoft',
  'facebook',
  'whatsapp',
];

function skeletonizeHomoglyphs(input: string): string {
  let out = '';
  for (const ch of input.toLowerCase()) {
    out += CYRILLIC_OR_GREEK_CONFUSABLES[ch] || ch;
  }
  return out
    .replace(/0/g, 'o')
    .replace(/1/g, 'l')
    .replace(/rn/g, 'm');
}

export function inspectUnicodeAndHomoglyphs(
  fileName: string,
  urls: string[]
): ExtraLayerFinding | null {
  // 1. Filename Right-to-Left Override (RLO / Bidi) spoofing (e.g. "invoice_\u202Egpj.exe")
  if (fileName && BIDI_OVERRIDE_REGEX.test(fileName)) {
    return {
      isThreat: true,
      riskScore: 97,
      reason: `Disguised filename uses invisible Unicode Right-to-Left Override (RLO) characters to spoof its real extension`,
      category: 'executable',
      extractedUrls: [],
    };
  }

  // 2. Domain Homoglyph / Punycode spoofing
  for (const rawUrl of urls) {
    let host = '';
    try {
      const normalized = /^https?:\/\//i.test(rawUrl) ? rawUrl : `https://${rawUrl}`;
      host = new URL(normalized).hostname.toLowerCase();
    } catch {
      host = rawUrl.toLowerCase().replace(/^https?:\/\//, '').split('/')[0];
    }
    if (!host) continue;

    // Check mixed Latin + Cyrillic/Greek lookalike characters in raw URL host
    const rawHostSlice = rawUrl.replace(/^https?:\/\//i, '').split(/[/?#]/)[0];
    const hasLatin = /[a-z]/i.test(rawHostSlice);
    const hasConfusableScript = /[\u0400-\u04FF\u0370-\u03FF]/.test(rawHostSlice);
    if (hasLatin && hasConfusableScript) {
      return {
        isThreat: true,
        riskScore: 94,
        reason: `Homoglyph spoof domain mixes Latin with Cyrillic/Greek lookalike letters (${rawHostSlice})`,
        category: 'phishing',
        extractedUrls: [],
      };
    }

    // Check Punycode (xn--) or confusable skeleton impersonating trusted brands
    const isPunycode = host.includes('xn--');
    const skeleton = skeletonizeHomoglyphs(rawHostSlice);
    if (isPunycode) {
      const matchedBrand = HIGH_VALUE_BRANDS.find((b) => skeleton.includes(b) || host.includes(b));
      if (matchedBrand || rawHostSlice !== host) {
        return {
          isThreat: true,
          riskScore: 93,
          reason: `IDN Punycode spoof domain (${host}) detected — commonly used to impersonate legitimate login portals`,
          category: 'phishing',
          extractedUrls: [],
        };
      }
    }

    // Lookalike typosquatting for Telegram / major local banks
    if (
      (/(?:te1egram|t3legram|telegrm|telegrarn|telegram-?login|telegram-?verify|telegram-?support|web-?te1egram)/i.test(host) &&
        !host.endsWith('.telegram.org') &&
        host !== 'telegram.org') ||
      (/(?:aba-?bank-?verify|acleda-?verify|wing-?bank-?verify|bakong-?verify|aba-?kyc|acleda-?kyc)/i.test(host))
    ) {
      return {
        isThreat: true,
        riskScore: 91,
        reason: `Brand impersonation / typosquatting phishing domain detected (${host})`,
        category: 'phishing',
        extractedUrls: [],
      };
    }
  }

  return null;
}

// ============================================================================
// LAYER 17: PASSWORD-PROTECTED ARCHIVE & PDF EXPLOIT / LINK TRAP INSPECTOR
// ============================================================================

const PASSWORD_HINT_REGEX =
  /(?:\b(?:pass(?:word)?|pwd|pw|pin|unlock\s*code|archive\s*pass|zip\s*pass)\b\s*[:=\-]?\s*\S+|លេខសម្ងាត់|ពាក្យសម្ងាត់|កូដបើក)/i;

function isEncryptedZipBuffer(buf: Buffer): boolean {
  if (buf.length < 30) return false;
  // Local File Header signature: 50 4B 03 04 -> General Purpose Bit Flag at offset 6 (bit 0 = encrypted)
  if (buf[0] === 0x50 && buf[1] === 0x4b && buf[2] === 0x03 && buf[3] === 0x04) {
    const flags = buf.readUInt16LE(6);
    if ((flags & 0x0001) !== 0) return true;
  }
  // Scan for additional local file headers or central directory headers inside the sample
  for (let i = 0; i < Math.min(buf.length - 10, 65500); i++) {
    if (buf[i] === 0x50 && buf[i + 1] === 0x4b) {
      if (buf[i + 2] === 0x03 && buf[i + 3] === 0x04) {
        const flags = buf.readUInt16LE(i + 6);
        if ((flags & 0x0001) !== 0) return true;
      } else if (buf[i + 2] === 0x01 && buf[i + 3] === 0x02) {
        const flags = buf.readUInt16LE(i + 8);
        if ((flags & 0x0001) !== 0) return true;
      }
    }
  }
  return false;
}

function isEncryptedRarOr7zBuffer(buf: Buffer): boolean {
  if (buf.length < 32) return false;
  // RAR4 signature: 52 61 72 21 1A 07 00
  if (
    buf[0] === 0x52 &&
    buf[1] === 0x61 &&
    buf[2] === 0x72 &&
    buf[3] === 0x21 &&
    buf[4] === 0x1a &&
    buf[5] === 0x07 &&
    buf[6] === 0x00
  ) {
    // Archive header flags at offset 10 (bit 0x0080 = block headers encrypted)
    const archiveFlags = buf.readUInt16LE(10);
    if ((archiveFlags & 0x0080) !== 0) return true;
    // Scan for File Header (0x74) with encrypted bit (0x0004)
    for (let i = 7; i < Math.min(buf.length - 8, 4096); i++) {
      if (buf[i] === 0x74) {
        const fhFlags = buf.readUInt16LE(i + 1);
        if ((fhFlags & 0x0004) !== 0 && (fhFlags & 0x8000) !== 0) return true;
      }
    }
  }
  // RAR5 signature: 52 61 72 21 1A 07 01 00 -> Header type 4 (Archive Encryption Header)
  if (
    buf[0] === 0x52 &&
    buf[1] === 0x61 &&
    buf[2] === 0x72 &&
    buf[3] === 0x21 &&
    buf[4] === 0x1a &&
    buf[5] === 0x07 &&
    buf[6] === 0x01 &&
    buf[7] === 0x00
  ) {
    // First header after 8-byte sig: CRC32 (4 bytes), header size (vint), header type (vint): 4 = encryption
    if (buf.length > 15 && buf[13] === 0x04) return true;
    // Also check for encryption extra area / AES marker inside RAR5 sample
    const sampleLatin = buf.subarray(0, Math.min(buf.length, 4096)).toString('latin1');
    if (sampleLatin.includes('\x04\x00\x01') && buf[12] < 0x40 && buf[13] === 0x04) return true;
  }
  // 7z signature: 37 7A BC AF 27 1C -> AES-256 codec ID bytes: 06 F1 07 01
  if (
    buf[0] === 0x37 &&
    buf[1] === 0x7a &&
    buf[2] === 0xbc &&
    buf[3] === 0xaf &&
    buf[4] === 0x27 &&
    buf[5] === 0x1c
  ) {
    const aesCodec = Buffer.from([0x06, 0xf1, 0x07, 0x01]);
    if (buf.indexOf(aesCodec) !== -1) return true;
  }
  return false;
}

export function inspectArchiveEncryptionAndPdf(
  fileName: string,
  mime: string,
  text: string,
  buf?: Buffer
): ExtraLayerFinding | null {
  if (!buf || buf.length < 16) return null;

  const clean = (fileName || '').toLowerCase().trim();
  const ext = clean.includes('.') ? clean.split('.').pop() || '' : '';
  const hasPasswordHint = PASSWORD_HINT_REGEX.test(text || '');

  // 1. Password-Protected Archive Check (ZIP / RAR / 7z)
  const isArchiveLike = ['zip', 'rar', '7z', 'cab'].includes(ext) ||
    /zip|rar|7z|compressed/i.test(mime || '') ||
    (buf[0] === 0x50 && buf[1] === 0x4b && buf[2] === 0x03 && buf[3] === 0x04) ||
    (buf[0] === 0x52 && buf[1] === 0x61 && buf[2] === 0x72 && buf[3] === 0x21) ||
    (buf[0] === 0x37 && buf[1] === 0x7a && buf[2] === 0xbc && buf[3] === 0xaf);

  // Exclude regular Office XML docs (.docx/.xlsx/.pptx) which use ZIP headers without malicious archive intent unless encrypted
  const isStandardOffice = ['docx', 'xlsx', 'pptx', 'odt', 'ods', 'apk', 'jar'].includes(ext);

  if (isArchiveLike && !isStandardOffice) {
    const encrypted = isEncryptedZipBuffer(buf) || isEncryptedRarOr7zBuffer(buf);
    if (encrypted) {
      if (hasPasswordHint) {
        return {
          isThreat: true,
          riskScore: 92,
          reason: `Password-protected archive (.${ext || 'zip'}) paired with password in message — classic antivirus-evasion malware dropper`,
          category: 'archive',
          extractedUrls: [],
        };
      }
      return {
        isThreat: true,
        riskScore: 76,
        reason: `Password-protected encrypted archive (.${ext || 'zip'}) hides its contents from deep malware inspection`,
        category: 'archive',
        extractedUrls: [],
      };
    }
  }

  // 2. PDF Active Exploit & Embedded Link Inspector (%PDF-)
  const isPdf =
    ext === 'pdf' ||
    (mime || '').toLowerCase().includes('pdf') ||
    (buf[0] === 0x25 && buf[1] === 0x50 && buf[2] === 0x44 && buf[3] === 0x46);

  if (isPdf) {
    const pdfText = buf.subarray(0, Math.min(buf.length, 256 * 1024)).toString('latin1');

    // Extract embedded /URI (https://...) links inside the PDF so callers can scan them against all threat feeds
    const extractedUrls: string[] = [];
    const uriRegex = /\/URI\s*\((https?:\/\/[^)\r\n]{4,300})\)/gi;
    let m: RegExpExecArray | null;
    while ((m = uriRegex.exec(pdfText)) !== null) {
      const candidate = m[1].trim();
      if (candidate && !extractedUrls.includes(candidate)) {
        extractedUrls.push(candidate);
        if (extractedUrls.length >= 15) break;
      }
    }

    // /Launch action (executes OS binaries from PDF!)
    if (/\/Launch\b/i.test(pdfText) && (/\/Action\b|\/OpenAction\b|\/F\s*\(/i.test(pdfText))) {
      return {
        isThreat: true,
        riskScore: 95,
        reason: 'Weaponized PDF contains a /Launch action capable of executing system commands or malware',
        category: 'executable',
        extractedUrls,
      };
    }

    // Embedded executable file inside PDF
    if (/\/EmbeddedFile\b/i.test(pdfText) && /\.(?:exe|bat|cmd|ps1|vbs|js|scr|com|msi|apk|lnk|hta)\b/i.test(pdfText)) {
      return {
        isThreat: true,
        riskScore: 93,
        reason: 'PDF embeds a hidden executable attachment (/EmbeddedFile dropper)',
        category: 'executable',
        extractedUrls,
      };
    }

    // Auto-running JavaScript inside PDF (/OpenAction or /AA + /JavaScript or /JS)
    if ((/\/JavaScript\b|\/JS\b/i.test(pdfText)) && (/\/OpenAction\b|\/AA\b/i.test(pdfText))) {
      return {
        isThreat: true,
        riskScore: 90,
        reason: 'Weaponized PDF contains auto-executing /JavaScript payload (/OpenAction)',
        category: 'macro',
        extractedUrls,
      };
    }

    if (extractedUrls.length > 0) {
      return {
        isThreat: false,
        riskScore: 0,
        reason: '',
        category: 'clean',
        extractedUrls,
      };
    }
  }

  return null;
}

// ============================================================================
// LAYER 18: KHMER + REGIONAL & ENGLISH SCAM HEURISTICS
// ============================================================================

export function inspectRegionalScamText(
  text: string,
  hasUrlOrFile: boolean
): ExtraLayerFinding | null {
  if (!text || text.trim().length < 6) return null;
  const raw = text.trim();
  const lower = raw.toLowerCase();

  // 1. Khmer & English Bank / Fintech Impersonation (ABA, ACLEDA, Wing, Canadia, Bakong, TrueMoney)
  const mentionsRegionalBank =
    /(?:\baba\b|acleda|wing\s*bank|canadia|bakong|truemoney|ធនាគារ\s*ABA|អេស៊ីលីដា|វីង|កាណាឌីយ៉ា|បាគង)/i.test(raw);
  const bankUrgencyKhmerOrEn =
    /(?:គណនីរបស់អ្នកនឹងត្រូវបិទ|គណនីត្រូវបានផ្អាក|ផ្ទៀងផ្ទាត់គណនី|បំពេញព័ត៌មាន|ផ្ញើកូដ|លេខកូដ\s*OTP|លេខសម្ងាត់\s*PIN|ចុចតំណភ្ជាប់|account\s*(?:suspended|locked|frozen|blocked)|verify\s*(?:your\s*)?(?:kyc|account|bank)|send\s*(?:your\s*)?otp)/i.test(
      raw
    );
  if (mentionsRegionalBank && bankUrgencyKhmerOrEn) {
    return {
      isThreat: true,
      riskScore: 91,
      reason: 'Regional Bank/Fintech impersonation scam (fake ABA/ACLEDA/Wing account lock or OTP/KYC theft lure)',
      category: 'phishing',
      extractedUrls: [],
    };
  }

  // 2. Telegram 5-Digit Login Code / Vote-For-Contest Account Hijack (Khmer & English)
  if (
    /(?:លេខកូដ\s*[៥5]\s*ខ្ទង់|លេខកូដចូល\s*telegram|ផ្ញើលេខកូដ.*telegram|កូដ\s*telegram.*ផ្ញើ|send\s*(?:me\s*)?the\s*5[\s-]?digit|forward\s*(?:me\s*)?the\s*(?:login|telegram)\s*code)/i.test(
      raw
    ) ||
    (/(?:បោះឆ្នោតឲ្យ|ជួយបោះឆ្នោត|vote\s*for\s*my\s*(?:niece|daughter|friend|cousin|son)|help\s*me\s*vote)/i.test(raw) &&
      hasUrlOrFile)
  ) {
    return {
      isThreat: true,
      riskScore: 90,
      reason: 'Telegram account takeover lure (5-digit login code theft or fake contest voting phishing)',
      category: 'phishing',
      extractedUrls: [],
    };
  }

  // 3. Khmer Fake Tax / Customs / Police / Delivery APK Install Scam
  if (
    /(?:ពន្ធដារ|អគ្គនាយកដ្ឋានពន្ធដារ|គយ\s*និង\s*រដ្ឋាករ|ប៉ូលីស|ដីកា|បញ្ជីទំនិញដឹកជញ្ជូន|ទាញយកកម្មវិធី|ដំឡើងកម្មវិធី\s*APK|tax\s*department|customs\s*clearance\s*apk)/i.test(
      raw
    ) &&
    (hasUrlOrFile || /(?:ដំឡើង|ទាញយក|ចុច|apk|install|download|បង់ប្រាក់|ផាកពិន័យ)/i.test(raw))
  ) {
    return {
      isThreat: true,
      riskScore: 89,
      reason: 'Fake Tax/Customs/Delivery impersonation lure attempting to trick victim into opening malware or phishing link',
      category: 'scam',
      extractedUrls: [],
    };
  }

  // 4. Part-Time Job / Task Commission / Fake Prize / USDT Deposit Scam (Khmer & English)
  if (
    /(?:ការងារក្រៅម៉ោង|រកលុយតាមអនឡាញ|ចំណូលប្រចាំថ្ងៃ|ផ្ញើប្រាក់កក់|បញ្ចូលទឹកប្រាក់.*ដកប្រាក់|ឈ្នះរង្វាន់ធំ|អ្នកបានឈ្នះរង្វាន់|part[\s-]?time\s*job.*(?:usdt|\$\d+)|like\s*videos?\s*(?:and\s*)?earn|deposit\s*(?:usdt|money)\s*to\s*(?:unlock|withdraw)|send\s*\d+(?:\.\d+)?\s*(?:usdt|eth|btc|trx|ton)\s*to\s*(?:verify|receive|double))/i.test(
      raw
    )
  ) {
    return {
      isThreat: true,
      riskScore: 86,
      reason: 'Online task/job deposit scam, fake prize lure, or advance-fee crypto transfer fraud',
      category: 'scam',
      extractedUrls: [],
    };
  }

  // 5. Hardcoded Crypto Wallet Address + "Send to Verify / Double / Unlock" Scam
  const hasCryptoWalletAddr =
    /\b(?:0x[a-fA-F0-9]{40}|T[1-9A-HJ-NP-Za-km-z]{33}|bc1[a-z0-9]{39,59}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b/.test(raw);
  if (
    hasCryptoWalletAddr &&
    /(?:send|transfer|deposit|verify|double|bonus|airdrop|unlock|ផ្ញើ|វេរ|បញ្ចូល)/i.test(lower)
  ) {
    return {
      isThreat: true,
      riskScore: 88,
      reason: 'Crypto advance-fee scam containing wallet address requesting verification or deposit transfer',
      category: 'crypto',
      extractedUrls: [],
    };
  }

  return null;
}

// ============================================================================
// LAYER 19: ONE-TAP SHARED GLOBAL BLACKLIST (SENDERS, DOMAINS, FILE HASHES)
// ============================================================================

export interface GlobalBlacklistEntry {
  id: string;
  type: 'sender' | 'domain' | 'sha256';
  value: string;
  label: string;
  addedBy: string;
  addedAt: number;
  reason: string;
}

export interface PendingBlacklistContext {
  token: string;
  senderId?: string;
  senderName: string;
  sha256?: string;
  domain?: string;
  fileName?: string;
  reason: string;
  createdAt: number;
}

const GLOBAL_BLACKLIST_FILE = path.join(os.tmpdir(), 'sentinelgram-global-blacklist-v1.json');

const globalBlockedSenders = new Map<string, GlobalBlacklistEntry>();
const globalBlockedDomains = new Map<string, GlobalBlacklistEntry>();
const globalBlockedHashes = new Map<string, GlobalBlacklistEntry>();
const pendingBlacklistTokens = new Map<string, PendingBlacklistContext>();

function loadGlobalBlacklistFromDisk(): void {
  try {
    if (!fs.existsSync(GLOBAL_BLACKLIST_FILE)) return;
    const raw = JSON.parse(fs.readFileSync(GLOBAL_BLACKLIST_FILE, 'utf8'));
    if (Array.isArray(raw?.entries)) {
      for (const e of raw.entries as GlobalBlacklistEntry[]) {
        if (!e?.type || !e?.value) continue;
        const val = String(e.value).trim().toLowerCase();
        if (e.type === 'sender') globalBlockedSenders.set(val, e);
        else if (e.type === 'domain') globalBlockedDomains.set(val, e);
        else if (e.type === 'sha256') globalBlockedHashes.set(val, e);
      }
    }
  } catch {
    // Non-fatal
  }
}

function saveGlobalBlacklistToDisk(): void {
  try {
    const entries: GlobalBlacklistEntry[] = [
      ...globalBlockedSenders.values(),
      ...globalBlockedDomains.values(),
      ...globalBlockedHashes.values(),
    ];
    fs.writeFileSync(GLOBAL_BLACKLIST_FILE, JSON.stringify({ entries }, null, 2), { mode: 0o600 });
  } catch {
    // Non-fatal
  }
}

loadGlobalBlacklistFromDisk();

export function createBlacklistActionToken(ctx: Omit<PendingBlacklistContext, 'token' | 'createdAt'>): string {
  const now = Date.now();
  // Prune old tokens (> 48h) so memory stays tiny
  if (pendingBlacklistTokens.size > 400) {
    for (const [k, v] of pendingBlacklistTokens.entries()) {
      if (now - v.createdAt > 48 * 3600 * 1000) pendingBlacklistTokens.delete(k);
    }
  }
  const token = crypto.randomBytes(4).toString('hex');
  pendingBlacklistTokens.set(token, {
    ...ctx,
    token,
    createdAt: now,
  });
  return token;
}

export function getBlacklistActionContext(token: string): PendingBlacklistContext | undefined {
  return pendingBlacklistTokens.get(token.trim());
}

export function extractRegistrableDomain(rawUrl?: string): string {
  if (!rawUrl) return '';
  try {
    const normalized = /^https?:\/\//i.test(rawUrl) ? rawUrl : `https://${rawUrl}`;
    return new URL(normalized).hostname.toLowerCase().replace(/^www\./, '');
  } catch {
    return rawUrl.toLowerCase().replace(/^https?:\/\//, '').split('/')[0].replace(/^www\./, '');
  }
}

export function addToGlobalBlacklist(params: {
  senderId?: string;
  senderName?: string;
  sha256?: string;
  domain?: string;
  fileName?: string;
  reason?: string;
  addedBy: string;
}): GlobalBlacklistEntry[] {
  // Reload latest disk entries first so server.ts & bot-worker.ts stay in sync
  loadGlobalBlacklistFromDisk();
  const added: GlobalBlacklistEntry[] = [];
  const now = Date.now();
  const reason = params.reason || 'Confirmed scammer/malware via Global Blacklist';

  if (params.senderId && /^\d+$/.test(params.senderId.trim())) {
    const val = params.senderId.trim();
    const entry: GlobalBlacklistEntry = {
      id: `s_${val}`,
      type: 'sender',
      value: val,
      label: params.senderName || `User ${val}`,
      addedBy: params.addedBy,
      addedAt: now,
      reason,
    };
    globalBlockedSenders.set(val, entry);
    added.push(entry);
  }

  if (params.domain) {
    const dom = extractRegistrableDomain(params.domain);
    // Never globally blacklist telegram.org or google.com accidentally
    const safeIgnore = new Set(['t.me', 'telegram.org', 'google.com', 'youtube.com', 'facebook.com']);
    if (dom && dom.includes('.') && !safeIgnore.has(dom)) {
      const entry: GlobalBlacklistEntry = {
        id: `d_${dom}`,
        type: 'domain',
        value: dom,
        label: dom,
        addedBy: params.addedBy,
        addedAt: now,
        reason,
      };
      globalBlockedDomains.set(dom, entry);
      added.push(entry);
    }
  }

  if (params.sha256 && /^[a-f0-9]{64}$/i.test(params.sha256.trim())) {
    const h = params.sha256.trim().toLowerCase();
    const entry: GlobalBlacklistEntry = {
      id: `h_${h.slice(0, 12)}`,
      type: 'sha256',
      value: h,
      label: params.fileName || `${h.slice(0, 16)}...`,
      addedBy: params.addedBy,
      addedAt: now,
      reason,
    };
    globalBlockedHashes.set(h, entry);
    added.push(entry);
  }

  if (added.length > 0) {
    saveGlobalBlacklistToDisk();
  }
  return added;
}

export function removeFromGlobalBlacklist(valueOrId: string): boolean {
  loadGlobalBlacklistFromDisk();
  const key = valueOrId.trim().toLowerCase();
  let removed = false;
  for (const [k, v] of globalBlockedSenders.entries()) {
    if (k === key || v.id.toLowerCase() === key) {
      globalBlockedSenders.delete(k);
      removed = true;
    }
  }
  for (const [k, v] of globalBlockedDomains.entries()) {
    if (k === key || v.id.toLowerCase() === key) {
      globalBlockedDomains.delete(k);
      removed = true;
    }
  }
  for (const [k, v] of globalBlockedHashes.entries()) {
    if (k === key || v.id.toLowerCase() === key || k.startsWith(key)) {
      globalBlockedHashes.delete(k);
      removed = true;
    }
  }
  if (removed) saveGlobalBlacklistToDisk();
  return removed;
}

export function checkGlobalBlacklist(params: {
  senderId?: string;
  sha256?: string;
  urls?: string[];
}): ExtraLayerFinding | null {
  if (params.senderId) {
    const hit = globalBlockedSenders.get(params.senderId.trim());
    if (hit) {
      return {
        isThreat: true,
        riskScore: 99,
        reason: `Global Blacklist Match — Known scammer/attacker account (${hit.label}, ID: ${hit.value})`,
        category: 'scam',
        extractedUrls: [],
      };
    }
  }

  if (params.sha256) {
    const hit = globalBlockedHashes.get(params.sha256.trim().toLowerCase());
    if (hit) {
      return {
        isThreat: true,
        riskScore: 99,
        reason: `Global Blacklist Match — Confirmed malware file hash (${hit.label})`,
        category: 'executable',
        extractedUrls: [],
      };
    }
  }

  if (Array.isArray(params.urls)) {
    for (const u of params.urls) {
      const dom = extractRegistrableDomain(u);
      if (!dom) continue;
      const hit = globalBlockedDomains.get(dom);
      if (hit) {
        return {
          isThreat: true,
          riskScore: 99,
          reason: `Global Blacklist Match — Blocked phishing/scam domain (${dom})`,
          category: 'phishing',
          extractedUrls: [],
        };
      }
    }
  }

  return null;
}

export function getGlobalBlacklistSummary(): {
  senders: GlobalBlacklistEntry[];
  domains: GlobalBlacklistEntry[];
  hashes: GlobalBlacklistEntry[];
  total: number;
} {
  loadGlobalBlacklistFromDisk();
  const senders = Array.from(globalBlockedSenders.values());
  const domains = Array.from(globalBlockedDomains.values());
  const hashes = Array.from(globalBlockedHashes.values());
  return {
    senders,
    domains,
    hashes,
    total: senders.length + domains.length + hashes.length,
  };
}

export function formatGlobalBlacklistPanel(lang: BotLanguage = getUserLanguage('334856454')): { text: string; reply_markup: any } {
  const summary = getGlobalBlacklistSummary();
  const isKm = lang === 'km';
  const lines: string[] = isKm
    ? [
        `⛔ បញ្ជីខ្មៅសកល — SENTINELGRAM`,
        `────────────────────`,
        `• គណនីជនបោកប្រាស់: ${summary.senders.length}`,
        `• គេហទំព័រមេរោគ/បោកប្រាស់: ${summary.domains.length}`,
        `• ឯកសារមេរោគ (Hash): ${summary.hashes.length}`,
        `• សរុប: ${summary.total} (ការពារអ្នកប្រើប្រាស់ទាំងអស់)`,
        ``,
      ]
    : [
        `⛔ GLOBAL BLACKLIST — SENTINELGRAM`,
        `────────────────────`,
        `• Blocked Sender IDs: ${summary.senders.length}`,
        `• Blocked Domains: ${summary.domains.length}`,
        `• Blocked File Hashes: ${summary.hashes.length}`,
        `• Total Rules: ${summary.total} (Protects all subscribers)`,
        ``,
      ];

  const rows: Array<Array<{ text: string; callback_data: string }>> = [];
  const allEntries = [...summary.senders, ...summary.domains, ...summary.hashes].slice(0, 10);

  if (allEntries.length === 0) {
    lines.push(
      isKm
        ? `មិនទាន់មានបញ្ជីខ្មៅនៅឡើយទេ។ ចុច "⛔ Global Blacklist" លើការជូនដំណឹងហានិភ័យដើម្បីបន្ថែម។`
        : `No custom blacklist entries yet. Tap "⛔ Global Blacklist" on any threat alert to add one.`
    );
  } else {
    allEntries.forEach((e, idx) => {
      lines.push(`${idx + 1}. [${e.type.toUpperCase()}] ${e.label} (${e.value.slice(0, 24)})`);
      rows.push([
        {
          text: isKm ? `✕ ដកចេញ ${e.label.slice(0, 22)}` : `✕ Unblock ${e.label.slice(0, 22)}`,
          callback_data: `gbl_del_${e.id.slice(0, 48)}`,
        },
      ]);
    });
  }

  rows.push([
    { text: isKm ? '↻ ធ្វើបច្ចុប្បន្នភាព' : '↻ Refresh', callback_data: 'adm_blacklist' },
    { text: isKm ? '← ផ្ទាំង Admin' : '← Admin Console', callback_data: 'cmd_admin' },
  ]);

  return {
    text: lines.join('\n'),
    reply_markup: { inline_keyboard: rows },
  };
}

// ============================================================================
// GLOBAL WHITELIST (TRUSTED SENDERS & SAFE BUSINESS DOMAINS)
// ============================================================================

export interface GlobalWhitelistEntry {
  id: string;
  type: 'sender' | 'domain';
  value: string;
  label: string;
  addedBy: string;
  addedAt: number;
}

const GLOBAL_WHITELIST_FILE = path.join(os.tmpdir(), 'sentinelgram-global-whitelist-v1.json');
const globalTrustedSenders = new Map<string, GlobalWhitelistEntry>();
const globalTrustedDomains = new Map<string, GlobalWhitelistEntry>();

function loadGlobalWhitelistFromDisk(): void {
  try {
    if (!fs.existsSync(GLOBAL_WHITELIST_FILE)) return;
    const raw = JSON.parse(fs.readFileSync(GLOBAL_WHITELIST_FILE, 'utf8'));
    if (Array.isArray(raw?.entries)) {
      globalTrustedSenders.clear();
      globalTrustedDomains.clear();
      for (const e of raw.entries as GlobalWhitelistEntry[]) {
        if (!e?.type || !e?.value) continue;
        const val = String(e.value).trim().toLowerCase();
        if (e.type === 'sender') globalTrustedSenders.set(val, e);
        else if (e.type === 'domain') globalTrustedDomains.set(val, e);
      }
    }
  } catch {
    // Non-fatal
  }
}

function saveGlobalWhitelistToDisk(): void {
  try {
    const entries: GlobalWhitelistEntry[] = [
      ...globalTrustedSenders.values(),
      ...globalTrustedDomains.values(),
    ];
    fs.writeFileSync(GLOBAL_WHITELIST_FILE, JSON.stringify({ entries }, null, 2), { mode: 0o600 });
  } catch {
    // Non-fatal
  }
}

loadGlobalWhitelistFromDisk();

export function addToGlobalWhitelist(params: {
  senderId?: string;
  senderName?: string;
  domain?: string;
  addedBy: string;
}): GlobalWhitelistEntry[] {
  loadGlobalWhitelistFromDisk();
  const added: GlobalWhitelistEntry[] = [];
  const now = Date.now();

  if (params.senderId && /^\d+$/.test(params.senderId.trim())) {
    const val = params.senderId.trim();
    const entry: GlobalWhitelistEntry = {
      id: `ws_${val}`,
      type: 'sender',
      value: val,
      label: params.senderName || `Trusted User ${val}`,
      addedBy: params.addedBy,
      addedAt: now,
    };
    globalTrustedSenders.set(val, entry);
    added.push(entry);
  }

  if (params.domain) {
    const dom = extractRegistrableDomain(params.domain);
    if (dom && dom.includes('.')) {
      const entry: GlobalWhitelistEntry = {
        id: `wd_${dom}`,
        type: 'domain',
        value: dom,
        label: dom,
        addedBy: params.addedBy,
        addedAt: now,
      };
      globalTrustedDomains.set(dom, entry);
      added.push(entry);
    }
  }

  if (added.length > 0) saveGlobalWhitelistToDisk();
  return added;
}

export function removeFromGlobalWhitelist(valueOrId: string): boolean {
  loadGlobalWhitelistFromDisk();
  const key = valueOrId.trim().toLowerCase();
  let removed = false;
  for (const [k, v] of globalTrustedSenders.entries()) {
    if (k === key || v.id.toLowerCase() === key) {
      globalTrustedSenders.delete(k);
      removed = true;
    }
  }
  for (const [k, v] of globalTrustedDomains.entries()) {
    if (k === key || v.id.toLowerCase() === key) {
      globalTrustedDomains.delete(k);
      removed = true;
    }
  }
  if (removed) saveGlobalWhitelistToDisk();
  return removed;
}

export function isGloballyWhitelisted(params: {
  senderId?: string;
  urls?: string[];
}): GlobalWhitelistEntry | null {
  if (params.senderId) {
    const hit = globalTrustedSenders.get(params.senderId.trim());
    if (hit) return hit;
  }
  if (Array.isArray(params.urls) && params.urls.length > 0) {
    // Whitelist applies when ALL URLs in the message belong to trusted domains
    let matched: GlobalWhitelistEntry | null = null;
    for (const u of params.urls) {
      const dom = extractRegistrableDomain(u);
      const hit = dom ? globalTrustedDomains.get(dom) : undefined;
      if (!hit) return null;
      matched = hit;
    }
    return matched;
  }
  return null;
}

export function getGlobalWhitelistSummary(): {
  senders: GlobalWhitelistEntry[];
  domains: GlobalWhitelistEntry[];
  total: number;
} {
  loadGlobalWhitelistFromDisk();
  const senders = Array.from(globalTrustedSenders.values());
  const domains = Array.from(globalTrustedDomains.values());
  return { senders, domains, total: senders.length + domains.length };
}

export function formatGlobalWhitelistPanel(lang: BotLanguage = getUserLanguage('334856454')): { text: string; reply_markup: any } {
  const summary = getGlobalWhitelistSummary();
  const isKm = lang === 'km';
  const lines: string[] = isKm
    ? [
        `✓ បញ្ជីសុវត្ថិភាព — SENTINELGRAM`,
        `────────────────────`,
        `• គណនីទុកចិត្ត: ${summary.senders.length}`,
        `• គេហទំព័រទុកចិត្ត: ${summary.domains.length}`,
        `• សរុប: ${summary.total}`,
        ``,
      ]
    : [
        `✓ TRUSTED WHITELIST — SENTINELGRAM`,
        `────────────────────`,
        `• Trusted Sender IDs: ${summary.senders.length}`,
        `• Trusted Domains: ${summary.domains.length}`,
        `• Total Rules: ${summary.total}`,
        ``,
      ];

  const rows: Array<Array<{ text: string; callback_data: string }>> = [];
  const allEntries = [...summary.senders, ...summary.domains].slice(0, 10);

  if (allEntries.length === 0) {
    lines.push(isKm ? `មិនទាន់មានបញ្ជីសុវត្ថិភាពនៅឡើយទេ។` : `No custom whitelist entries yet.`);
  } else {
    allEntries.forEach((e, idx) => {
      lines.push(`${idx + 1}. [${e.type.toUpperCase()}] ${e.label} (${e.value})`);
      rows.push([
        {
          text: isKm ? `✕ ដកចេញ ${e.label.slice(0, 22)}` : `✕ Remove ${e.label.slice(0, 22)}`,
          callback_data: `gwl_del_${e.id.slice(0, 48)}`,
        },
      ]);
    });
  }

  lines.push(``);
  lines.push(isKm ? `ពាក្យបញ្ជារហ័ស:` : `Quick Commands:`);
  lines.push(`• /whitelist add example.com`);
  lines.push(`• /whitelist add 123456789`);
  lines.push(`• /whitelist remove example.com`);

  rows.push([
    { text: isKm ? '↻ ធ្វើបច្ចុប្បន្នភាព' : '↻ Refresh', callback_data: 'adm_whitelist' },
    { text: isKm ? '← ផ្ទាំង Admin' : '← Admin Console', callback_data: 'cmd_admin' },
  ]);

  return {
    text: lines.join('\n'),
    reply_markup: { inline_keyboard: rows },
  };
}

// ============================================================================
// PER-USER LANGUAGE PREFERENCE (ENGLISH / KHMER)
// ============================================================================

export type BotLanguage = 'en' | 'km';

const USER_PREFS_FILE = path.join(os.tmpdir(), 'sentinelgram-user-prefs-v1.json');
const userLanguageMap = new Map<string, BotLanguage>();

function loadUserPrefsFromDisk(): void {
  try {
    if (!fs.existsSync(USER_PREFS_FILE)) return;
    const raw = JSON.parse(fs.readFileSync(USER_PREFS_FILE, 'utf8'));
    if (raw?.languages && typeof raw.languages === 'object') {
      for (const [k, v] of Object.entries(raw.languages)) {
        if (v === 'en' || v === 'km') userLanguageMap.set(String(k), v);
      }
    }
  } catch {
    // Non-fatal
  }
}

function saveUserPrefsToDisk(): void {
  try {
    fs.writeFileSync(
      USER_PREFS_FILE,
      JSON.stringify({ languages: Object.fromEntries(userLanguageMap.entries()) }, null, 2),
      { mode: 0o600 }
    );
  } catch {
    // Non-fatal
  }
}

loadUserPrefsFromDisk();

export function getUserLanguage(chatId?: string): BotLanguage {
  if (!chatId) return 'en';
  loadUserPrefsFromDisk();
  return userLanguageMap.get(chatId.trim()) || 'en';
}

export function setUserLanguage(chatId: string, lang: BotLanguage): void {
  loadUserPrefsFromDisk();
  userLanguageMap.set(chatId.trim(), lang);
  saveUserPrefsToDisk();
}

export function formatLanguageSelectorPanel(chatId: string): { text: string; reply_markup: any } {
  const current = getUserLanguage(chatId);
  const currentLabel = current === 'km' ? 'ភាសាខ្មែរ (Khmer)' : 'English';
  const text =
    current === 'km'
      ? `🌐 ការកំណត់ភាសា — SENTINELGRAM\n` +
        `────────────────────\n` +
        `• ភាសាបច្ចុប្បន្ន: ${currentLabel}\n\n` +
        `ជ្រើសរើសភាសាសម្រាប់ម៉ឺនុយ របាយការណ៍ និងការជូនដំណឹងទាំងអស់៖`
      : `🌐 LANGUAGE SETTINGS — SENTINELGRAM\n` +
        `────────────────────\n` +
        `• Current Language: ${currentLabel}\n\n` +
        `Select your preferred language for menus, reports, and security alerts:\n` +
        `ជ្រើសរើសភាសាសម្រាប់ម៉ឺនុយ និងការជូនដំណឹងទាំងអស់៖`;

  return {
    text,
    reply_markup: {
      inline_keyboard: [
        [
          { text: current === 'en' ? '✓ English' : 'English', callback_data: 'lang_set_en' },
          { text: current === 'km' ? '✓ ភាសាខ្មែរ (Khmer)' : 'ភាសាខ្មែរ (Khmer)', callback_data: 'lang_set_km' },
        ],
        [
          { text: current === 'km' ? '📅 គម្រោងរបស់ខ្ញុំ' : '📅 My Plan', callback_data: 'cmd_plan' },
          { text: current === 'km' ? '← ម៉ឺនុយដើម' : '← Main Menu', callback_data: 'cmd_home' },
        ],
      ],
    },
  };
}

// ============================================================================
// IN-BOT PAYMENT RECEIPT FLOW (WORKS EVEN WITHOUT ADMIN @USERNAME)
// ============================================================================

const awaitingPaymentReceiptMap = new Map<string, number>();
const RECEIPT_SESSION_TTL_MS = 30 * 60 * 1000;

export function setAwaitingPaymentReceipt(chatId: string, awaiting: boolean): void {
  const key = chatId.trim();
  if (!key) return;
  if (awaiting) {
    awaitingPaymentReceiptMap.set(key, Date.now() + RECEIPT_SESSION_TTL_MS);
  } else {
    awaitingPaymentReceiptMap.delete(key);
  }
}

export function isAwaitingPaymentReceipt(chatId: string): boolean {
  const key = chatId.trim();
  const exp = awaitingPaymentReceiptMap.get(key);
  if (!exp) return false;
  if (Date.now() > exp) {
    awaitingPaymentReceiptMap.delete(key);
    return false;
  }
  return true;
}

export function getOptionalAdminDirectUrl(): string | null {
  const explicitUrl = (process.env.ADMIN_CONTACT_URL || '').trim();
  if (explicitUrl && /^https:\/\/t\.me\/[A-Za-z0-9_+]+/i.test(explicitUrl)) {
    return explicitUrl;
  }
  const explicitHandle = (process.env.ADMIN_TELEGRAM_USERNAME || '').trim().replace(/^@+/, '');
  if (explicitHandle && /^[A-Za-z0-9_]{5,}$/.test(explicitHandle)) {
    return `https://t.me/${explicitHandle}`;
  }
  return null;
}

export function getAdminPaymentButtonRows(lang: BotLanguage): Array<Array<{ text: string; callback_data?: string; url?: string }>> {
  const rows: Array<Array<{ text: string; callback_data?: string; url?: string }>> = [
    [
      {
        text: lang === 'km' ? '💳 ផ្ញើវិក្កយបត្របង់ប្រាក់ទៅ Admin' : '💳 Send Payment Receipt to Admin',
        callback_data: 'cmd_pay_receipt',
      },
    ],
  ];
  const directUrl = getOptionalAdminDirectUrl();
  if (directUrl) {
    rows.push([
      {
        text: lang === 'km' ? '💬 ឆាតផ្ទាល់ទៅ Admin NANGSOPHEAK' : '💬 Message Admin NANGSOPHEAK',
        url: directUrl,
      },
    ]);
  }
  return rows;
}

export function formatReceiptPromptScreen(chatId: string, lang: BotLanguage): { text: string; reply_markup: any } {
  const text =
    lang === 'km'
      ? `💳 ផ្ញើវិក្កយបត្របង់ប្រាក់ — SENTINELGRAM\n` +
        `────────────────────\n` +
        `• លេខសម្គាល់គណនី (Chat ID): ${chatId}\n` +
        `• អ្នកគ្រប់គ្រង: Admin NANGSOPHEAK\n\n` +
        `សូមផ្ញើរូបភាព ឬ Screenshot នៃវិក្កយបត្របង់ប្រាក់របស់អ្នកផ្ទាល់នៅក្នុងឆាតនេះឥឡូវនេះ។\n\n` +
        `• ប្រព័ន្ធនឹងបញ្ជូនវិក្កយបត្ររបស់អ្នកដោយផ្ទាល់ទៅកាន់គណនី Admin NANGSOPHEAK ភ្លាមៗ។\n` +
        `• អ្នកអាចសរសេរចំណាំបន្ថែម (ឧ. 1 ខែ / 3 ខែ / 6 ខែ) នៅលើរូបភាពបាន។`
      : `💳 SEND PAYMENT RECEIPT — SENTINELGRAM\n` +
        `────────────────────\n` +
        `• Your Account ID: ${chatId}\n` +
        `• Recipient: Admin NANGSOPHEAK\n\n` +
        `Please send your payment receipt photo or screenshot directly in this chat now.\n\n` +
        `• Your receipt will be forwarded directly to Admin NANGSOPHEAK's private Telegram.\n` +
        `• You may add a note in the photo caption (e.g., 1 Month / 3 Months / 6 Months).`;

  const directUrl = getOptionalAdminDirectUrl();
  const rows: Array<Array<{ text: string; callback_data?: string; url?: string }>> = [];
  if (directUrl) {
    rows.push([
      {
        text: lang === 'km' ? '💬 ឆាតផ្ទាល់ទៅ Admin NANGSOPHEAK' : '💬 Message Admin NANGSOPHEAK',
        url: directUrl,
      },
    ]);
  }
  rows.push([
    {
      text: lang === 'km' ? '✕ បោះបង់' : '✕ Cancel',
      callback_data: 'cmd_cancel_receipt',
    },
    {
      text: lang === 'km' ? '📅 គម្រោងរបស់ខ្ញុំ' : '📅 My Plan',
      callback_data: 'cmd_plan',
    },
  ]);

  return { text, reply_markup: { inline_keyboard: rows } };
}

export function formatReceiptSubmittedConfirm(chatId: string, lang: BotLanguage): { text: string; reply_markup: any } {
  const text =
    lang === 'km'
      ? `✓ បានបញ្ជូនវិក្កយបត្រទៅ Admin NANGSOPHEAK ដោយជោគជ័យ\n` +
        `────────────────────\n` +
        `• លេខសម្គាល់គណនី: ${chatId}\n` +
        `• ស្ថានភាព: ⏳ កំពុងរង់ចាំការពិនិត្យ និងអនុម័ត\n\n` +
        `សូមរង់ចាំបន្តិច — អ្នកនឹងទទួលបានសារជូនដំណឹងភ្លាមៗនៅពេល Admin បន្ថែមថ្ងៃការពារជូនអ្នក។`
      : `✓ Payment Receipt Sent to Admin NANGSOPHEAK\n` +
        `────────────────────\n` +
        `• Account ID: ${chatId}\n` +
        `• Status: ⏳ Awaiting Verification\n\n` +
        `Thank you. You will receive an automatic confirmation here as soon as your plan is activated.`;

  return {
    text,
    reply_markup: {
      inline_keyboard: [
        [
          { text: lang === 'km' ? '📅 ពិនិត្យគម្រោង' : '📅 Check My Plan', callback_data: 'cmd_plan' },
          { text: lang === 'km' ? '← ម៉ឺនុយដើម' : '← Main Menu', callback_data: 'cmd_home' },
        ],
      ],
    },
  };
}

function escapeAlertHtml(input: string): string {
  return String(input || '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;');
}

export function buildKhmerThreatAlert(opts: {
  source: string;
  sender: string;
  fileName?: string;
  flaggedUrl?: string;
  snippet?: string;
  riskScore: number;
  threatReason: string;
  category?: string;
}): { html: string; plain: string } {
  const score = Math.min(100, Math.max(0, Math.round(opts.riskScore)));
  const isCritical = score >= 90;
  const isHigh = score >= 75;
  const severityBadge = isCritical
    ? '🔴 គ្រោះថ្នាក់ធ្ងន់ធ្ងរ (CRITICAL)'
    : isHigh
    ? '🟠 ហានិភ័យខ្ពស់ (HIGH)'
    : '🟡 គួរឱ្យសង្ស័យ (SUSPICIOUS)';
  const headerBanner = isCritical
    ? '🔴 ការព្រមានកម្រិតខ្ពស់ — រកឃើញមេរោគ/ការបោកប្រាស់'
    : isHigh
    ? '🟠 ហានិភ័យខ្ពស់ — សូមប្រុងប្រយ័ត្ន'
    : '🟡 ការជូនដំណឹងសុវត្ថិភាព SENTINELGRAM';

  const reasonLower = `${opts.category || ''} ${opts.threatReason || ''} ${opts.fileName || ''}`.toLowerCase();
  let recHeadline = 'ហាមបើក ចុច ឬដំឡើងឯកសារ/តំណភ្ជាប់នេះជាដាច់ខាត!';
  let recDetail =
    'ឯកសារ APK កម្មវិធីបន្លំ ឬតំណភ្ជាប់បោកប្រាស់ អាចលួចគណនី Telegram លេខកូដ OTP 2FA និងគណនីធនាគាររបស់អ្នក។';
  if (reasonLower.includes('qr') || reasonLower.includes('tg://login')) {
    recHeadline = 'ហាមស្កេនកូដ QR នេះជាដាច់ខាត!';
    recDetail = 'កូដ QR នេះអាចជាអន្ទាក់លួចចូលគណនី Telegram ឬនាំទៅកាន់គេហទំព័របោកប្រាស់។';
  } else if (reasonLower.includes('aba') || reasonLower.includes('acleda') || reasonLower.includes('bank') || reasonLower.includes('otp')) {
    recHeadline = 'ហាមផ្ញើលេខកូដ 5 ខ្ទង់ OTP ឬព័ត៌មានធនាគារជាដាច់ខាត!';
    recDetail = 'ធនាគារ និង Telegram មិនដែលសួររកលេខកូដ OTP ឬលេខសម្ងាត់តាមឆាតឡើយ។';
  } else if (reasonLower.includes('crypto') || reasonLower.includes('wallet') || reasonLower.includes('seed')) {
    recHeadline = 'ហាមភ្ជាប់ Wallet ឬផ្ញើ Seed Phrase ជាដាច់ខាត!';
    recDetail = 'នេះគឺជាអន្ទាក់លួចប្រាក់គ្រីបតូ (Crypto Drainer)។';
  } else if (reasonLower.includes('archive') || reasonLower.includes('zip') || reasonLower.includes('rar')) {
    recHeadline = 'ហាមពន្លា (Extract) ឯកសារបង្ហាប់នេះជាដាច់ខាត!';
    recDetail = 'ឯកសារ ZIP/RAR មានលាក់មេរោគ ឬចាក់សោពាក្យសម្ងាត់ដើម្បីគេចពីកម្មវិធីកម្ចាត់មេរោគ។';
  }

  const htmlLines: string[] = [
    `<b>${headerBanner}</b>`,
    `────────────────────`,
    `• <b>ប្រភពឆាត:</b> ${escapeAlertHtml(opts.source)}`,
    `• <b>អ្នកផ្ញើ:</b> <code>${escapeAlertHtml(opts.sender)}</code>`,
  ];
  if (opts.fileName) htmlLines.push(`• <b>ឯកសារ:</b> <code>${escapeAlertHtml(opts.fileName)}</code>`);
  if (opts.flaggedUrl) htmlLines.push(`• <b>តំណភ្ជាប់:</b> <code>${escapeAlertHtml(opts.flaggedUrl.slice(0, 120))}</code>`);
  if (opts.snippet && !opts.fileName) htmlLines.push(`• <b>ខ្លឹមសារ:</b> <i>"${escapeAlertHtml(opts.snippet.slice(0, 100))}"</i>`);
  htmlLines.push(`• <b>កម្រិតហានិភ័យ:</b> <b>${score}/100</b> · ${severityBadge}`);
  htmlLines.push(`• <b>មូលហេតុរកឃើញ:</b> ${escapeAlertHtml(opts.threatReason)}`);
  htmlLines.push(``);
  htmlLines.push(`<b>អនុសាសន៍សុវត្ថិភាព:</b>`);
  htmlLines.push(`<blockquote>⛔ <b>${escapeAlertHtml(recHeadline)}</b>\n${escapeAlertHtml(recDetail)}</blockquote>`);

  const plainLines: string[] = [
    `${headerBanner}`,
    `• ប្រភពឆាត: ${opts.source}`,
    `• អ្នកផ្ញើ: ${opts.sender}`,
  ];
  if (opts.fileName) plainLines.push(`• ឯកសារ: ${opts.fileName}`);
  if (opts.flaggedUrl) plainLines.push(`• តំណភ្ជាប់: ${opts.flaggedUrl.slice(0, 120)}`);
  plainLines.push(`• កម្រិតហានិភ័យ: ${score}/100 (${severityBadge})`);
  plainLines.push(`• មូលហេតុរកឃើញ: ${opts.threatReason}`);
  plainLines.push(``);
  plainLines.push(`⛔ ${recHeadline}`);
  plainLines.push(recDetail);

  return { html: htmlLines.join('\n'), plain: plainLines.join('\n') };
}

export function formatLocalizedRenewalWarning(
  lang: BotLanguage,
  params: { displayName: string; daysRemaining: number; expStr: string }
): string {
  if (lang === 'km') {
    return (
      `🟠 ការជូនដំណឹងបន្តសុពលភាព — នៅសល់ ${params.daysRemaining} ថ្ងៃ\n` +
      `────────────────────\n` +
      `• គណនី: ${params.displayName}\n` +
      `• ថ្ងៃផុតកំណត់: ${params.expStr} (នៅសល់ ${params.daysRemaining} ថ្ងៃ)\n\n` +
      `ប្រព័ន្ធការពារមេរោគ និងការបោកប្រាស់របស់អ្នកនឹងផ្អាកដោយស្វ័យប្រវត្តិនៅថ្ងៃទី ${params.expStr}។\n` +
      `សូមចុចប៊ូតុងខាងក្រោម ដើម្បីផ្ញើវិក្កយបត្របង់ប្រាក់បន្តសុពលភាពទៅ Admin NANGSOPHEAK។`
    );
  }
  return (
    `🟠 RENEWAL REMINDER — ${params.daysRemaining} DAYS LEFT\n` +
    `────────────────────\n` +
    `• Account: ${params.displayName}\n` +
    `• Expires On: ${params.expStr} (${params.daysRemaining} days left)\n\n` +
    `Your virus & scam protection will automatically pause on ${params.expStr}.\n` +
    `Tap below to send your payment receipt directly to Admin NANGSOPHEAK to renew.`
  );
}

export function formatLocalizedExpiredNotice(
  lang: BotLanguage,
  params: { displayName: string }
): string {
  if (lang === 'km') {
    return (
      `🔴 សុពលភាពការពារបានផុតកំណត់\n` +
      `────────────────────\n` +
      `• គណនី: ${params.displayName}\n` +
      `• ស្ថានភាព: ផុតកំណត់ (ប្រព័ន្ធការពារត្រូវបានផ្អាក)\n\n` +
      `ប្រព័ន្ធស្កេនមេរោគ និងការបោកប្រាស់ត្រូវបានបិទជាបណ្តោះអាសន្ន។\n` +
      `សូមចុចប៊ូតុងខាងក្រោម ដើម្បីផ្ញើវិក្កយបត្របង់ប្រាក់ទៅ Admin NANGSOPHEAK និងបន្តសុពលភាព។`
    );
  }
  return (
    `🔴 PROTECTION PLAN EXPIRED\n` +
    `────────────────────\n` +
    `• Account: ${params.displayName}\n` +
    `• Status: Expired (Protection Paused)\n\n` +
    `Your real-time virus & scam scanning has been paused.\n` +
    `Tap below to send your payment receipt directly to Admin NANGSOPHEAK to renew.`
  );
}

export function formatLocalizedActivationNotice(params: {
  chatId: string;
  daysAdded: number;
  expiryStr: string;
  lang: BotLanguage;
}): string {
  if (params.lang === 'km') {
    return (
      `🟢 ប្រព័ន្ធការពារ SENTINELGRAM ត្រូវបានបើកដំណើរការ (+${params.daysAdded} ថ្ងៃ)\n` +
      `────────────────────\n` +
      `• លេខសម្គាល់គណនី: ${params.chatId}\n` +
      `• ថ្ងៃបន្ថែម: +${params.daysAdded} ថ្ងៃ\n` +
      `• ថ្ងៃផុតកំណត់ថ្មី: ${params.expiryStr}\n` +
      `• ស្ថានភាព: 🟢 សកម្ម និងការពារ 24/7 (19 ស្រទាប់)\n\n` +
      `ប្រព័ន្ធកំពុងស្កេនឯកសារ តំណភ្ជាប់ និងកូដ QR ដោយស្វ័យប្រវត្តិ។\n` +
      `អ្នកនឹងទទួលបានសាររំលឹក 5 ថ្ងៃមុនថ្ងៃផុតកំណត់។`
    );
  }
  return (
    `🟢 SENTINELGRAM PROTECTION ACTIVATED (+${params.daysAdded} DAYS)\n` +
    `────────────────────\n` +
    `• Account ID: ${params.chatId}\n` +
    `• Extended By: +${params.daysAdded} days\n` +
    `• New Expiration Date: ${params.expiryStr}\n` +
    `• Status: 🟢 Active & Protected 24/7 (19 Layers)\n\n` +
    `Your account is now actively protected against viruses, phishing, and scam QR codes.\n` +
    `You will receive an automatic reminder 5 days before expiry.`
  );
}

export function formatLocalizedPendingWelcome(params: {
  chatId: string;
  lang: BotLanguage;
}): { text: string; reply_markup: any } {
  const text =
    params.lang === 'km'
      ? `🛡️ សូមស្វាគមន៍មកកាន់ SENTINELGRAM\n` +
        `────────────────────\n` +
        `• លេខសម្គាល់គណនី: ${params.chatId}\n` +
        `• ស្ថានភាព: ⏳ កំពុងរង់ចាំការអនុម័ត\n\n` +
        `ដើម្បីបើកប្រព័ន្ធការពារមេរោគ និងការបោកប្រាស់ 24/7 សូមផ្ញើវិក្កយបត្របង់ប្រាក់ទៅ Admin NANGSOPHEAK ដោយចុចប៊ូតុងខាងក្រោម៖`
      : `🛡️ WELCOME TO SENTINELGRAM SHIELD\n` +
        `────────────────────\n` +
        `• Account ID: ${params.chatId}\n` +
        `• Status: ⏳ Pending Approval\n\n` +
        `To activate 24/7 virus & scam protection on your account, tap below to send your payment receipt directly to Admin NANGSOPHEAK:`;

  return {
    text,
    reply_markup: {
      inline_keyboard: [
        ...getAdminPaymentButtonRows(params.lang),
        [
          { text: params.lang === 'km' ? '📅 ពិនិត្យគម្រោង' : '📅 My Plan', callback_data: 'cmd_plan' },
          { text: params.lang === 'km' ? '🌐 ភាសា (EN/KH)' : '🌐 Language', callback_data: 'cmd_lang' },
        ],
      ],
    },
  };
}

// ============================================================================
// CLEAN TELEGRAM MENUS, FULL BILINGUAL SCREENS & PAGINATED ADMIN MANAGER
// ============================================================================

export interface ManagedAccountSummary {
  chatId: string;
  displayName: string;
  username?: string;
  role: 'admin' | 'user';
  status: 'active' | 'removed' | 'pending_approval' | 'expired';
  approvalStatus?: 'approved' | 'pending' | 'rejected' | 'expired';
  expiresAt?: number | null;
  connectionTypes?: string[];
  totalScans?: number;
  threatsBlocked?: number;
}

export type UserFilterKey = 'all' | 'active' | 'pending' | 'expiring' | 'expired';

export function getCleanMainKeyboard(isAdmin: boolean, lang: BotLanguage = 'en') {
  if (isAdmin) {
    return {
      inline_keyboard: [
        [
          { text: lang === 'km' ? '⚙️ ផ្ទាំង Admin' : '⚙️ Admin Console', callback_data: 'cmd_admin' },
          { text: lang === 'km' ? '👥 បញ្ជីអ្នកប្រើប្រាស់' : '👥 Subscribers', callback_data: 'adm_users_all_1' },
        ],
        [
          { text: lang === 'km' ? '🛡️ ស្ថានភាព' : '🛡️ Status', callback_data: 'cmd_status' },
          { text: lang === 'km' ? '📊 របាយការណ៍សប្តាហ៍' : '📊 Weekly Report', callback_data: 'cmd_report' },
        ],
        [
          { text: lang === 'km' ? '🌐 ភាសា (EN/KH)' : '🌐 Language', callback_data: 'cmd_lang' },
          { text: lang === 'km' ? '📘 មគ្គុទ្ទេសក៍' : '📘 Guide', callback_data: 'cmd_help' },
        ],
      ],
    };
  }
  return {
    inline_keyboard: [
      [
        { text: lang === 'km' ? '📅 គម្រោងរបស់ខ្ញុំ' : '📅 My Plan', callback_data: 'cmd_plan' },
        { text: lang === 'km' ? '🛡️ ស្ថានភាព' : '🛡️ Status', callback_data: 'cmd_status' },
      ],
      [
        { text: lang === 'km' ? '📊 របាយការណ៍សប្តាហ៍' : '📊 Weekly Report', callback_data: 'cmd_report' },
        { text: lang === 'km' ? '🌐 ភាសា (EN/KH)' : '🌐 Language', callback_data: 'cmd_lang' },
      ],
      [
        { text: lang === 'km' ? '💳 ផ្ញើវិក្កយបត្របង់ប្រាក់' : '💳 Send Receipt', callback_data: 'cmd_pay_receipt' },
        { text: lang === 'km' ? '📘 មគ្គុទ្ទេសក៍' : '📘 Guide', callback_data: 'cmd_help' },
      ],
    ],
  };
}

export function formatCleanMainMenu(params: {
  botUsername: string;
  chatId: string;
  isAdmin: boolean;
  planLine: string;
  totalScans: number;
  threatsBlocked: number;
  lang?: BotLanguage;
}): { text: string; reply_markup: any } {
  const lang = params.lang || getUserLanguage(params.chatId);
  if (lang === 'km') {
    const roleTag = params.isAdmin ? ' · អ្នកគ្រប់គ្រង' : '';
    const text =
      `🛡️ SENTINELGRAM SHIELD — កំពុងដំណើរការ\n` +
      `────────────────────\n` +
      `• លេខសម្គាល់គណនី: ${params.chatId}${roleTag}\n` +
      `${params.planLine.trim()}\n` +
      `• ការការពារ: 🟢 សកម្ម 19 ស្រទាប់ (ឯកសារ តំណភ្ជាប់ QR ការបោកប្រាស់)\n` +
      `• ស្ថិតិ: ទប់ស្កាត់ ${params.threatsBlocked} ហានិភ័យ (${params.totalScans} ការស្កេន)\n\n` +
      `ផ្ញើឯកសារ រូបភាព ឬតំណភ្ជាប់នៅទីនេះដើម្បីស្កេនភ្លាមៗ ឬជ្រើសរើសខាងក្រោម៖`;
    return {
      text,
      reply_markup: getCleanMainKeyboard(params.isAdmin, 'km'),
    };
  }

  const roleTag = params.isAdmin ? ' · Admin' : '';
  const text =
    `🛡️ SENTINELGRAM SHIELD — ONLINE\n` +
    `────────────────────\n` +
    `• Account ID: ${params.chatId}${roleTag}\n` +
    `${params.planLine.trim()}\n` +
    `• Protection: 🟢 19 Active Layers (Files, Links, QR, Scams)\n` +
    `• Activity: ${params.threatsBlocked} threats blocked (${params.totalScans} scans)\n\n` +
    `Send any file, photo, or link to scan — or select an option below:`;
  return {
    text,
    reply_markup: getCleanMainKeyboard(params.isAdmin, 'en'),
  };
}

export function formatLocalizedPlanSummaryLine(params: {
  chatId: string;
  isAdmin: boolean;
  account?: ManagedAccountSummary;
  lang?: BotLanguage;
}): string {
  const lang = params.lang || getUserLanguage(params.chatId);
  if (params.isAdmin) {
    return lang === 'km'
      ? `• គម្រោង: 🟢 អចិន្ត្រៃយ៍ (គណនី Admin មិនផុតកំណត់)\n`
      : `• Plan: 🟢 Permanent Admin License (Never Expires)\n`;
  }
  const acc = params.account;
  if (!acc || acc.status === 'pending_approval' || acc.approvalStatus === 'pending') {
    return lang === 'km'
      ? `• គម្រោង: ⏳ រង់ចាំការអនុម័ត (សូមផ្ញើវិក្កយបត្រ)\n`
      : `• Plan: ⏳ Pending Approval (Send Receipt to Activate)\n`;
  }
  if (acc.status === 'expired' || (acc.expiresAt && Date.now() > acc.expiresAt)) {
    return lang === 'km'
      ? `• គម្រោង: 🔴 ផុតកំណត់ហើយ (ប្រព័ន្ធការពារត្រូវបានផ្អាក)\n`
      : `• Plan: 🔴 Expired (Protection Paused)\n`;
  }
  if (acc.expiresAt) {
    const dLeft = Math.max(0, Math.floor((acc.expiresAt - Date.now()) / (24 * 3600 * 1000)));
    const expDate = new Date(acc.expiresAt).toLocaleDateString('en-US', { month: 'short', day: 'numeric', year: 'numeric' });
    const dot = dLeft <= 5 ? '🟠' : '🟢';
    return lang === 'km'
      ? `• គម្រោង: ${dot} សកម្ម (នៅសល់ ${dLeft} ថ្ងៃ · ផុតកំណត់ ${expDate})\n`
      : `• Plan: ${dot} Active (${dLeft}d left · ends ${expDate})\n`;
  }
  return lang === 'km' ? `• គម្រោង: 🟢 សកម្ម\n` : `• Plan: 🟢 Active\n`;
}

export function formatLocalizedPlanScreen(params: {
  chatId: string;
  isAdmin: boolean;
  account?: ManagedAccountSummary;
  lang?: BotLanguage;
}): { text: string; reply_markup: any } {
  const lang = params.lang || getUserLanguage(params.chatId);
  const acc = params.account;

  if (params.isAdmin) {
    const text =
      lang === 'km'
        ? `📅 គម្រោង និងសុពលភាព — SENTINELGRAM\n` +
          `────────────────────\n` +
          `• តួនាទី: អ្នកគ្រប់គ្រងប្រព័ន្ធ (Admin NANGSOPHEAK)\n` +
          `• លេខសម្គាល់គណនី: ${params.chatId}\n` +
          `• ស្ថានភាព: 🟢 សកម្ម 24/7\n` +
          `• ថ្ងៃផុតកំណត់: អចិន្ត្រៃយ៍ (មិនផុតកំណត់)\n\n` +
          `គណនី Admin ត្រូវបានការពារជាអចិន្ត្រៃយ៍ និងមិនដែលផ្អាកដោយស្វ័យប្រវត្តិឡើយ។`
        : `📅 MY PLAN & EXPIRY — SENTINELGRAM\n` +
          `────────────────────\n` +
          `• Role: Master Administrator (NANGSOPHEAK)\n` +
          `• Account ID: ${params.chatId}\n` +
          `• Status: 🟢 Active 24/7\n` +
          `• Expiration: Permanent License (Never Expires)\n\n` +
          `Your Master Admin account is permanently protected and never auto-disables.`;
    return { text, reply_markup: getCleanMainKeyboard(true, lang) };
  }

  if (!acc || acc.status === 'pending_approval' || acc.approvalStatus === 'pending') {
    const text =
      lang === 'km'
        ? `📅 គម្រោង និងសុពលភាព — SENTINELGRAM\n` +
          `────────────────────\n` +
          `• លេខសម្គាល់គណនី: ${params.chatId}\n` +
          `• ស្ថានភាព: ⏳ កំពុងរង់ចាំការអនុម័ត\n` +
          `• ថ្ងៃនៅសល់: 0 ថ្ងៃ\n\n` +
          `របៀបបើកដំណើរការ:\n` +
          `• បង់ប្រាក់ និងផ្ញើវិក្កយបត្រដោយផ្ទាល់នៅទីនេះទៅ Admin NANGSOPHEAK។\n` +
          `• អ្នកនឹងទទួលបានសាររំលឹក 5 ថ្ងៃមុនថ្ងៃផុតកំណត់។`
        : `📅 MY PLAN & EXPIRY — SENTINELGRAM\n` +
          `────────────────────\n` +
          `• Account ID: ${params.chatId}\n` +
          `• Status: ⏳ Pending Approval (Protection Paused)\n` +
          `• Remaining Time: 0 days\n\n` +
          `How Activation Works:\n` +
          `• Send your payment receipt directly in this bot to Admin NANGSOPHEAK.\n` +
          `• You receive an automatic reminder 5 days before expiration.`;
    return {
      text,
      reply_markup: {
        inline_keyboard: [
          ...getAdminPaymentButtonRows(lang),
          [
            { text: lang === 'km' ? '↻ ធ្វើបច្ចុប្បន្នភាព' : '↻ Refresh', callback_data: 'cmd_plan' },
            { text: lang === 'km' ? '← ម៉ឺនុយដើម' : '← Main Menu', callback_data: 'cmd_home' },
          ],
        ],
      },
    };
  }

  if (acc.status === 'expired' || (acc.expiresAt && Date.now() > acc.expiresAt)) {
    const expStr = acc.expiresAt
      ? new Date(acc.expiresAt).toLocaleDateString('en-US', { month: 'short', day: 'numeric', year: 'numeric' })
      : 'Ended';
    const text =
      lang === 'km'
        ? `📅 គម្រោង និងសុពលភាព — SENTINELGRAM\n` +
          `────────────────────\n` +
          `• គណនី: ${acc.displayName}\n` +
          `• លេខសម្គាល់គណនី: ${params.chatId}\n` +
          `• ស្ថានភាព: 🔴 ផុតកំណត់ហើយ (ប្រព័ន្ធការពារត្រូវបានផ្អាក)\n` +
          `• ផុតកំណត់នៅថ្ងៃ: ${expStr}\n` +
          `• ថ្ងៃនៅសល់: 0 ថ្ងៃ\n\n` +
          `សូមចុចប៊ូតុងខាងក្រោម ដើម្បីផ្ញើវិក្កយបត្របង់ប្រាក់ទៅ Admin NANGSOPHEAK និងបន្តសុពលភាព។`
        : `📅 MY PLAN & EXPIRY — SENTINELGRAM\n` +
          `────────────────────\n` +
          `• Account: ${acc.displayName}\n` +
          `• Account ID: ${params.chatId}\n` +
          `• Status: 🔴 Expired (Protection Paused)\n` +
          `• Expired On: ${expStr}\n` +
          `• Remaining Time: 0 days\n\n` +
          `Tap below to send your payment receipt directly to Admin NANGSOPHEAK to renew.`;
    return {
      text,
      reply_markup: {
        inline_keyboard: [
          ...getAdminPaymentButtonRows(lang),
          [
            { text: lang === 'km' ? '↻ ធ្វើបច្ចុប្បន្នភាព' : '↻ Refresh', callback_data: 'cmd_plan' },
            { text: lang === 'km' ? '← ម៉ឺនុយដើម' : '← Main Menu', callback_data: 'cmd_home' },
          ],
        ],
      },
    };
  }

  const msLeft = acc.expiresAt ? Math.max(0, acc.expiresAt - Date.now()) : 30 * 24 * 3600 * 1000;
  const daysLeft = Math.floor(msLeft / (24 * 3600 * 1000));
  const hoursLeft = Math.floor((msLeft % (24 * 3600 * 1000)) / (3600 * 1000));
  const expStr = acc.expiresAt
    ? new Date(acc.expiresAt).toLocaleDateString('en-US', { month: 'short', day: 'numeric', year: 'numeric' })
    : 'Active';
  const renewNotice =
    daysLeft <= 5
      ? lang === 'km'
        ? `\n🟠 សូមប្រញាប់បន្តសុពលភាព! នៅសល់តិចជាង 5 ថ្ងៃ (ផុតកំណត់ ${expStr})។\n`
        : `\n🟠 Renewal Reminder: Less than 5 days left (ends ${expStr}).\n`
      : '';

  const text =
    lang === 'km'
      ? `📅 គម្រោង និងសុពលភាព — SENTINELGRAM\n` +
        `────────────────────\n` +
        `• គណនី: ${acc.displayName}\n` +
        `• លេខសម្គាល់គណនី: ${params.chatId}\n` +
        `• ស្ថានភាព: 🟢 សកម្ម និងកំពុងការពារ 24/7\n` +
        `• ពេលវេលានៅសល់: ${daysLeft} ថ្ងៃ ${hoursLeft} ម៉ោង\n` +
        `• ថ្ងៃផុតកំណត់: ${expStr}\n` +
        `${renewNotice}\n` +
        `គោលការណ៍:\n` +
        `• ប្រព័ន្ធនឹងផ្ញើសាររំលឹក 5 ថ្ងៃមុនថ្ងៃផុតកំណត់។\n` +
        `• ការការពារនឹងផ្អាកដោយស្វ័យប្រវត្តិនៅពេលអស់ថ្ងៃ។`
      : `📅 MY PLAN & EXPIRY — SENTINELGRAM\n` +
        `────────────────────\n` +
        `• Account: ${acc.displayName}\n` +
        `• Account ID: ${params.chatId}\n` +
        `• Status: 🟢 Active & Protected 24/7\n` +
        `• Remaining Time: ${daysLeft} days, ${hoursLeft} hours\n` +
        `• Expiration Date: ${expStr}\n` +
        `${renewNotice}\n` +
        `Policy:\n` +
        `• Automatic reminder is sent 5 days before expiry.\n` +
        `• Protection pauses automatically when remaining days reach 0.`;

  return {
    text,
    reply_markup: {
      inline_keyboard: [
        ...getAdminPaymentButtonRows(lang),
        [
          { text: lang === 'km' ? '🛡️ ស្ថានភាព' : '🛡️ Status', callback_data: 'cmd_status' },
          { text: lang === 'km' ? '↻ ធ្វើបច្ចុប្បន្នភាព' : '↻ Refresh', callback_data: 'cmd_plan' },
        ],
        [{ text: lang === 'km' ? '← ម៉ឺនុយដើម' : '← Main Menu', callback_data: 'cmd_home' }],
      ],
    },
  };
}

export function formatLocalizedUserStatus(params: {
  chatId: string;
  planLine: string;
  userScans: number;
  userBlocked: number;
  lang?: BotLanguage;
}): string {
  const lang = params.lang || getUserLanguage(params.chatId);
  if (lang === 'km') {
    return (
      `🛡️ ស្ថានភាពការពារ — SENTINELGRAM\n` +
      `────────────────────\n` +
      `• ប្រព័ន្ធការពារ: 🟢 សកម្ម 24/7\n` +
      `• របៀបជូនដំណឹង: ឯកជន (ផ្ញើតែក្នុងឆាតនេះប៉ុណ្ណោះ)\n` +
      `• លេខសម្គាល់គណនី: ${params.chatId}\n` +
      `${params.planLine}` +
      `• សកម្មភាពរបស់អ្នក: ${params.userScans} ការស្កេន · ទប់ស្កាត់ ${params.userBlocked} ហានិភ័យ\n\n` +
      `ស្រទាប់ការពារសកម្ម (19 ស្រទាប់):\n` +
      `• ឯកសារ និងកម្មវិធី: EXE, APK, ZIP/RAR/7z, PDF មេរោគ\n` +
      `• តំណភ្ជាប់ និង QR: ស្កេនកូដ QR ក្នុងរូបភាព និងតំណក្លែងក្លាយ\n` +
      `• ការបោកប្រាស់: ធនាគារខ្មែរ/អង់គ្លេស, កូដ OTP 5 ខ្ទង់, Crypto`
    );
  }
  return (
    `🛡️ PROTECTION STATUS — SENTINELGRAM\n` +
    `────────────────────\n` +
    `• Shield: 🟢 Online & Protecting 24/7\n` +
    `• Alerts: Private Mode (delivered only to this chat)\n` +
    `• Account ID: ${params.chatId}\n` +
    `${params.planLine}` +
    `• Your Activity: ${params.userScans} scans · ${params.userBlocked} threats blocked\n\n` +
    `Active Protection (19 Layers):\n` +
    `• Files & Apps: EXE, APK, ZIP/RAR/7z traps, PDF exploits\n` +
    `• Links & QR: Photo QR scanner, Unshortener, Spoofed domains\n` +
    `• Scams: Khmer/English Bank, 5-digit OTP, Crypto Drainers`
  );
}

export interface WeeklyReportRecord {
  timestamp: number;
  label: string;
  reason: string;
  itemType: 'file' | 'message';
  verdict: 'threat_blocked' | 'clean_verified';
  riskScore: number;
  fileSize?: number;
}

export function formatLocalizedWeeklyReport(params: {
  records: WeeklyReportRecord[];
  lang: BotLanguage;
}): string {
  const now = Date.now();
  const oneWeekAgo = now - 7 * 24 * 60 * 60 * 1000;
  const weekRecords = params.records.filter((r) => r.timestamp >= oneWeekAgo);

  const blockedCount = weekRecords.filter((r) => r.verdict === 'threat_blocked').length;
  const cleanCount = weekRecords.filter((r) => r.verdict === 'clean_verified').length;
  const totalWeekScans = blockedCount + cleanCount;

  let exeThreats = 0;
  let apkThreats = 0;
  let phishThreats = 0;
  let archiveThreats = 0;
  let macroThreats = 0;

  for (const r of weekRecords) {
    if (r.verdict === 'threat_blocked') {
      const lbl = (r.label || '').toLowerCase();
      const rsn = (r.reason || '').toLowerCase();
      if (lbl.endsWith('.apk') || lbl.endsWith('.dex') || rsn.includes('apk') || rsn.includes('android')) {
        apkThreats++;
      } else if (lbl.endsWith('.zip') || lbl.endsWith('.rar') || lbl.endsWith('.7z') || rsn.includes('archive')) {
        archiveThreats++;
      } else if (rsn.includes('phish') || rsn.includes('url') || r.itemType === 'message') {
        phishThreats++;
      } else if (/\.(docm|xlsm|xlsb|pptm)/.test(lbl) || rsn.includes('macro')) {
        macroThreats++;
      } else {
        exeThreats++;
      }
    }
  }

  const startStr = new Date(oneWeekAgo).toLocaleDateString('en-US', { month: 'short', day: 'numeric' });
  const endStr = new Date(now).toLocaleDateString('en-US', { month: 'short', day: 'numeric', year: 'numeric' });
  const recentEvents = weekRecords.slice(0, 5);

  if (params.lang === 'km') {
    const auditLines =
      recentEvents.length > 0
        ? recentEvents
            .map((ev, idx) => {
              const tag = ev.verdict === 'threat_blocked' ? '🔴 [ទប់ស្កាត់]' : '🟢 [សុវត្ថិភាព]';
              const dateStr = new Date(ev.timestamp).toLocaleDateString('en-US', { month: 'short', day: 'numeric' });
              return `${idx + 1}. ${tag} ${dateStr} — ${ev.label} (${ev.riskScore}/100)`;
            })
            .join('\n')
        : 'មិនមានមេរោគ ឬការបោកប្រាស់ក្នុងរយៈពេល 7 ថ្ងៃចុងក្រោយទេ។';

    return (
      `📊 របាយការណ៍សុវត្ថិភាពប្រចាំសប្តាហ៍\n` +
      `────────────────────\n` +
      `• រយៈពេល: ${startStr} – ${endStr}\n` +
      `• ការស្កេនសរុប: ${totalWeekScans}\n` +
      `• ហានិភ័យដែលបានទប់ស្កាត់: ${blockedCount}\n` +
      `• ឯកសារ/សារមានសុវត្ថិភាព: ${cleanCount}\n\n` +
      `ប្រភេទហានិភ័យ:\n` +
      `• ឯកសារកម្មវិធីមេរោគ (.exe/.com/.bat): ${exeThreats}\n` +
      `• កម្មវិធីទូរស័ព្ទក្លែងក្លាយ (.apk): ${apkThreats}\n` +
      `• តំណភ្ជាប់ និងសារបោកប្រាស់: ${phishThreats}\n` +
      `• ឯកសារបង្ហាប់ (.zip/.rar) & Macro: ${archiveThreats + macroThreats}\n\n` +
      `កំណត់ត្រាថ្មីៗ:\n${auditLines}`
    );
  }

  const auditLines =
    recentEvents.length > 0
      ? recentEvents
          .map((ev, idx) => {
            const tag = ev.verdict === 'threat_blocked' ? '🔴 [BLOCKED]' : '🟢 [CLEAN]';
            const dateStr = new Date(ev.timestamp).toLocaleDateString('en-US', { month: 'short', day: 'numeric' });
            return `${idx + 1}. ${tag} ${dateStr} — ${ev.label} (${ev.riskScore}/100)`;
          })
          .join('\n')
      : 'No threats detected in the last 7 days. All traffic verified clean.';

  return (
    `📊 WEEKLY SECURITY REPORT\n` +
    `────────────────────\n` +
    `• Period: ${startStr} – ${endStr}\n` +
    `• Total Scans: ${totalWeekScans}\n` +
    `• Threats Blocked: ${blockedCount}\n` +
    `• Clean Verified: ${cleanCount}\n\n` +
    `Threats by Category:\n` +
    `• Malicious Executables (.exe/.com/.bat): ${exeThreats}\n` +
    `• Rogue Android Apps (.apk): ${apkThreats}\n` +
    `• Phishing Links & Scams: ${phishThreats}\n` +
    `• Archives (.zip/.rar) & Macros: ${archiveThreats + macroThreats}\n\n` +
    `Recent Audit Log:\n${auditLines}`
  );
}

export function formatCompactHelpGuide(botUsername: string, lang: BotLanguage = 'en'): string {
  if (lang === 'km') {
    return (
      `📘 មគ្គុទ្ទេសក៍ប្រើប្រាស់ — SENTINELGRAM\n` +
      `────────────────────\n` +
      `ប្រព័ន្ធការពាររបស់អ្នក:\n` +
      `• មេរោគ និងកម្មវិធីក្លែងក្លាយ (.exe, .apk, .zip, .pdf)\n` +
      `• តំណភ្ជាប់បោកប្រាស់, បន្លំធនាគារ និងលួចកូដ OTP\n` +
      `• កូដ QR បោកប្រាស់ក្នុងរូបភាព (tg://login hijack)\n\n` +
      `របៀបប្រើប្រាស់:\n` +
      `1. ស្កេនផ្ទាល់: ផ្ញើឯកសារ រូបភាព ឬតំណភ្ជាប់មកឆាតនេះ។\n` +
      `2. ឆាតឯកជន: ភ្ជាប់ @${botUsername} នៅក្នុង Telegram Business → Chatbots។\n` +
      `3. ក្រុម (Group): បន្ថែម @${botUsername} ជា Admin (ការជូនដំណឹងផ្ញើឯកជនមកអ្នក)។\n\n` +
      `ពាក្យបញ្ជា: /start · /plan · /status · /lang`
    );
  }
  return (
    `📘 QUICK GUIDE — SENTINELGRAM\n` +
    `────────────────────\n` +
    `What it protects you from:\n` +
    `• Viruses & fake apps (.exe, .apk, .zip, .pdf exploits)\n` +
    `• Phishing links, fake bank & OTP scams (Khmer & English)\n` +
    `• Malicious QR codes in photos (tg://login hijack & drainers)\n\n` +
    `How to use:\n` +
    `1. Direct Scan: Send any file, photo, or link directly here.\n` +
    `2. Personal DMs: Connect @${botUsername} in Telegram Business → Chatbots.\n` +
    `3. Groups: Add @${botUsername} as Group Admin (private alerts sent only to you).\n\n` +
    `Commands: /start · /plan · /status · /lang`
  );
}

export function getAccountShortBadge(acc: ManagedAccountSummary, isAdminFn: (id: string) => boolean): {
  icon: string;
  tag: string;
  daysLeft: number | null;
} {
  if (acc.role === 'admin' || isAdminFn(acc.chatId)) {
    return { icon: '🛡️', tag: 'Admin', daysLeft: null };
  }
  const now = Date.now();
  if (acc.status === 'pending_approval' || acc.approvalStatus === 'pending') {
    return { icon: '⏳', tag: 'Pending', daysLeft: 0 };
  }
  if (acc.status === 'removed') {
    return { icon: '⛔', tag: 'Blocked', daysLeft: 0 };
  }
  if (acc.status === 'expired' || (acc.expiresAt && now > acc.expiresAt)) {
    return { icon: '🔴', tag: 'Expired', daysLeft: 0 };
  }
  if (acc.expiresAt) {
    const dLeft = Math.max(0, Math.ceil((acc.expiresAt - now) / (24 * 3600 * 1000)));
    return {
      icon: dLeft <= 5 ? '🟠' : '🟢',
      tag: `${dLeft}d left`,
      daysLeft: dLeft,
    };
  }
  return { icon: '🟢', tag: 'Active', daysLeft: null };
}

export function formatAdminDashboardHub(params: {
  accounts: ManagedAccountSummary[];
  totalThreatsBlocked: number;
  isAdminFn: (id: string) => boolean;
  lang?: BotLanguage;
}): { text: string; reply_markup: any } {
  const lang = params.lang || 'en';
  const now = Date.now();
  const fiveDaysMs = 5 * 24 * 60 * 60 * 1000;
  const nonAdmin = params.accounts.filter((a) => a.role !== 'admin' && !params.isAdminFn(a.chatId));

  let activeCount = 0;
  let pendingCount = 0;
  let expiringCount = 0;
  let expiredOrBlockedCount = 0;

  for (const acc of nonAdmin) {
    if (acc.status === 'pending_approval' || acc.approvalStatus === 'pending') {
      pendingCount++;
    } else if (acc.status === 'removed' || acc.status === 'expired' || (acc.expiresAt && now > acc.expiresAt)) {
      expiredOrBlockedCount++;
    } else {
      activeCount++;
      if (acc.expiresAt && acc.expiresAt - now <= fiveDaysMs) {
        expiringCount++;
      }
    }
  }

  const blCount = getGlobalBlacklistSummary().total;
  const wlCount = getGlobalWhitelistSummary().total;

  const text =
    lang === 'km'
      ? `⚙️ ផ្ទាំងគ្រប់គ្រង ADMIN — SENTINELGRAM\n` +
        `────────────────────\n` +
        `អ្នកប្រើប្រាស់សរុប (${nonAdmin.length}):\n` +
        `• 🟢 សកម្ម: ${activeCount}  |  🟠 ជិតផុតកំណត់ ≤5ថ្ងៃ: ${expiringCount}\n` +
        `• ⏳ រង់ចាំអនុម័ត: ${pendingCount}  |  🔴 ផុតកំណត់/បិទ: ${expiredOrBlockedCount}\n` +
        `• 🛡️ ហានិភ័យទប់ស្កាត់សរុប: ${params.totalThreatsBlocked}\n` +
        `• ⛔ Blacklist: ${blCount}  |  ✓ Whitelist: ${wlCount}\n\n` +
        `វាយ /users ដើម្បីមើលបញ្ជីថ្ងៃផុតកំណត់ ឬ /find <ឈ្មោះ ឬ ID> ដើម្បីស្វែងរក។`
      : `⚙️ ADMIN CONSOLE — SENTINELGRAM\n` +
        `────────────────────\n` +
        `Subscribers (${nonAdmin.length} total):\n` +
        `• 🟢 Active: ${activeCount}  |  🟠 Expiring ≤5d: ${expiringCount}\n` +
        `• ⏳ Pending: ${pendingCount}  |  🔴 Expired/Blocked: ${expiredOrBlockedCount}\n` +
        `• 🛡️ Total Threats Blocked: ${params.totalThreatsBlocked}\n` +
        `• ⛔ Blacklist: ${blCount}  |  ✓ Whitelist: ${wlCount}\n\n` +
        `Use /users to inspect expiry dates or /find <name or ID> to search.`;

  return {
    text,
    reply_markup: {
      inline_keyboard: [
        [
          { text: lang === 'km' ? `⏳ រង់ចាំ (${pendingCount})` : `⏳ Pending (${pendingCount})`, callback_data: 'adm_users_pending_1' },
          { text: lang === 'km' ? `🟠 ជិតផុត ≤5ថ្ងៃ (${expiringCount})` : `🟠 Expiring ≤5d (${expiringCount})`, callback_data: 'adm_users_expiring_1' },
        ],
        [
          { text: lang === 'km' ? `🟢 សកម្ម (${activeCount})` : `🟢 Active (${activeCount})`, callback_data: 'adm_users_active_1' },
          { text: lang === 'km' ? `👥 ទាំងអស់ (${nonAdmin.length})` : `👥 All Users (${nonAdmin.length})`, callback_data: 'adm_users_all_1' },
        ],
        [
          { text: lang === 'km' ? `🔴 ផុតកំណត់ (${expiredOrBlockedCount})` : `🔴 Expired (${expiredOrBlockedCount})`, callback_data: 'adm_users_expired_1' },
          { text: lang === 'km' ? '🔎 ស្វែងរក' : '🔎 Search User', callback_data: 'adm_search_help' },
        ],
        [
          { text: `⛔ Blacklist (${blCount})`, callback_data: 'adm_blacklist' },
          { text: `✓ Whitelist (${wlCount})`, callback_data: 'adm_whitelist' },
        ],
        [
          { text: lang === 'km' ? '📢 ប្រកាសសារ' : '📢 Broadcast', callback_data: 'adm_broadcast_help' },
          { text: lang === 'km' ? '📋 កំណត់ត្រា' : '📋 Activity Log', callback_data: 'adm_all_report' },
        ],
        [
          { text: lang === 'km' ? '↻ ធ្វើបច្ចុប្បន្នភាព' : '↻ Refresh', callback_data: 'cmd_admin' },
          { text: lang === 'km' ? '← ម៉ឺនុយដើម' : '← Main Menu', callback_data: 'cmd_home' },
        ],
      ],
    },
  };
}

export function formatPaginatedUserList(params: {
  accounts: ManagedAccountSummary[];
  filter: UserFilterKey;
  page: number;
  isAdminFn: (id: string) => boolean;
  lang?: BotLanguage;
}): { text: string; reply_markup: any } {
  const lang = params.lang || 'en';
  const now = Date.now();
  const fiveDaysMs = 5 * 24 * 60 * 60 * 1000;
  const nonAdmin = params.accounts.filter((a) => a.role !== 'admin' && !params.isAdminFn(a.chatId));

  const filtered = nonAdmin.filter((acc) => {
    const isPending = acc.status === 'pending_approval' || acc.approvalStatus === 'pending';
    const isRemoved = acc.status === 'removed';
    const isExpired = acc.status === 'expired' || Boolean(acc.expiresAt && now > acc.expiresAt);
    const isActive = !isPending && !isRemoved && !isExpired;
    if (params.filter === 'pending') return isPending;
    if (params.filter === 'active') return isActive;
    if (params.filter === 'expiring') return isActive && Boolean(acc.expiresAt && acc.expiresAt - now <= fiveDaysMs);
    if (params.filter === 'expired') return isExpired || isRemoved;
    return true;
  });

  filtered.sort((a, b) => {
    const aPend = a.status === 'pending_approval' || a.approvalStatus === 'pending' ? 0 : 1;
    const bPend = b.status === 'pending_approval' || b.approvalStatus === 'pending' ? 0 : 1;
    if (aPend !== bPend) return aPend - bPend;
    return (a.expiresAt || Number.MAX_SAFE_INTEGER) - (b.expiresAt || Number.MAX_SAFE_INTEGER);
  });

  const pageSize = 5;
  const totalPages = Math.max(1, Math.ceil(filtered.length / pageSize));
  const safePage = Math.min(Math.max(1, params.page), totalPages);
  const startIdx = (safePage - 1) * pageSize;
  const slice = filtered.slice(startIdx, startIdx + pageSize);

  const filterLabelsEn: Record<UserFilterKey, string> = {
    all: '👥 ALL SUBSCRIBERS',
    active: '🟢 ACTIVE SUBSCRIBERS',
    pending: '⏳ PENDING APPROVAL',
    expiring: '🟠 EXPIRING WITHIN 5 DAYS',
    expired: '🔴 EXPIRED / BLOCKED',
  };
  const filterLabelsKm: Record<UserFilterKey, string> = {
    all: '👥 បញ្ជីអ្នកប្រើប្រាស់ទាំងអស់',
    active: '🟢 អ្នកប្រើប្រាស់សកម្ម',
    pending: '⏳ កំពុងរង់ចាំអនុម័ត',
    expiring: '🟠 ជិតផុតកំណត់ (≤5 ថ្ងៃ)',
    expired: '🔴 ផុតកំណត់ / បានបិទ',
  };
  const label = (lang === 'km' ? filterLabelsKm : filterLabelsEn)[params.filter];

  const lines: string[] = [
    `${label} (${filtered.length})`,
    `────────────────────`,
    lang === 'km' ? `ទំព័រ ${safePage} នៃ ${totalPages}` : `Page ${safePage} of ${totalPages}`,
    ``,
  ];

  const rows: Array<Array<{ text: string; callback_data: string }>> = [];

  if (slice.length === 0) {
    lines.push(lang === 'km' ? `មិនមានអ្នកប្រើប្រាស់ក្នុងប្រភេទនេះទេ។` : `No subscribers in this category.`);
  } else {
    slice.forEach((acc, i) => {
      const badge = getAccountShortBadge(acc, params.isAdminFn);
      const handle = acc.username ? ` (${acc.username.startsWith('@') ? acc.username : '@' + acc.username})` : '';
      const expShort = acc.expiresAt
        ? ` · Exp: ${new Date(acc.expiresAt).toLocaleDateString('en-US', { month: 'short', day: 'numeric', year: 'numeric' })}`
        : '';
      lines.push(
        `${startIdx + i + 1}. ${badge.icon} ${acc.displayName}${handle}\n` +
          `   ID: ${acc.chatId} · ${badge.tag}${expShort}`
      );
      rows.push([
        {
          text: `${badge.icon} ${acc.displayName.slice(0, 16)} · ${badge.tag}`,
          callback_data: `adm_user_${acc.chatId}`,
        },
      ]);
    });
  }

  if (totalPages > 1) {
    const navRow: Array<{ text: string; callback_data: string }> = [];
    if (safePage > 1) {
      navRow.push({ text: lang === 'km' ? '‹ មុន' : '‹ Prev', callback_data: `adm_users_${params.filter}_${safePage - 1}` });
    }
    navRow.push({ text: `${safePage} / ${totalPages}`, callback_data: `adm_users_${params.filter}_${safePage}` });
    if (safePage < totalPages) {
      navRow.push({ text: lang === 'km' ? 'បន្ទាប់ ›' : 'Next ›', callback_data: `adm_users_${params.filter}_${safePage + 1}` });
    }
    rows.push(navRow);
  }

  rows.push([
    { text: lang === 'km' ? '⏳ រង់ចាំ' : '⏳ Pending', callback_data: 'adm_users_pending_1' },
    { text: lang === 'km' ? '🟠 ≤5ថ្ងៃ' : '🟠 ≤5d', callback_data: 'adm_users_expiring_1' },
    { text: lang === 'km' ? '🟢 សកម្ម' : '🟢 Active', callback_data: 'adm_users_active_1' },
    { text: lang === 'km' ? '🔴 ផុត' : '🔴 Expired', callback_data: 'adm_users_expired_1' },
  ]);

  rows.push([
    { text: lang === 'km' ? '👥 ទាំងអស់' : '👥 All Users', callback_data: 'adm_users_all_1' },
    { text: lang === 'km' ? '🔎 ស្វែងរក' : '🔎 Search', callback_data: 'adm_search_help' },
  ]);

  rows.push([
    { text: lang === 'km' ? '← ផ្ទាំង Admin' : '← Admin Console', callback_data: 'cmd_admin' },
    { text: lang === 'km' ? '← ម៉ឺនុយដើម' : '← Main Menu', callback_data: 'cmd_home' },
  ]);

  return {
    text: lines.join('\n'),
    reply_markup: { inline_keyboard: rows },
  };
}

export function formatSingleUserDetailCard(params: {
  account: ManagedAccountSummary;
  recentLogsText: string;
  isAdminFn: (id: string) => boolean;
  statusBanner?: string;
  lang?: BotLanguage;
}): { text: string; reply_markup: any } {
  const lang = params.lang || 'en';
  const acc = params.account;
  const badge = getAccountShortBadge(acc, params.isAdminFn);
  const handle = acc.username ? ` (${acc.username.startsWith('@') ? acc.username : '@' + acc.username})` : '';
  const expiryStr = acc.expiresAt
    ? new Date(acc.expiresAt).toLocaleDateString('en-US', { month: 'short', day: 'numeric', year: 'numeric' })
    : lang === 'km'
    ? 'មិនទាន់កំណត់'
    : 'Not set';
  const conns = (acc.connectionTypes?.length ? acc.connectionTypes : ['Direct Bot Chat']).join(', ');
  const banner = params.statusBanner ? `${params.statusBanner}\n\n` : '';
  const isNonAdmin = acc.role !== 'admin' && !params.isAdminFn(acc.chatId);
  const customHint = isNonAdmin
    ? lang === 'km'
      ? `\n\nបន្ទាប់ពីបង់ប្រាក់ ចុចប៊ូតុងខាងក្រោមដើម្បីបន្ថែមថ្ងៃ ឬវាយ:\n/renew ${acc.chatId} 60  (ចំនួនថ្ងៃតាមចិត្ត)`
      : `\n\nAfter payment, tap a duration below or type:\n/renew ${acc.chatId} 60  (any custom number of days)`
    : '';

  const text =
    lang === 'km'
      ? `${banner}👤 ព័ត៌មានអ្នកប្រើប្រាស់\n` +
        `────────────────────\n` +
        `• ឈ្មោះ: ${acc.displayName}${handle}\n` +
        `• លេខសម្គាល់គណនី: ${acc.chatId}\n` +
        `• ស្ថានភាព: ${badge.icon} ${badge.tag}\n` +
        `• ថ្ងៃផុតកំណត់: ${expiryStr}\n` +
        `• ការតភ្ជាប់: ${conns}\n` +
        `• សកម្មភាព: ${acc.totalScans || 0} ស្កេន · ទប់ស្កាត់ ${acc.threatsBlocked || 0}\n\n` +
        `កំណត់ត្រាថ្មីៗ:\n${params.recentLogsText}${customHint}`
      : `${banner}👤 SUBSCRIBER PROFILE\n` +
        `────────────────────\n` +
        `• Name: ${acc.displayName}${handle}\n` +
        `• Account ID: ${acc.chatId}\n` +
        `• Status: ${badge.icon} ${badge.tag}\n` +
        `• Expires: ${expiryStr}\n` +
        `• Mode: ${conns}\n` +
        `• Activity: ${acc.totalScans || 0} scans · ${acc.threatsBlocked || 0} threats blocked\n\n` +
        `Recent Detections:\n${params.recentLogsText}${customHint}`;

  const rows: Array<Array<{ text: string; callback_data: string }>> = [];
  if (isNonAdmin) {
    const isPending = acc.status === 'pending_approval' || acc.approvalStatus === 'pending';
    rows.push([
      {
        text: isPending ? (lang === 'km' ? '✓ អនុម័ត +30 ថ្ងៃ' : '✓ Approve +30d') : '+30 Days (1 Mo)',
        callback_data: `adm_adddays_${acc.chatId}_30`,
      },
      { text: '+90 Days (3 Mo)', callback_data: `adm_adddays_${acc.chatId}_90` },
    ]);
    rows.push([
      { text: '+180 Days (6 Mo)', callback_data: `adm_adddays_${acc.chatId}_180` },
      { text: '+365 Days (1 Yr)', callback_data: `adm_adddays_${acc.chatId}_365` },
    ]);
    if (isPending) {
      rows.push([{ text: lang === 'km' ? '✕ បដិសេធសំណើ' : '✕ Reject Request', callback_data: `adm_reject_${acc.chatId}` }]);
    } else if (acc.status === 'removed') {
      rows.push([{ text: lang === 'km' ? '✓ បើកគណនីឡើងវិញ' : '✓ Unblock Account', callback_data: `adm_restore_${acc.chatId}` }]);
    } else {
      rows.push([{ text: lang === 'km' ? '⛔ ដក/បិទគណនី' : '⛔ Remove / Block User', callback_data: `adm_remove_${acc.chatId}` }]);
    }
  }

  rows.push([
    { text: lang === 'km' ? '← បញ្ជីអ្នកប្រើប្រាស់' : '← Subscribers', callback_data: 'adm_users_all_1' },
    { text: lang === 'km' ? '⚙️ ផ្ទាំង Admin' : '⚙️ Admin Console', callback_data: 'cmd_admin' },
  ]);

  return {
    text,
    reply_markup: { inline_keyboard: rows },
  };
}

export function formatUserSearchResults(params: {
  query: string;
  accounts: ManagedAccountSummary[];
  isAdminFn: (id: string) => boolean;
  lang?: BotLanguage;
}): { text: string; reply_markup: any } {
  const lang = params.lang || 'en';
  const q = params.query.trim().toLowerCase();
  if (!q) {
    return {
      text:
        lang === 'km'
          ? `🔎 ស្វែងរកអ្នកប្រើប្រាស់\n` +
            `────────────────────\n` +
            `វាយ /find បន្តដោយឈ្មោះ @username ឬ Chat ID:\n` +
            `• /find tugom\n` +
            `• /find 6364419031`
          : `🔎 SEARCH SUBSCRIBERS\n` +
            `────────────────────\n` +
            `Type /find followed by a name, @username, or Chat ID:\n` +
            `• /find tugom\n` +
            `• /find 6364419031`,
      reply_markup: {
        inline_keyboard: [
          [{ text: lang === 'km' ? '👥 បញ្ជីអ្នកប្រើប្រាស់ទាំងអស់' : '👥 Browse All Users', callback_data: 'adm_users_all_1' }],
          [{ text: lang === 'km' ? '← ផ្ទាំង Admin' : '← Admin Console', callback_data: 'cmd_admin' }],
        ],
      },
    };
  }

  const matches = params.accounts
    .filter((a) => {
      const hay = `${a.displayName} ${a.username || ''} ${a.chatId}`.toLowerCase();
      return hay.includes(q);
    })
    .slice(0, 8);

  const lines: string[] = [
    lang === 'km'
      ? `🔎 លទ្ធផលស្វែងរក "${params.query.trim()}" (${matches.length})`
      : `🔎 SEARCH RESULTS FOR "${params.query.trim()}" (${matches.length})`,
    `────────────────────`,
  ];
  const rows: Array<Array<{ text: string; callback_data: string }>> = [];

  if (matches.length === 0) {
    lines.push(lang === 'km' ? `រកមិនឃើញអ្នកប្រើប្រាស់ដែលត្រូវគ្នាទេ។` : `No matching subscriber found.`);
  } else {
    matches.forEach((acc, i) => {
      const badge = getAccountShortBadge(acc, params.isAdminFn);
      lines.push(`${i + 1}. ${badge.icon} ${acc.displayName} (${acc.chatId}) · ${badge.tag}`);
      rows.push([
        { text: `${badge.icon} ${acc.displayName.slice(0, 18)} · ${badge.tag}`, callback_data: `adm_user_${acc.chatId}` },
      ]);
    });
  }

  rows.push([
    { text: lang === 'km' ? '👥 ទាំងអស់' : '👥 All Users', callback_data: 'adm_users_all_1' },
    { text: lang === 'km' ? '⚙️ ផ្ទាំង Admin' : '⚙️ Admin Console', callback_data: 'cmd_admin' },
  ]);

  return {
    text: lines.join('\n'),
    reply_markup: { inline_keyboard: rows },
  };
}



