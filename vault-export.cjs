"use strict";

/**
 * 动态验证码的加密导出 / 导入。
 *
 * 设计参照 dsh-cyrene-balance 的 vault 格式：
 * - 魔数 + 版本，字段缺一项就拒绝
 * - PBKDF2-SHA256 派生 256 位密钥，迭代次数写进头部并在解密前校验范围
 * - AES-256-GCM，12 字节 IV，16 字节 tag
 * - AAD 覆盖 magic/version/kdf/iterations/salt/iv，改任何一项都会解密失败
 *
 * 导出文件只包含 issuer / account / secret / digits / period / algorithm，
 * 不含本机条目 id，导入时重新生成。
 */

const crypto = require("node:crypto");

const MAGIC = "CYRENE-TOTP-EXPORT";
const VERSION = 1;
const KDF_NAME = "PBKDF2-SHA256";
const DEFAULT_ITERATIONS = 600_000;
const MIN_ITERATIONS = 100_000;
const MAX_ITERATIONS = 2_000_000;
const SALT_BYTES = 16;
const IV_BYTES = 12;
const TAG_BYTES = 16;
const KEY_BYTES = 32;
const PAYLOAD_FORMAT = "cyrene-totp-payload";
const MIN_PASSWORD_LENGTH = 8;

function isRecord(value) {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function b64Len(value) {
  return Buffer.from(String(value || ""), "base64").length;
}

/** AAD 覆盖头部关键字段，任何一项被改都会导致 tag 校验失败。 */
function canonicalAad({ version, iterations, salt, iv }) {
  return [MAGIC, String(version), KDF_NAME, String(iterations), salt, iv].join("|");
}

function deriveKey(password, salt, iterations) {
  return crypto.pbkdf2Sync(Buffer.from(password, "utf8"), salt, iterations, KEY_BYTES, "sha256");
}

/**
 * 把条目加密成可跨设备传输的对象。
 * @param {Array<object>} entries
 * @param {string} password
 * @param {{iterations?: number, now?: number}} [options]
 */
function encryptExport(entries, password, options = {}) {
  if (!Array.isArray(entries) || entries.length === 0) {
    throw new Error("没有可以导出的条目");
  }
  const pass = String(password || "");
  if (pass.length < MIN_PASSWORD_LENGTH) {
    throw new Error("导出密码至少 " + MIN_PASSWORD_LENGTH + " 位");
  }

  const iterations = Number(options.iterations) || DEFAULT_ITERATIONS;
  if (iterations < MIN_ITERATIONS || iterations > MAX_ITERATIONS) {
    throw new Error("KDF 迭代次数超出允许范围");
  }

  const salt = crypto.randomBytes(SALT_BYTES);
  const iv = crypto.randomBytes(IV_BYTES);
  const saltB64 = salt.toString("base64");
  const ivB64 = iv.toString("base64");
  const aad = canonicalAad({ version: VERSION, iterations, salt: saltB64, iv: ivB64 });

  const payload = {
    format: PAYLOAD_FORMAT,
    version: VERSION,
    exportedAt: Number(options.now) || Date.now(),
    entries: entries.map((entry) => ({
      issuer: String(entry.issuer || ""),
      account: String(entry.account || ""),
      secret: String(entry.secret || ""),
      digits: Number(entry.digits) || 6,
      period: Number(entry.period) || 30,
      algorithm: String(entry.algorithm || "sha1").toLowerCase(),
    })),
  };

  const cipher = crypto.createCipheriv("aes-256-gcm", deriveKey(pass, salt, iterations), iv);
  cipher.setAAD(Buffer.from(aad, "utf8"));
  const data = Buffer.concat([cipher.update(JSON.stringify(payload), "utf8"), cipher.final()]);
  const tag = cipher.getAuthTag();

  return {
    magic: MAGIC,
    version: VERSION,
    kdf: { name: KDF_NAME, iterations, salt: saltB64 },
    iv: ivB64,
    tag: tag.toString("base64"),
    aad,
    ciphertext: data.toString("base64"),
    createdAt: payload.exportedAt,
  };
}

/** 严格解析导出文件的外壳，不碰密文内容。 */
function parseExport(raw) {
  let value = raw;
  if (typeof raw === "string") {
    try {
      value = JSON.parse(raw);
    } catch {
      throw new Error("导出文件不是合法 JSON");
    }
  }
  if (!isRecord(value)) throw new Error("导出文件必须是一个对象");
  if (value.magic !== MAGIC) throw new Error("这看起来不是动态验证码的导出文件");
  if (value.version !== VERSION) {
    throw new Error("不支持的导出文件版本：" + String(value.version));
  }

  const kdf = value.kdf;
  if (!isRecord(kdf) || kdf.name !== KDF_NAME) {
    throw new Error("导出文件的 KDF 信息缺失或不支持");
  }
  const iterations = Number(kdf.iterations);
  if (!Number.isInteger(iterations) || iterations < MIN_ITERATIONS || iterations > MAX_ITERATIONS) {
    throw new Error("导出文件的 KDF 迭代次数非法");
  }
  const salt = String(kdf.salt || "");
  const iv = String(value.iv || "");
  const tag = String(value.tag || "");
  const ciphertext = String(value.ciphertext || "");
  const aad = String(value.aad || "");

  if (b64Len(salt) !== SALT_BYTES) throw new Error("导出文件的盐长度不对");
  if (b64Len(iv) !== IV_BYTES) throw new Error("导出文件的 IV 长度不对");
  if (b64Len(tag) !== TAG_BYTES) throw new Error("导出文件的校验标签长度不对");
  if (!ciphertext) throw new Error("导出文件没有密文");

  const expectedAad = canonicalAad({ version: VERSION, iterations, salt, iv });
  if (aad !== expectedAad) throw new Error("导出文件头部被改过，拒绝解密");

  return {
    magic: MAGIC,
    version: VERSION,
    kdf: { name: KDF_NAME, iterations, salt },
    iv,
    tag,
    aad,
    ciphertext,
    createdAt: Number(value.createdAt) || 0,
  };
}

/**
 * 解密导出文件，返回规范化条目数组。
 * @returns {{ exportedAt:number, entries:Array<object> }}
 */
function decryptExport(raw, password) {
  const file = parseExport(raw);
  const pass = String(password || "");
  if (!pass) throw new Error("请输入导出时设置的密码");

  const key = deriveKey(pass, Buffer.from(file.kdf.salt, "base64"), file.kdf.iterations);
  let plain;
  try {
    const decipher = crypto.createDecipheriv("aes-256-gcm", key, Buffer.from(file.iv, "base64"));
    decipher.setAAD(Buffer.from(file.aad, "utf8"));
    decipher.setAuthTag(Buffer.from(file.tag, "base64"));
    plain = Buffer.concat([
      decipher.update(Buffer.from(file.ciphertext, "base64")),
      decipher.final(),
    ]);
  } catch {
    throw new Error("口令不对，或者文件被改过");
  }

  let payload;
  try {
    payload = JSON.parse(plain.toString("utf8"));
  } catch {
    throw new Error("解密后的内容不是合法 JSON");
  }
  if (!isRecord(payload) || payload.format !== PAYLOAD_FORMAT) {
    throw new Error("解密后的内容不是动态验证码数据");
  }
  if (!Array.isArray(payload.entries)) throw new Error("导出文件里没有条目列表");

  const entries = payload.entries.map((entry, index) => {
    if (!isRecord(entry)) throw new Error("第 " + (index + 1) + " 条数据格式不对");
    const issuer = String(entry.issuer || "").trim();
    const account = String(entry.account || "").trim();
    const secret = String(entry.secret || "").trim().toUpperCase();
    if (!account) throw new Error("第 " + (index + 1) + " 条缺少账号名");
    if (!secret) throw new Error("第 " + (index + 1) + " 条缺少 secret");
    return {
      issuer: issuer || "未命名",
      account,
      secret,
      digits: Number(entry.digits) === 8 ? 8 : 6,
      period: Number(entry.period) || 30,
      algorithm: ["sha1", "sha256", "sha512"].includes(String(entry.algorithm).toLowerCase())
        ? String(entry.algorithm).toLowerCase()
        : "sha1",
    };
  });

  return { exportedAt: Number(payload.exportedAt) || 0, entries };
}

/** 只看外壳，不解密；用于导入前告诉用户这是什么文件。 */
function inspectExport(raw) {
  try {
    const file = parseExport(raw);
    return { kind: "encrypted", version: file.version, iterations: file.kdf.iterations, createdAt: file.createdAt };
  } catch {
    return { kind: "unknown" };
  }
}

/** 按 issuer + account + secret 去重，导入时不覆盖本机已有条目。 */
function mergeEntries(existing, incoming) {
  const seen = new Set(
    (Array.isArray(existing) ? existing : []).map(
      (e) => String(e.issuer) + "\u0000" + String(e.account) + "\u0000" + String(e.secret).toUpperCase()
    )
  );
  const merged = Array.isArray(existing) ? existing.slice() : [];
  let added = 0;
  let skipped = 0;
  for (const entry of incoming || []) {
    const key = String(entry.issuer) + "\u0000" + String(entry.account) + "\u0000" + String(entry.secret).toUpperCase();
    if (seen.has(key)) {
      skipped += 1;
      continue;
    }
    seen.add(key);
    merged.push(entry);
    added += 1;
  }
  return { merged, added, skipped };
}

module.exports = {
  MAGIC,
  VERSION,
  KDF_NAME,
  DEFAULT_ITERATIONS,
  MIN_ITERATIONS,
  MIN_PASSWORD_LENGTH,
  encryptExport,
  parseExport,
  decryptExport,
  inspectExport,
  mergeEntries,
};
