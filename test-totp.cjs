"use strict";

/**
 * 用 RFC 6238 官方测试向量验证算法。
 * secret "12345678901234567890" 的 Base32 形式，SHA1，8 位，30 秒。
 */

const assert = require("node:assert");
const { generateTotp, parseOtpauth, buildEntry, formatCode } = require("./totp.cjs");

const SECRET = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
const VECTORS = [
  [59, "94287082"],
  [1111111109, "07081804"],
  [1111111111, "14050471"],
  [1234567890, "89005924"],
  [2000000000, "69279037"],
  [20000000000, "65353130"],
];

let passed = 0;
for (const [t, expected] of VECTORS) {
  const out = generateTotp({
    secret: SECRET,
    digits: 8,
    period: 30,
    algorithm: "sha1",
    now: t * 1000,
  });
  assert.strictEqual(out.code, expected, "T=" + t + " 期望 " + expected + "，实际 " + out.code);
  passed += 1;
}

// 6 位：取 8 位向量的后 6 位
const six = generateTotp({
  secret: SECRET,
  digits: 6,
  period: 30,
  algorithm: "sha1",
  now: 59 * 1000,
});
assert.strictEqual(six.code, "287082");
assert.ok(six.remaining >= 1 && six.remaining <= 30, "remaining 越界：" + six.remaining);

// otpauth 链接解析
const parsed = parseOtpauth(
  "otpauth://totp/GitHub:alice@example.com?secret=" +
    SECRET +
    "&issuer=GitHub&algorithm=SHA1&digits=6&period=30"
);
assert.strictEqual(parsed.issuer, "GitHub");
assert.strictEqual(parsed.account, "alice@example.com");
assert.strictEqual(parsed.digits, 6);
assert.strictEqual(parsed.algorithm, "sha1");

// 手动输入
const manual = buildEntry({
  issuer: "测试",
  account: "a@b.c",
  secret: SECRET.toLowerCase(),
});
assert.strictEqual(manual.secret, SECRET);

assert.strictEqual(formatCode("123456"), "123 456");
assert.strictEqual(formatCode("12345678"), "1234 5678");

console.log("PASS " + passed + "/" + VECTORS.length + " RFC 6238 vectors");
console.log("6-digit:", six.code, "remaining:", six.remaining);
console.log("otpauth:", parsed.issuer, "/", parsed.account);
