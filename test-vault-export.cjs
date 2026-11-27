"use strict";

/** vault-export 的往返、错口令、篡改与去重测试。 */

const assert = require("node:assert");
const {
  encryptExport,
  decryptExport,
  parseExport,
  inspectExport,
  mergeEntries,
  MIN_ITERATIONS,
} = require("./vault-export.cjs");

const ENTRIES = [
  { issuer: "GitHub", account: "a@example.com", secret: "JBSWY3DPEHPK3PXP", digits: 6, period: 30, algorithm: "sha1" },
  { issuer: "Cloudflare", account: "b@example.com", secret: "KRSXG5CTMVRXEZLU", digits: 8, period: 60, algorithm: "sha256" },
];

let passed = 0;
function ok(name, fn) {
  fn();
  passed += 1;
  console.log("PASS " + name);
}

// 往返一致
ok("往返一致", () => {
  const envelope = encryptExport(ENTRIES, "correct-horse", { iterations: MIN_ITERATIONS });
  assert.strictEqual(envelope.magic, "CYRENE-TOTP-EXPORT");
  assert.strictEqual(Buffer.from(envelope.kdf.salt, "base64").length, 16);
  assert.strictEqual(Buffer.from(envelope.iv, "base64").length, 12);
  assert.strictEqual(Buffer.from(envelope.tag, "base64").length, 16);

  const back = decryptExport(JSON.stringify(envelope), "correct-horse");
  assert.strictEqual(back.entries.length, 2);
  assert.strictEqual(back.entries[0].issuer, "GitHub");
  assert.strictEqual(back.entries[1].digits, 8);
  assert.strictEqual(back.entries[1].algorithm, "sha256");
});

// 默认迭代次数
ok("默认迭代次数 600000", () => {
  const envelope = encryptExport(ENTRIES, "correct-horse");
  assert.strictEqual(envelope.kdf.iterations, 600000);
  const back = decryptExport(JSON.stringify(envelope), "correct-horse");
  assert.strictEqual(back.entries.length, 2);
});

// 错口令
ok("错口令被拒绝", () => {
  const envelope = encryptExport(ENTRIES, "correct-horse", { iterations: MIN_ITERATIONS });
  assert.throws(() => decryptExport(JSON.stringify(envelope), "wrong-horse"), /口令不对/);
});

// 篡改密文
ok("篡改密文被拒绝", () => {
  const envelope = encryptExport(ENTRIES, "correct-horse", { iterations: MIN_ITERATIONS });
  const bytes = Buffer.from(envelope.ciphertext, "base64");
  bytes[0] ^= 1;
  const tampered = { ...envelope, ciphertext: bytes.toString("base64") };
  assert.throws(() => decryptExport(JSON.stringify(tampered), "correct-horse"), /口令不对|文件被改过/);
});

// 篡改头部迭代次数（aad 不变）
ok("篡改头部被拒绝", () => {
  const envelope = encryptExport(ENTRIES, "correct-horse", { iterations: MIN_ITERATIONS });
  const tampered = { ...envelope, kdf: { ...envelope.kdf, iterations: MIN_ITERATIONS + 1000 } };
  assert.throws(() => decryptExport(JSON.stringify(tampered), "correct-horse"), /头部被改过/);
});

// 篡改 aad
ok("篡改 AAD 被拒绝", () => {
  const envelope = encryptExport(ENTRIES, "correct-horse", { iterations: MIN_ITERATIONS });
  assert.throws(
    () => decryptExport(JSON.stringify({ ...envelope, aad: envelope.aad + "x" }), "correct-horse"),
    /头部被改过/
  );
});

// 非法文件
ok("非 JSON 被拒绝", () => {
  assert.throws(() => decryptExport("不是 json", "whatever"), /不是合法 JSON/);
});

ok("错误魔数被拒绝", () => {
  const envelope = encryptExport(ENTRIES, "correct-horse", { iterations: MIN_ITERATIONS });
  assert.throws(() => decryptExport(JSON.stringify({ ...envelope, magic: "OTHER" }), "correct-horse"), /不是动态验证码/);
});

// 密码长度
ok("短密码被拒绝", () => {
  assert.throws(() => encryptExport(ENTRIES, "123"), /至少 8 位/);
});

// inspect
ok("inspectExport 识别加密文件", () => {
  const envelope = encryptExport(ENTRIES, "correct-horse", { iterations: MIN_ITERATIONS });
  const info = inspectExport(JSON.stringify(envelope));
  assert.strictEqual(info.kind, "encrypted");
  assert.strictEqual(info.iterations, MIN_ITERATIONS);
  assert.strictEqual(inspectExport("垃圾").kind, "unknown");
});

// 去重合并
ok("导入按 issuer+account+secret 去重", () => {
  const existing = [{ id: "1", ...ENTRIES[0] }];
  const incoming = [ENTRIES[0], ENTRIES[1]];
  const result = mergeEntries(existing, incoming);
  assert.strictEqual(result.added, 1);
  assert.strictEqual(result.skipped, 1);
  assert.strictEqual(result.merged.length, 2);
});

console.log("\nPASS " + passed + " checks");
