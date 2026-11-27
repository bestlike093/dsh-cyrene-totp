"use strict";

/**
 * 动态验证码（TOTP）插件
 *
 * 设计原则：
 * 1. secret 只存在本机，用 Electron safeStorage（Windows 下是 DPAPI）整体加密；
 *    拿不到系统加密时拒绝保存，不退回明文。本地库带魔数、版本和 SHA-256 完整性校验，
 *    读取失败会明确报错，不会静默显示成空列表。
 * 2. 面板里自己算码、自己显示，secret 不出主进程。
 * 3. 跨设备迁移走加密导出文件：PBKDF2-SHA256（60 万次）+ AES-256-GCM + 头部 AAD。
 * 4. Agent 取码要显式传 confirm 和 reason，每次记入审计，面板里能看到。
 */

const path = require("node:path");
const fs = require("node:fs");
const crypto = require("node:crypto");
const { generateTotp, formatCode, parseOtpauth, buildEntry } = require("./totp.cjs");
const { encryptExport, decryptExport, inspectExport, mergeEntries } = require("./vault-export.cjs");

let Electron = null;
try {
  Electron = require("electron");
} catch {
  Electron = null;
}

const ENTRIES_KEY = "totpEntries";
const AUDIT_KEY = "totpAudit";
const MAX_AUDIT = 50;

const STORE_MAGIC = "CYRENE-TOTP-STORE";
const STORE_VERSION = 2;
const LEGACY_VERSION = 1;

let ctxRef = null;
let panelWin = null;

function messageOf(error) {
  return String(error && error.message ? error.message : error);
}

/* ------------------------------ 本地存储 ------------------------------ */

function getSafeStorage() {
  try {
    const ss = Electron && Electron.safeStorage;
    if (ss && ss.isEncryptionAvailable()) return ss;
  } catch {
    /* 环境不支持 */
  }
  return null;
}

/**
 * 读取本地库。
 * 任何异常都会抛出，由调用方决定怎么告诉用户，避免把损坏当成“没有条目”。
 */
async function readEntries() {
  if (!ctxRef) throw new Error("插件尚未就绪");

  let raw;
  try {
    raw = await ctxRef.storage.get(ENTRIES_KEY);
  } catch (error) {
    throw new Error("读取本地库失败：" + messageOf(error));
  }
  if (raw == null) return [];

  const ss = getSafeStorage();
  if (!ss) throw new Error("当前环境拿不到系统加密，无法解开本地库");

  if (raw.v === STORE_VERSION) {
    if (raw.magic !== STORE_MAGIC) throw new Error("本地库标识不对，拒绝读取");
    let json;
    try {
      json = ss.decryptString(Buffer.from(String(raw.data || ""), "base64"));
    } catch {
      throw new Error("本地库解密失败，可能是在别的 Windows 账户下创建的");
    }
    if (raw.digest) {
      const actual = crypto.createHash("sha256").update(json).digest("hex");
      if (actual !== raw.digest) throw new Error("本地库完整性校验失败，内容可能被改过");
    }
    let list;
    try {
      list = JSON.parse(json);
    } catch {
      throw new Error("本地库内容不是合法 JSON");
    }
    if (!Array.isArray(list)) throw new Error("本地库内容格式不对");
    return list.filter((entry) => entry && entry.id && entry.secret);
  }

  if (raw.v === LEGACY_VERSION) {
    if (!raw.enc || typeof raw.data !== "string") {
      throw new Error("旧版本地库格式不对");
    }
    let json;
    try {
      json = ss.decryptString(Buffer.from(raw.data, "base64"));
    } catch {
      throw new Error("旧版本地库解密失败");
    }
    const list = JSON.parse(json);
    if (!Array.isArray(list)) throw new Error("旧版本地库内容格式不对");
    return list.filter((entry) => entry && entry.id && entry.secret);
  }

  throw new Error("本地库版本不认识：" + String(raw.v));
}

async function writeEntries(list) {
  if (!ctxRef) throw new Error("插件尚未就绪");
  const ss = getSafeStorage();
  if (!ss) throw new Error("当前环境拿不到系统加密，TOTP secret 不能明文保存，已取消");

  const json = JSON.stringify(list);
  await ctxRef.storage.set(ENTRIES_KEY, {
    v: STORE_VERSION,
    magic: STORE_MAGIC,
    enc: "safeStorage",
    data: ss.encryptString(json).toString("base64"),
    digest: crypto.createHash("sha256").update(json).digest("hex"),
    updatedAt: Date.now(),
  });
}

async function appendAudit(record) {
  if (!ctxRef) return;
  try {
    const raw = await ctxRef.storage.get(AUDIT_KEY);
    const list = Array.isArray(raw) ? raw : [];
    list.unshift({ at: Date.now(), ...record });
    await ctxRef.storage.set(AUDIT_KEY, list.slice(0, MAX_AUDIT));
  } catch {
    /* 审计写失败不影响取码 */
  }
}

function ymd(date = new Date()) {
  const pad = (n) => String(n).padStart(2, "0");
  return date.getFullYear() + pad(date.getMonth() + 1) + pad(date.getDate());
}

/* ------------------------------ 面板 ------------------------------ */

async function openPanel() {
  if (!Electron || !Electron.BrowserWindow) {
    throw new Error("当前环境拿不到 BrowserWindow，无法打开面板");
  }
  if (panelWin && !panelWin.isDestroyed()) {
    panelWin.show();
    panelWin.focus();
    return;
  }
  panelWin = new Electron.BrowserWindow({
    width: 560,
    height: 760,
    minWidth: 480,
    minHeight: 620,
    title: "动态验证码",
    autoHideMenuBar: true,
    backgroundColor: "#fff9fc",
    webPreferences: {
      nodeIntegration: true,
      contextIsolation: false,
    },
  });
  panelWin.on("closed", () => {
    panelWin = null;
  });
  await panelWin.loadFile(path.join(__dirname, "panel.html"));
}

/* ------------------------------ 工具 ------------------------------ */

function toolList() {
  return {
    id: "cyrene-totp_list",
    name: "列出已保存的动态验证码条目",
    description:
      "列出本机保存的 TOTP 条目（服务名、账号、算法、位数、周期），不返回 secret，也不返回验证码。需要验证码请用 cyrene-totp_code。",
    enabled: true,
    risk: "safe",
    effectKind: "read",
    inputSchema: { type: "object", properties: {}, required: [] },
    async execute() {
      let list;
      try {
        list = await readEntries();
      } catch (error) {
        return "读取本地库失败：" + messageOf(error);
      }
      if (!list.length) return "还没有保存任何动态验证码条目。让用户在「动态验证码」面板里添加。";
      const lines = ["共 " + list.length + " 个条目："];
      list.forEach((entry, index) => {
        lines.push(
          index +
            1 +
            ". " +
            entry.id +
            " | " +
            entry.issuer +
            " / " +
            entry.account +
            "（" +
            String(entry.algorithm || "sha1").toUpperCase() +
            " · " +
            (entry.digits || 6) +
            " 位 · " +
            (entry.period || 30) +
            " 秒）"
        );
      });
      return lines.join("\n");
    },
  };
}

function toolCode() {
  return {
    id: "cyrene-totp_code",
    name: "取当前动态验证码",
    description:
      "按条目 id 或服务名取当前 6 位（或 8 位）动态验证码。只能在用户于对话里明确要求取码时调用，必须传 confirm: \"SHOW\" 和 reason；每次取码都会写入审计，用户可以在面板里看到。匹配到多条时不会返回验证码，而是列出候选让用户选。",
    enabled: true,
    risk: "read",
    effectKind: "read",
    inputSchema: {
      type: "object",
      properties: {
        id: { type: "string", description: "条目 id，从 cyrene-totp_list 获取" },
        query: { type: "string", description: "按服务名或账号模糊匹配；id 与 query 至少给一个" },
        reason: { type: "string", description: "用户为什么需要这次验证码，会记入审计" },
        confirm: { type: "string", description: '必须传 SHOW，表示用户已在对话里明确要求取码' },
      },
      required: ["reason", "confirm"],
    },
    async execute(args) {
      const confirm = String((args && args.confirm) || "").trim().toUpperCase();
      if (confirm !== "SHOW") {
        return '没有确认，已取消。需要验证码时请先让用户在对话里明确要求，再传 confirm: "SHOW"。';
      }
      const reason = String((args && args.reason) || "").trim();
      if (!reason) return "缺少 reason，请说明用户为什么需要这次验证码。";

      let list;
      try {
        list = await readEntries();
      } catch (error) {
        return "读取本地库失败：" + messageOf(error);
      }
      if (!list.length) return "还没有保存任何动态验证码条目。";

      const id = String((args && args.id) || "").trim();
      const query = String((args && args.query) || "").trim().toLowerCase();
      let matched = [];
      if (id) {
        matched = list.filter((entry) => entry.id === id);
      } else if (query) {
        matched = list.filter(
          (entry) =>
            String(entry.issuer || "").toLowerCase().includes(query) ||
            String(entry.account || "").toLowerCase().includes(query)
        );
      } else {
        return "请提供 id 或 query，先用 cyrene-totp_list 看有哪些条目。";
      }

      if (!matched.length) return "没有匹配的条目。先用 cyrene-totp_list 看有哪些。";
      if (matched.length > 1) {
        return (
          "匹配到 " +
          matched.length +
          " 个条目，没有返回验证码。请让用户指定一个：\n" +
          matched.map((entry) => "- " + entry.id + " | " + entry.issuer + " / " + entry.account).join("\n")
        );
      }

      const entry = matched[0];
      const out = generateTotp({
        secret: entry.secret,
        digits: entry.digits,
        period: entry.period,
        algorithm: entry.algorithm,
      });
      await appendAudit({
        id: entry.id,
        issuer: entry.issuer,
        account: entry.account,
        source: "tool",
        reason,
      });

      return [
        entry.issuer + " / " + entry.account,
        "验证码：" + formatCode(out.code),
        "剩余 " + out.remaining + " 秒",
        "（本次取码已记入审计）",
      ].join("\n");
    },
  };
}

function toolDelete() {
  return {
    id: "cyrene-totp_delete",
    name: "删除动态验证码条目",
    description: '按 id 删除一个已保存的 TOTP 条目。需要 confirm: "DELETE"。删除后无法恢复。',
    enabled: true,
    risk: "write",
    effectKind: "write",
    inputSchema: {
      type: "object",
      properties: {
        id: { type: "string", description: "条目 id" },
        confirm: { type: "string", description: "必须传 DELETE 才会删除" },
      },
      required: ["id", "confirm"],
    },
    async execute(args) {
      const confirm = String((args && args.confirm) || "").trim().toUpperCase();
      if (confirm !== "DELETE") return '没有确认，已取消。需要删除时请传 confirm: "DELETE"。';
      const id = String((args && args.id) || "").trim();
      let list;
      try {
        list = await readEntries();
      } catch (error) {
        return "读取本地库失败：" + messageOf(error);
      }
      const next = list.filter((entry) => entry.id !== id);
      if (next.length === list.length) return "没有找到这个 id。";
      await writeEntries(next);
      return "已删除。";
    },
  };
}

function toolOpen() {
  return {
    id: "cyrene-totp_open",
    name: "打开动态验证码面板",
    description: "打开「动态验证码」面板，可以添加条目、看实时验证码和倒计时、识别二维码截图、导出或导入加密备份。",
    enabled: true,
    risk: "safe",
    effectKind: "write",
    inputSchema: { type: "object", properties: {}, required: [] },
    async execute() {
      await openPanel();
      return "已打开动态验证码面板。";
    },
  };
}

/* ------------------------------ 生命周期 ------------------------------ */

module.exports = {
  async open() {
    await openPanel();
  },

  async register(ctx) {
    ctxRef = ctx;

    ctx.registerTool(toolList());
    ctx.registerTool(toolCode());
    ctx.registerTool(toolDelete());
    ctx.registerTool(toolOpen());

    ctx.registerIpc("state", async () => {
      const canEncrypt = Boolean(getSafeStorage());
      try {
        const list = await readEntries();
        const now = Date.now();
        return {
          ok: true,
          canEncrypt,
          entries: list.map((entry) => {
            const out = generateTotp({
              secret: entry.secret,
              digits: entry.digits,
              period: entry.period,
              algorithm: entry.algorithm,
              now,
            });
            return {
              id: entry.id,
              issuer: entry.issuer,
              account: entry.account,
              digits: entry.digits || 6,
              period: entry.period || 30,
              algorithm: entry.algorithm || "sha1",
              formatted: formatCode(out.code),
              remaining: out.remaining,
              progress: out.progress,
            };
          }),
        };
      } catch (error) {
        return { ok: false, canEncrypt, error: messageOf(error), entries: [] };
      }
    });

    // 复制走主进程，避免渲染进程拿不到 clipboard
    ctx.registerIpc("copy", async (payload) => {
      try {
        const text = String((payload && payload.text) || "");
        if (!text) return { ok: false, message: "没有要复制的内容" };
        if (!Electron || !Electron.clipboard) {
          return { ok: false, message: "当前环境拿不到剪贴板" };
        }
        Electron.clipboard.writeText(text);
        return { ok: true };
      } catch (error) {
        return { ok: false, message: messageOf(error) };
      }
    });

    ctx.registerIpc("add", async (payload) => {
      try {
        if (!getSafeStorage()) {
          return { ok: false, message: "当前环境不支持系统加密，TOTP secret 不能明文保存" };
        }
        const p = payload || {};
        const entry = p.uri ? parseOtpauth(p.uri) : buildEntry(p);
        const list = await readEntries();
        const dup = list.some((item) => item.secret === entry.secret && item.account === entry.account);
        if (dup) return { ok: false, message: "这个条目已经存在了" };
        const item = { id: crypto.randomUUID(), ...entry, createdAt: Date.now() };
        list.push(item);
        await writeEntries(list);
        return { ok: true, message: "已添加", id: item.id };
      } catch (error) {
        return { ok: false, message: messageOf(error) };
      }
    });

    ctx.registerIpc("remove", async (payload) => {
      try {
        const id = String((payload && payload.id) || "");
        const list = await readEntries();
        const next = list.filter((entry) => entry.id !== id);
        if (next.length === list.length) return { ok: false, message: "没有找到这个条目" };
        await writeEntries(next);
        return { ok: true, message: "已删除" };
      } catch (error) {
        return { ok: false, message: messageOf(error) };
      }
    });

    // 导出加密备份
    ctx.registerIpc("exportFile", async (payload) => {
      try {
        if (!Electron || !Electron.dialog) {
          return { ok: false, message: "当前环境打不开文件对话框" };
        }
        const password = String((payload && payload.password) || "");
        const list = await readEntries();
        if (!list.length) return { ok: false, message: "还没有可导出的条目" };

        const res = await Electron.dialog.showSaveDialog(panelWin || undefined, {
          title: "导出动态验证码（加密备份）",
          defaultPath: "cyrene-totp-" + ymd() + ".json",
          filters: [{ name: "加密备份", extensions: ["json"] }],
        });
        if (res.canceled || !res.filePath) return { ok: false, message: "已取消" };

        const envelope = encryptExport(list, password);
        fs.writeFileSync(res.filePath, JSON.stringify(envelope, null, 2), "utf8");
        return {
          ok: true,
          message: "已导出 " + list.length + " 条",
          path: res.filePath,
        };
      } catch (error) {
        return { ok: false, message: messageOf(error) };
      }
    });

    // 导入加密备份
    ctx.registerIpc("importFile", async (payload) => {
      try {
        if (!Electron || !Electron.dialog) {
          return { ok: false, message: "当前环境打不开文件对话框" };
        }
        const password = String((payload && payload.password) || "");
        const res = await Electron.dialog.showOpenDialog(panelWin || undefined, {
          title: "选择动态验证码加密备份",
          filters: [{ name: "加密备份", extensions: ["json"] }],
          properties: ["openFile"],
        });
        if (res.canceled || !res.filePaths || !res.filePaths[0]) {
          return { ok: false, message: "已取消" };
        }

        const raw = fs.readFileSync(res.filePaths[0], "utf8");
        const info = inspectExport(raw);
        if (info.kind !== "encrypted") {
          return { ok: false, message: "这不是本插件导出的加密备份" };
        }

        const decrypted = decryptExport(raw, password);
        const list = await readEntries();
        const incoming = decrypted.entries.map((entry) => ({
          id: crypto.randomUUID(),
          ...entry,
          createdAt: Date.now(),
        }));
        const result = mergeEntries(list, incoming);
        await writeEntries(result.merged);
        return {
          ok: true,
          message: "导入完成：新增 " + result.added + " 条，跳过重复 " + result.skipped + " 条",
          added: result.added,
          skipped: result.skipped,
        };
      } catch (error) {
        return { ok: false, message: messageOf(error) };
      }
    });

    ctx.registerIpc("pickImage", async () => {
      if (!Electron || !Electron.dialog) {
        return { ok: false, message: "当前环境打不开文件选择框" };
      }
      const res = await Electron.dialog.showOpenDialog(panelWin || undefined, {
        title: "选择包含二维码的截图",
        filters: [{ name: "图片", extensions: ["png", "jpg", "jpeg", "webp", "bmp"] }],
        properties: ["openFile"],
      });
      if (res.canceled || !res.filePaths || !res.filePaths[0]) {
        return { ok: false, message: "已取消" };
      }
      try {
        const file = res.filePaths[0];
        const buf = fs.readFileSync(file);
        const ext = (path.extname(file).toLowerCase() || ".png").slice(1);
        const mime = ext === "jpg" ? "jpeg" : ext;
        return { ok: true, dataUrl: "data:image/" + mime + ";base64," + buf.toString("base64") };
      } catch (error) {
        return { ok: false, message: messageOf(error) };
      }
    });

    ctx.registerIpc("clipboardImage", async () => {
      if (!Electron || !Electron.clipboard) {
        return { ok: false, message: "当前环境拿不到剪贴板" };
      }
      const img = Electron.clipboard.readImage();
      if (!img || img.isEmpty()) return { ok: false, message: "剪贴板里没有图片" };
      return { ok: true, dataUrl: img.toDataURL() };
    });

    ctx.registerIpc("audit", async () => {
      try {
        const raw = await ctxRef.storage.get(AUDIT_KEY);
        return Array.isArray(raw) ? raw.slice(0, 20) : [];
      } catch {
        return [];
      }
    });

    ctx.log("动态验证码已注册：cyrene-totp_list / cyrene-totp_code / cyrene-totp_delete / cyrene-totp_open");
  },

  unregister() {
    if (panelWin && !panelWin.isDestroyed()) panelWin.close();
    panelWin = null;
  },
};

module.exports.default = module.exports;
