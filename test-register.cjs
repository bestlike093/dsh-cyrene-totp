"use strict";

/** 用假 ctx 跑一遍 register，确认工具与 IPC 注册不崩。 */

const plugin = require("./index.cjs");

(async () => {
  const tools = [];
  const ipcs = [];
  const store = new Map();
  await plugin.register({
    storage: {
      get: async (k) => (store.has(k) ? store.get(k) : null),
      set: async (k, v) => store.set(k, v),
    },
    registerTool: (t) => tools.push(t.id),
    registerIpc: (name) => ipcs.push(name),
    log: (m) => console.log("LOG:", m),
  });
  console.log("tools:", tools.join(", "));
  console.log("ipcs:", ipcs.join(", "));
  console.log("register ok");
})().catch((e) => {
  console.error("FAIL", e);
  process.exit(1);
});
