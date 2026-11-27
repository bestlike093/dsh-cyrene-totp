# 动态验证码（cyrene-totp）

把 TOTP 双因素验证码收在一个面板里：一眼看码、看倒计时，也能让昔涟在你说「帮我取一下 GitHub 的验证码」时把当前码读出来。

## 功能

- 面板里显示实时验证码和倒计时条，每秒刷新
- 支持 SHA1 / SHA256 / SHA512，6 位或 8 位，周期 10–300 秒
- 三种录入方式：粘贴 `otpauth://` 链接、手动填服务名/账号/secret、识别二维码截图（文件或剪贴板）
- 复制、删除条目；复制由主进程写剪贴板，不依赖渲染进程权限
- 加密备份导出 / 导入，换设备时把文件带走就行
- 「最近取码」审计：谁在什么时候取了哪个条目

## 工具

| 工具 | 作用 | 说明 |
| --- | --- | --- |
| `cyrene-totp_list` | 列出条目 | 只返回服务名、账号、算法、位数、周期，不返回 secret 和验证码 |
| `cyrene-totp_code` | 取当前验证码 | 必须传 `confirm: "SHOW"` 和 `reason`；每次写入审计 |
| `cyrene-totp_delete` | 删除条目 | 必须传 `confirm: "DELETE"` |
| `cyrene-totp_open` | 打开面板 | 添加、查看、导出导入都在面板里 |

`cyrene-totp_code` 按 id 或服务名匹配；匹配到多条时只列候选，不返回验证码，需要你指定具体条目。

## 本地存储

secret 不是明文落盘。整份条目表用 Electron `safeStorage` 加密后存进插件存储，外层是带版本的信封：

```json
{
  "v": 2,
  "magic": "CYRENE-TOTP-STORE",
  "enc": "safeStorage",
  "data": "……DPAPI 密文……",
  "digest": "明文的 SHA-256",
  "updatedAt": 1790000000000
}
```

- Windows 下 `safeStorage` 走 DPAPI，密钥绑定当前 Windows 账户
- 每次读取都校验魔数、版本和 SHA-256；校验失败会明确报错，不会静默显示成空列表
- 拿不到系统加密时拒绝保存，不退回明文
- 旧版 v1 数据可以直接读，下次保存时自动写成 v2

> 换 Windows 账户或重装系统后，旧密文解不开，需要用导出文件 + 密码恢复。这是 DPAPI 的预期行为。

## 跨设备导出 / 导入

导出文件是 JSON 信封，格式参照 `dsh-cyrene-balance` 的 vault 设计：

```json
{
  "magic": "CYRENE-TOTP-EXPORT",
  "version": 1,
  "kdf": { "name": "PBKDF2-SHA256", "iterations": 600000, "salt": "……" },
  "iv": "……",
  "tag": "……",
  "aad": "CYRENE-TOTP-EXPORT|1|PBKDF2-SHA256|600000|……|……",
  "ciphertext": "……",
  "createdAt": 1790000000000
}
```

- 密钥：PBKDF2-SHA256，60 万次迭代，32 字节
- 加密：AES-256-GCM，12 字节 IV，16 字节 tag
- AAD 覆盖魔数、版本、KDF 名称、迭代次数、盐和 IV，改任何一项都会解密失败
- 解析时校验字段存在性、base64 长度、迭代次数范围，缺一项直接拒绝
- 导出文件只含 issuer / account / secret / 位数 / 周期 / 算法，不含本机条目 id
- 导入按 `issuer + account + secret` 去重，重复条目跳过，不覆盖本机数据

导出密码至少 8 位，建议 12 位以上。密码没有找回渠道，丢了就只能重新录入。

## 网络与文件

- 不发起任何网络请求，验证码全部在本机用 `node:crypto` 计算
- 只在识别二维码、导出、导入时读取或写入你主动选择的文件

## 依赖

- `totp.cjs`：TOTP 实现，只用 Node 内置 `crypto`
- `vault-export.cjs`：导出信封，只用 Node 内置 `crypto`
- `jsQR.js`：[jsQR 1.4.0](https://github.com/cozmo/jsQR)，Apache-2.0，用于二维码解码，随插件一起打包

## 已知限制

- 只支持 TOTP，不支持 HOTP（计数器型）
- 不支持导入 Google Authenticator 的加密备份文件，只能逐条录入或用本插件自己的导出格式
- 不支持云同步，条目只在这台机器上
- 导入不会覆盖同账号的已有条目，只会跳过；要换 secret 请先删再导
