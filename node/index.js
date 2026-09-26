'use strict';

/**
 * Tovanix(原 NexCore)Official Node.js SDK — 公开入口.
 *
 * 一次 `require('@nexcore/sdk')` 即可拿到全部业务能力.
 *
 * @example
 *   const { Client, NexCoreError } = require('@nexcore/sdk');
 *   const client = new Client({ baseUrl: 'https://your-domain.com', ... });
 */

const { Client } = require('./src/client');
const { NexCoreError } = require('./src/errors');
// HMAC 头签名第二版的纯函数(自己拼请求头 / 调试签名时用;请求需带 X-Sign-Version: 2)
const { signHeaderV2, signStringV2 } = require('./src/namespaces/vcard');

module.exports = { Client, NexCoreError, signHeaderV2, signStringV2 };
