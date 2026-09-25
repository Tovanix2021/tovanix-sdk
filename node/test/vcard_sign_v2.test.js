'use strict';

/**
 * NexCore Node.js SDK — VCard HMAC 头签名第二版测试.
 *
 * 跨语言一致性 fixture(PHP / Python / Node / Go 4 个 SDK 跑出同样结果),
 * 期望值由独立的 Python(hashlib/hmac 标准库)算出后写死,不从被测代码反算:
 *   secret = "sk_test_v2", ts = "1790000000", nonce = "n-abc123"
 *   POST /api/v1/vcard/cards  query "a=1&b=2"  body {"amount":"10.00"}
 *     → 5d2fc7db2ecc776d6343091f1c39ddfee5a75c78fc3f6e05ee9534ebffcd3b2d
 *   GET  /api/v1/vcard/cards/c1/details  无 query  无 body
 *     → 1a8ae88b95e07ac0c87d56630458578f34b751f24ce91a7bf5603447c3b93f68
 *
 * 不依赖真实后端 / 不发 HTTP 请求,纯算法验证.
 *
 * 运行:
 *   node --test test/vcard_sign_v2.test.js
 */

const test = require('node:test');
const assert = require('node:assert/strict');
const { Client } = require('../index');
const { signHeaderV2, signStringV2 } = require('../src/namespaces/vcard');

const SECRET = 'sk_test_v2';
const TS = '1790000000';
const NONCE = 'n-abc123';

const POST_BODY = '{"amount":"10.00"}';
const POST_SIGN_STRING = 'NEXCORE-HMAC-SHA256-V2\n1790000000\nn-abc123\nPOST\n/api/v1/vcard/cards\na=1&b=2\ne9eb495accbce2a0e95bbe079b9f9e42ccae20371c1516e3ed3036d2a787cf53';
const POST_SIGN = '5d2fc7db2ecc776d6343091f1c39ddfee5a75c78fc3f6e05ee9534ebffcd3b2d';
const GET_SIGN = '1a8ae88b95e07ac0c87d56630458578f34b751f24ce91a7bf5603447c3b93f68';

test('VCard signHeaderV2 — POST with query and body (canonical vector 1)', () => {
  assert.equal(
    signStringV2(TS, NONCE, 'POST', '/api/v1/vcard/cards', 'a=1&b=2', POST_BODY),
    POST_SIGN_STRING,
  );
  assert.equal(
    signHeaderV2(SECRET, TS, NONCE, 'POST', '/api/v1/vcard/cards', 'a=1&b=2', POST_BODY),
    POST_SIGN,
  );
  // Buffer body 与同内容字符串等价
  assert.equal(
    signHeaderV2(SECRET, TS, NONCE, 'POST', '/api/v1/vcard/cards', 'a=1&b=2', Buffer.from(POST_BODY, 'utf8')),
    POST_SIGN,
  );
});

test('VCard signHeaderV2 — GET without query / body (canonical vector 2)', () => {
  const path = '/api/v1/vcard/cards/c1/details';
  assert.equal(signHeaderV2(SECRET, TS, NONCE, 'GET', path, '', ''), GET_SIGN);
  assert.equal(signHeaderV2(SECRET, TS, NONCE, 'GET', path, '', undefined), GET_SIGN);
  // method 内部统一转大写
  assert.equal(signHeaderV2(SECRET, TS, NONCE, 'get', path, '', ''), GET_SIGN);
});

test('VCard client.vcard.signV2 — uses apiSecret with the v2 algorithm', () => {
  const client = new Client({ baseUrl: 'https://example.com', apiKey: 'ak_test', apiSecret: SECRET });
  assert.equal(
    client.vcard.signV2(TS, NONCE, 'POST', '/api/v1/vcard/cards', 'a=1&b=2', POST_BODY),
    POST_SIGN,
  );
  assert.equal(client.vcard.signV2(TS, NONCE, 'GET', '/api/v1/vcard/cards/c1/details', '', ''), GET_SIGN);
});

// 兼容:公开方法 sign() 保留第一版的原有行为(自己拼请求头、没带 X-Sign-Version 的集成不受影响).
// 期望值由 Python 独立算出:HMAC-SHA256(secret, ts + nonce + METHOD + path + rawQuery + body).
test('VCard client.vcard.sign — keeps the v1 algorithm (deprecated)', () => {
  const client = new Client({ baseUrl: 'https://example.com', apiKey: 'ak_test', apiSecret: SECRET });
  assert.equal(
    client.vcard.sign(TS, NONCE, 'POST', '/api/v1/vcard/cards', 'a=1&b=2', POST_BODY),
    '137d0e1f4bd90359ce04e5ab37f83278b63029c8b933df318babffe333b7288f',
  );
});
