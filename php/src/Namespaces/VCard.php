<?php
/**
 * 虚拟信用卡命名空间.
 *
 * 对应平台「虚拟信用卡」模块的 v1 公开接口.
 *
 * 鉴权分两档(凭据 = MPK 商户密钥 api_key / api_secret,与 Account 共用):
 *
 *   1) 只读 / 普通操作 —— X-API-Key + X-Secret-Key 双 header(同 Energy::authHeaders()).
 *      info / bins / cards / transactions / orders / remark
 *
 *   2) 敏感操作(读卡明文 / 开卡 / 充值 / 注销)—— HMAC-SHA256 头签名第二版
 *      (与后端 internal/middleware/api_auth.go 的 SignStringV2 字节级一致,见 signStringV2()):
 *      待签串 = implode("\n", [
 *                 'NEXCORE-HMAC-SHA256-V2', ts, nonce, METHOD, path, rawQuery,
 *                 hash('sha256', body),          // body 原始字节的 SHA-256 小写 hex,无 body 为空串的摘要
 *               ])                               // 字段之间一个换行,末尾没有换行
 *      sig    = hash_hmac('sha256', 待签串, api_secret)  (小写 hex)
 *      头:X-Key-ID / X-Timestamp / X-Nonce / X-Signature / X-Sign-Version: 2
 *      服务端仍接受不带 X-Sign-Version 的第一版(ts . nonce . METHOD . path . rawQuery . body
 *      直接拼接),已有集成不受影响.
 *      关键:POST body 先 json_encode 成字符串,对该串签名,再原样作为请求体发送
 *           (Http::request 支持传字符串 body 绕过二次 json_encode,保证签名字节一致).
 *
 * endpoint 一览:
 *
 *   GET  /api/v1/vcard/info                       getInfo               双密钥
 *   GET  /api/v1/vcard/bins                        listBins              双密钥
 *   GET  /api/v1/vcard/cards                       listCards             双密钥
 *   GET  /api/v1/vcard/cards/:id/transactions      getCardTransactions   双密钥
 *   GET  /api/v1/vcard/orders                       listOrders            双密钥
 *   GET  /api/v1/vcard/orders/:id                   getOrder              双密钥
 *   PUT  /api/v1/vcard/cards/:id/remark             updateCardRemark      双密钥
 *   GET  /api/v1/vcard/cards/:id/details            getCardDetails        HMAC 签名
 *   GET  /api/v1/vcard/cards/:id/code               getCardCode           HMAC 签名
 *   POST /api/v1/vcard/cards                         openCard              HMAC 签名
 *   POST /api/v1/vcard/cards/:id/recharge           rechargeCard          HMAC 签名
 *   POST /api/v1/vcard/cards/:id/cancel             cancelCard            HMAC 签名(无 body)
 *
 * 另提供静态方法 verifyWebhook() 校验平台 webhook 回调签名.
 */

declare(strict_types=1);

namespace NexCore\Namespaces;

use NexCore\Client;
use NexCore\NexCoreError;

class VCard
{
    private Client $client;

    public function __construct(Client $c) { $this->client = $c; }

    /** 第二版签名的算法标识(待签串首行),与请求头 X-Sign-Version: 2 配套. */
    public const SIGN_V2_ALGORITHM = 'NEXCORE-HMAC-SHA256-V2';

    // ---------- 鉴权 ----------

    /**
     * 双密钥鉴权头(只读 / 普通操作用).
     *
     * @return list<string>
     * @throws NexCoreError 凭据未配置
     */
    private function authHeaders(): array
    {
        $k = $this->client->get('api_key');
        $s = $this->client->get('api_secret');
        if (!$k || !$s) {
            throw new NexCoreError('api_key / api_secret not configured', -1);
        }
        return ["X-API-Key: $k", "X-Secret-Key: $s"];
    }

    /**
     * HMAC 头签名第二版的待签串(纯函数).
     *
     * 7 个字段用 "\n" 连接(字段之间一个换行,末尾没有换行):
     *   NEXCORE-HMAC-SHA256-V2 / ts / nonce / METHOD / path / rawQuery / hash('sha256', body)
     *
     * @param string $ts       unix 秒字符串
     * @param string $nonce    一次性随机串(≤ 64 字节)
     * @param string $method   HTTP 方法(内部转大写)
     * @param string $path     请求路径(不含 query)
     * @param string $rawQuery 实际发送的 query 原文(不含 "?";无 query 为 "")
     * @param string $body     实际发送的 body 原始字节(无 body 为 "")
     */
    public static function signStringV2(
        string $ts,
        string $nonce,
        string $method,
        string $path,
        string $rawQuery,
        string $body
    ): string {
        return implode("\n", [
            self::SIGN_V2_ALGORITHM,
            $ts,
            $nonce,
            strtoupper($method),
            $path,
            $rawQuery,
            hash('sha256', $body),
        ]);
    }

    /**
     * HMAC 头签名第二版(纯函数):hash_hmac('sha256', signStringV2(...), $secret),小写 hex.
     *
     * 配合请求头 X-Sign-Version: 2 使用;signedRequest() 内部调用它,对接方自行实现时也可用来对照.
     */
    public static function signHeaderV2(
        string $secret,
        string $ts,
        string $nonce,
        string $method,
        string $path,
        string $rawQuery,
        string $body
    ): string {
        return hash_hmac('sha256', self::signStringV2($ts, $nonce, $method, $path, $rawQuery, $body), $secret);
    }

    /**
     * HMAC 头签名统一发请求(敏感操作用,第二版签名 + X-Sign-Version: 2).
     *
     *   - ts:       (string)time()(秒级 unix 时间戳)
     *   - nonce:    bin2hex(random_bytes(8))(一次性随机串)
     *   - METHOD:   HTTP 方法大写
     *   - path:     请求路径(含 :id,不含 query)
     *   - rawQuery: 这些签名端点均无 query,固定 "";将来若要带 query,签名用的必须与
     *               实际发出去的是同一个字符串(第二版没有回退)
     *   - body:     实际发送的 JSON 字符串(GET / 无 body 为 ""),签名取其 SHA-256 摘要
     *
     * @param string $method
     * @param string $path
     * @param array<string, mixed>|null $body POST body 业务参数;GET / 无 body 传 null
     * @return array<mixed>
     * @throws NexCoreError
     */
    private function signedRequest(string $method, string $path, ?array $body = null): array
    {
        $apiKey    = $this->client->get('api_key');
        $apiSecret = $this->client->get('api_secret');
        if (!$apiKey || !$apiSecret) {
            throw new NexCoreError('api_key / api_secret not configured', -1);
        }

        $method   = strtoupper($method);
        $ts       = (string) time();
        $nonce    = bin2hex(random_bytes(8));
        $rawQuery = '';

        // body 先 json_encode 成字符串,签名与发送都用同一份,保证字节一致
        $bodyStr = '';
        if ($body !== null) {
            $bodyStr = json_encode($body, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
            if ($bodyStr === false) {
                throw new NexCoreError('vcard: json_encode body failed', -1);
            }
        }

        $sig = self::signHeaderV2((string) $apiSecret, $ts, $nonce, $method, $path, $rawQuery, $bodyStr);

        return $this->client->http->request($method, $path, [
            // 传字符串绕过 Http 再次 json_encode;无 body 时传 null 不发请求体
            'body'    => $body === null ? null : $bodyStr,
            'headers' => [
                'X-Key-ID: ' . $apiKey,
                'X-Timestamp: ' . $ts,
                'X-Nonce: ' . $nonce,
                'X-Signature: ' . $sig,
                'X-Sign-Version: 2',
            ],
        ]);
    }

    // ---------- 双密钥(只读 / 普通操作) ----------

    /**
     * 虚拟卡平台信息(可开卡类型 / 费率 / 限额等).
     *
     * GET /api/v1/vcard/info
     *
     * @return array<string, mixed>
     * @throws NexCoreError
     */
    public function getInfo(): array
    {
        return $this->client->http->request('GET', '/api/v1/vcard/info', [
            'headers' => $this->authHeaders(),
        ]);
    }

    /**
     * 列出可用卡 BIN(卡头).
     *
     * GET /api/v1/vcard/bins
     *
     * @return array<string, mixed> {list, ...}
     * @throws NexCoreError
     */
    public function listBins(): array
    {
        return $this->client->http->request('GET', '/api/v1/vcard/bins', [
            'headers' => $this->authHeaders(),
        ]);
    }

    /**
     * 列出名下虚拟卡.
     *
     * GET /api/v1/vcard/cards
     *
     * @return array<string, mixed> {list, total, ...}
     * @throws NexCoreError
     */
    public function listCards(): array
    {
        return $this->client->http->request('GET', '/api/v1/vcard/cards', [
            'headers' => $this->authHeaders(),
        ]);
    }

    /**
     * 查询单卡交易流水.
     *
     * GET /api/v1/vcard/cards/:id/transactions
     *
     * @param string $cardId 卡 ID
     * @return array<string, mixed> {list, ...}
     * @throws NexCoreError
     */
    public function getCardTransactions(string $cardId): array
    {
        if (!$cardId) {
            throw new NexCoreError('cardId is required', -1);
        }
        return $this->client->http->request('GET', "/api/v1/vcard/cards/$cardId/transactions", [
            'headers' => $this->authHeaders(),
        ]);
    }

    /**
     * 列出开卡 / 充值订单.
     *
     * GET /api/v1/vcard/orders
     *
     * @param array{
     *     page?: int,
     *     page_size?: int,
     *     status?: string,
     *     order_type?: string,
     * } $query
     * @return array<string, mixed> {list, total, page, ...}
     * @throws NexCoreError
     */
    public function listOrders(array $query = []): array
    {
        return $this->client->http->request('GET', '/api/v1/vcard/orders', [
            'headers' => $this->authHeaders(),
            'query'   => $query,
        ]);
    }

    /**
     * 查询单笔订单.
     *
     * GET /api/v1/vcard/orders/:id
     *
     * @param string $orderId 订单 ID
     * @return array<string, mixed>
     * @throws NexCoreError
     */
    public function getOrder(string $orderId): array
    {
        if (!$orderId) {
            throw new NexCoreError('orderId is required', -1);
        }
        return $this->client->http->request('GET', "/api/v1/vcard/orders/$orderId", [
            'headers' => $this->authHeaders(),
        ]);
    }

    /**
     * 修改卡备注.
     *
     * PUT /api/v1/vcard/cards/:id/remark
     *
     * @param string $cardId 卡 ID
     * @param string $remark 新备注
     * @return array<string, mixed>
     * @throws NexCoreError
     */
    public function updateCardRemark(string $cardId, string $remark): array
    {
        if (!$cardId) {
            throw new NexCoreError('cardId is required', -1);
        }
        return $this->client->http->request('PUT', "/api/v1/vcard/cards/$cardId/remark", [
            'headers' => $this->authHeaders(),
            'body'    => ['remark' => $remark],
        ]);
    }

    // ---------- HMAC 签名(敏感操作) ----------

    /**
     * 读取卡明文信息(卡号 / 有效期 / 持卡人等).
     *
     * GET /api/v1/vcard/cards/:id/details
     *
     * @param string $cardId 卡 ID
     * @return array<string, mixed>
     * @throws NexCoreError
     */
    public function getCardDetails(string $cardId): array
    {
        if (!$cardId) {
            throw new NexCoreError('cardId is required', -1);
        }
        return $this->signedRequest('GET', "/api/v1/vcard/cards/$cardId/details");
    }

    /**
     * 读取卡安全码(CVV).
     *
     * GET /api/v1/vcard/cards/:id/code
     *
     * @param string $cardId 卡 ID
     * @return array<string, mixed>
     * @throws NexCoreError
     */
    public function getCardCode(string $cardId): array
    {
        if (!$cardId) {
            throw new NexCoreError('cardId is required', -1);
        }
        return $this->signedRequest('GET', "/api/v1/vcard/cards/$cardId/code");
    }

    /**
     * 开卡.
     *
     * POST /api/v1/vcard/cards
     *
     * @param array{
     *     bin_platform_id: int,   卡 BIN 平台 ID(必填,listBins 返回)
     *     amount: float,          开卡金额(必填,> 0)
     * } $params
     * @return array<string, mixed> {order_id, status, total_cost}
     * @throws NexCoreError
     */
    public function openCard(array $params): array
    {
        return $this->signedRequest('POST', '/api/v1/vcard/cards', $params);
    }

    /**
     * 卡充值.
     *
     * POST /api/v1/vcard/cards/:id/recharge
     *
     * @param string $cardId 卡 ID
     * @param array<string, mixed> $params 充值参数 {amount, ...}
     * @return array<string, mixed>
     * @throws NexCoreError
     */
    public function rechargeCard(string $cardId, array $params): array
    {
        if (!$cardId) {
            throw new NexCoreError('cardId is required', -1);
        }
        return $this->signedRequest('POST', "/api/v1/vcard/cards/$cardId/recharge", $params);
    }

    /**
     * 注销卡(无 body).
     *
     * POST /api/v1/vcard/cards/:id/cancel
     *
     * @param string $cardId 卡 ID
     * @return array<string, mixed>
     * @throws NexCoreError
     */
    public function cancelCard(string $cardId): array
    {
        if (!$cardId) {
            throw new NexCoreError('cardId is required', -1);
        }
        return $this->signedRequest('POST', "/api/v1/vcard/cards/$cardId/cancel");
    }

    // ---------- Webhook 验签 ----------

    /**
     * 校验平台 webhook 回调签名.
     *
     * 复刻后端签名算法:取所有非空、非 'sign' 字段,按 key 升序(ksort)拼成
     * "k1=v1&k2=v2",用商户 secret 做 HMAC-SHA256(小写 hex),与回调里的
     * sign 字段用 hash_equals 常量时间比较防时序攻击.
     *
     * 注:回调体一般含 sign_ts / nonce 字段,业务方应额外校验 sign_ts 时效
     *     (如 5 分钟内)并对 nonce 做去重,以防重放攻击.本方法只验签名正确性.
     *
     * @param array<string, mixed> $params 回调 JSON 完整解码后的 array(含 sign)
     * @param string $secret 商户密钥(api_secret)
     * @return bool true=签名正确可信;false=签名错误 / 缺失,应拒绝该回调
     */
    public static function verifyWebhook(array $params, string $secret): bool
    {
        $sign = $params['sign'] ?? null;
        if (!$sign || !is_string($sign)) {
            return false;
        }
        unset($params['sign']);
        $params = array_filter($params, fn($v) => $v !== '' && $v !== null);
        ksort($params);

        $pairs = [];
        foreach ($params as $k => $v) {
            $pairs[] = "$k=$v";
        }
        $expected = hash_hmac('sha256', implode('&', $pairs), $secret);
        return hash_equals($expected, $sign);
    }
}
