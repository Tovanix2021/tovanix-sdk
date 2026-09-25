<?php
/**
 * NexCore PHP SDK — VCard HMAC 头签名第二版测试.
 *
 * 跨语言一致性 fixture(PHP / Python / Node / Go 4 个 SDK 跑出同样结果),
 * 期望值由独立脚本(Python hashlib/hmac 标准库)算出后写死,不从被测代码反算:
 *   secret = "sk_test_v2", ts = "1790000000", nonce = "n-abc123"
 *   POST /api/v1/vcard/cards  query "a=1&b=2"  body {"amount":"10.00"}
 *     → 5d2fc7db2ecc776d6343091f1c39ddfee5a75c78fc3f6e05ee9534ebffcd3b2d
 *   GET  /api/v1/vcard/cards/c1/details  无 query  无 body
 *     → 1a8ae88b95e07ac0c87d56630458578f34b751f24ce91a7bf5603447c3b93f68
 *
 * 不依赖真实后端 / 不发 HTTP 请求,纯算法验证.
 *
 * 运行:
 *   php tests/VCardSignV2Test.php
 */

declare(strict_types=1);

require_once __DIR__ . '/../src/NexCoreError.php';
require_once __DIR__ . '/../src/Namespaces/VCard.php';

use NexCore\Namespaces\VCard;

// 全局测试计数
$passed = 0;
$failed = 0;

function assertEq($actual, $expected, string $name): void {
    global $passed, $failed;
    if ($actual === $expected) {
        echo "  ✓ $name\n";
        $passed++;
    } else {
        echo "  ✗ $name\n    expected: " . var_export($expected, true) . "\n    actual:   " . var_export($actual, true) . "\n";
        $failed++;
    }
}

$secret = 'sk_test_v2';
$ts     = '1790000000';
$nonce  = 'n-abc123';

echo "=== VCard::signHeaderV2() — 标准向量 1:POST + query + body ===\n";

$postBody = '{"amount":"10.00"}';
assertEq(
    VCard::signStringV2($ts, $nonce, 'POST', '/api/v1/vcard/cards', 'a=1&b=2', $postBody),
    "NEXCORE-HMAC-SHA256-V2\n1790000000\nn-abc123\nPOST\n/api/v1/vcard/cards\na=1&b=2\ne9eb495accbce2a0e95bbe079b9f9e42ccae20371c1516e3ed3036d2a787cf53",
    '待签串逐字节一致'
);
assertEq(
    VCard::signHeaderV2($secret, $ts, $nonce, 'POST', '/api/v1/vcard/cards', 'a=1&b=2', $postBody),
    '5d2fc7db2ecc776d6343091f1c39ddfee5a75c78fc3f6e05ee9534ebffcd3b2d',
    'POST 签名'
);

echo "\n=== VCard::signHeaderV2() — 标准向量 2:GET 无 query 无 body ===\n";

$getSign = '1a8ae88b95e07ac0c87d56630458578f34b751f24ce91a7bf5603447c3b93f68';
assertEq(
    VCard::signHeaderV2($secret, $ts, $nonce, 'GET', '/api/v1/vcard/cards/c1/details', '', ''),
    $getSign,
    'GET 签名'
);
assertEq(
    VCard::signHeaderV2($secret, $ts, $nonce, 'get', '/api/v1/vcard/cards/c1/details', '', ''),
    $getSign,
    'method 小写也按大写签名'
);

echo "\n=== 结果 ===\n";
echo "  ✓ $passed passed";
if ($failed > 0) {
    echo " · ✗ $failed failed\n";
    exit(1);
}
echo "\n";
exit(0);
