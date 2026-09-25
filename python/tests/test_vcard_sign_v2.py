"""NexCore Python SDK — VCard HMAC 头签名第二版测试.

跨语言一致性 fixture(PHP / Python / Node / Go 4 个 SDK 跑出同样结果),
期望值由独立脚本(hashlib/hmac 标准库)算出后写死,不从被测代码反算::

    secret = "sk_test_v2", ts = "1790000000", nonce = "n-abc123"
    POST /api/v1/vcard/cards  query "a=1&b=2"  body {"amount":"10.00"}
      → 5d2fc7db2ecc776d6343091f1c39ddfee5a75c78fc3f6e05ee9534ebffcd3b2d
    GET  /api/v1/vcard/cards/c1/details  无 query  无 body
      → 1a8ae88b95e07ac0c87d56630458578f34b751f24ce91a7bf5603447c3b93f68

不依赖真实后端 / 不发 HTTP 请求,纯算法验证.

运行::

    cd python && python -m unittest discover tests
    # 或
    cd python && pytest tests/
"""
import os
import sys
import unittest

# 让 tests/ 能 import 仓库根目录的 nexcore/
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

from nexcore.namespaces.vcard import sign_header_v2, sign_string_v2


SECRET = "sk_test_v2"
TS = "1790000000"
NONCE = "n-abc123"

POST_BODY = b'{"amount":"10.00"}'
POST_SIGN_STRING = (
    "NEXCORE-HMAC-SHA256-V2\n1790000000\nn-abc123\nPOST\n/api/v1/vcard/cards\na=1&b=2\n"
    "e9eb495accbce2a0e95bbe079b9f9e42ccae20371c1516e3ed3036d2a787cf53"
)
POST_SIGN = "5d2fc7db2ecc776d6343091f1c39ddfee5a75c78fc3f6e05ee9534ebffcd3b2d"
GET_SIGN = "1a8ae88b95e07ac0c87d56630458578f34b751f24ce91a7bf5603447c3b93f68"


class VCardSignV2Test(unittest.TestCase):
    """sign_header_v2() / sign_string_v2() 跨语言标准向量."""

    def test_post_with_query_and_body(self):
        """标准向量 1:POST + query + body."""
        self.assertEqual(
            sign_string_v2(TS, NONCE, "POST", "/api/v1/vcard/cards", "a=1&b=2", POST_BODY),
            POST_SIGN_STRING,
        )
        self.assertEqual(
            sign_header_v2(SECRET, TS, NONCE, "POST", "/api/v1/vcard/cards", "a=1&b=2", POST_BODY),
            POST_SIGN,
        )
        # str body 按 UTF-8 编码,与同内容 bytes 等价
        self.assertEqual(
            sign_header_v2(SECRET, TS, NONCE, "POST", "/api/v1/vcard/cards", "a=1&b=2", POST_BODY.decode("utf-8")),
            POST_SIGN,
        )

    def test_get_without_query_and_body(self):
        """标准向量 2:GET、无 query、无 body(None / b"" / "" 等价;method 内部转大写)."""
        path = "/api/v1/vcard/cards/c1/details"
        for body in (None, b"", ""):
            with self.subTest(body=body):
                self.assertEqual(sign_header_v2(SECRET, TS, NONCE, "GET", path, "", body), GET_SIGN)
        self.assertEqual(sign_header_v2(SECRET, TS, NONCE, "get", path, "", None), GET_SIGN)


if __name__ == "__main__":
    unittest.main()
