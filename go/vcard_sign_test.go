package nexcore

import (
	"testing"
)

// VCard HMAC 头签名第二版测试.
//
// 跨语言一致性 fixture(PHP / Python / Node / Go 4 个 SDK 跑出同样结果),
// 期望值由独立的 Python(hashlib/hmac 标准库)算出后写死,不从被测代码反算:
//
//	secret = "sk_test_v2", ts = "1790000000", nonce = "n-abc123"
//	POST /api/v1/vcard/cards  query "a=1&b=2"  body {"amount":"10.00"}
//	  → 5d2fc7db2ecc776d6343091f1c39ddfee5a75c78fc3f6e05ee9534ebffcd3b2d
//	GET  /api/v1/vcard/cards/c1/details  无 query  无 body
//	  → 1a8ae88b95e07ac0c87d56630458578f34b751f24ce91a7bf5603447c3b93f68
//
// 不依赖真实后端 / 不发 HTTP 请求,纯算法验证.
//
// 运行: cd go && go test ./...

const (
	signV2Secret = "sk_test_v2"
	signV2TS     = "1790000000"
	signV2Nonce  = "n-abc123"
)

// TestSignHeaderV2_PostWithQueryAndBody 标准向量 1:POST + query + body.
func TestSignHeaderV2_PostWithQueryAndBody(t *testing.T) {
	body := []byte(`{"amount":"10.00"}`)

	const wantString = "NEXCORE-HMAC-SHA256-V2\n1790000000\nn-abc123\nPOST\n/api/v1/vcard/cards\na=1&b=2\ne9eb495accbce2a0e95bbe079b9f9e42ccae20371c1516e3ed3036d2a787cf53"
	if got := SignStringV2(signV2TS, signV2Nonce, "POST", "/api/v1/vcard/cards", "a=1&b=2", body); got != wantString {
		t.Fatalf("sign string mismatch\nexpected: %q\nactual:   %q", wantString, got)
	}

	const want = "5d2fc7db2ecc776d6343091f1c39ddfee5a75c78fc3f6e05ee9534ebffcd3b2d"
	if got := SignHeaderV2(signV2Secret, signV2TS, signV2Nonce, "POST", "/api/v1/vcard/cards", "a=1&b=2", body); got != want {
		t.Fatalf("signature mismatch\nexpected: %s\nactual:   %s", want, got)
	}
}

// TestSignHeaderV2_GetNoQueryNoBody 标准向量 2:GET、无 query、无 body(nil 与空切片等价).
func TestSignHeaderV2_GetNoQueryNoBody(t *testing.T) {
	const want = "1a8ae88b95e07ac0c87d56630458578f34b751f24ce91a7bf5603447c3b93f68"
	for name, body := range map[string][]byte{"nil": nil, "empty": {}} {
		if got := SignHeaderV2(signV2Secret, signV2TS, signV2Nonce, "GET", "/api/v1/vcard/cards/c1/details", "", body); got != want {
			t.Fatalf("[%s body] signature mismatch\nexpected: %s\nactual:   %s", name, want, got)
		}
	}
}

// TestSignHeaderV2_MethodUppercased method 大小写不影响签名(内部统一转大写).
func TestSignHeaderV2_MethodUppercased(t *testing.T) {
	const want = "1a8ae88b95e07ac0c87d56630458578f34b751f24ce91a7bf5603447c3b93f68"
	if got := SignHeaderV2(signV2Secret, signV2TS, signV2Nonce, "get", "/api/v1/vcard/cards/c1/details", "", nil); got != want {
		t.Fatalf("lower-case method should sign the same\nexpected: %s\nactual:   %s", want, got)
	}
}
