#include <cstring>
#include <string>

#include "tang_crypto.h"
#include "test_framework.h"
#include "test_util.h"

namespace {

std::string b64(const uint8_t *d, size_t n) {
  char out[128];
  size_t len = 0;
  if (!tang::base64_url_encode(d, n, out, sizeof(out), &len)) return "";
  return std::string(out, len);
}

std::string public_jwk_json(const uint8_t pub[64]) {
  return "{\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\"" + b64(pub, 32) +
         "\",\"y\":\"" + b64(pub + 32, 32) + "\"}";
}

std::string our_thumbprint(const uint8_t pub[64], tang::ThumbprintHash hash) {
  char out[64];
  size_t len = 0;
  if (!tang::compute_ec_jwk_thumbprint(pub, hash, out, sizeof(out), &len)) {
    return "";
  }
  return std::string(out, len);
}

}  // namespace

TEST(thumbprints_match_jose) {
  REQUIRE(tt::have_tool("jose"));
  tang::TangRngContext rng;
  for (int i = 0; i < 5; ++i) {
    uint8_t pub[64];
    uint8_t priv[32];
    REQUIRE(tang::generate_ec_keypair(&rng, pub, priv));
    const std::string jwk = public_jwk_json(pub);
    int status = -1;
    const std::string s256 =
        tt::trim(tt::run_command("jose jwk thp -a S256 -i-", jwk, &status));
    CHECK_EQ(status, 0);
    const std::string s1 =
        tt::trim(tt::run_command("jose jwk thp -a S1 -i-", jwk, &status));
    CHECK_EQ(status, 0);
    CHECK(!s256.empty());
    CHECK(!s1.empty());
    CHECK_EQ(s256.size(), static_cast<size_t>(43));
    CHECK_EQ(s1.size(), static_cast<size_t>(27));
    CHECK_EQ(our_thumbprint(pub, tang::ThumbprintHash::kSha256), s256);
    CHECK_EQ(our_thumbprint(pub, tang::ThumbprintHash::kSha1), s1);
  }
}

TEST(hmac_sha256_empty_and_long_keys) {
  uint8_t mac[tang::kSha256DigestSize];
  REQUIRE(tang::hmac_sha256(nullptr, 0, nullptr, 0, mac));
  CHECK_EQ(tt::hex_encode(mac, sizeof(mac)),
           std::string("b613679a0814d9ec772f95d778c35fc5ff1697c493715653c6c712144292c5ad"));

  // RFC 4231 test case 6.
  uint8_t key[131];
  std::memset(key, 0xaa, sizeof(key));
  const char msg[] = "Test Using Larger Than Block-Size Key - Hash Key First";
  REQUIRE(tang::hmac_sha256(key, sizeof(key),
                            reinterpret_cast<const uint8_t *>(msg),
                            sizeof(msg) - 1, mac));
  CHECK_EQ(tt::hex_encode(mac, sizeof(mac)),
           std::string("60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"));
}

TEST(gcm_tag_lengths) {
  const auto supports_tag = [](size_t len) {
    return MBEDTLS_VERSION_NUMBER < 0x04000000 || len == 4 || len == 8 ||
           len >= 12;
  };
  const uint8_t key[tang::kAes128KeySize] = {};
  const uint8_t iv[tang::kGcmIvSize] = {};
  const uint8_t zeros[16] = {};
  const auto ciphertext = tt::hex_decode("0388dace60b6a392f328c2b971b2fe78");
  auto tag = tt::hex_decode("ab6e47d42cec13bdf53a67b21257bddf");
  uint8_t plaintext[sizeof(zeros)];
  for (size_t len = 4; len <= tag.size(); ++len) {
    const bool ok = tang::jwe_gcm_decrypt(
        plaintext, ciphertext.data(), ciphertext.size(), key, sizeof(key), iv,
        sizeof(iv), tag.data(), len, nullptr, 0);
    REQUIRE(ok == supports_tag(len));
    if (!ok) {
      continue;
    }
    CHECK(std::memcmp(plaintext, zeros, sizeof(zeros)) == 0);
    tag[len - 1] ^= 1;
    CHECK(!tang::jwe_gcm_decrypt(plaintext, ciphertext.data(),
                                 ciphertext.size(), key, sizeof(key), iv,
                                 sizeof(iv), tag.data(), len, nullptr, 0));
    tag[len - 1] ^= 1;
  }

  const uint8_t salt[tang::kPasswordSaltSize] = {};
  uint8_t local_ciphertext[sizeof(zeros)];
  uint8_t full_tag[tang::kGcmTagSize];
  REQUIRE(tang::encrypt_local_data_gcm(local_ciphertext, zeros, sizeof(zeros),
                                      "password", 8, salt, sizeof(salt), 2,
                                      iv, sizeof(iv), full_tag, sizeof(full_tag)));
  for (size_t len = 4; len <= sizeof(full_tag); ++len) {
    uint8_t local_tag[tang::kGcmTagSize];
    const bool ok = tang::encrypt_local_data_gcm(
        local_ciphertext, zeros, sizeof(zeros), "password", 8, salt,
        sizeof(salt), 2, iv, sizeof(iv), local_tag, len);
    REQUIRE(ok == supports_tag(len));
    if (ok) {
      CHECK(std::memcmp(local_tag, full_tag, len) == 0);
    }
  }
}
