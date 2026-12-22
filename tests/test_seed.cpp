// Seed derivation, HKDF/PBKDF2 vectors, record codec, body buffer.
#include <algorithm>
#include <cstring>
#include <random>
#include <string>
#include <vector>

#include "tang_body_buffer.h"
#include "tang_crypto.h"
#include "tang_record.h"
#include "test_support.h"

namespace {

std::string thp(const uint8_t pub[64], tang::ThumbprintHash h) {
  char out[64];
  size_t len = 0;
  if (!tang::compute_ec_jwk_thumbprint(pub, h, out, sizeof(out), &len)) return "";
  return std::string(out, len);
}

}  // namespace

TEST(hkdf_rfc5869_case1) {
  uint8_t ikm[22];
  std::memset(ikm, 0x0b, sizeof(ikm));
  const auto salt = tt::hex_decode("000102030405060708090a0b0c");
  const auto info = tt::hex_decode("f0f1f2f3f4f5f6f7f8f9");
  uint8_t prk[32];
  REQUIRE(tang::hkdf_sha256_extract(salt.data(), salt.size(), ikm, sizeof(ikm), prk));
  CHECK_EQ(tt::hex_encode(prk, 32),
           std::string("077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5"));
  uint8_t okm[42];
  REQUIRE(tang::hkdf_sha256_expand(prk, info.data(), info.size(), okm, sizeof(okm)));
  CHECK_EQ(tt::hex_encode(okm, 42),
           std::string("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"));
}

TEST(pbkdf2_known_answers) {
  const char *pw = "password";
  const char *salt = "salt";
  uint8_t out[32];
  auto run = [&](uint32_t iters) -> std::string {
    if (!tang::pbkdf2_hmac_sha256(
            reinterpret_cast<const uint8_t *>(pw), 8,
            reinterpret_cast<const uint8_t *>(salt), 4, iters, out, 32)) {
      return "pbkdf2 failed";
    }
    return tt::hex_encode(out, 32);
  };
  CHECK_EQ(run(1), std::string("120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"));
  CHECK_EQ(run(2), std::string("ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43"));
  CHECK_EQ(run(4096), std::string("c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a"));
}

namespace {

std::vector<uint8_t> bytes(const char *s, size_t len) {
  return std::vector<uint8_t>(s, s + len);
}

std::vector<uint8_t> byte_range(uint8_t first, size_t len) {
  std::vector<uint8_t> v(len);
  for (size_t i = 0; i < len; ++i) v[i] = static_cast<uint8_t>(first + i);
  return v;
}

std::string pbkdf2_hex(const std::vector<uint8_t> &pw,
                       const std::vector<uint8_t> &salt, uint32_t iters,
                       size_t len) {
  std::vector<uint8_t> out(len);
  if (!tang::pbkdf2_hmac_sha256(pw.data(), pw.size(), salt.data(), salt.size(),
                                iters, out.data(), out.size())) {
    return "pbkdf2 failed";
  }
  return tt::hex_encode(out.data(), out.size());
}

// PBKDF2 (RFC 8018) with one complete library HMAC (tang::hmac_sha256) per
// iteration, as the implementation did before it kept the HMAC pad states.
bool reference_pbkdf2(const std::vector<uint8_t> &pw,
                      const std::vector<uint8_t> &salt, uint32_t iters,
                      uint8_t *out, size_t out_len) {
  size_t produced = 0;
  for (uint32_t block = 1; produced < out_len; ++block) {
    std::vector<uint8_t> msg = salt;
    for (int shift = 24; shift >= 0; shift -= 8) {
      msg.push_back(static_cast<uint8_t>(block >> shift));
    }
    uint8_t u[32], next[32], acc[32];
    if (!tang::hmac_sha256(pw.data(), pw.size(), msg.data(), msg.size(), u)) {
      return false;
    }
    std::memcpy(acc, u, sizeof(acc));
    for (uint32_t i = 1; i < iters; ++i) {
      if (!tang::hmac_sha256(pw.data(), pw.size(), u, sizeof(u), next)) {
        return false;
      }
      std::memcpy(u, next, sizeof(u));
      for (size_t j = 0; j < sizeof(acc); ++j) acc[j] ^= u[j];
    }
    const size_t n = std::min(out_len - produced, sizeof(acc));
    std::memcpy(out + produced, acc, n);
    produced += n;
  }
  return true;
}

}  // namespace

// RFC 7914 section 11, and the usual PBKDF2-HMAC-SHA256 counterparts of the
// RFC 6070 cases (long inputs, NUL bytes, outputs that are not a multiple of
// 32 bytes). The others cover HMAC keys of 0, 64, 65 and 100 bytes (longer
// than a block: hashed first) and a message longer than one block. Expected
// values from Python hashlib.pbkdf2_hmac (OpenSSL).
TEST(pbkdf2_rfc7914_and_key_length_vectors) {
  CHECK_EQ(pbkdf2_hex(bytes("passwd", 6), bytes("salt", 4), 1, 64),
           std::string("55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc"
                       "49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783"));
  CHECK_EQ(pbkdf2_hex(bytes("Password", 8), bytes("NaCl", 4), 80000, 64),
           std::string("4ddcd8f60b98be21830cee5ef22701f9641a4418d04c0414aeff08876b34ab56"
                       "a1d425a1225833549adb841b51c9b3176a272bdebba1d078478f62b397f33c8d"));
  CHECK_EQ(pbkdf2_hex(bytes("passwordPASSWORDpassword", 24),
                      bytes("saltSALTsaltSALTsaltSALTsaltSALTsalt", 36), 4096, 40),
           std::string("348c89dbcbd32b2f32d814b8116e84cf2b17347ebc1800181c4e2a1fb8dd53e1"
                       "c635518c7dac47e9"));
  CHECK_EQ(pbkdf2_hex(bytes("pass\0word", 9), bytes("sa\0lt", 5), 4096, 16),
           std::string("89b69d0516f829893c696226650a8687"));
  CHECK_EQ(pbkdf2_hex({}, bytes("salt", 4), 2, 32),
           std::string("62384466264daadc4144018c6bd864648272b34da8980d31521ffcce92ae003b"));
  CHECK_EQ(pbkdf2_hex(std::vector<uint8_t>(64, 'p'), bytes("salt", 4), 2, 32),
           std::string("da45f9b3e39e006a52e97a707dfbc480b65073637b7289176bf8f8f00628b83c"));
  CHECK_EQ(pbkdf2_hex(std::vector<uint8_t>(65, 'p'), bytes("salt", 4), 2, 32),
           std::string("6f3553a14dcf0e73271c6e26ca06693c24a7d8c0092da9dd4252f8013d559608"));
  CHECK_EQ(pbkdf2_hex(byte_range(0, 100), byte_range(0, 80), 3, 70),
           std::string("d421edfd4a33fd9e1e3aae5331d7b095c0dac345747939582de77fa99b48a1d5"
                       "468c686751c1a6a4b0a0db48a2899fc4eb0c64affef726838ebb42097f1c1d23"
                       "0e4cfebf24c0"));
}

// Byte-identical to one library HMAC per iteration for random inputs, so
// records written before the pad states were kept still decrypt.
TEST(pbkdf2_matches_per_iteration_hmac_reference) {
  std::mt19937 rng(20261221);
  auto pick = [&](size_t lo, size_t hi) {
    return std::uniform_int_distribution<size_t>(lo, hi)(rng);
  };
  int compared = 0;
  for (int n = 0; n < 200; ++n) {
    std::vector<uint8_t> pw(pick(0, 150)), salt(pick(1, 150));
    for (auto &b : pw) b = static_cast<uint8_t>(pick(0, 255));
    for (auto &b : salt) b = static_cast<uint8_t>(pick(0, 255));
    const auto iters = static_cast<uint32_t>(pick(1, 40));
    const size_t len = pick(1, 100);
    std::vector<uint8_t> got(len), want(len);
    REQUIRE(tang::pbkdf2_hmac_sha256(pw.data(), pw.size(), salt.data(),
                                     salt.size(), iters, got.data(), len));
    REQUIRE(reference_pbkdf2(pw, salt, iters, want.data(), len));
    CHECK(got == want);
    ++compared;
  }
  CHECK_EQ(compared, 200);
}

// HKDF-Expand uses the same keyed HMAC; RFC 5869 cases 2 (inputs longer than
// a block) and 3 (empty salt and info).
TEST(hkdf_rfc5869_cases_2_and_3) {
  uint8_t prk[32];
  uint8_t okm[82];
  const auto ikm2 = byte_range(0x00, 80);
  const auto salt2 = byte_range(0x60, 80);
  const auto info2 = byte_range(0xb0, 80);
  REQUIRE(tang::hkdf_sha256_extract(salt2.data(), salt2.size(), ikm2.data(),
                                    ikm2.size(), prk));
  CHECK_EQ(tt::hex_encode(prk, 32),
           std::string("06a6b88c5853361a06104c9ceb35b45cef760014904671014a193f40c15fc244"));
  REQUIRE(tang::hkdf_sha256_expand(prk, info2.data(), info2.size(), okm, 82));
  CHECK_EQ(tt::hex_encode(okm, 82),
           std::string("b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c"
                       "59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71"
                       "cc30c58179ec3e87c14c01d5c1f3434f1d87"));

  uint8_t ikm3[22];
  std::memset(ikm3, 0x0b, sizeof(ikm3));
  REQUIRE(tang::hkdf_sha256_extract(nullptr, 0, ikm3, sizeof(ikm3), prk));
  CHECK_EQ(tt::hex_encode(prk, 32),
           std::string("19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04"));
  REQUIRE(tang::hkdf_sha256_expand(prk, nullptr, 0, okm, 42));
  CHECK_EQ(tt::hex_encode(okm, 42),
           std::string("8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d"
                       "9d201395faa4b61a96c8"));
}

TEST(pbkdf2_progress_ticks_and_result_is_unchanged) {
  const uint8_t pw[] = {'p', 'a', 's', 's', 'w', 'o', 'r', 'd'};
  const uint8_t salt[] = {'s', 'a', 'l', 't'};
  uint8_t out[32];
  tt::CountingProgress progress;
  REQUIRE(tang::pbkdf2_hmac_sha256(pw, sizeof(pw), salt, sizeof(salt), 4096,
                                   out, sizeof(out), &progress));
  CHECK_EQ(tt::hex_encode(out, 32),
           std::string("c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a"));
  CHECK_EQ(progress.ticks, 8);  // after iterations 500, 1000, ..., 4000
}

// Pinned values: cross-checked with the independent Go reference in
// tests/ref/derive.go. A change here means every deployed identity changes.
TEST(seed_derivation_known_answer) {
  tt::DerivedKeys k;
  REQUIRE(tt::derive_keys(tt::seed_a(), &k));
  CHECK_EQ(tt::hex_encode(k.sign_priv, 32),
           std::string("c6948964e9520a3ccfc6373687eacac3278c0968340b0a8b688f2948a52e342e"));
  CHECK_EQ(tt::hex_encode(k.ex_priv, 32),
           std::string("e3a0c5f9f5e237cf3c4beb7649ba447e94a09256fbc34437aa411d4e22c9f859"));
  CHECK_EQ(thp(k.sign_pub, tang::ThumbprintHash::kSha256),
           std::string("V-UCOWj-XdflqBPu-vZHIhZlJ6eThQ2pWHCo-nu5oPI"));
  CHECK_EQ(thp(k.sign_pub, tang::ThumbprintHash::kSha1),
           std::string("17jvBLzbE5AKcoQ35T6xQWXBaMk"));
  CHECK_EQ(thp(k.ex_pub, tang::ThumbprintHash::kSha256),
           std::string("gufGivW1KaP_REkAUWcAJOTopy-V2t6JxcJhUZtvdc0"));
  CHECK_EQ(thp(k.ex_pub, tang::ThumbprintHash::kSha1),
           std::string("IwrxicL-4pD_PhKa968WQUDIeBk"));
}

TEST(seed_derivation_deterministic_and_distinct) {
  tt::DerivedKeys a1, a2, b;
  REQUIRE(tt::derive_keys(tt::seed_a(), &a1));
  REQUIRE(tt::derive_keys(tt::seed_a(), &a2));
  REQUIRE(tt::derive_keys(tt::seed_b(), &b));
  CHECK(std::memcmp(&a1, &a2, sizeof(a1)) == 0);
  CHECK(std::memcmp(a1.sign_priv, b.sign_priv, 32) != 0);
  CHECK(std::memcmp(a1.ex_priv, b.ex_priv, 32) != 0);
  CHECK(std::memcmp(a1.sign_priv, a1.ex_priv, 32) != 0);
  // Upper-case hex gives the same bytes, hence the same keys.
  tt::DerivedKeys up;
  std::string upper = tt::seed_a();
  for (char &c : upper) c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
  REQUIRE(tt::derive_keys(upper.c_str(), &up));
  CHECK(std::memcmp(&a1, &up, sizeof(a1)) == 0);
}

TEST(seed_validation_rejects_bad_seeds) {
  uint8_t out[tang::kMaxSeedBytes];
  size_t len = 0;
  const std::string good = tt::seed_a();
  CHECK(tang::decode_seed_hex(good.c_str(), out, sizeof(out), &len));
  CHECK_EQ(len, static_cast<size_t>(32));
  CHECK(!tang::decode_seed_hex("", out, sizeof(out), &len));
  CHECK(!tang::decode_seed_hex(good.substr(0, 62).c_str(), out, sizeof(out), &len));  // 31 bytes
  CHECK(!tang::decode_seed_hex(good.substr(0, 63).c_str(), out, sizeof(out), &len));  // odd
  std::string nonhex = good;
  nonhex[10] = 'g';
  CHECK(!tang::decode_seed_hex(nonhex.c_str(), out, sizeof(out), &len));
  CHECK(!tang::decode_seed_hex(std::string(64, '0').c_str(), out, sizeof(out), &len));
  CHECK(!tang::decode_seed_hex(std::string(64, 'a').c_str(), out, sizeof(out), &len));
  CHECK(!tang::decode_seed_hex("0011001100110011001100110011001100110011001100110011001100110011",
                               out, sizeof(out), &len));  // 2 distinct bytes
}

TEST(record_codec_round_trip_and_corruption) {
  TangStoredState s{};
  for (size_t i = 0; i < 32; ++i) s.admin_private_key[i] = static_cast<uint8_t>(i + 1);
  for (size_t i = 0; i < 32; ++i) s.record.ciphertext[i] = static_cast<uint8_t>(0x40 + i);
  s.record.iterations = 20000;
  uint8_t blob[kTangRecordEncodedSize];
  tang_encode_state(s, blob);

  TangStoredState d{};
  CHECK(tang_decode_state(blob, sizeof(blob), &d) == TangDecodeStatus::kOk);
  CHECK(std::memcmp(&d, &s, sizeof(s)) == 0);
  CHECK(tang_decode_state(nullptr, 0, &d) == TangDecodeStatus::kEmpty);
  CHECK(tang_decode_state(blob, sizeof(blob) - 1, &d) == TangDecodeStatus::kBadLength);

  // Flip every single byte: nothing may decode as OK.
  for (size_t i = 0; i < sizeof(blob); ++i) {
    uint8_t copy[kTangRecordEncodedSize];
    std::memcpy(copy, blob, sizeof(copy));
    copy[i] ^= 0x01;
    CHECK(tang_decode_state(copy, sizeof(copy), &d) != TangDecodeStatus::kOk);
  }

  // Valid checksum but a different version: unsupported, not misread.
  uint8_t v[kTangRecordEncodedSize];
  std::memcpy(v, blob, sizeof(v));
  v[4] = 2;
  tang::sha256_digest(v, kTangRecordEncodedSize - 32, v + kTangRecordEncodedSize - 32);
  CHECK(tang_decode_state(v, sizeof(v), &d) == TangDecodeStatus::kUnsupportedVersion);

  // Legacy-looking data (other magic).
  uint8_t legacy[100];
  std::memset(legacy, 0x5a, sizeof(legacy));
  CHECK(tang_decode_state(legacy, sizeof(legacy), &d) == TangDecodeStatus::kBadMagic);
}

TEST(body_buffer_happy_path_and_limits) {
  TangBodyBuffer b;
  const uint8_t part1[] = {'a', 'b', 'c'};
  const uint8_t part2[] = {'d', 'e'};
  b.on_chunk(part1, 3, 0, 5);
  CHECK(b.status(5) == TangBodyBuffer::Status::kIncomplete);
  b.on_chunk(part2, 2, 3, 5);
  CHECK(b.status(5) == TangBodyBuffer::Status::kOk);
  CHECK_EQ(b.take(), std::string("abcde"));

  // Chunk out of order.
  TangBodyBuffer o;
  o.on_chunk(part2, 2, 3, 5);
  CHECK(o.status(5) == TangBodyBuffer::Status::kMalformed);

  // Too large: cap is 4096.
  TangBodyBuffer big;
  big.on_chunk(part1, 3, 0, kTangMaxBodySize + 1);
  CHECK(big.status(kTangMaxBodySize + 1) == TangBodyBuffer::Status::kTooLarge);
}

TEST(body_buffer_resets_on_index_zero_after_abort) {
  // An aborted upload (declared 10 bytes, delivered 4) must not poison the
  // next request that reuses the same request address.
  TangBodyBuffer b;
  const uint8_t junk[] = {'j', 'u', 'n', 'k'};
  b.on_chunk(junk, 4, 0, 10);
  CHECK(b.status(10) == TangBodyBuffer::Status::kIncomplete);

  const uint8_t fresh[] = {'o', 'k'};
  b.on_chunk(fresh, 2, 0, 2);
  CHECK(b.status(2) == TangBodyBuffer::Status::kOk);
  CHECK_EQ(b.take(), std::string("ok"));

  // Aborted upload that had gone malformed or too large is also cleared.
  TangBodyBuffer m;
  m.on_chunk(junk, 4, 2, 10);  // out of order -> malformed, sticky
  CHECK(m.status(10) == TangBodyBuffer::Status::kMalformed);
  m.on_chunk(fresh, 2, 0, 2);
  CHECK(m.status(2) == TangBodyBuffer::Status::kOk);

  TangBodyBuffer t;
  t.on_chunk(junk, 4, 0, kTangMaxBodySize + 5);
  CHECK(t.status(kTangMaxBodySize + 5) == TangBodyBuffer::Status::kTooLarge);
  t.on_chunk(fresh, 2, 0, 2);
  CHECK(t.status(2) == TangBodyBuffer::Status::kOk);

  // A declared length that differs from what was buffered is malformed.
  TangBodyBuffer mismatch;
  mismatch.on_chunk(fresh, 2, 0, 2);
  CHECK(mismatch.status(3) == TangBodyBuffer::Status::kMalformed);
}
