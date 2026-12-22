#include "tang_crypto.h"

#include <cstring>
#include <string>

#if MBEDTLS_VERSION_NUMBER >= 0x04000000
#include <memory>
#include <new>
#ifndef MBEDTLS_DECLARE_PRIVATE_IDENTIFIERS
#define MBEDTLS_DECLARE_PRIVATE_IDENTIFIERS
#endif
#endif

#if defined(USE_ESP_IDF)
#include <mbedtls/esp_config.h>
#endif

#include <mbedtls/base64.h>
#if MBEDTLS_VERSION_NUMBER >= 0x04000000
#include <mbedtls/private/bignum.h>
#include <mbedtls/private/ecp.h>
#include <psa/crypto.h>
#else
#include <mbedtls/ecdsa.h>
#include <mbedtls/ecp.h>
#include <mbedtls/bignum.h>
#include <mbedtls/gcm.h>
#include <mbedtls/md.h>
#include <mbedtls/sha1.h>
#include <mbedtls/sha256.h>
#endif

// mbedTLS 4.x uses PSA for random bytes, hashes, HMAC, AES-GCM, and P-256
// key generation, export, ECDH and signing. Tang /rec still needs the full
// ECP point.
// mbedTLS 2.x (for example LibreTiny on rtl87xx) differs from 3.x:
//  - mbedtls_sha1/sha256_{starts,update,finish} return void in 2.x. Since 2.7
//    the int-returning variants are named *_ret. Before 2.7 only void exists.
//  - MBEDTLS_PRIVATE() does not exist in 2.x; the members are public there.
// Every other mbedTLS call in this file has the same signature in 2.x and 3.x.
#ifndef MBEDTLS_PRIVATE
#define MBEDTLS_PRIVATE(member) member
#endif

namespace tang {
namespace {

constexpr size_t kSha256BlockSize = 64;

#if MBEDTLS_VERSION_NUMBER >= 0x04000000
using Sha256Context = psa_hash_operation_t;
void sha256_init(Sha256Context *ctx) { *ctx = psa_hash_operation_init(); }

int sha256_starts(Sha256Context *ctx) {
  psa_status_t status = psa_crypto_init();
  if (status != PSA_SUCCESS) {
    return status;
  }
  return psa_hash_setup(ctx, PSA_ALG_SHA_256);
}
int sha256_update(Sha256Context *ctx, const uint8_t *data, size_t len) {
  return psa_hash_update(ctx, data, len);
}
int sha256_finish(Sha256Context *ctx, uint8_t *digest) {
  size_t len = 0;
  return psa_hash_finish(ctx, digest, kSha256DigestSize, &len);
}
void sha256_free(Sha256Context *ctx) { psa_hash_abort(ctx); }
int sha256_clone(Sha256Context *dst, const Sha256Context *src) {
  return psa_hash_clone(src, dst);
}

int psa_digest(psa_algorithm_t alg, const uint8_t *data, size_t len,
               uint8_t *digest, size_t digest_size) {
  psa_status_t status = psa_crypto_init();
  if (status != PSA_SUCCESS) {
    return status;
  }
  size_t digest_len = 0;
  return psa_hash_compute(alg, data, len, digest, digest_size, &digest_len);
}
int sha1_digest(const uint8_t *data, size_t len, uint8_t *digest) {
  return psa_digest(PSA_ALG_SHA_1, data, len, digest, kSha1DigestSize);
}

constexpr auto kP256KeyType = PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1);
#if defined(PSA_WANT_ALG_DETERMINISTIC_ECDSA)
constexpr auto kEs256Alg = PSA_ALG_DETERMINISTIC_ECDSA(PSA_ALG_SHA_256);
#else
constexpr auto kEs256Alg = PSA_ALG_ECDSA(PSA_ALG_SHA_256);
#endif
constexpr auto kHmacSha256Alg = PSA_ALG_HMAC(PSA_ALG_SHA_256);
constexpr uint8_t kUncompressedPoint = 0x04;

struct PsaKey {
  mbedtls_svc_key_id_t id = MBEDTLS_SVC_KEY_ID_INIT;

  PsaKey() = default;
  PsaKey(const PsaKey &) = delete;
  PsaKey &operator=(const PsaKey &) = delete;
  ~PsaKey() { psa_destroy_key(id); }

  bool import(psa_key_type_t type, psa_key_usage_t usage, psa_algorithm_t alg,
              const uint8_t *data, size_t len) {
    psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&attributes, type);
    psa_set_key_usage_flags(&attributes, usage);
    psa_set_key_algorithm(&attributes, alg);
    return psa_crypto_init() == PSA_SUCCESS &&
           psa_import_key(&attributes, data, len, &id) == PSA_SUCCESS;
  }
};

bool export_p256_public_key(const PsaKey &key, uint8_t *pub_key) {
  uint8_t encoded[1 + kEcPublicKeySize];
  size_t len = 0;
  if (psa_export_public_key(key.id, encoded, sizeof(encoded), &len) !=
          PSA_SUCCESS ||
      len != sizeof(encoded) || encoded[0] != kUncompressedPoint) {
    return false;
  }
  std::memcpy(pub_key, encoded + 1, kEcPublicKeySize);
  return true;
}

bool import_hmac_sha256_key(PsaKey &key, const uint8_t *data, size_t len) {
  if (len == 0) {
    // PSA rejects zero-length keys. Both keys pad to the same HMAC block.
    constexpr uint8_t empty_key = 0;
    return key.import(PSA_KEY_TYPE_HMAC, PSA_KEY_USAGE_SIGN_MESSAGE,
                      kHmacSha256Alg, &empty_key, sizeof(empty_key));
  }
  if (len <= kSha256BlockSize) {
    return key.import(PSA_KEY_TYPE_HMAC, PSA_KEY_USAGE_SIGN_MESSAGE,
                      kHmacSha256Alg, data, len);
  }

  // RFC 2104 hashes long keys first. This also keeps PSA key sizes bounded.
  uint8_t digest[kSha256DigestSize];
  const bool ok = sha256_digest(data, len, digest) &&
                  key.import(PSA_KEY_TYPE_HMAC, PSA_KEY_USAGE_SIGN_MESSAGE,
                             kHmacSha256Alg, digest, sizeof(digest));
  secure_zero(digest, sizeof(digest));
  return ok;
}

bool psa_gcm_tag_length_supported(size_t tag_len) {
  return tag_len == 4 || tag_len == 8 || (tag_len >= 12 && tag_len <= kGcmTagSize);
}

bool psa_gcm_encrypt(uint8_t *ciphertext, const uint8_t *plaintext,
                     size_t len, const uint8_t *key_data, const uint8_t *iv,
                     size_t iv_len, uint8_t *tag, size_t tag_len) {
  if (!psa_gcm_tag_length_supported(tag_len) || len > SIZE_MAX - tag_len) {
    return false;
  }
  const auto alg = PSA_ALG_AEAD_WITH_SHORTENED_TAG(PSA_ALG_GCM, tag_len);
  PsaKey key;
  if (!key.import(PSA_KEY_TYPE_AES, PSA_KEY_USAGE_ENCRYPT, alg,
                  key_data, kAes128KeySize)) {
    return false;
  }
  const size_t combined_size = len + tag_len;
  const std::unique_ptr<uint8_t[]> combined{
      new (std::nothrow) uint8_t[combined_size]};
  size_t written = 0;
  if (!combined ||
      psa_aead_encrypt(key.id, alg, iv, iv_len, nullptr, 0, plaintext, len,
                       combined.get(), combined_size, &written) != PSA_SUCCESS ||
      written != combined_size) {
    return false;
  }
  std::memcpy(ciphertext, combined.get(), len);
  std::memcpy(tag, combined.get() + len, tag_len);
  return true;
}

bool psa_gcm_decrypt(uint8_t *plaintext, const uint8_t *ciphertext,
                     size_t len, const uint8_t *key_data, size_t key_len,
                     const uint8_t *iv, size_t iv_len, const uint8_t *tag,
                     size_t tag_len, const uint8_t *aad, size_t aad_len) {
  if (!psa_gcm_tag_length_supported(tag_len) || len > SIZE_MAX - tag_len) {
    return false;
  }
  const auto alg = PSA_ALG_AEAD_WITH_SHORTENED_TAG(PSA_ALG_GCM, tag_len);
  PsaKey key;
  if (!key.import(PSA_KEY_TYPE_AES, PSA_KEY_USAGE_DECRYPT, alg, key_data,
                  key_len)) {
    return false;
  }
  const size_t combined_size = len + tag_len;
  const std::unique_ptr<uint8_t[]> combined{
      new (std::nothrow) uint8_t[combined_size]};
  if (!combined) {
    return false;
  }
  std::memcpy(combined.get(), ciphertext, len);
  std::memcpy(combined.get() + len, tag, tag_len);
  size_t written = 0;
  return psa_aead_decrypt(key.id, alg, iv, iv_len, aad, aad_len, combined.get(),
                          combined_size, plaintext, len, &written) ==
             PSA_SUCCESS &&
         written == len;
}
#else
using Sha256Context = mbedtls_sha256_context;
void sha256_init(Sha256Context *ctx) { mbedtls_sha256_init(ctx); }
void sha256_free(Sha256Context *ctx) { mbedtls_sha256_free(ctx); }
int sha256_clone(Sha256Context *dst, const Sha256Context *src) {
  mbedtls_sha256_clone(dst, src);
  return 0;
}

#if MBEDTLS_VERSION_NUMBER >= 0x03000000
int sha256_starts(mbedtls_sha256_context *ctx) { return mbedtls_sha256_starts(ctx, 0); }
int sha256_update(mbedtls_sha256_context *ctx, const uint8_t *data, size_t len) {
  return mbedtls_sha256_update(ctx, data, len);
}
int sha256_finish(mbedtls_sha256_context *ctx, uint8_t *digest) { return mbedtls_sha256_finish(ctx, digest); }
int sha1_digest(const uint8_t *data, size_t len, uint8_t *digest) { return mbedtls_sha1(data, len, digest); }
#elif MBEDTLS_VERSION_NUMBER >= 0x02070000
int sha256_starts(mbedtls_sha256_context *ctx) { return mbedtls_sha256_starts_ret(ctx, 0); }
int sha256_update(mbedtls_sha256_context *ctx, const uint8_t *data, size_t len) {
  return mbedtls_sha256_update_ret(ctx, data, len);
}
int sha256_finish(mbedtls_sha256_context *ctx, uint8_t *digest) { return mbedtls_sha256_finish_ret(ctx, digest); }
int sha1_digest(const uint8_t *data, size_t len, uint8_t *digest) { return mbedtls_sha1_ret(data, len, digest); }
#else
int sha256_starts(mbedtls_sha256_context *ctx) {
  mbedtls_sha256_starts(ctx, 0);
  return 0;
}
int sha256_update(mbedtls_sha256_context *ctx, const uint8_t *data, size_t len) {
  mbedtls_sha256_update(ctx, data, len);
  return 0;
}
int sha256_finish(mbedtls_sha256_context *ctx, uint8_t *digest) {
  mbedtls_sha256_finish(ctx, digest);
  return 0;
}
int sha1_digest(const uint8_t *data, size_t len, uint8_t *digest) {
  mbedtls_sha1(data, len, digest);
  return 0;
}
#endif

constexpr char kRngPersonalization[] = "esp32_tang_server";
#endif

// HMAC-SHA256 (RFC 2104) for many messages under one key, as in PBKDF2 and
// HKDF-Expand. set_key() hashes the key's inner and outer pad blocks once and
// keeps the two SHA-256 states. Each MAC copies them, so a message of up to
// 55 bytes costs two SHA-256 compressions. A library HMAC operation also
// hashes both pad blocks for every message, which doubles the work, and on
// PSA each operation also looks up the key and sets up a driver context.
class HmacSha256 {
 public:
  HmacSha256() {
    sha256_init(&inner_);
    sha256_init(&outer_);
    sha256_init(&operation_);
  }
  HmacSha256(const HmacSha256 &) = delete;
  HmacSha256 &operator=(const HmacSha256 &) = delete;

  ~HmacSha256() {
    sha256_free(&operation_);
    sha256_free(&inner_);
    sha256_free(&outer_);
  }

  bool set_key(const uint8_t *key, size_t len) {
    // RFC 2104: hash a key longer than the block, then pad it with zeros.
    uint8_t key_block[kSha256BlockSize] = {};
    bool ok = true;
    if (len > sizeof(key_block)) {
      ok = sha256_digest(key, len, key_block);
    } else if (len != 0) {
      std::memcpy(key_block, key, len);
    }
    ok = ok && save_pad_state(&inner_, key_block, 0x36) &&
         save_pad_state(&outer_, key_block, 0x5c);
    secure_zero(key_block, sizeof(key_block));
    return ok;
  }

  bool start() { return restart_from(inner_); }

  bool update(const uint8_t *data, size_t len) {
    return sha256_update(&operation_, data, len) == 0;
  }

  bool finish(uint8_t *out) {
    uint8_t inner_hash[kSha256DigestSize];
    const bool ok = sha256_finish(&operation_, inner_hash) == 0 &&
                    restart_from(outer_) &&
                    sha256_update(&operation_, inner_hash,
                                  sizeof(inner_hash)) == 0 &&
                    sha256_finish(&operation_, out) == 0;
    secure_zero(inner_hash, sizeof(inner_hash));
    sha256_free(&operation_);
    sha256_init(&operation_);
    return ok;
  }

 private:
  // Stores the SHA-256 state after one block (key block XOR pad). The state
  // is kept as a copy of the operation that hashed the block: on a classic
  // ESP32 that operation holds the hardware SHA engine, and freeing it
  // releases the engine. The copy is a software state.
  static bool save_pad_state(Sha256Context *state,
                             const uint8_t key_block[kSha256BlockSize],
                             uint8_t pad) {
    uint8_t block[kSha256BlockSize];
    for (size_t i = 0; i < sizeof(block); ++i) {
      block[i] = key_block[i] ^ pad;
    }
    sha256_free(state);
    sha256_init(state);
    Sha256Context operation;
    sha256_init(&operation);
    const bool ok = sha256_starts(&operation) == 0 &&
                    sha256_update(&operation, block, sizeof(block)) == 0 &&
                    sha256_clone(state, &operation) == 0;
    sha256_free(&operation);
    secure_zero(block, sizeof(block));
    return ok;
  }

  bool restart_from(const Sha256Context &state) {
    sha256_free(&operation_);
    sha256_init(&operation_);
    return sha256_clone(&operation_, &state) == 0;
  }

  Sha256Context inner_;
  Sha256Context outer_;
  Sha256Context operation_;
};

void write_be32(uint8_t *buf, uint32_t val) {
  buf[0] = (val >> 24) & 0xFF;
  buf[1] = (val >> 16) & 0xFF;
  buf[2] = (val >> 8) & 0xFF;
  buf[3] = val & 0xFF;
}

}  // namespace

TangRngContext::TangRngContext() : initialized(false) {
#if MBEDTLS_VERSION_NUMBER < 0x04000000
  mbedtls_entropy_init(&entropy);
  mbedtls_ctr_drbg_init(&ctr_drbg);
#endif
}

TangRngContext::~TangRngContext() {
#if MBEDTLS_VERSION_NUMBER < 0x04000000
  mbedtls_ctr_drbg_free(&ctr_drbg);
  mbedtls_entropy_free(&entropy);
#endif
  initialized = false;
}

int rng_callback(void *ctx, unsigned char *output, size_t len) {
  TangRngContext *rng = static_cast<TangRngContext *>(ctx);
#if MBEDTLS_VERSION_NUMBER >= 0x04000000
  if (rng == nullptr) {
    return PSA_ERROR_INVALID_ARGUMENT;
  }
  std::lock_guard<std::mutex> lock(rng->mutex);
  if (!rng->initialized) {
    return PSA_ERROR_BAD_STATE;
  }
  return psa_generate_random(output, len);
#else
  if (rng == nullptr || !rng->initialized) {
    return MBEDTLS_ERR_CTR_DRBG_ENTROPY_SOURCE_FAILED;
  }
  // mbedtls_ctr_drbg is not thread safe; httpd and main-loop tasks may both
  // reach this.
  std::lock_guard<std::mutex> lock(rng->mutex);
  return mbedtls_ctr_drbg_random(&rng->ctr_drbg, output, len);
#endif
}

int init_rng(TangRngContext *rng) {
  if (rng == nullptr) {
    return -1;
  }

  std::lock_guard<std::mutex> lock(rng->mutex);
  if (rng->initialized) {
    return 0;
  }

#if MBEDTLS_VERSION_NUMBER >= 0x04000000
  int ret = psa_crypto_init();
#else
  int ret = mbedtls_ctr_drbg_seed(
      &rng->ctr_drbg, mbedtls_entropy_func, &rng->entropy,
      reinterpret_cast<const unsigned char *>(kRngPersonalization),
      std::strlen(kRngPersonalization));
#endif
  if (ret != 0) {
    return ret;
  }

  rng->initialized = true;
  return 0;
}

void cleanup_rng(TangRngContext *rng) {
  if (rng == nullptr) {
    return;
  }
  std::lock_guard<std::mutex> lock(rng->mutex);

#if MBEDTLS_VERSION_NUMBER < 0x04000000
  mbedtls_ctr_drbg_free(&rng->ctr_drbg);
  mbedtls_entropy_free(&rng->entropy);
  mbedtls_entropy_init(&rng->entropy);
  mbedtls_ctr_drbg_init(&rng->ctr_drbg);
#endif
  rng->initialized = false;
}

int get_rng_context(TangRngContext *rng, TangRandomFunc *rng_func,
                    void **rng_ctx) {
  if (rng_func == nullptr || rng_ctx == nullptr) {
    return -1;
  }

  int ret = init_rng(rng);
  if (ret != 0) {
    return ret;
  }

  *rng_func = rng_callback;
  *rng_ctx = rng;
  return 0;
}

void secure_zero(void *ptr, size_t len) {
  volatile uint8_t *p = static_cast<volatile uint8_t *>(ptr);
  while (len > 0) {
    *p++ = 0;
    --len;
  }
}

bool base64_url_encode(const uint8_t *data, size_t data_len, char *output,
                       size_t output_size, size_t *output_len) {
  if ((data == nullptr && data_len != 0) || output == nullptr ||
      output_size == 0) {
    return false;
  }

  if (data_len == 0) {
    output[0] = '\0';
    if (output_len != nullptr) {
      *output_len = 0;
    }
    return true;
  }

  size_t encoded_len = 0;
  int ret = mbedtls_base64_encode(nullptr, 0, &encoded_len, data, data_len);
  if (ret != MBEDTLS_ERR_BASE64_BUFFER_TOO_SMALL) {
    return false;
  }

  std::string encoded(encoded_len, '\0');
  ret = mbedtls_base64_encode(
      reinterpret_cast<unsigned char *>(&encoded[0]), encoded.size(),
      &encoded_len, data, data_len);
  if (ret != 0) {
    return false;
  }
  encoded.resize(encoded_len);

  for (char &ch : encoded) {
    if (ch == '+') {
      ch = '-';
    } else if (ch == '/') {
      ch = '_';
    }
  }

  size_t padding = 0;
  while (padding < encoded.size() && encoded[encoded.size() - padding - 1] == '=') {
    ++padding;
  }
  encoded.resize(encoded.size() - padding);

  if (encoded.size() + 1 > output_size) {
    if (output_len != nullptr) {
      *output_len = encoded.size();
    }
    return false;
  }

  std::memcpy(output, encoded.data(), encoded.size());
  output[encoded.size()] = '\0';
  if (output_len != nullptr) {
    *output_len = encoded.size();
  }

  return true;
}

bool base64_url_decode(const char *input, size_t input_len, uint8_t *output,
                       size_t output_size, size_t *output_len) {
  if ((input == nullptr && input_len != 0) || output == nullptr) {
    return false;
  }

  if (input_len == 0) {
    if (output_len != nullptr) {
      *output_len = 0;
    }
    return true;
  }

  std::string b64(input, input_len);
  for (char &ch : b64) {
    if (ch == '-') {
      ch = '+';
    } else if (ch == '_') {
      ch = '/';
    }
  }
  while ((b64.size() % 4) != 0) {
    b64.push_back('=');
  }

  size_t decoded_len = 0;
  int ret = mbedtls_base64_decode(
      output, output_size, &decoded_len,
      reinterpret_cast<const unsigned char *>(b64.data()), b64.size());
  if (ret != 0) {
    return false;
  }

  if (output_len != nullptr) {
    *output_len = decoded_len;
  }
  return true;
}

bool sha256_digest(const uint8_t *data, size_t data_len,
                   uint8_t digest[kSha256DigestSize]) {
  if ((data == nullptr && data_len != 0) || digest == nullptr) {
    return false;
  }

#if MBEDTLS_VERSION_NUMBER >= 0x04000000
  return psa_digest(PSA_ALG_SHA_256, data, data_len, digest, kSha256DigestSize) ==
         PSA_SUCCESS;
#else
  Sha256Context sha_ctx;
  sha256_init(&sha_ctx);

  int ret = sha256_starts(&sha_ctx);
  if (ret == 0 && data_len != 0) {
    ret = sha256_update(&sha_ctx, data, data_len);
  }
  if (ret == 0) {
    ret = sha256_finish(&sha_ctx, digest);
  }

  sha256_free(&sha_ctx);
  return ret == 0;
#endif
}

bool generate_ec_keypair(TangRngContext *rng, uint8_t pub_key[kEcPublicKeySize],
                         uint8_t priv_key[kEcPrivateKeySize]) {
  if (pub_key == nullptr || priv_key == nullptr || init_rng(rng) != 0) {
    return false;
  }

#if MBEDTLS_VERSION_NUMBER >= 0x04000000
  psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
  psa_set_key_type(&attributes, kP256KeyType);
  psa_set_key_bits(&attributes, kEcPrivateKeySize * 8);
  psa_set_key_usage_flags(&attributes, PSA_KEY_USAGE_EXPORT);
  PsaKey key;
  if (psa_generate_key(&attributes, &key.id) != PSA_SUCCESS ||
      !export_p256_public_key(key, pub_key)) {
    return false;
  }
  size_t len = 0;
  if (psa_export_key(key.id, priv_key, kEcPrivateKeySize, &len) != PSA_SUCCESS ||
      len != kEcPrivateKeySize) {
    secure_zero(priv_key, kEcPrivateKeySize);
    return false;
  }
  return true;
#else
  mbedtls_ecp_group grp;
  mbedtls_ecp_point Q;
  mbedtls_mpi d;

  mbedtls_ecp_group_init(&grp);
  mbedtls_ecp_point_init(&Q);
  mbedtls_mpi_init(&d);

  int ret = mbedtls_ecp_group_load(&grp, MBEDTLS_ECP_DP_SECP256R1);
  if (ret == 0) {
    ret = mbedtls_ecp_gen_keypair(&grp, &d, &Q, rng_callback, rng);
  }
  if (ret == 0) {
    ret = mbedtls_mpi_write_binary(&d, priv_key, kEcPrivateKeySize);
  }
  if (ret == 0) {
    ret = mbedtls_mpi_write_binary(&Q.MBEDTLS_PRIVATE(X), pub_key,
                                   kEcPrivateKeySize);
  }
  if (ret == 0) {
    ret = mbedtls_mpi_write_binary(&Q.MBEDTLS_PRIVATE(Y),
                                   pub_key + kEcPrivateKeySize,
                                   kEcPrivateKeySize);
  }

  mbedtls_ecp_group_free(&grp);
  mbedtls_ecp_point_free(&Q);
  mbedtls_mpi_free(&d);
  return ret == 0;
#endif
}

bool compute_ec_public_key(TangRngContext *rng,
                           const uint8_t priv_key[kEcPrivateKeySize],
                           uint8_t pub_key[kEcPublicKeySize]) {
  if (priv_key == nullptr || pub_key == nullptr || init_rng(rng) != 0) {
    return false;
  }

#if MBEDTLS_VERSION_NUMBER >= 0x04000000
  PsaKey key;
  return key.import(kP256KeyType, 0, PSA_ALG_NONE, priv_key, kEcPrivateKeySize) &&
         export_p256_public_key(key, pub_key);
#else
  mbedtls_ecp_group grp;
  mbedtls_ecp_point Q;
  mbedtls_mpi d;

  mbedtls_ecp_group_init(&grp);
  mbedtls_ecp_point_init(&Q);
  mbedtls_mpi_init(&d);

  int ret = mbedtls_ecp_group_load(&grp, MBEDTLS_ECP_DP_SECP256R1);
  if (ret == 0) {
    ret = mbedtls_mpi_read_binary(&d, priv_key, kEcPrivateKeySize);
  }
  if (ret == 0) {
    ret = mbedtls_ecp_mul(&grp, &Q, &d, &grp.G, rng_callback, rng);
  }
  if (ret == 0) {
    ret = mbedtls_mpi_write_binary(&Q.MBEDTLS_PRIVATE(X), pub_key,
                                   kEcPrivateKeySize);
  }
  if (ret == 0) {
    ret = mbedtls_mpi_write_binary(&Q.MBEDTLS_PRIVATE(Y),
                                   pub_key + kEcPrivateKeySize,
                                   kEcPrivateKeySize);
  }

  mbedtls_ecp_group_free(&grp);
  mbedtls_ecp_point_free(&Q);
  mbedtls_mpi_free(&d);
  return ret == 0;
#endif
}

bool compute_ecdh_shared_secret(TangRngContext *rng,
                                 const uint8_t peer_pub_key[kEcPublicKeySize],
                                 const uint8_t priv_key[kEcPrivateKeySize],
                                 uint8_t shared_secret[kEcPrivateKeySize]) {
  if (peer_pub_key == nullptr || priv_key == nullptr || shared_secret == nullptr ||
      init_rng(rng) != 0) {
    return false;
  }

#if MBEDTLS_VERSION_NUMBER >= 0x04000000
  PsaKey key;
  if (!key.import(kP256KeyType, PSA_KEY_USAGE_DERIVE, PSA_ALG_ECDH, priv_key,
                  kEcPrivateKeySize)) {
    return false;
  }
  uint8_t peer[1 + kEcPublicKeySize] = {kUncompressedPoint};
  std::memcpy(peer + 1, peer_pub_key, kEcPublicKeySize);
  size_t len = 0;
  if (psa_raw_key_agreement(PSA_ALG_ECDH, key.id, peer, sizeof(peer),
                            shared_secret, kEcPrivateKeySize, &len) !=
          PSA_SUCCESS ||
      len != kEcPrivateKeySize) {
    secure_zero(shared_secret, kEcPrivateKeySize);
    return false;
  }
  return true;
#else
  mbedtls_ecp_group grp;
  mbedtls_ecp_point Q;
  mbedtls_mpi d;

  mbedtls_ecp_group_init(&grp);
  mbedtls_ecp_point_init(&Q);
  mbedtls_mpi_init(&d);

  int ret = mbedtls_ecp_group_load(&grp, MBEDTLS_ECP_DP_SECP256R1);
  if (ret == 0) {
    ret = mbedtls_mpi_read_binary(&d, priv_key, kEcPrivateKeySize);
  }
  if (ret == 0) {
    ret = mbedtls_mpi_read_binary(&Q.MBEDTLS_PRIVATE(X), peer_pub_key,
                                  kEcPrivateKeySize);
  }
  if (ret == 0) {
    ret = mbedtls_mpi_read_binary(&Q.MBEDTLS_PRIVATE(Y),
                                  peer_pub_key + kEcPrivateKeySize,
                                  kEcPrivateKeySize);
  }
  if (ret == 0) {
    ret = mbedtls_mpi_lset(&Q.MBEDTLS_PRIVATE(Z), 1);
  }
  if (ret == 0) {
    ret = mbedtls_ecp_check_pubkey(&grp, &Q);
  }
  if (ret == 0) {
    ret = mbedtls_ecp_mul(&grp, &Q, &d, &Q, rng_callback, rng);
  }
  if (ret == 0) {
    ret = mbedtls_mpi_write_binary(&Q.MBEDTLS_PRIVATE(X), shared_secret,
                                   kEcPrivateKeySize);
  }

  mbedtls_ecp_group_free(&grp);
  mbedtls_ecp_point_free(&Q);
  mbedtls_mpi_free(&d);
  return ret == 0;
#endif
}

bool compute_ec_point_multiply(TangRngContext *rng,
                               const uint8_t peer_pub_key[kEcPublicKeySize],
                               const uint8_t priv_key[kEcPrivateKeySize],
                               uint8_t output_pub_key[kEcPublicKeySize]) {
  if (peer_pub_key == nullptr || priv_key == nullptr ||
      output_pub_key == nullptr || init_rng(rng) != 0) {
    return false;
  }

  mbedtls_ecp_group grp;
  mbedtls_ecp_point input;
  mbedtls_ecp_point output;
  mbedtls_mpi d;

  mbedtls_ecp_group_init(&grp);
  mbedtls_ecp_point_init(&input);
  mbedtls_ecp_point_init(&output);
  mbedtls_mpi_init(&d);

  int ret = mbedtls_ecp_group_load(&grp, MBEDTLS_ECP_DP_SECP256R1);
  if (ret == 0) {
    ret = mbedtls_mpi_read_binary(&d, priv_key, kEcPrivateKeySize);
  }
  if (ret == 0) {
    ret = mbedtls_mpi_read_binary(&input.MBEDTLS_PRIVATE(X), peer_pub_key,
                                  kEcPrivateKeySize);
  }
  if (ret == 0) {
    ret = mbedtls_mpi_read_binary(&input.MBEDTLS_PRIVATE(Y),
                                  peer_pub_key + kEcPrivateKeySize,
                                  kEcPrivateKeySize);
  }
  if (ret == 0) {
    ret = mbedtls_mpi_lset(&input.MBEDTLS_PRIVATE(Z), 1);
  }
  if (ret == 0) {
    ret = mbedtls_ecp_check_pubkey(&grp, &input);
  }
  if (ret == 0) {
    ret = mbedtls_ecp_mul(&grp, &output, &d, &input, rng_callback, rng);
  }
  if (ret == 0) {
    ret = mbedtls_mpi_write_binary(&output.MBEDTLS_PRIVATE(X), output_pub_key,
                                   kEcPrivateKeySize);
  }
  if (ret == 0) {
    ret = mbedtls_mpi_write_binary(&output.MBEDTLS_PRIVATE(Y),
                                   output_pub_key + kEcPrivateKeySize,
                                   kEcPrivateKeySize);
  }

  mbedtls_mpi_free(&d);
  mbedtls_ecp_point_free(&output);
  mbedtls_ecp_point_free(&input);
  mbedtls_ecp_group_free(&grp);
  return ret == 0;
}

bool compute_ec_jwk_thumbprint(const uint8_t pub_key[kEcPublicKeySize],
                               ThumbprintHash hash, char *output,
                               size_t output_size, size_t *output_len) {
  if (pub_key == nullptr || output == nullptr || output_size == 0) {
    return false;
  }

  char x[48];
  char y[48];
  size_t x_len = 0;
  size_t y_len = 0;
  uint8_t digest[kSha256DigestSize];
  size_t digest_len = 0;
  bool ok = base64_url_encode(pub_key, kEcPrivateKeySize, x, sizeof(x),
                              &x_len) &&
            base64_url_encode(pub_key + kEcPrivateKeySize, kEcPrivateKeySize, y,
                              sizeof(y), &y_len);
  if (ok) {
    // RFC 7638 canonical form: required members only, sorted, no spaces.
    const std::string canonical = "{\"crv\":\"P-256\",\"kty\":\"EC\",\"x\":\"" +
                                  std::string(x, x_len) + "\",\"y\":\"" +
                                  std::string(y, y_len) + "\"}";
    const uint8_t *data = reinterpret_cast<const uint8_t *>(canonical.data());
    if (hash == ThumbprintHash::kSha1) {
      // SHA-1 is used only as a key identifier (tangd accepts it). It is not
      // used for signatures or key derivation.
      digest_len = kSha1DigestSize;
      ok = sha1_digest(data, canonical.size(), digest) == 0;
    } else {
      digest_len = kSha256DigestSize;
      ok = sha256_digest(data, canonical.size(), digest);
    }
  }
  if (ok) {
    ok = base64_url_encode(digest, digest_len, output, output_size,
                           output_len);
  }

  secure_zero(digest, sizeof(digest));
  return ok;
}

bool sign_es256(TangRngContext *rng, const uint8_t priv_key[kEcPrivateKeySize],
                const uint8_t *data, size_t data_len,
                uint8_t signature[kEcPublicKeySize]) {
  if (priv_key == nullptr || (data == nullptr && data_len != 0) ||
      signature == nullptr || init_rng(rng) != 0) {
    return false;
  }

  uint8_t digest[kSha256DigestSize];
  if (!sha256_digest(data, data_len, digest)) {
    secure_zero(digest, sizeof(digest));
    return false;
  }

#if MBEDTLS_VERSION_NUMBER >= 0x04000000
  PsaKey key;
  size_t len = 0;
  const bool ok =
      key.import(kP256KeyType, PSA_KEY_USAGE_SIGN_HASH, kEs256Alg, priv_key,
                 kEcPrivateKeySize) &&
      psa_sign_hash(key.id, kEs256Alg, digest, sizeof(digest), signature,
                    kEcPublicKeySize, &len) == PSA_SUCCESS &&
      len == kEcPublicKeySize;
  secure_zero(digest, sizeof(digest));
  return ok;
#else
  mbedtls_ecp_group grp;
  mbedtls_mpi d;
  mbedtls_mpi r;
  mbedtls_mpi s;

  mbedtls_ecp_group_init(&grp);
  mbedtls_mpi_init(&d);
  mbedtls_mpi_init(&r);
  mbedtls_mpi_init(&s);

  int ret = mbedtls_ecp_group_load(&grp, MBEDTLS_ECP_DP_SECP256R1);
  if (ret == 0) {
    ret = mbedtls_mpi_read_binary(&d, priv_key, kEcPrivateKeySize);
  }
  if (ret == 0) {
    ret = mbedtls_ecdsa_sign(&grp, &r, &s, &d, digest, sizeof(digest),
                             rng_callback, rng);
  }
  if (ret == 0) {
    ret = mbedtls_mpi_write_binary(&r, signature, kEcPrivateKeySize);
  }
  if (ret == 0) {
    ret = mbedtls_mpi_write_binary(&s, signature + kEcPrivateKeySize,
                                   kEcPrivateKeySize);
  }

  mbedtls_mpi_free(&s);
  mbedtls_mpi_free(&r);
  mbedtls_mpi_free(&d);
  mbedtls_ecp_group_free(&grp);
  secure_zero(digest, sizeof(digest));
  return ret == 0;
#endif
}

bool concat_kdf(uint8_t *output_key, size_t output_key_len_bytes,
                const uint8_t *shared_secret, size_t shared_secret_len,
                const char *alg_id, size_t alg_id_len) {
  if (output_key == nullptr || shared_secret == nullptr || alg_id == nullptr ||
      output_key_len_bytes > kSha256DigestSize) {
    return false;
  }

  Sha256Context sha_ctx;
  uint8_t round_counter[4];
  uint8_t field_len_be[4];
  const uint8_t zeros[4] = {0};
  uint8_t digest[kSha256DigestSize];

  sha256_init(&sha_ctx);
  if (sha256_starts(&sha_ctx) != 0) {
    sha256_free(&sha_ctx);
    return false;
  }

  write_be32(round_counter, 1);
  int ret = sha256_update(&sha_ctx, round_counter, sizeof(round_counter));
  if (ret == 0) {
    ret = sha256_update(&sha_ctx, shared_secret, shared_secret_len);
  }
  if (ret == 0) {
    write_be32(field_len_be, alg_id_len);
    ret = sha256_update(&sha_ctx, field_len_be, sizeof(field_len_be));
  }
  if (ret == 0) {
    ret = sha256_update(
        &sha_ctx, reinterpret_cast<const uint8_t *>(alg_id), alg_id_len);
  }
  if (ret == 0) {
    ret = sha256_update(&sha_ctx, zeros, sizeof(zeros));
  }
  if (ret == 0) {
    ret = sha256_update(&sha_ctx, zeros, sizeof(zeros));
  }
  if (ret == 0) {
    write_be32(field_len_be, output_key_len_bytes * 8);
    ret = sha256_update(&sha_ctx, field_len_be, sizeof(field_len_be));
  }
  if (ret == 0) {
    ret = sha256_finish(&sha_ctx, digest);
  }

  sha256_free(&sha_ctx);
  if (ret == 0) {
    std::memcpy(output_key, digest, output_key_len_bytes);
  }
  secure_zero(digest, sizeof(digest));
  return ret == 0;
}

bool jwe_gcm_decrypt(uint8_t *plaintext, const uint8_t *ciphertext,
                     size_t ciphertext_len, const uint8_t *cek, size_t cek_len,
                     const uint8_t *iv, size_t iv_len, const uint8_t *tag,
                     size_t tag_len, const uint8_t *aad, size_t aad_len) {
  if (plaintext == nullptr || ciphertext == nullptr || cek == nullptr ||
      iv == nullptr || tag == nullptr || (aad == nullptr && aad_len != 0)) {
    return false;
  }

#if MBEDTLS_VERSION_NUMBER >= 0x04000000
  return psa_gcm_decrypt(plaintext, ciphertext, ciphertext_len, cek, cek_len,
                         iv, iv_len, tag, tag_len, aad, aad_len);
#else
  mbedtls_gcm_context gcm_ctx;
  mbedtls_gcm_init(&gcm_ctx);

  int ret = mbedtls_gcm_setkey(&gcm_ctx, MBEDTLS_CIPHER_ID_AES, cek, cek_len * 8);
  if (ret == 0) {
    ret = mbedtls_gcm_auth_decrypt(&gcm_ctx, ciphertext_len, iv, iv_len, aad,
                                   aad_len, tag, tag_len, ciphertext,
                                   plaintext);
  }

  mbedtls_gcm_free(&gcm_ctx);
  return ret == 0;
#endif
}

bool hmac_sha256(const uint8_t *key, size_t key_len, const uint8_t *data,
                 size_t data_len, uint8_t out[kSha256DigestSize]) {
  if (out == nullptr || (key == nullptr && key_len != 0) ||
      (data == nullptr && data_len != 0)) {
    return false;
  }
#if MBEDTLS_VERSION_NUMBER >= 0x04000000
  PsaKey imported_key;
  size_t len = 0;
  return import_hmac_sha256_key(imported_key, key, key_len) &&
         psa_mac_compute(imported_key.id, kHmacSha256Alg, data, data_len, out,
                          kSha256DigestSize, &len) == PSA_SUCCESS &&
         len == kSha256DigestSize;
#else
  const mbedtls_md_info_t *info = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
  if (info == nullptr) {
    return false;
  }
  static const uint8_t kEmpty = 0;
  return mbedtls_md_hmac(info, key == nullptr ? &kEmpty : key, key_len,
                         data == nullptr ? &kEmpty : data, data_len,
                         out) == 0;
#endif
}

bool hkdf_sha256_extract(const uint8_t *salt, size_t salt_len,
                         const uint8_t *ikm, size_t ikm_len,
                         uint8_t prk[kSha256DigestSize]) {
  // RFC 5869: PRK = HMAC-Hash(salt, IKM). An empty salt means HashLen zeros;
  // an empty HMAC key is zero-padded to the block size, which is equivalent.
  return hmac_sha256(salt, salt_len, ikm, ikm_len, prk);
}

bool hkdf_sha256_expand(const uint8_t prk[kSha256DigestSize],
                        const uint8_t *info, size_t info_len, uint8_t *okm,
                        size_t okm_len) {
  if (prk == nullptr || okm == nullptr ||
      (info == nullptr && info_len != 0) || okm_len == 0 ||
      okm_len > 255 * kSha256DigestSize) {
    return false;
  }

  HmacSha256 hmac;
  uint8_t t[kSha256DigestSize];
  size_t t_len = 0;
  size_t produced = 0;
  bool ok = hmac.set_key(prk, kSha256DigestSize);
  for (uint8_t counter = 1; ok && produced < okm_len; ++counter) {
    ok = hmac.start() && (t_len == 0 || hmac.update(t, t_len)) &&
         (info_len == 0 || hmac.update(info, info_len)) &&
         hmac.update(&counter, 1) && hmac.finish(t);
    if (ok) {
      t_len = sizeof(t);
      const size_t n = (okm_len - produced) < t_len ? (okm_len - produced)
                                                     : t_len;
      std::memcpy(okm + produced, t, n);
      produced += n;
    }
  }
  secure_zero(t, sizeof(t));
  if (!ok) {
    secure_zero(okm, okm_len);
  }
  return ok;
}

bool pbkdf2_hmac_sha256(const uint8_t *password, size_t password_len,
                        const uint8_t *salt, size_t salt_len,
                        uint32_t iterations, uint8_t *out, size_t out_len,
                        TangProgress *progress) {
  if ((password == nullptr && password_len != 0) ||
      salt == nullptr || salt_len == 0 || iterations == 0 || out == nullptr ||
      out_len == 0) {
    return false;
  }

  HmacSha256 hmac;
  bool ok = hmac.set_key(password, password_len);

  size_t produced = 0;
  for (uint32_t block = 1; ok && produced < out_len; ++block) {
    uint8_t be[4];
    write_be32(be, block);
    uint8_t u[kSha256DigestSize];
    uint8_t acc[kSha256DigestSize];
    ok = hmac.start() && hmac.update(salt, salt_len) &&
         hmac.update(be, sizeof(be)) && hmac.finish(u);
    if (ok) {
      std::memcpy(acc, u, sizeof(acc));
      for (uint32_t i = 1; ok && i < iterations; ++i) {
        ok = hmac.start() && hmac.update(u, sizeof(u)) && hmac.finish(u);
        if (ok) {
          for (size_t j = 0; j < sizeof(acc); ++j) {
            acc[j] ^= u[j];
          }
        }
        if (progress != nullptr && i % kPbkdf2TickIterations == 0) {
          progress->tick();
        }
      }
    }
    if (ok) {
      const size_t n = (out_len - produced) < sizeof(acc) ? (out_len - produced)
                                                          : sizeof(acc);
      std::memcpy(out + produced, acc, n);
      produced += n;
    }
    secure_zero(u, sizeof(u));
    secure_zero(acc, sizeof(acc));
  }
  if (!ok) {
    secure_zero(out, out_len);
  }
  return ok;
}

bool decode_seed_hex(const char *hex, uint8_t *out, size_t out_capacity,
                     size_t *out_len) {
  if (hex == nullptr || out == nullptr || out_len == nullptr) {
    return false;
  }
  const size_t len = std::strlen(hex);
  if (len % 2 != 0 || len / 2 < kMinSeedBytes || len / 2 > out_capacity) {
    return false;
  }
  for (size_t i = 0; i < len; ++i) {
    const char c = hex[i];
    if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') ||
          (c >= 'A' && c <= 'F'))) {
      return false;
    }
  }
  for (size_t i = 0; i < len / 2; ++i) {
    auto nibble = [](char c) -> uint8_t {
      if (c >= '0' && c <= '9') return static_cast<uint8_t>(c - '0');
      if (c >= 'a' && c <= 'f') return static_cast<uint8_t>(c - 'a' + 10);
      return static_cast<uint8_t>(c - 'A' + 10);
    };
    out[i] = static_cast<uint8_t>((nibble(hex[2 * i]) << 4) |
                                  nibble(hex[2 * i + 1]));
  }
  *out_len = len / 2;

  // Reject obviously degenerate seeds (all-zero, repeated byte, tiny alphabet).
  bool seen[256] = {false};
  size_t distinct = 0;
  for (size_t i = 0; i < *out_len; ++i) {
    if (!seen[out[i]]) {
      seen[out[i]] = true;
      ++distinct;
    }
  }
  if (distinct < kMinSeedDistinctBytes) {
    secure_zero(out, out_capacity);
    *out_len = 0;
    return false;
  }
  return true;
}

bool derive_p256_private_key(const uint8_t *seed, size_t seed_len,
                             const char *role, uint8_t priv_key[kEcPrivateKeySize]) {
  if (seed == nullptr || seed_len < kMinSeedBytes || role == nullptr ||
      priv_key == nullptr) {
    return false;
  }

  uint8_t prk[kSha256DigestSize];
  if (!hkdf_sha256_extract(
          reinterpret_cast<const uint8_t *>(kSeedSalt),
          std::strlen(kSeedSalt), seed, seed_len, prk)) {
    secure_zero(prk, sizeof(prk));
    return false;
  }

  mbedtls_ecp_group grp;
  mbedtls_ecp_group_init(&grp);
  mbedtls_mpi d;
  mbedtls_mpi_init(&d);
  bool found = false;
  int ret = mbedtls_ecp_group_load(&grp, MBEDTLS_ECP_DP_SECP256R1);

  // Info = "esp32-tang/v1/" role 0x00 counter(1 byte). Rejection sampling with
  // a counter: candidates are uniform 256-bit values; keep the first with
  // 1 <= d < n. No modulo bias. A reject has probability about 2^-32.
  const std::string prefix = std::string(kSeedSalt) + "/" + role;
  for (int counter = 0; ret == 0 && counter < 256 && !found; ++counter) {
    std::string info = prefix;
    info.push_back('\0');
    info.push_back(static_cast<char>(counter));
    uint8_t okm[kEcPrivateKeySize];
    if (!hkdf_sha256_expand(prk, reinterpret_cast<const uint8_t *>(info.data()),
                            info.size(), okm, sizeof(okm))) {
      ret = -1;
    } else if (mbedtls_mpi_read_binary(&d, okm, sizeof(okm)) != 0) {
      ret = -1;
    } else if (mbedtls_mpi_cmp_int(&d, 1) >= 0 &&
               mbedtls_mpi_cmp_mpi(&d, &grp.N) < 0) {
      std::memcpy(priv_key, okm, sizeof(okm));
      found = true;
    }
    secure_zero(okm, sizeof(okm));
  }

  mbedtls_mpi_free(&d);
  mbedtls_ecp_group_free(&grp);
  secure_zero(prk, sizeof(prk));
  return ret == 0 && found;
}

bool derive_key_from_password(uint8_t *output_key, size_t key_len,
                              const char *password, size_t password_len,
                              const uint8_t *salt, size_t salt_len,
                              uint32_t iterations, TangProgress *progress) {
  if (output_key == nullptr || password == nullptr ||
      key_len > kSha256DigestSize) {
    return false;
  }
  return pbkdf2_hmac_sha256(reinterpret_cast<const uint8_t *>(password),
                            password_len, salt, salt_len, iterations,
                            output_key, key_len, progress);
}

bool generate_random_gcm_iv(TangRngContext *rng, uint8_t iv[kGcmIvSize]) {
  if (iv == nullptr || init_rng(rng) != 0) {
    return false;
  }

  return rng_callback(rng, iv, kGcmIvSize) == 0;
}

bool encrypt_local_data_gcm(uint8_t *ciphertext, const uint8_t *plaintext,
                            size_t data_len, const char *password,
                            size_t password_len, const uint8_t *salt,
                            size_t salt_len, uint32_t iterations,
                            const uint8_t *iv, size_t iv_len, uint8_t *tag,
                            size_t tag_len, TangProgress *progress) {
  if (ciphertext == nullptr || plaintext == nullptr || password == nullptr ||
      iv == nullptr || tag == nullptr) {
    return false;
  }

  uint8_t key[kAes128KeySize];
  if (!derive_key_from_password(key, sizeof(key), password, password_len, salt,
                                salt_len, iterations, progress)) {
    secure_zero(key, sizeof(key));
    return false;
  }

#if MBEDTLS_VERSION_NUMBER >= 0x04000000
  const bool ok = psa_gcm_encrypt(ciphertext, plaintext, data_len, key, iv,
                                  iv_len, tag, tag_len);
#else
  mbedtls_gcm_context gcm_ctx;
  mbedtls_gcm_init(&gcm_ctx);

  int ret = mbedtls_gcm_setkey(&gcm_ctx, MBEDTLS_CIPHER_ID_AES, key,
                               sizeof(key) * 8);
  if (ret == 0) {
    ret = mbedtls_gcm_crypt_and_tag(&gcm_ctx, MBEDTLS_GCM_ENCRYPT, data_len, iv,
                                    iv_len, nullptr, 0, plaintext, ciphertext,
                                    tag_len, tag);
  }

  mbedtls_gcm_free(&gcm_ctx);
  const bool ok = ret == 0;
#endif
  secure_zero(key, sizeof(key));
  return ok;
}

bool decrypt_local_data_gcm(uint8_t *plaintext, const uint8_t *ciphertext,
                            size_t data_len, const char *password,
                            size_t password_len, const uint8_t *salt,
                            size_t salt_len, uint32_t iterations,
                            const uint8_t *iv, size_t iv_len,
                            const uint8_t *tag, size_t tag_len,
                            TangProgress *progress) {
  if (plaintext == nullptr || ciphertext == nullptr || password == nullptr ||
      iv == nullptr || tag == nullptr) {
    return false;
  }

  uint8_t key[kAes128KeySize];
  if (!derive_key_from_password(key, sizeof(key), password, password_len, salt,
                                salt_len, iterations, progress)) {
    secure_zero(key, sizeof(key));
    return false;
  }

  const bool ok = jwe_gcm_decrypt(plaintext, ciphertext, data_len, key,
                                  sizeof(key), iv, iv_len, tag, tag_len,
                                  nullptr, 0);
  secure_zero(key, sizeof(key));
  return ok;
}

}  // namespace tang
