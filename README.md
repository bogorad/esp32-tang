# ESP32 Tang Server

Tang server (Clevis network unlock for LUKS) for ESP32, built as the
ESPHome external component `tang_server` in `components/tang_server/`.

## What's new

Platform and build:

- **ESPHome 2026.12 and ESP-IDF 6.x support (mbedTLS 4.x)**. ESPHome 2026.12
  builds ESP32 with ESP-IDF 6.1, which ships mbedTLS 4. mbedTLS 4 removed the
  old random-number, SHA, GCM and ECDSA APIs from its public headers, so older
  versions of this component do not compile there. On mbedTLS 4, `tang_crypto`
  now uses the PSA Crypto API. The Tang `/rec` point multiply stays on
  `mbedtls_ecp`, because PSA has no full point multiply; ESP-IDF 6 still
  exposes it. The mbedTLS 2.x and 3.x paths are unchanged.
- **Same keys after the update**. Seed-derived keys and thumbprints are the
  same on mbedTLS 3 and 4. Existing Clevis bindings keep working.
- **Tested on hardware**: ESPHome 2026.12.1 on ESP32-C6 and on classic ESP32
  (M5Stack Atom), unattended mode. After the update, `/adv` keys did not
  change and bindings made before the update still decrypt.
- **mbedTLS 2.x build fix** (for LibreTiny, rtl87xx): the crypto code builds
  with mbedTLS 2.x and 3.x. CI does not test mbedTLS 2.x. rtl87xx is not
  supported: the firmware build stops at
  `std::mutex`, which the LibreTiny ARM toolchain does not provide.
- **POST body handling for ESPHome 2026.8 and later** (`handleBody`). Older
  versions use the socket-read fallback.
- **Standalone firmware removed**. The ESP-IDF/Arduino firmware (`main/`,
  `standalone/`, `src/`, the ESP-IDF project files and the `idf.py` targets)
  is gone. The ESPHome component is the only firmware path.
- **No Python, except what ESPHome requires**. ESPHome loads an external
  component only from Python, so the 4 component files `__init__.py`,
  `sensor.py`, `text_sensor.py` and `binary_sensor.py` stay. Each is marked
  as an accepted evil. See [Python (accepted evil)](#python-accepted-evil).

Modes and protocol:

- **Unattended mode** with seed-derived keys (HKDF-SHA256): options `seed` and
  `old_seeds`. The server is active at boot, with no activation and no flash
  writes.
- **Password mode can omit `initial_password` after provisioning** (PR #2 by
  `@cherjr`). See [Provisioning and runtime images](#provisioning-and-runtime-images).
- **No watchdog reset on the first boot in password mode** (PR #3 by
  `@cherjr`). On a classic ESP32 the first key setup can take longer than the
  5 s task watchdog, and the device then restarted before it stored a key. The
  component now feeds the watchdog during setup, and lets the main loop run
  during `/activate` and `/deactivate`. `@cherjr` found the cause, wrote the
  fix and measured it on two classic ESP32 boards.
- **SHA-1 and SHA-256 key IDs** on `/adv/<thp>` and `/rec/<kid>`. Clevis 17 and
  later use SHA-256.
- **Request path normalization**: Clevis URLs with a trailing slash and
  `//adv` work.
- **Tang endpoints bypass `web_server` auth** (ESPHome 2026.3.0 or later), so
  Clevis can unlock when `web_server: auth:` is set. See
  [Authentication and `web_server`](#authentication-and-web_server).
- **Response headers**: `/adv` is sent as `application/jose+json`, like tangd.
  A `429` carries `Retry-After`.
- **`signing_thumbprint` text sensor** (diagnostic): the SHA-256 thumbprint of
  the signing key, for Clevis bindings. Works in both modes.

Security:

- **Deterministic ES256 signatures** (RFC 6979) on mbedTLS 4 when the build
  enables them (ESP-IDF 6 does). The signature nonce then does not depend on
  the random-number generator.
- **GCM tag lengths on mbedTLS 4**: 4, 8 and 12 to 16 bytes, as PSA accepts.
  Other lengths fail. Tang uses 16-byte tags.
- **Password-mode hardening**: no `GET /deactivate`, password check before
  any change, PBKDF2 with a random salt, back-off on wrong passwords, a
  versioned record, no silent re-init of a bad record, and `reset_token`.
- **Corrected flash encryption advice for password mode**: the stored keys are
  in NVS, and ESP32 flash encryption alone does not cover NVS. NVS encryption
  is also necessary. See [Activation and storage](#activation-and-storage).
- **Thread safety**: one mutex in the core; ESPHome events go through a queue.
- **Example and secrets hygiene**: `secrets.sample.yaml`, no committed secrets.

Tests and CI:

- **Host test suite** with real Clevis round trips: `make test` or
  `just test`. Set `MBEDTLS_PREFIX` to a TF-PSA-Crypto install to test
  mbedTLS 4 (see `tests/run.sh`). The tests pass on mbedTLS 3.6 and 4.1.
- **LUKS boot test** (`tests/luks/`, `just test-luks`, `make test-luks`,
  `nix run .#luks-test`): a NixOS microVM under Firecracker boots with a
  LUKS root and systemd initrd. `boot.initrd.clevis` unlocks it through
  the Tang server in unattended mode. The test also proves that the root
  does not unlock when the server is down. It needs KVM and a TAP device:
  `just tap-up` and `just tap-down` start and stop it without permanent host
  changes (see `tests/luks/README.md`). It uses no Python and no NixOS test
  driver.
- **CI on GitHub Actions**: host tests on mbedTLS 3 and 4.1.1, the ESPHome
  config test, an ESPHome compile for ESP32-C6 and classic ESP32 on ESPHome
  2026.12.1 and `latest`, and the LUKS boot test. A weekly run shows a new
  ESPHome release that breaks the build. The `latest` build does not block.

Project:

- **MIT license**. See [LICENSE](LICENSE).

New to Tang and Clevis, or setting up a device? Read the
[guide](docs/guide.md): how network-bound unlock works, which mode to pick,
ESPHome setup step by step, Clevis `sss` binding, LUKS2 header size, NixOS and
troubleshooting.

## Status

Experimental. Verified on a host (see Tests): the core against mbedTLS 3.x,
`jose`, and a real Clevis encrypt/decrypt round trip. Verified on hardware:
ESP32-C6 (M5Stack NanoC6) and classic ESP32 (M5Stack Atom), ESPHome 2026.9.1,
ESP-IDF framework. On the C6 with Bluetooth proxy and web server the app used
about 87% of a 1.75 MB app partition. Password mode on three classic ESP32
boards (M5Stack Atom, ESPHome 2026.12.2): `/activate` and `/deactivate` took
2.1 to 3.2 s each, and creating the keys at boot 2.5 s on two of them
(measured by `@cherjr`). Password mode on one ESP32-C6 (M5Stack NanoC6,
ESPHome 2026.12.2): about 3 s for each of these steps, measured before the
PBKDF2 speed-up (see
[Provisioning and runtime images](#provisioning-and-runtime-images)). Do a
live Clevis test on your device before you rely on it.

## Two modes

| | Password mode (default) | Unattended mode |
|---|---|---|
| Keys | random, stored in flash | derived from `seed` at every boot |
| After boot | needs `POST /activate` | active at once |
| Expiry | `key_lifetime` (default 1 h) | none |
| Flash writes | key record, reset token | none |
| `/pub`, `/activate`, `/deactivate` | work | `404` |
| Power outage recovery | needs a person or a script | works with nobody present |

## Unattended mode (for unattended LUKS unlock)

```yaml
tang_server:
  id: tang_component
  unattended: true
  seed: !secret tang_seed       # openssl rand -hex 32 ; one per device
  # old_seeds:                  # rotation only, see below
  #   - !secret tang_old_seed
```

`seed` is required, hex, at least 64 hex characters (32 bytes), at most 256.
The build fails otherwise. Degenerate seeds (fewer than 8 distinct bytes) are
refused too. Put it in `secrets.yaml` as a quoted string.

Also set `reboot_timeout: 0s` for `api:` and `wifi:` (see
`esphome-tang/esp32tang-unattended.yaml`). The ESPHome default reboots the
device after 15 minutes without a Home Assistant connection. A Tang server must
keep serving without Home Assistant.

### How the keys are made

- IKM = the decoded seed bytes. HKDF-SHA256, salt = the ASCII string
  `esp32-tang/v1`.
- Signing key and exchange key use distinct `info` strings:
  `esp32-tang/v1/signing` and `esp32-tang/v1/exchange`, each followed by a
  zero byte and a one-byte counter.
- The 32-byte output must be in [1, n-1] for P-256. If not, the counter
  increases and HKDF runs again (rejection sampling; no modulo bias).
- The same seed gives the same keys on every boot and every build. The
  derivation is pinned by a known-answer test, cross-checked with an
  independent Go program (`tests/ref/derive.go`). Never change it for an
  existing deployment.

### Threat model (read this)

- **The seed is in the firmware image.** Anyone who gets one ESP32's flash, or
  the firmware binary or the build directory, has the Tang keys. With the keys
  and the encrypted disk they can unlock it. Without the seed the device is
  just a normal Tang server.
- Anyone who can reach the device on the network can use it as a Tang server.
  That is the Tang model: it is safe against someone who only sees the traffic,
  not against someone who can both reach a server and read the disk.
- Enable **ESP32 flash encryption and secure boot** for any device that is not
  physically controlled. The seed in `secrets.yaml` and in ESPHome's build
  directory is plain text on the build host.
- Use **one different seed per device**, and keep an offline backup of each
  seed. Do not reuse the seed of a lost or stolen device.
- With Clevis `sss` and `t=1` of 3 servers, **any one** server (or its seed) is
  enough to unlock. This gives availability, not extra security. Use `t=2` of 3
  if one stolen device must not be enough.
- Reflashing with the same seed keeps the server identity, so existing Clevis
  bindings keep working. A new seed is a new identity: every disk bound to it
  must be re-bound.
- Plain HTTP carries the Tang exchange. That is normal for Tang, but keep the
  servers on a network you trust against an active attacker.

### Rotation (`old_seeds`)

`old_seeds` follows tangd's hidden rotated keys:

- The exchange keys of old seeds stay valid for `POST /rec/<kid>`, so existing
  bindings still unlock.
- They are not advertised: `/adv` lists only the current signing and exchange
  keys.
- The old signing keys may co-sign `GET /adv/<thp>` when `<thp>` is the
  thumbprint of that old signing key. The reply is then a general JWS with two
  signatures (current key and old key), like tangd. `GET /adv` is signed by the
  current key only.

Steps: set the new `seed`, move the old one to `old_seeds`, flash, re-bind
every disk (`clevis luks regen` / bind again) to the new key, then remove the
old seed on the next flash.

### Key IDs

`/rec/<kid>` and `/adv/<thp>` accept the RFC 7638 thumbprint of the key as
base64url without padding, as **SHA-256 or SHA-1**, like tangd. Clevis 17 and
later send SHA-256.

## Password mode

### Provisioning and runtime images

```yaml
tang_server:
  id: tang_component
  initial_password: !secret tang_initial_password   # 1 to 128 bytes, for provisioning
  key_lifetime: 1h          # 64-bit; values above 49 days work
  reset_token: 0            # see below
```

Provision a new device with a build that sets `initial_password`. On first boot
the component creates an admin (signing) key and a Tang exchange key. The
exchange key is encrypted with a key from the password using
**PBKDF2-HMAC-SHA256, random 16-byte salt, 20000 iterations**. Both keys are
stored in ESPHome preferences in a versioned record (magic, version, length,
SHA-256 checksum). On a classic ESP32 at 240 MHz (ESPHome 2026.12.2) the key
derivation takes about 2 to 3 s. On an ESP32-C6 at 160 MHz it took about 3 s
before the PBKDF2 speed-up (HMAC pad blocks hashed once per derivation); it
was not measured again. The first boot, and every `/activate` and
`/deactivate`, take that long. The component feeds the task watchdog during
the first boot, and `dump_config` shows the setup time.

The build succeeds without `initial_password`, but a blank device then does
not start the Tang server. Every Tang path returns `503`. Only the device log
shows why.

After provisioning, omit `initial_password` to leave the password out of the
runtime image. After one OTA update, the previous image with the password can
stay in the other OTA app slot until the next OTA update. To replace the old
image, flash the runtime image twice by OTA. You can also erase the flash,
provision over serial, and flash the runtime image over serial. Erasing the
flash clears the stored Tang identity.

Omitting the setting reduces password exposure in device flash. The password
also remains in `secrets.yaml` and the ESPHome build folder on the build host.

### Activation and storage

- The stored record is in the NVS partition. The exchange key in it is
  encrypted with the password. The admin (signing) key is plain text.
  **Flash encryption alone does not protect NVS**: ESP-IDF encrypts NVS only
  with `CONFIG_NVS_ENCRYPTION`. If flash extraction is in your threat model,
  enable NVS encryption as well. See the ESP-IDF
  [NVS encryption](https://docs.espressif.com/projects/esp-idf/en/stable/esp32/api-reference/storage/nvs_encryption.html)
  guide. This project did not test it. It changes eFuses permanently, so try
  it on a spare device first.
- The key is held in RAM after `POST /activate` and erased after
  `key_lifetime` or `POST /deactivate`. Expiry uses a 64-bit monotonic clock.
- `POST /deactivate` needs the current password. It only erases the key from
  RAM. It does not change the stored record. A wrong password returns 401.
  `GET /deactivate` does not exist (405).
- Wrong passwords on `/activate` and `/deactivate` back off: 1 s after the
  first failure, doubling, at most 5 min (`429`). The `Retry-After` header
  gives the seconds left. The counter lives in RAM.
- The ESPHome web server handles one request at a time. While `/activate` or
  `/deactivate` runs PBKDF2 (about 2 to 3 s on a classic ESP32; about 3 s on an
  ESP32-C6 before the PBKDF2 speed-up), `/adv`, `/rec` and the web UI wait. The
  back-off check runs before PBKDF2, so repeated wrong passwords cannot keep the
  server busy.
- A stored record that fails validation (corrupt, other format, older
  firmware) is never replaced. The server logs an error, stays inactive and
  answers `503`. To reset, set both the new `reset_token` and `initial_password`
  in the same build. If you change `reset_token` without `initial_password`,
  storage stays unchanged and every Tang path returns `503`. With both set,
  the record is wiped once when the configured token differs from the stored
  one. Keep the new token in later builds. You can omit the password again
  once the new record is stored. If the token slot was lost too, erase the flash.
- Records from older firmware (single unsalted SHA-256 key derivation) do not
  decode and are never misread.
- **Replay limit.** The activation JWE is encrypted to the admin key but has
  no nonce or timestamp. Someone who captured it can replay it while the server
  is inactive and re-activate it. They do not learn any key. A challenge
  endpoint would fix this but would change the protocol for existing scripts,
  so it is not done. Keep the management network trusted, or use unattended
  mode.

Example activation flow:

```bash
curl http://<esp-ip>/pub > server_pub.jwk
echo -n "change-me" | jose jwe enc -I- -k server_pub.jwk -o request.jwe -i '{"protected":{"enc":"A128GCM"}}'
curl -X POST -H "Content-Type: application/json" -d @request.jwe http://<esp-ip>/activate
curl http://<esp-ip>/adv
```

## HTTP endpoints

The table assumes a ready server. A server that fails to start answers `503`
on every Tang path.

| Endpoint | Password mode | Unattended |
|---|---|---|
| `GET /adv`, `GET /adv/<thp>` | 403 while inactive | signed advertisement |
| `POST /rec/<kid>` | 403 while inactive | recovery |
| `GET /pub` | admin public key JWK | 404 |
| `POST /activate` | activate (JWE body) | 404 |
| `POST /deactivate` | deactivate (JWE body, password proof) | 404 |

Request bodies are capped at 4096 bytes. POST requests must send
`Content-Type: application/json` or `application/jwk+json` (Clevis and the demo
script do). On ESP-IDF, current ESPHome (read in the 2026.10.2 source) delivers
such bodies to `handleBody()` with the same request pointer and chunk index
starting at 0; the component buffers them there. ESPHome consumes
`application/x-www-form-urlencoded` bodies itself (for example plain
`curl -d`), so those get a clear 400. For older ESPHome versions that never call
`handleBody()` (checked: 2026.5.1) the component reads the body from the
socket.

### Authentication and `web_server`

The Tang endpoints bypass `web_server` authentication on purpose. Clevis and
other Tang clients send plain `GET /adv` and `POST /rec/<kid>` requests. They
cannot send HTTP Basic or Digest credentials, so with `web_server: auth:` set
on the same server every unlock would fail with `401`. The component registers
its handler with `add_handler_without_auth()` for this reason. That method
exists since ESPHome 2026.3.0 (checked in the 2026.3.0, 2026.5.1, 2026.9.1
and 2026.10.2 sources). On older ESPHome the component falls back to
`add_handler()`, logs a warning, and `web_server` auth then also covers the
Tang paths. Use ESPHome 2026.3.0 or later with `web_server` auth.

`web_server` auth still protects the other ESPHome web pages. It does not
protect these paths:

- `/adv` and `/rec`: open on purpose, as in `tangd`. They give out the
  public advertisement and the recovery exchange. The recovery reply is only
  useful to a client that holds the matching Clevis binding.
- `/pub`, `/activate`, `/deactivate` (password mode): the admin endpoints.
  They are open at the HTTP layer; the password proof in the JWE body is the
  access control, with back-off on wrong passwords.
- In unattended mode the admin endpoints do not exist: they answer `404`.

So restrict who can reach the device at the network level (VLAN, firewall).

## ESPHome notes

- Examples: `esphome-tang/esp32tang.yaml` (password mode),
  `esphome-tang/esp32tang-unattended.yaml`, and local-component variants
  `tang_server.yaml` and `tang_server_unattended.yaml`.
- Copy `esphome-tang/secrets.sample.yaml` to `esphome-tang/secrets.yaml` and
  replace every value. `secrets.yaml` is git-ignored.
- Sensors and automations (`on_request`, `on_activate`, ...) run on the ESPHome
  main loop. The HTTP task only queues events (bounded queue, oldest dropped
  with a warning).
- Triggers: `on_request(path, method, status)`, `on_activate(success)`,
  `on_deactivate()`, `on_recovery(success)`. Entities: `binary_sensor: active`;
  `sensor: request_count, activation_count, recovery_count, last_status`;
  `text_sensor: last_path, last_method, last_error, signing_thumbprint`.
- `signing_thumbprint` (diagnostic category) is the RFC 7638 SHA-256 thumbprint
  of the signing key that `/adv` advertises, base64url without padding. It
  is the value to pass as `thp` in a Clevis binding (`clevis encrypt tang`
  `'{"url":"...","thp":"<value>"}'`). It is published from the main loop.
  It is set at boot in both modes: the key exists from boot in unattended mode,
  and password mode creates or loads the admin key during setup.
- If the core cannot start, the component logs an error, sets a component
  error status and every Tang request answers `503`.

Compile the examples with throwaway secrets:

```bash
docker compose -f esphome-tang/docker-compose.yml run --rm esphome   # password mode
```

or with Nix: `WORK_ROOT=$PWD nix shell nixpkgs#esphome -c bash esphome-tang/esphome-compile.sh tang_server_unattended.yaml`.

### Python (accepted evil)

ESPHome loads external component schemas and code generation only from Python
files. ESPHome has no Bash or Go option for this. The only Python files in this
repository are `__init__.py`, `sensor.py`, `text_sensor.py`, and `binary_sensor.py`
in `components/tang_server/`. Keep them minimal and put logic in C++ when possible.

## Tests

```bash
make test           # host tests: core, crypto vectors, jose, real Clevis round trip
make test-esphome   # ESPHome config validation (seed rules, mode rules)
```

Sanitizers: `TANG_TEST_SANITIZE=address,undefined TANG_TEST_BUILD_DIR=build-asan make test`.
More in the [guide](docs/guide.md).

`make test` runs `tests/run.sh`. It needs cmake, a C++17 compiler, mbedTLS 3.x,
`jose`, `clevis` and `curl`. If a tool is missing and `nix` exists, the script
re-runs itself in `nix shell`. It never skips: a missing tool is an error. Set
`MBEDTLS_PREFIX` to use a non-Nix mbedTLS. `ctest` also works in
`build-tests/` after a run.

What is covered: seed derivation (deterministic, distinct, pinned known
answers), HKDF and PBKDF2 vectors, PBKDF2 against one library HMAC per
iteration on random inputs, SHA-1 and SHA-256 thumbprints against
`jose jwk thp`, `/adv` JWS verified by `jose jws ver`, ECMR recovery against an
independent `jose jwk exc`, invalid client points, deactivate with a wrong
password, corrupt and foreign records, reset token, body buffer reset, and
Clevis encrypt/decrypt through `tests/tang_shim.cpp` (same seed after restart,
`old_seeds` rotation).

## References

- Tang reference implementation: https://github.com/latchset/tang
- ESPHome external components: https://esphome.io/components/external_components/
- ESPHome web server: https://esphome.io/components/web_server/

## Work of others

- **Felix Buehler** ([@Stunkymonkey](https://github.com/Stunkymonkey)) created
  this project. This repository is a fork of
  [Stunkymonkey/esp32-tang](https://github.com/Stunkymonkey/esp32-tang), which
  has its own ESPHome component and continues separately.
- **Jan Cherniak** ([@cherjr](https://github.com/cherjr)) made
  `initial_password` optional after provisioning
  ([PR #2](https://github.com/bogorad/esp32-tang/pull/2)) and fixed the
  watchdog reset on the first boot in password mode
  ([PR #3](https://github.com/bogorad/esp32-tang/pull/3)), with measurements on
  classic ESP32 boards.

## License

MIT. See [LICENSE](LICENSE).
