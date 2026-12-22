# Architecture

Tang protocol behavior belongs in the shared core. Platform behavior belongs in
thin adapters.

The supported target is a classic ESP32 or ESP32-C6 using ESP-IDF 6.1.1 or
later and ESPHome 2026.12.1 or later. Users of other chips or older versions
must use the git tag `before-idf61-only`.

The shared core should expose HTTP-independent operations. Adapters translate
their platform request, response, storage, clock, and lifecycle APIs into those
operations.

## Repository Boundaries

`components/tang_server/` contains the shared Tang core and the ESPHome
component. The ESPHome adapter and host tests both use the same core.
`tang_server.*` and `tang_http_handler.*` implement the ESPHome adapter.

## Shared Core Rules

The core files under `components/tang_server/` own this behavior.

- activation and deactivation state
- key lifetime handling
- Tang request dispatch and response decisions
- JWK, JOSE, ECDH, AES-GCM, Concat KDF, and base64url helpers
- runtime Tang and admin key material
- storage-facing interfaces for key records and local encrypted data

Shared code should use small interfaces for external services, such as storage,
time, logging, request, and response types. It should not own platform globals.

Core files must compile without ESPHome headers. Keep platform lifecycle,
transport, and storage implementation details in the adapter.

If shared code needs platform data, add or reuse a narrow interface.

## Adapter Rules

The ESPHome adapter owns:

- YAML schema and code generation
- `Component` lifecycle integration
- registration with ESPHome `web_server_base`
- `AsyncWebHandler` request and response plumbing
- ESPHome storage integration
- ESPHome automations and Home Assistant notification hooks

The adapter calls the core for `/adv`, `/pub`, `/activate`, `/deactivate`,
and `/rec/<kid>`. The core normalizes paths in `normalize_tang_path`.
In unattended mode `/pub`, `/activate` and `/deactivate` do not exist (404).

## Modes, storage and tests

- Unattended mode derives keys from a seed in RAM and never calls
  `TangStorage`. Password mode stores one self-describing record
  (`tang_record.h`: magic, version, length, SHA-256) and a reset token through
  `TangStorage`. Backends store opaque bytes and never interpret them.
- `tang_body_buffer.*` holds the POST body reassembly logic as plain C++ so the
  ESPHome adapter and the host tests use the same code.
- The core guards its state with one mutex. Slow work (PBKDF2) runs outside it.
  Slow steps call `TangProgress::tick()` (after each key generation, every 500
  PBKDF2 iterations, and before the record write), so the adapter can feed a
  watchdog or yield.
  The ESPHome adapter queues events from the HTTP task and calls sensor and
  automation code on the main loop.
- Host tests live in `tests/` and build the core without the ESPHome adapter.
  Run them with `make test`.
