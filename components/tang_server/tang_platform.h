#pragma once

#include <cstdint>

class TangClock {
 public:
  virtual ~TangClock() = default;
  // Monotonic milliseconds since boot. 64-bit so key lifetimes never wrap
  // (a 32-bit counter wraps after 49.7 days).
  virtual uint64_t millis() const = 0;
};

class TangLogger {
 public:
  virtual ~TangLogger() = default;
  virtual void debug(const char *message) = 0;
  virtual void info(const char *message) = 0;
  virtual void warn(const char *message) = 0;
  virtual void error(const char *message) = 0;
};

// Long computations (P-256 key generation, PBKDF2 with tens of thousands of
// iterations) call tick() between steps, about every 100 ms of work on an
// ESP32. An adapter can feed a task watchdog or yield there. tick() runs on
// whatever task called into the core: setup() or a request handler.
class TangProgress {
 public:
  virtual ~TangProgress() = default;
  virtual void tick() = 0;
};
