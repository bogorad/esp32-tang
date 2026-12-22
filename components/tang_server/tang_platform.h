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
  // Optional. A logger without an info level gets these lines as debug.
  virtual void info(const char *message) { debug(message); }
  virtual void warn(const char *message) = 0;
  virtual void error(const char *message) = 0;
};

// Long computations (P-256 key generation, PBKDF2 with tens of thousands of
// iterations) call tick() between steps: after each key generation, every
// tang::kPbkdf2TickIterations PBKDF2 iterations (about 50 to 70 ms on a
// classic ESP32 at 240 MHz) and before the new record is written. An adapter
// can feed a task watchdog or yield there.
// tick() runs on whatever thread called into the core, with no core lock held:
// the thread that runs setup(), or a request thread (/activate, /deactivate)
// while other threads keep calling the core.
class TangProgress {
 public:
  virtual ~TangProgress() = default;
  virtual void tick() = 0;
};
