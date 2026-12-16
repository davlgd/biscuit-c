/* Offline lab station. One task owns the USB stream, state and arena. */
#include <inttypes.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define BS_PARSE_SCRATCH 32
#define BS_RE_MAX_INSTS 64
#define BISCUITS_REF10
#define BISCUITS_IMPLEMENTATION
#include "biscuits.h"
#include "public.h"

enum {
  ARENA = 32768,
  MAX_TOKEN = 768,
  LINE = 2 * MAX_TOKEN + 32,
  WINDOW = 30000000
};
static void *storage;
static uint8_t input[MAX_TOKEN];
static uint64_t until;
static bool revoked;
static uint32_t count;
static int last;

#ifdef ESP_PLATFORM
#include "driver/temperature_sensor.h"
#include "driver/usb_serial_jtag.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#ifdef NDEBUG
#error "Keep initialization checks enabled"
#endif
#if !defined(CONFIG_IDF_TARGET_ESP32C5) ||                                     \
    !defined(CONFIG_ESP_CONSOLE_SECONDARY_NONE)
#error "Use ESP32-C5 with dedicated USB Serial/JTAG"
#endif

#ifdef STATION_RGB
#include "driver/rmt_tx.h"

/* Optional single RGB pixel on GPIO27. Only app_main submits transactions.
 * The static payload stays valid if a transmission times out. In that case
 * disable further submissions and leave the USB decision authoritative. */
static rmt_channel_handle_t light;
static rmt_encoder_handle_t encoder;
static bool enabled;
static uint64_t clear_at;

static void color(uint8_t red, uint8_t green, uint8_t blue) {
  static uint8_t pixel[3];
  if (!enabled)
    return;
  pixel[0] = red;
  pixel[1] = green;
  pixel[2] = blue;
  const rmt_transmit_config_t tx = {.loop_count = 0};
  if (rmt_transmit(light, encoder, pixel, sizeof pixel, &tx) != ESP_OK ||
      rmt_tx_wait_all_done(light, 100) != ESP_OK) {
    enabled = false;
  }
}

static void setup_light(void) {
  const rmt_tx_channel_config_t tx = {.gpio_num = GPIO_NUM_27,
                                      .clk_src = RMT_CLK_SRC_DEFAULT,
                                      .resolution_hz = 10000000,
                                      .mem_block_symbols = 48,
                                      .trans_queue_depth = 1};
  const rmt_bytes_encoder_config_t bits = {
      .bit0 = {.level0 = 1, .duration0 = 3, .level1 = 0, .duration1 = 9},
      .bit1 = {.level0 = 1, .duration0 = 9, .level1 = 0, .duration1 = 3},
      .flags.msb_first = 1};
  ESP_ERROR_CHECK(rmt_new_tx_channel(&tx, &light));
  ESP_ERROR_CHECK(rmt_new_bytes_encoder(&bits, &encoder));
  ESP_ERROR_CHECK(rmt_enable(light));
  enabled = true;
  color(0, 0, 0);
}
#endif

static temperature_sensor_handle_t sensor;
static uint64_t now_us(void) {
  return (uint64_t)esp_timer_get_time();
}
static unsigned spare(void) {
  return (unsigned)uxTaskGetStackHighWaterMark(NULL);
}
static bool measure(int *out) {
  float t = 0;
  if (temperature_sensor_get_celsius(sensor, &t) != ESP_OK ||
      !(t >= -40 && t <= 125))
    return false;
  *out = (int)(t * 10.0f);
  return true;
}
static void send_reply(const char *s, size_t n) {
  while (n) {
    int sent = usb_serial_jtag_write_bytes(s, n, pdMS_TO_TICKS(250));
    if (sent <= 0 || (size_t)sent > n)
      return;
    s += sent;
    n -= (size_t)sent;
  }
}
#else
/* Deterministic host test only. No test clock or sensor commands on the C5. */
static uint64_t clock_us;
static bool offline;
static uint64_t now_us(void) {
  return clock_us;
}
static unsigned spare(void) {
  return 0;
}
static bool measure(int *out) {
  *out = 321;
  return !offline;
}
static void send_reply(const char *s, size_t n) {
  (void)fwrite(s, 1, n, stdout);
  (void)fflush(stdout);
}
#endif

#define POLICY(op, state)                                                      \
  "resource(\"station\"); operation(\"" op "\"); window(\"" state              \
  "\"); allow if right(\"station\", \"" op "\");"
#define ENTRY(op)                                                              \
  {                                                                            \
    op, {                                                                      \
      POLICY(op, "closed"), POLICY(op, "open")                                 \
    }                                                                          \
  }
enum operation { READ, RECORD, OPEN, REVOKE, OPS };
static const struct {
  const char *name;
  const char *policy[2];
} commands[OPS] = {ENTRY("read"), ENTRY("record"), ENTRY("open"),
                   ENTRY("revoke")};

static int digit(char c) {
  if (c >= '0' && c <= '9')
    return c - '0';
  if (c >= 'a' && c <= 'f')
    return c - 'a' + 10;
  return -1;
}

static void evaluate(const char *id, enum operation op, size_t n) {
  const char *status = "ready";
  int temperature = 0;
  bool show = false;
  uint64_t elapsed = 0;
  bs_decision d = {0};
  if (op != OPS) {
    bs_request req = bs_request_default();
    req.limits = bs_limits_tiny();
    req.max_blocks = 4;
    req.max_token_bytes = sizeof input;
    req.algorithms = BS_ALLOW_ED25519;
    req.external_algorithms = 0;
    req.root.alg = BS_ALG_ED25519;
    req.root.key = bs_span_make(public_key, sizeof public_key);
    req.token = bs_span_make(input, n);
    bs_span branch = bs_span_make(team_id, sizeof team_id);
    if (revoked) {
      req.revoked = &branch;
      req.revoked_count = 1;
    }
    /* The time of request is sampled once, before verification. */
    uint64_t start = now_us();
    const char *source = commands[op].policy[start < until];
    req.authorizer = bs_span_make(source, strlen(source));
    d = bs_verify_and_authorize(&req, storage, ARENA);
    uint64_t end = now_us();
    elapsed = end - start;
    if (d.status != BS_OK)
      status = "error";
    else if (d.kind == BS_DECISION_REVOKED)
      status = "revoked";
    else if (d.kind != BS_DECISION_ALLOW || !d.has_policy || d.policy != 0 ||
             d.failed_count)
      status = "deny";
    else {
      status = "allow";
      if (op == READ || op == RECORD) {
        if (!measure(&temperature))
          status = "sensor";
        else if (op == RECORD && count == UINT32_MAX)
          status = "full";
        else {
          show = true;
          if (op == RECORD) {
            count++;
            last = temperature;
          }
        }
      } else if (op == OPEN)
        until = end + WINDOW;
      else if (op == REVOKE) {
        revoked = true;
        until = 0;
      }
    }
  }
#if defined(ESP_PLATFORM) && defined(STATION_RGB)
  if (op != OPS) {
    if (strcmp(status, "revoked") == 0)
      color(20, 0, 22);
    else if (strcmp(status, "allow") != 0)
      color(28, 0, 0);
    else if (op == RECORD)
      color(0, 0, 28);
    else
      color(0, 24, 0);
    clear_at = now_us() + 1500000;
  }
#endif
  uint64_t now = now_us();
  char reply[256];
  int len = snprintf(reply, sizeof reply,
                     "C5 %s %s %" PRIu64 " %zu %zu %u %" PRIu64
                     " %d %d %" PRIu32 " %d\n",
                     id, status, elapsed, d.arena_peak, d.failed_count, spare(),
                     now < until ? (until - now) / 1000 : 0, (int)revoked,
                     show ? temperature : 0, show ? count : 0, show ? last : 0);
  if (len > 0 && (size_t)len < sizeof reply)
    send_reply(reply, (size_t)len);
}

/* C5 nonce op token-hex LF. Ping has no token. No embedded NUL or CR. */
static void dispatch(char *s, size_t n) {
#ifndef ESP_PLATFORM
  if (!strcmp(s, "TEST near")) {
    clock_us = WINDOW - 1000;
    return;
  }
  if (!strcmp(s, "TEST expire")) {
    clock_us = WINDOW;
    return;
  }
  if (!strcmp(s, "TEST sensor")) {
    offline = !offline;
    return;
  }
#endif
  if (n < 15 || memcmp(s, "C5 ", 3) != 0 || s[11] != ' ')
    return;
  for (size_t i = 3; i < 11; i++)
    if (digit(s[i]) < 0)
      return;
  s[11] = '\0';
  char *op = s + 12;
  if (strcmp(op, "ping") == 0) {
    evaluate(s + 3, OPS, 0);
    return;
  }
  char *token = strchr(op, ' ');
  if (!token)
    return;
  *token++ = '\0';
  size_t len = strlen(token);
  if (!len || len % 2 || len > 2 * sizeof input)
    return;
  for (size_t i = 0; i < len / 2; i++) {
    int a = digit(token[2 * i]), b = digit(token[2 * i + 1]);
    if (a < 0 || b < 0)
      return;
    input[i] = (uint8_t)(a * 16 + b);
  }
  for (unsigned i = 0; i < OPS; i++) {
    if (strcmp(op, commands[i].name) == 0) {
      evaluate(s + 3, (enum operation)i, len / 2);
      return;
    }
  }
}
static void consume(uint8_t c) {
  static char line[LINE];
  static size_t used;
  static bool discard;
  if (c == '\n') {
    if (!discard && used) {
      line[used] = '\0';
      dispatch(line, used);
    }
    used = 0;
    discard = false;
  } else if (c < 32 || c > 126 || used == sizeof line - 1)
    discard = true;
  else if (!discard)
    line[used++] = (char)c;
}

#ifdef ESP_PLATFORM
void app_main(void) {
#ifdef STATION_RGB
  setup_light();
#endif
  temperature_sensor_config_t config =
      TEMPERATURE_SENSOR_CONFIG_DEFAULT(10, 80);
  ESP_ERROR_CHECK(temperature_sensor_install(&config, &sensor));
  ESP_ERROR_CHECK(temperature_sensor_enable(sensor));
  storage = malloc(ARENA);
  ESP_ERROR_CHECK(storage ? ESP_OK : ESP_ERR_NO_MEM);
  usb_serial_jtag_driver_config_t usb = {.rx_buffer_size = 4096,
                                         .tx_buffer_size = 1024};
  ESP_ERROR_CHECK(usb_serial_jtag_driver_install(&usb));
  for (;;) {
    uint8_t buf[128];
    int n = usb_serial_jtag_read_bytes(buf, sizeof buf, pdMS_TO_TICKS(100));
    for (int i = 0; i < n; ++i)
      consume(buf[i]);
#ifdef STATION_RGB
    if (clear_at && now_us() >= clear_at) {
      color(0, 0, 0);
      clear_at = 0;
    }
#endif
  }
}
#else
int main(void) {
  storage = malloc(ARENA);
  if (!storage)
    return EXIT_FAILURE;
  int ch;
  while ((ch = getchar()) != EOF) {
    consume((uint8_t)ch);
  }
  free(storage);
  return EXIT_SUCCESS;
}
#endif
