/* ESP32-C5 qualification harness. Only public fixtures and local traffic. */
#include <inttypes.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "esp_app_desc.h"
#include "esp_event.h"
#include "esp_heap_caps.h"
#include "esp_netif.h"
#include "esp_rom_crc.h"
#include "esp_timer.h"
#include "esp_wifi.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "lwip/sockets.h"

#include "fixtures.h"
#define BISCUITS_IMPLEMENTATION
#include "biscuits.h"

#ifdef NDEBUG
#error "The qualification harness requires active ESP_ERROR_CHECK diagnostics"
#endif
#if CONFIG_FREERTOS_HZ != 100 || !defined(CONFIG_COMPILER_OPTIMIZATION_SIZE)
#error "Use the same tick frequency and size optimization for all profiles"
#endif
#if !defined(CONFIG_IDF_TARGET_ESP32C5) ||                                     \
    defined(CONFIG_ESP_WIFI_NVS_ENABLED) ||                                    \
    defined(CONFIG_ESP_PHY_CALIBRATION_AND_DATA_STORAGE) ||                    \
    defined(BS_REF10_WIDE)
#error "Expected ESP32-C5, RAM-only station and portable arithmetic"
#endif
#if CONFIG_ESP_DEFAULT_CPU_FREQ_MHZ != 240 || defined(CONFIG_PM_ENABLE)
#error "Expected fixed 240 MHz CPU frequency"
#endif

enum {
  CAPACITY = 32768,
  STACK_BYTES = 16384,
  WARMUP = 4,
  COUNT = 80,
  CAPS = MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT
};

static const char *const policies[] = {
    "resource(\"file1\"); operation(\"read\"); allow if right(\"file1\", "
    "\"read\");",
    "resource(\"file1\"); operation(\"write\"); allow if right(\"file1\", "
    "\"write\");"};
static TaskHandle_t coordinator;
static atomic_uint packets;
static atomic_bool traffic_error;

typedef struct {
  bs_span input;
  size_t before;
  size_t reserved;
  size_t minimum;
  size_t largest;
  size_t after;
  size_t peak;
  unsigned stack_free;
  unsigned udp;
  unsigned overlap;
  int64_t elapsed;
  uint32_t us[COUNT];
  bool ok;
} trial;

/* Only the worker writes the trial until it notifies the coordinator.
 * Both worker tasks outrank app_main on this single-core target. */
static trial sample;

static void measure(void *arg) {
  trial *t = arg;
  bs_request req = bs_request_default();
  req.root.alg = BS_ALG_ED25519;
  req.root.key = bs_span_make(root_key, sizeof root_key);
  req.token = t->input;
  req.max_token_bytes = 4096;
  req.max_blocks = 2;
  req.limits = bs_limits_tiny();
  req.algorithms = BS_ALLOW_ED25519;
  t->before = heap_caps_get_free_size(CAPS);
  void *arena = heap_caps_malloc(CAPACITY, CAPS);
  if (arena != NULL) {
    t->reserved = heap_caps_get_free_size(CAPS);
    t->largest = heap_caps_get_largest_free_block(CAPS);
    if (heap_caps_monitor_local_minimum_free_size_start() == ESP_OK) {
      unsigned start_packets = 0;
      int64_t start = 0;
      unsigned i;
      for (i = 0; i < WARMUP + COUNT; ++i) {
        vTaskDelay(1);
        unsigned write = i % 2U;
        req.authorizer = bs_span_make(policies[write], strlen(policies[write]));
        if (i == WARMUP) {
          start_packets = atomic_load(&packets);
          start = esp_timer_get_time();
        }
        unsigned prior = atomic_load(&packets);
        int64_t begin = esp_timer_get_time();
        bs_decision d = bs_verify_and_authorize(&req, arena, CAPACITY);
        int64_t duration = esp_timer_get_time() - begin;
        unsigned next = atomic_load(&packets);
        if (duration <= 0 || duration > UINT32_MAX || d.status != BS_OK ||
            d.kind != (write ? BS_DECISION_DENY : BS_DECISION_ALLOW) ||
            !d.has_policy || d.policy != 0 || d.failed_count != write ||
            d.arena_peak == 0 || d.arena_peak > CAPACITY ||
            atomic_load(&traffic_error)) {
          break;
        }
        if (i >= WARMUP) {
          t->overlap += next != prior;
          t->us[i - WARMUP] = (uint32_t)duration;
          if (d.arena_peak > t->peak) {
            t->peak = d.arena_peak;
          }
        }
      }
      t->elapsed = esp_timer_get_time() - start;
      t->udp = atomic_load(&packets) - start_packets;
      t->minimum = heap_caps_get_minimum_free_size(CAPS);
      esp_err_t stopped = heap_caps_monitor_local_minimum_free_size_stop();
      t->ok = stopped == ESP_OK && i == WARMUP + COUNT;
    }
    heap_caps_free(arena);
    t->after = heap_caps_get_free_size(CAPS);
  }
  t->stack_free = (unsigned)uxTaskGetStackHighWaterMark(NULL);
  xTaskNotifyGive(coordinator);
  vTaskDelete(NULL);
}

/* One socket sends to itself via lwIP. Verify a sequence number on each
 * datagram. Bound receive time so a missing echo fails the run. */
static void traffic(void *arg) {
  (void)arg;
  struct sockaddr_in local = {.sin_family = AF_INET,
                              .sin_port = htons(39009),
                              .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
  struct timeval timeout = {.tv_sec = 1};
  int fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
  bool ok =
      fd >= 0 &&
      setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof timeout) == 0 &&
      bind(fd, (struct sockaddr *)&local, sizeof local) == 0;
  unsigned seq = 0;
  while (ok && ulTaskNotifyTake(pdTRUE, 1) == 0) {
    unsigned echo = 0;
    ++seq;
    ok = sendto(fd, &seq, sizeof seq, 0, (struct sockaddr *)&local,
                sizeof local) == (ssize_t)sizeof seq &&
         recv(fd, &echo, sizeof echo, 0) == (ssize_t)sizeof echo && echo == seq;
    if (ok) {
      atomic_store(&packets, seq);
    }
  }
  if (fd >= 0) {
    close(fd);
  }
  if (!ok) {
    atomic_store(&traffic_error, true);
    /* Keep this handle alive until the coordinator signals shutdown. */
    (void)ulTaskNotifyTake(pdTRUE, portMAX_DELAY);
  }
  xTaskNotifyGive(coordinator);
  vTaskDelete(NULL);
}

static void station_ready(void *arg, esp_event_base_t base, int32_t id,
                          void *data) {
  (void)arg;
  (void)base;
  (void)id;
  (void)data;
  xTaskNotifyGive(coordinator);
}

static void start_station(void) {
  ESP_ERROR_CHECK(esp_netif_init());
  ESP_ERROR_CHECK(esp_event_loop_create_default());
  ESP_ERROR_CHECK(esp_netif_create_default_wifi_sta() ? ESP_OK : ESP_FAIL);
  wifi_init_config_t config = WIFI_INIT_CONFIG_DEFAULT();
  config.nvs_enable = 0;
  ESP_ERROR_CHECK(esp_wifi_init(&config));
  ESP_ERROR_CHECK(esp_wifi_set_storage(WIFI_STORAGE_RAM));
  ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_STA));
  ESP_ERROR_CHECK(esp_event_handler_register(WIFI_EVENT, WIFI_EVENT_STA_START,
                                             station_ready, NULL));
  ESP_ERROR_CHECK(esp_wifi_start());
  ESP_ERROR_CHECK(ulTaskNotifyTake(pdTRUE, pdMS_TO_TICKS(10000)) == 1
                      ? ESP_OK
                      : ESP_ERR_TIMEOUT);
  ESP_ERROR_CHECK(esp_event_handler_unregister(WIFI_EVENT, WIFI_EVENT_STA_START,
                                               station_ready));
  vTaskDelay(pdMS_TO_TICKS(500));
}

static bool run_case(unsigned phase, unsigned token) {
  memset(&sample, 0, sizeof sample);
  sample.input = token ? bs_span_make(open_proof, sizeof open_proof)
                       : bs_span_make(sealed, sizeof sealed);
  if (xTaskCreate(measure, "decision", STACK_BYTES, &sample, 2, NULL) !=
          pdPASS ||
      ulTaskNotifyTake(pdTRUE, pdMS_TO_TICKS(180000)) != 1) {
    return false;
  }
  vTaskDelay(2);
  if (!sample.ok || (phase == 2U) != (sample.udp > 0) ||
      sample.stack_free == 0) {
    return false;
  }
  /* The output buffer belongs to app_main and is never on the worker stack.
   * Check every conversion before advancing. The host checks a CRC per case. */
  static char line[1152];
  int n = snprintf(line, sizeof line,
                   "BS09 CASE %u %u %zu %zu %zu %zu %zu %zu %u %u %u %" PRId64,
                   phase, token, sample.before, sample.reserved, sample.minimum,
                   sample.largest, sample.after, sample.peak, sample.stack_free,
                   sample.udp, sample.overlap, sample.elapsed);
  if (n <= 0 || (size_t)n >= sizeof line) {
    return false;
  }
  size_t used = (size_t)n;
  for (unsigned i = 0; i < COUNT; ++i) {
    n = snprintf(&line[used], sizeof line - used, " %" PRIu32, sample.us[i]);
    if (n <= 0 || (size_t)n >= sizeof line - used) {
      return false;
    }
    used += (size_t)n;
  }
  uint32_t crc = esp_rom_crc32_le(0, (const uint8_t *)line, (uint32_t)used);
  printf("%s %08" PRIx32 "\n", line, crc);
  return true;
}

void app_main(void) {
  coordinator = xTaskGetCurrentTaskHandle();
  vTaskDelay(pdMS_TO_TICKS(2000));
  const esp_app_desc_t *app = esp_app_get_description();
  printf("BS09 BEGIN %s %s ", PROFILE, BS_VERSION_STRING);
  for (size_t i = 0; i < sizeof app->app_elf_sha256; ++i) {
    printf("%02x", (unsigned)app->app_elf_sha256[i]);
  }
  puts("");
  TaskHandle_t udp = NULL;
  for (unsigned phase = 0; phase < 3; ++phase) {
    if (phase == 1) {
      start_station();
    } else if (phase == 2) {
      ESP_ERROR_CHECK(xTaskCreate(traffic, "loopback", 4096, NULL, 3, &udp) ==
                              pdPASS
                          ? ESP_OK
                          : ESP_ERR_NO_MEM);
      vTaskDelay(pdMS_TO_TICKS(200));
      ESP_ERROR_CHECK(atomic_load(&packets) != 0 ? ESP_OK : ESP_FAIL);
    }
    for (unsigned i = 0; i < 2; ++i) {
      ESP_ERROR_CHECK(run_case(phase, (phase + i) % 2U) ? ESP_OK : ESP_FAIL);
    }
  }
  xTaskNotifyGive(udp);
  ESP_ERROR_CHECK(ulTaskNotifyTake(pdTRUE, pdMS_TO_TICKS(5000)) == 1 &&
                          !atomic_load(&traffic_error)
                      ? ESP_OK
                      : ESP_FAIL);
  ESP_ERROR_CHECK(esp_wifi_stop());
  ESP_ERROR_CHECK(esp_wifi_deinit());
  puts("BS09 END");
}
