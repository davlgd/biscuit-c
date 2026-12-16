# ESP32-C5 qualification harness

This example measures end-to-end Biscuit authorization in three standalone builds. ESP-IDF and Python are build tools for the example. Consumers still need only [biscuits.h](../../biscuits.h). The application does not associate with an access point, request credentials, start a public service or send network traffic outside the device.

## Build and validate the images

Use ESP-IDF 6.1.1 with the ESP32-C5 toolchain, an initialized [specification submodule](../../CONTRIBUTING.md#set-up-the-project) and a fresh checkout. From the repository root with the ESP-IDF environment active, run these checks.

```sh
make esp32c5
python3 examples/esp32c5/report.py
```

The [builder](./build.py) checks both public fixture digests and creates three independent projects in `build/esp32c5`. It copies the generated header, public inputs, source and configuration there. The second command checks the three manifests against the local artifacts and the embedded ELF identities. It requires the same SDK configuration and partition table for all profiles. The images can differ between machines or builds. Keep each manifest with its matching binary. Use a fresh build directory after configuration changes.

| Directory | Verification | Derivation of the open proof key |
| --- | --- | --- |
| `default` | TweetNaCl | TweetNaCl |
| `full` | ref10 25/26 | ref10 fixed-base table |
| `compact` | ref10 25/26 | TweetNaCl |

Each build uses `bs_limits_tiny()`, `BS_PARSE_SCRATCH=32`, `BS_RE_MAX_INSTS=64` and 32 KiB of internal byte-addressable heap per worker. See the [limits of the tiny profile](../../docs/SAFETY.md#tiny-profile). The code checks the target, CPU frequency, optimization mode, tick rate and disabled Wi-Fi NVS and PHY persistence. CI cross-compiles only. No build or report command accesses a serial port.

## Physical run

Use an authorized, dedicated ESP32-C5 board with a suitable antenna, a USB data cable and at least 4 MiB of compatible flash. The single-app configuration writes the bootloader, partition table and application. Existing firmware and partition mappings will be replaced. Do not use a device whose contents must be preserved. The harness needs no full-chip erase. Do not publish serial identifiers, MAC addresses or unrelated boot output.

1. Check the target, flash compatibility and serial port. Keep the same board and power supply for the three builds.
2. Use ESP-IDF to flash each prepared project on the selected port and capture its 115200 baud console from reset. For example, from `build/esp32c5/default`, use `idf.py -p "$PORT" flash monitor`. Save one complete session per profile. Use the manifests from the exact images flashed. Rebuilding can change their identities.
3. Save plain logs as `default.log`, `full.log` and `compact.log` in `build/esp32c5/logs`. Start at the `BS09 BEGIN` record and end with `BS09 END`. Discard a session if the device reset, printed an error or failed to finish. Never combine partial sessions.
4. From the repository root, validate the logs and write aggregates locally.

```sh
python3 examples/esp32c5/report.py --logs build/esp32c5/logs > build/esp32c5/results.json
```

The [decoder](./report.py) requires exactly six cases per image, in order, and 80 positive durations per case. It verifies checksums, identity and counter consistency. A checksum detects accidental corruption and provides no authentication. Run `make esp32c5-report-test` to exercise the parser with synthetic records.

## Measurement protocol

The [worker](./probe.c) runs at priority 2 with a fresh 16 KiB stack per case on the single-core target. Firmware uses size optimization, a fixed 240 MHz CPU frequency and a 100 Hz RTOS tick. It evaluates the public sealed and open examples in alternating order across the following phases.

1. **Offline** runs before initialization of Wi-Fi and the network stack.
2. **Station** runs after the driver reports station start and a 500 ms pause. The station does not join a network.
3. **Loopback** adds a priority 3 task with a 4 KiB stack. It sends a sequence number to its own IPv4 UDP socket at 127.0.0.1 and checks the reply. A missing reply or no progress during the series invalidates the run. This exercises lwIP and scheduling. It cannot characterize traffic over the radio, association, DNS, TLS or a production workload.

For each case, four warm-ups precede 40 reads and 40 writes in alternating order. Every decision must succeed on policy 0, allow reads with zero failed checks and deny writes with one failed check. The worker yields for one tick before each call. Individual times bracket only `bs_verify_and_authorize` using [esp_timer_get_time](https://docs.espressif.com/projects/esp-idf/en/stable/esp32c5/api-reference/system/esp_timer.html). Interrupts and preemption can affect them. Output and host aggregation happen later. The static samples array uses 320 bytes and the output buffer uses 1,152 bytes.

| Field | Interpretation |
| --- | --- |
| `read`, `write` | Median, nearest-rank p95 and maximum in microseconds per operation. |
| `elapsed_us`, `series_per_second` | Measured series including inter-call delays and checks. The rate is paced. |
| `before`, `reserved`, `after` | Free internal 8-bit heap in bytes before allocating the arena, just after allocation and after release. The worker still exists throughout. |
| `largest` | Largest allocatable internal 8-bit block just after allocation. |
| `minimum` | Local minimum during warm-up and sampling, including monitor overhead. ESP-IDF sums region minima that may occur at different times. |
| `peak` | Highest arena reservation within the measured calls. This is part of the allocated arena. |
| `stack_free` | Minimum unused worker stack in bytes up to the sample, including task setup and instrumentation. Do not add estimated library frames to the task stack. |
| `udp`, `overlap` | Verified datagrams during the measured series including pauses, and calls bracketed by a counter change. Zero overlap can coexist with loopback progress. |

Use the [ESP-IDF RAM guide](https://docs.espressif.com/projects/esp-idf/en/stable/esp32c5/api-guides/performance/ram-usage.html) and [heap API](https://docs.espressif.com/projects/esp-idf/en/stable/esp32c5/api-reference/system/mem_alloc.html) when interpreting memory. Neither the two public inputs nor the measured stack headroom establishes a safe bound for arbitrary programs.
