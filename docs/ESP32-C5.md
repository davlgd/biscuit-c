# ESP32-C5 measurements for 0.9.0

## Choosing a profile

On this board, full ref10 reduced median offline read latency by a factor of 35.1 for the sealed example and 31.0 for the open example compared with the default TweetNaCl implementation.

For the sealed example, compact ref10 came within 1% of full ref10 on median offline read latency and saved 29,584 bytes of application flash. For the open example, the same choice increased median offline read latency from 30.5 to 204.2 ms. Compact ref10 uses TweetNaCl for the key derivation required by an open proof.

Full ref10 costs 45,088 bytes of application flash over the default. See the [image sizes](./QUALIFICATION.md#090-esp32-c5-qualification) and [build flags](./MIGRATION.md#upgrade-from-070-to-080). Both ref10 builds use the 25/26-bit implementation here. They remain opt-in. These measurements do not establish equivalence of Ed25519 acceptance rules.

## Test conditions

One ESP32-C5HR8 revision 1.0 ran the full, compact and default images in that order on USB power. ESP-IDF 6.1.1 targeted 240 MHz with size optimization, a 100 Hz tick and external RAM disabled. The board has 16 MiB of flash. The bootloader used the configured 4 MiB layout. After the first installation only the application changed. All three builds used the same SDK configuration and partition table.

The [harness](../examples/esp32c5/README.md) applies the [tiny settings](./SAFETY.md#tiny-profile) to the public `test020_sealed.bc` and `test001_basic.bc` inputs from the [pinned specification](https://github.com/biscuit-auth/biscuit/tree/b3d3fe2d744ea8ee964ab0eba96dbc8c9bde1639/samples/current). Each case ran once with four warm-ups and 80 timed decisions. The worker checked all 1,440 measured decisions and 72 warm-ups. Reads allowed access and writes denied it on policy 0. The host verified each application identity, case order, checksums and counters with the [report tool](../examples/esp32c5/report.py).

## Per-call latency and available memory

Time columns are **microseconds** for `bs_verify_and_authorize`, including preemption. Each operation has 40 samples per row. The p95 is the 38th sorted sample. The one-tick delay before calls falls outside the timed interval. Stack and heap columns are free **bytes**. The worker has a fresh 16 KiB stack per row.

Offline precedes network initialization. Station starts Wi-Fi without associating. Loopback adds a higher-priority UDP task on the same core. Each phase runs both inputs, with the open input first in the station phase.

### Offline

| Profile | Proof | Read median | Read p95 | Write median | Write p95 | Stack free | Heap minimum |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Default | sealed | 1,147,510 | 1,147,519 | 1,147,509 | 1,147,513 | 10,592 | 219,232 |
| Default | open | 946,930 | 946,940 | 946,941 | 946,945 | 10,592 | 219,232 |
| Full | sealed | 32,683 | 32,683 | 32,686 | 32,686 | 10,976 | 219,232 |
| Full | open | 30,518 | 30,526 | 30,469 | 30,484 | 10,976 | 219,232 |
| Compact | sealed | 32,563 | 32,565 | 32,565.5 | 32,568 | 10,256 | 219,232 |
| Compact | open | 204,203 | 204,207 | 204,209 | 204,215 | 10,256 | 219,232 |

### Station

| Profile | Proof | Read median | Read p95 | Write median | Write p95 | Stack free | Heap minimum |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Default | sealed | 1,147,807.5 | 1,147,878 | 1,147,822.5 | 1,147,895 | 10,604 | 168,740 |
| Default | open | 947,313.5 | 947,379 | 947,339 | 947,352 | 10,604 | 168,556 |
| Full | sealed | 32,668 | 32,805 | 32,674 | 32,813 | 10,988 | 168,556 |
| Full | open | 30,516 | 30,526 | 30,482 | 30,491 | 10,988 | 168,740 |
| Compact | sealed | 32,562 | 32,680 | 32,562 | 32,669 | 10,268 | 168,740 |
| Compact | open | 204,209.5 | 204,550 | 204,209.5 | 204,547 | 10,268 | 168,556 |

### Loopback

| Profile | Proof | Read median | Read p95 | Write median | Write p95 | Stack free | Heap minimum |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Default | sealed | 1,177,688.5 | 1,177,795 | 1,177,641.5 | 1,177,834 | 10,600 | 163,928 |
| Default | open | 972,527 | 972,724 | 972,417 | 972,689 | 10,600 | 163,928 |
| Full | sealed | 36,308 | 36,329 | 36,319.5 | 36,338 | 10,984 | 163,928 |
| Full | open | 33,834.5 | 33,848 | 33,822.5 | 33,835 | 10,984 | 163,928 |
| Compact | sealed | 36,492 | 36,505 | 36,496 | 36,509 | 10,264 | 163,928 |
| Compact | open | 210,704 | 210,805 | 210,693.5 | 210,785 | 10,264 | 163,928 |

## Internal memory

| Phase | Before | Reserved | Largest block | After |
| --- | ---: | ---: | ---: | ---: |
| Offline | 252,020 | 219,248 | 188,416 | 252,020 |
| Station | 201,532–201,540 | 168,760–168,768 | 147,456 | 201,532–201,540 |
| Loopback | 196,956 | 164,184 | 147,456 | 196,956 |

Values are bytes of free internal 8-bit heap at each sampling point, shown as ranges across both inputs and all profiles. The worker stack is already allocated. “Reserved” measures what remains immediately after the 32,768-byte arena allocation. “Largest block” is measured at that point. The free count returned to the starting value after each release. The heap minimum above includes warm-ups and monitoring overhead. ESP-IDF sums region minima that can occur at different times.

The largest reservation inside the arena was 17,724 bytes in every case. This is part of the arena. The stack reading also includes the worker and instrumentation. Neither peak is a bound for other programs. Account separately for static storage, other tasks and the network stack.

## Concurrent traffic

| Profile | Datagrams, sealed | Datagrams, open |
| --- | ---: | ---: |
| Default | 9,439 | 7,839 |
| Full | 319 | 319 |
| Compact | 319 | 1,759 |

These are successful UDP loopback exchanges per series, including pauses. The counter advanced around each of the 80 timed calls in every loopback case. Longer series allow more exchanges. Only the local IP stack and scheduler were exercised. No access point, radio link, DNS or TLS was involved in the traffic.

The experiment covers one board, one run per image and two tokens. It cannot establish worst-case latency, production throughput or long-term memory behavior. Recheck the target firmware with its own inputs and network load.
