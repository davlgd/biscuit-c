# A shared temperature station on ESP32-C5

Demonstrate how one Biscuit grant becomes progressively narrower. An operator lends a station to a team. The team shares readings with a reader, who can offer a visitor access during a short window. Each request sends a sealed token over USB. The ESP32-C5 verifies it, evaluates its checks and operates the chip temperature sensor. The board keeps a sample count and the last saved value in RAM. The sensor measures the chip, not room temperature.

**Use a dedicated demo board.** All four tokens are public, including the owner's. Anyone with the dashboard or sample files can exercise the owner's privileges. Never use these grants, the demo trust root or the local HTTP bridge for production. The example uses no Wi-Fi, accounts, remote assets or external crypto provider.

## Show the demo

If the firmware is already installed, activate the ESP-IDF Python environment with pySerial, choose the board's native USB Serial/JTAG port and start the dashboard from the repository root.

```sh
export PORT=/dev/cu.usbmodem101
python examples/station/demo.py --port "$PORT"
```

Open [the local dashboard](http://127.0.0.1:8765/) on the same computer. Use the exact loopback address. The page starts in French. Select EN for English. Use one tab and close other serial monitors.

1. In the guided tour, advance one action at a time. Read as the owner and record a sample as the team.
2. Try to record as the reader. A signed check prevents the write. Read with the same token to see the team's last sample and the unchanged count.
3. Read as the visitor with the window closed. Open it as the owner and retry with the **same visitor token** within 30 seconds. The chip supplies the time-dependent fact. If the window closes, the tour returns to the opening step.
4. Confirm revocation as the owner. Try the reader again, then read as the owner. The owner's grant still works.
5. In free mode select any token and any action, including actions it should fail. Expand the sealed token to inspect the Datalog source used to construct its blocks. Opening the window after revocation cannot restore the team.

To start over, stop the bridge with Ctrl-C, press RESET on the board, restart the bridge and reload the page. A reset clears the window, sample and revocation. A browser refresh alone leaves board state intact. If USB disconnects, check the port and restart the bridge. A lost response leaves the action's outcome unknown. Read the count before trying to record again.

## Install on a fresh board

Use ESP-IDF 6.1.1, an ESP32-C5 with at least 4 MiB of compatible flash and a USB data cable connected to the native USB port. No external sensor or GPIO wiring is required. From the repository root in an active IDF environment, build without connecting a board.

```sh
make station
```

Check the port and chip before writing. This command replaces the bootloader, partition table and application. Use it only on an authorized board whose existing firmware and data can be discarded. It does not require a full erase.

```sh
export PORT=/dev/cu.usbmodem101
(cd build/station/idf && python -m esptool --chip esp32c5 --port "$PORT" write-flash @flash_args)
```

Wait for startup, then follow [Show the demo](#show-the-demo).

## Optional on-board RGB feedback

The default image leaves the LED pin alone. Use the optional image only on boards with an addressable pixel wired to GPIO27 and no other device on that pin. The [ESP32-C5-DevKitC-1 guide](https://docs.espressif.com/projects/esp-dev-kits/en/latest/esp32c5/esp32-c5-devkitc-1/user_guide.html) documents this pin. The USB product name identifies the interface and cannot confirm the wiring. The tested board uses RGB byte order. A GRB pixel will swap red and green. Use the same installation precautions as above.

```sh
make station-rgb
(cd build/station/rgb && python -m esptool --chip esp32c5 --port "$PORT" write-flash @flash_args)
```

In free mode, try these actions on a freshly reset board. Allow about two seconds between actions.

| Token | Action | Expected feedback |
| --- | --- | --- |
| Reader | Record | Red for denial or error |
| Owner | Read | Green for success |
| Team | Record | Blue for a saved sample |
| Owner | Revoke team | Green for success |
| Reader | Read | Purple for a revoked token |

The indicator normally clears about 1.5 seconds after the last operation. USB remains authoritative. If the LED transport fails, the pixel may retain its previous color and updates stop until reset.

## What the board enforces

| Sealed token | Added block | Read | Record | Open window | Revoke team |
| --- | --- | --- | --- | --- | --- |
| Owner | Authority grants all four station actions | Yes | Yes | Yes | Yes |
| Team | Operation must be read or record | Yes | Yes | No | No |
| Reader | Operation must be read | Yes | No | No | No |
| Visitor | Window must be open | During window | No | No | No |

The [issuer](./issue.rs) creates one chain using Rust biscuit-auth 7.0.0 and seals a copy at each stage. The [four public samples](./web/tokens.json) are pre-issued. Selecting a token presents an existing grant. The browser does not sign tokens. The [board](./main/station.c) holds the [public verification key and the team block identifier](./main/public.h). It never receives a role name or a policy from the browser.

The [bridge](./demo.py) accepts a fixed operation and fixture name on the loopback interface. It sends a request identifier, operation and token bytes encoded as hex. The board selects fixed Datalog facts and an allow policy. For a read during the window these are

```text
resource("station");
operation("read");
window("open");
allow if right("station", "read");
```

The board samples its monotonic clock at admission. A window ends exactly 30 seconds after the opening decision. The dashboard countdown is an estimate based on the last response. The board supplies the team identifier as a revocation list entry after the owner revokes it. Every descendant contains that block. A protocol ping reports readiness and window and revocation state without returning sensor data.

Only a successful allow decision with policy 0 and zero failed checks can reach an action. Sensor failure preserves stored data. The log shows up to 12 requests, board verification and evaluation time excluding transport and sensor I/O, peak arena reservation and failed checks. A revoked token can be refused before any Datalog check runs.

The single task processes one frame at a time. It uses a 16 KiB stack, a 32 KiB reusable [tiny arena](../../docs/SAFETY.md#tiny-profile), a separate 768-byte token buffer and a limit of four blocks. The USB driver, frame buffer and SDK use additional memory. Full ref10 is enabled for this example. The library defaults are unchanged.

## Check the walkthrough

```sh
make station-test CC=clang
python examples/station/check.py --port "$PORT"
```

The first command runs host tests with ASan and UBSan, a controlled clock and a stub sensor. The second runs the [physical walkthrough](./check.py). Stop the bridge and reset the board first. This test takes over 30 seconds and leaves the branch revoked. Reset afterwards.

On one ESP32-C5HR8 the 39 physical decisions passed. Peak arena reservation was 17,940 bytes and at least 10,888 stack bytes remained at the sampling points. The host also checked the exclusive deadline at 29,999 and 30,000 milliseconds and a sensor failure. These examples cannot establish worst-case resource limits.

## Optional fixture renewal

The included samples require no Rust installation. To deliberately replace all four samples and the matching public material together, use Rust and Cargo from the repository root. This creates a fresh key in memory. Rebuild and reflash the board after changing the samples.

```sh
make samples-v7
mkdir -p build/station
tar -xzf build/biscuit-auth-7.0.0.crate -C build/station
cp examples/station/issue.rs build/station/biscuit-auth-7.0.0/issue.rs
printf '\n[[bin]]\nname="issue"\npath="issue.rs"\n' >> build/station/biscuit-auth-7.0.0/Cargo.toml
(cd examples/station && cargo run --locked --manifest-path ../../build/station/biscuit-auth-7.0.0/Cargo.toml --bin issue)
make station-test CC=clang
```
