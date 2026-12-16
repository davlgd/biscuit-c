# Atelier Biscuit

Issue a Biscuit on your computer, delegate a subset of its rights and present a sealed copy to an ESP32-C5 over USB or a phone on the board's own Wi-Fi. The chip verifies the token and checks its own state before operating its temperature sensor. It measures **chip temperature**. It stores a count and the last sample in RAM. The two French interfaces use no remote assets.

**Use an isolated demonstration board and disposable grants.** The USB host is the administrator. Anyone on the computer with access to the bridge can issue grants or clear revocations. The phone page uses plain HTTP on a private access point. Anyone who obtains a grant can present it. A sealed copy prevents further delegation of that copy. It does not prevent copying, replay or use of the original. Never use these tokens, network settings or firmware in production.

## Try it

With a provisioned board, start [the local dashboard](http://127.0.0.1:8765/) from one terminal. Close other serial monitors. Use the exact address and one browser tab.

```sh
export PORT=/dev/cu.usbmodem101
build/atelier-venv/bin/python examples/atelier/demo.py --port "$PORT"
```

1. Select **Créer un parcours guidé**. The Rust issuer creates a new authority and five children. The tree shows parentage. Expand the blocks to see signed Datalog and the first ten hexadecimal characters of each block identifier.
2. Follow the ten actions. The team records a sample. Its reader fails to record and can read the unchanged count. A grant for the other station fails. The owner opens a 30-second window for the visitor. The board evaluates the window at request start using its monotonic clock. If you miss it, repeat the opening step.
3. Confirm revocation over USB. The reader inherits the revoked team block. A sibling that requires a saved sample still works. Reloading the page drops the in-memory tree and log. It leaves board state intact. The struck-through branches show revocations observed by this tab only.
4. Experiment with a new grant. Select any starting rights and choose **Émettre un Biscuit**. **Équipe** restricts the operation to read or record. Other children can require read-only use, a window, an existing measurement or station A or B. Restrictions accumulate. No child gains new rights.
5. **Sceller une copie** creates a final node. **Exporter** saves the selected token as base64url text. Keep open files private. A holder can delegate offline with the public verification key and the open token. **Importer** checks the token against this issuer and shows its blocks. Import parents first to link branches in the tree. Revoking a block also revokes every sealed copy with that block.

With RGB enabled, a successful read or opening flashes green. A saved sample flashes blue, a refusal or error red, and a revoked grant purple. The returned decision is authoritative. After a lost response check the count before trying a write again. The bridge never retries an action automatically.

## Use a phone without the computer

1. Select **Créer un QR de lecture seule** at the end of the tour. Alternatively, issue a new **read-only** grant and select **Partager sur téléphone**. Keep the two QR codes private. The first joins the WPA2 network. Stay connected when the phone reports no Internet.
2. Scan the second code in a browser. It opens `http://192.168.4.1/` with the sealed token in the URL fragment. The page removes that fragment and keeps the token in memory. Scanners and browsers may retain the original URL. If the code is too dense, transfer **Fichier scellé** privately, open the address manually and load the file.
3. Read, then try to record. The board should grant only the read. The page sends a sealed token with each operation. No account, upstream network or computer is required once the board has power and the phone has the grant.
4. To demonstrate persistence, revoke that branch over USB and try the same file again. Power the board independently, reconnect and reload the file. The revocation remains. Restarting clears the window and all measurements. **Maintenance → Effacer les révocations** requires typing `CLEAR` over the USB dashboard and makes previously revoked tokens eligible again. It also closes the window.

## Build from the repository root

Use a Unix host with Python 3.10 or later, Rust and Cargo, Clang, Make and the [project prerequisites](../../CONTRIBUTING.md). The host build uses the checked biscuit-auth 7.0.0 archive and its lockfile. Only this example uses Rust, Python and QR generation. The firmware verifies with the standard single header.

```sh
python3 -m venv build/atelier-venv
build/atelier-venv/bin/python -m pip install segno==1.6.6 pyserial==3.5
sh examples/atelier/issuer.sh
PATH="$PWD/build/atelier-venv/bin:$PATH" sh examples/atelier/test.sh
```

The test builds two C hosts with ASan and UBSan. They share the firmware's authorization code, with simulated peripherals, storage and clocks. It checks delegation with only the public key, file and QR generation, sealing, refusals, six blocks, persistence, full storage, sensor failures and both station names.

Activate ESP-IDF 6.1.1 and build for one station. Use `B` in place of `A` for the other station. Build and flash the same configuration before starting the bridge. The default leaves GPIOs alone. Set `STATION_RGB=ON` only for the [confirmed GPIO27 RGB wiring](../station/README.md#optional-on-board-rgb-feedback).

```sh
sh examples/atelier/build.sh A
```

**Keep the ignored build directory private.** It contains the issuer key, access point password and firmware. The issuer creates a local Ed25519 key once. Only its public key goes into the firmware alongside the demo network configuration. Rebuilding retains the key. `make clean` removes the entire directory including these settings and the Python environment. Starting from scratch rotates the issuer and password and requires reflashing. Old grants then fail verification. Flashing does not clear the revocation partition.

### Install on a dedicated ESP32-C5

Use the native USB Serial/JTAG connector, at least 4 MiB of compatible flash and an authorized board whose existing firmware can be replaced. This layout uses a 2 MiB app partition at `0x10000` and reserves 24 KiB at `0x300000` for a dedicated NVS partition. Confirm the latter is unused before the first installation. Adjust the port to match the board. The following commands verify the chip and compare the reserved area against erased flash without writing it. Skip the blank check only on an existing Atelier installation with this layout.

```sh
export PORT=/dev/cu.usbmodem101
python -m esptool --chip esp32c5 --port "$PORT" flash-id
python -c 'from pathlib import Path; Path("build/atelier/blank.bin").write_bytes(b"\xff" * 0x6000)'
python -m esptool --chip esp32c5 --port "$PORT" verify-flash 0x300000 build/atelier/blank.bin
```

Stop on any mismatch. This replaces the bootloader, partition table and application. It needs no full erase.

```sh
(cd build/atelier/idf && python -m esptool --chip esp32c5 --port "$PORT" write-flash @flash_args)
```

## Boundaries and checks

- The authority signs `right` facts. The board selects one of three fixed policies and adds typed facts for `station`, `operation`, `saved` and `window`. Only a successful allow decision can operate the sensor or change the window. Only sealed Ed25519 tokens from the configured root are accepted. External signers are disabled.
- A single mutex serializes the HTTP and USB tasks. The 32 KiB arena is allocated once. The device limits requests to 2,048 base64url characters, 1,536 decoded bytes and six total blocks. These are upper limits. Evaluation may exhaust an independent pool sooner. Authorization timing and arena peak exclude initial decoding, framing, storage and network processing. The stack figure is the executing task's minimum remaining stack, in bytes.
- USB revocation verifies the chain and copies the last signed block's full identifier. Up to 16 identifiers survive reboot on **that board**. Duplicates consume no extra slot. A full list rejects new entries. A failed write blocks normal operations until successful clearing or a restart with readable storage. This demo assumes trusted physical storage and does not protect against erasure or rollback.
- **Maintenance → Lire par HTTP interne** performs a read through the board's loopback HTTP server. This checks the handler without switching the computer's network. Wi-Fi association and QR scanning require an actual phone. The [original USB station](../station/README.md) remains available separately with fixed public fixtures.
