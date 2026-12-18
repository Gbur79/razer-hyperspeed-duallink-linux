# Razer HyperSpeed DualLink Multi-Device Protocol & Linux `hidraw` Reference

> **Purpose:** Clean-room protocol specification, verified packet captures, Linux `sysfs`/`hidraw` topology, least-privilege `udev` rule, and standalone Python reader for querying secondary wireless peripherals paired to a **Razer HyperSpeed Multi-Device Dongle** on Linux.
>
> **Target Audience:** OpenRazer contributors, Linux HID/kernel driver developers, and userspace peripheral tool authors.
>
> **Related Upstream Issues:** [`openrazer/openrazer#1892`](https://github.com/openrazer/openrazer/issues/1892), [`#2801`](https://github.com/openrazer/openrazer/issues/2801), [`#3022`](https://github.com/openrazer/openrazer/issues/3022)

---

## Quick Start (Userspace PoC)

1. Install the interface-pinned `udev` rule (`65-razer-hyperspeed-uaccess.rules`, see Section 2.3):
   ```bash
   # If upgrading from the earlier 60- rule, remove it first:
   # sudo rm -f /etc/udev/rules.d/60-razer-hyperspeed-uaccess.rules
   sudo install -Dm644 65-razer-hyperspeed-uaccess.rules /etc/udev/rules.d/65-razer-hyperspeed-uaccess.rules
   sudo udevadm control --reload-rules && sudo udevadm trigger --subsystem-match=hidraw
   ```
2. Run the read-only Python probe (`razer_duallink_probe.py`, standard library only):
   ```bash
   python3 razer_duallink_probe.py
   ```

---

## 1. Executive Summary

When a Razer HyperSpeed Multi-Device dongle (e.g., Razer DeathStalker V2 Pro Wireless Receiver, `VID 0x1532`, `PID 0x0290`) has a secondary wireless peripheral paired to it (e.g., Razer DeathAdder V3 Pro, wireless `PID 0x00B7`), USB enumeration exposes **only the dongle's own VID/PID (`1532:0290`)**. Standard Linux input drivers handle keystrokes and pointer motion for both peripherals, but OpenRazer and generic USB tools only see the primary keyboard.

**Core Findings:**
1. **Dynamic Discovery (`0x00 / 0xBF` & `0x00 / 0xC5`):** Razer devices do not report human-readable model names over HID. Instead, the host queries the dongle via Razer Protocol 2.5 Feature Reports on USB interface `2` (`bInterfaceNumber == "02"`) to retrieve the **16-bit big-endian USB Product IDs** and live connection states of all paired slots from dongle NVRAM.
2. **Bit-7 `transaction_id` Routing:** Individual commands (`GET_BATTERY`, `GET_SERIAL`, `GET_POLLING_RATE`, `GET_DPI_XY`, etc.) are routed to the primary keyboard or the paired secondary mouse using **bit 7 (`0x80`) of `transaction_id` (frame byte `[1]`)**:
   * **Master / Keyboard:** `0x80 | (seq % 31)` (`0x80..0x9E`; static/legacy slot `0x9F`)
   * **Slave / Paired Mouse:** `seq % 31` (`0x00..0x1E`; static/legacy slot `0x1F`)
3. **Sleep / Power-Off Safety & Passive Wake Detection:** `0x00 / 0xBF` reads paired state directly from dongle NVRAM even when peripherals are asleep or switched off (`status == 0`), avoiding unnecessary RF wakeups and distinguishing offline/asleep devices from `0%` battery. Polling `0x00 / 0xBF` (e.g., every `60 s`) does **not** reset hardware idle countdowns and tracks sleep/wake transitions for **both** the primary keyboard (`0x0290`) and paired secondary mouse (`0x00B7`), with `0x07 / 0x80` battery telemetry settling immediately (`~26 ms`) on wake.

---

## 2. Linux USB / HID Topology & Least-Privilege `udev` Rule

### 2.1 Interface Layout (`1532:0290`)
Verified on Linux via `/sys/class/hidraw/hidraw*/device/../{bInterfaceNumber,bInterfaceClass,bInterfaceProtocol}`:

| `bInterfaceNumber` | `bInterfaceClass` | `bInterfaceProtocol` | Role |
|---|---|---|---|
| `00` | `03` (HID) | `01` (Boot Keyboard) | Keyboard / input HID |
| `01` | `03` (HID) | `01` (Boot Keyboard) | Keyboard / input HID |
| **`02`** | `03` (HID) | **`02` (Mouse / Control)** | **Razer Protocol 2.5 Feature Report control endpoint (`MI_02`)** |
| `03` | `03` (HID) | `01` | Consumer / vendor HID |
| `04` | `03` (HID) | `01` | Vendor HID |

### 2.2 Dynamic `hidraw` Discovery
Never hardcode `/dev/hidraw2`—hotplugging or moving the dongle between machines shifts `hidraw` indices. Resolve dynamically by scanning `/sys/class/hidraw/hidraw*/`:
1. Match parent USB device `idVendor == 1532` and `idProduct == 0290` (or supported HyperSpeed receiver PID).
2. Match parent USB interface `bInterfaceNumber == "02"` (and `bInterfaceProtocol != "01"`).

### 2.3 Least-Privilege `udev` Rule (Keylogger Prevention)
**Security Warning:** Never grant `TAG+="uaccess"` or `MODE="0666"` broadly to all `hidraw` nodes of Razer USB devices, as that exposes the raw keyboard input interfaces (`00`/`01`/`03`/`04`) to unprivileged desktop processes. Pin strictly to control interface `02` using `ENV{ID_USB_*}` properties (see [`65-razer-hyperspeed-uaccess.rules`](65-razer-hyperspeed-uaccess.rules)):

```udev
ACTION=="add|change", SUBSYSTEM=="hidraw", ENV{ID_USB_VENDOR_ID}=="1532", ENV{ID_USB_MODEL_ID}=="0290|0292|00b6|00b7", ENV{ID_USB_INTERFACE_NUM}=="02", TAG+="uaccess"
```

* **Why `65-` + `ENV{ID_USB_*}` instead of `60-` + `ATTRS{...}`:**
  * In `udev`, `ATTRS{idVendor}`/`ATTRS{idProduct}` belong to the parent `usb_device`, whereas `ATTRS{bInterfaceNumber}` belongs to `usb_interface`—mixing `ATTRS{}` keys from two different parent sysfs devices in one rule does not match reliably.
  * Ordering at `65-` ensures `60-usb_id.rules` has already populated `ID_USB_VENDOR_ID`, `ID_USB_MODEL_ID`, and `ID_USB_INTERFACE_NUM`.
  * Interface `02` is both the raw mouse HID interface and the Razer Protocol 2.5 feature-report command surface, so covering wireless (`0290`, `00b7`) and wired (`0292`, `00b6`) PIDs allows seamless wired/wireless telemetry fallback.

---

## 3. Transport Layer: Razer Protocol 2.5 (90-Byte Feature Reports)

### 3.1 Linux `hidraw` vs USB Control Transfers
* **USB Control OUT (`SET_REPORT`):** `bmRequestType=0x21`, `bRequest=0x09`, `wValue=0x0300`, `wIndex=2`, `wLength=90`
* **USB Control IN (`GET_REPORT`):** `bmRequestType=0xA1`, `bRequest=0x01`, `wValue=0x0300`, `wIndex=2`, `wLength=90`
* **Linux `hidraw` (`ioctl`):** Uses a **91-byte** buffer (`[0x00]` Report ID prefix + **90-byte** Razer report `frame[0..90]`):
  * `HIDIOCSFEATURE(91)` = `0xC05B4806`
  * `HIDIOCGFEATURE(91)` = `0xC05B4807`

### 3.2 90-Byte Frame Layout (`frame[0..90]`)

| Offset | Size | Field | Description |
|---|---|---|---|
| `0` | 1 | `status` | Request: `0x00`. Response: see Section 3.3 |
| `1` | 1 | `transaction_id` | Routes between Master (`0x80..0x9F`) and Slave (`0x00..0x1F`) |
| `2..3` | 2 | `remaining_packets` | `0x00, 0x00` (big-endian) |
| `4` | 1 | `protocol_type` | `0x00` |
| `5` | 1 | `data_size` | Payload byte count (`0..80`) |
| `6` | 1 | `command_class` | Command class ID |
| `7` | 1 | `command_id` | Command ID (bit 7 = `1` typically `GET`, `0` typically `SET`) |
| `8..87` | 80 | `arguments` | Zero-padded argument/response payload |
| `88` | 1 | `crc` | XOR of bytes `2..87` inclusive: `XOR(frame[2..88])` |
| `89` | 1 | `reserved` | `0x00` |

### 3.3 Response Validation & Status Codes (`frame[0]`)
Before accepting any `GET_REPORT` response, validate:
1. `resp[1] == req[1]` (`transaction_id` match)
2. `resp[6] == req[6]` and `resp[7] == req[7]` (`command_class` and `command_id` match)
3. `resp[88] == XOR(resp[2..88])` (valid CRC)

| `resp[0]` | Meaning | Recommended Handling |
|---|---|---|
| `0x00` | `NEW` (not processed yet) | Retry / resend command |
| `0x01` | `BUSY` (also returned when paired mouse is physically OFF) | Wait `25 ms` and poll `GET_REPORT` up to bounded limit |
| `0x02` | **`SUCCESS`** | Valid reply; payload is `resp[8 : 8 + resp[5]]` |
| `0x03` | `FAILED` | Resend command (bounded retry) |
| `0x04` | `TIMEOUT` | Device asleep / RF unreachable |
| `0x05` | `NOT_SUPPORTED` | Do not retry |

### 3.4 Timing & Concurrency
* **Pacing:** Wait **`25 ms`** between `SET_REPORT` and `GET_REPORT`, and **`25 ms`** between `BUSY (0x01)` polls.
* **Mandatory Dongle Serialization:** Keyboard and paired mouse share **one** physical USB control endpoint and half-duplex response slot. All callers querying the dongle must hold a shared lock (e.g., `flock` in userspace or `device->lock` in kernel space).
* **OpenRazer (`razerkbd`) Coexistence:** When `openrazer-daemon` is running, prefer reading keyboard telemetry from OpenRazer `sysfs` (`/sys/bus/hid/drivers/razerkbd/0003:1532:0290.*/`) and only query `hidraw` for DualLink discovery / secondary mouse commands, with echo validation + bounded retries on `BUSY`/mismatch in case `openrazer-daemon` polls concurrently:
  * **Check `0x00 / 0xBF` first:** Reading `razerkbd/charge_level` issues an uncoordinated USB `tx = 0x9F` `GET_BATTERY` transfer directly to the dongle; always query `0x00 / 0xBF` under `flock` *first* and gate `razerkbd` sysfs reads behind `primary_connected == true` so a sleeping keyboard is not probed when a secondary device wakes.
  * **Avoid polling `razerkbd/device_serial`:** In OpenRazer `razerkbd_driver.c` (`3.12.4`), `razer_attr_read_device_serial` hardcodes `transaction_id = 0xFF` without checking `response.status`, returning empty strings (`~82%` failure rate in `50`-read testing) while injecting wrong-`tx` frames onto the shared dongle. Key persistent caches by `(vid, pid)` or query `0x00 / 0x82` over locked `hidraw`.
  * **Avoid `600 s` harmonic phase-lock:** `openrazer-daemon` defaults to `battery_notifier_freq = 600` (`600 s`). Userspace full-poll loops on a fixed `600 s` timer can stay phase-locked with `openrazer-daemon` sysfs bursts; use a non-harmonic full interval (e.g., `613 s`) and tolerate a single transient miss when `0x00 / 0xBF` still reports `connected == true`.

---

## 4. DualLink `transaction_id` Routing (`frame[1]`)

| Target | `transaction_id` Formula | Effective Range | Bit 7 (`0x80`) |
|---|---|---|---|
| **Master / Primary (Keyboard)** | `0x80 \| (seq % 31)` | `0x80..0x9E` *(static/legacy: `0x9F`)* | **Set (`1`)** |
| **Slave / Secondary / Wired USB** | `seq % 31` | `0x00..0x1E` *(static/legacy: `0x1F`)* | **Cleared (`0`)** |

* Increment `seq` (`0..30` wrapping) on every request so stale responses in the dongle buffer cannot match `resp[1] == req[1]`.
* *Wired USB mode (`0x0292`, `0x00B6`) & standalone single-device receivers:* `0x00/0xBF` (`GET_MULTIDEVICE_STATUS_V2`) is DualLink-dongle-specific and is **not** required/supported on wired nodes. Query `0x07/0x80` (`GET_BATTERY`) and `0x07/0x84` (`GET_CHARGING`) directly using legacy `tx = 0x1F` (or read OpenRazer `razerkbd`/`razermouse` sysfs when bound).
* *Exception:* Pairing-mode commands (`0x00/0x41` and `0x00/0x46`) invert bit 7.

---

## 5. Protocol Commands Reference

### 5.1 DualLink Discovery & Primary Device Identification

| Command | `[size, class, id]` | `tx_id` | Request Args | Response Payload |
|---|---|---|---|---|
| `GET_MULTIDEVICE_STATUS_V2` | `[0x50, 0x00, 0xBF]` (`crc=0xEF`) | Master (`0x80..0x9F`) | 80 zero bytes | `frame[8]`: `count` (`N`, clamp `<= min(26, (data_size - 1) / 3)`); then `3B` entries at `frame[9..]`: `[status (0=asleep/off, 1=connected), pid_hi, pid_lo]` |
| `GET_MULTIDEVICE_PRIMARY` | `[0x03, 0x00, 0xC5]` (`crc=0xC6`) | Master (`0x80..0x9F`) | 3 zero bytes | `frame[8]`: `type` (`0=Reserved, 1=Mouse, 2=Keyboard, 3=Headset, 4..7=GameController1..4`); `frame[9..11]`: `uint16 BE productId` |

**Secondary Device Resolution & Mixed-Mode Deduplication:**
1. Probe any direct wired Razer PIDs (`0x0292`, `0x00B6`) via OpenRazer `razerkbd`/`razermouse` sysfs or direct `tx = 0x1F` `hidraw` queries (skipping `0x00/0xBF`).
2. On DualLink dongles (`0x0290`), query `0x00/0xBF` -> list of `(connected: bool, pid: u16)`.
3. Query `0x00/0xC5` -> `(primary_type, primary_pid)` (if `0x05` Not Supported, fall back to USB `sysfs idProduct`).
4. Secondary paired devices = entries where `entry.pid != primary.pid`.
5. **Mixed-Mode Ghost Deduplication:** When a device is plugged in via wired USB (`0x0292` or `0x00B6`) while the `0x0290` dongle remains connected, `0x00/0xBF` continues reporting its wireless sibling (`0x0290` or `0x00B7`) as `status == 0` (`OFFLINE / ASLEEP`). Tools should deduplicate offline wireless entries whose wired sibling (`0x0292 -> 0x0290`, `0x00B6 -> 0x00B7`) is actively reporting over USB.
6. **Sleep/Off Gate:** Only issue slave RF queries (`0x00..0x1F`) when `0x00/0xBF` reports `connected == true` (`status == 1`).

### 5.2 Per-Device Identification, Power & Telemetry Commands

All commands below work on **either** Master (`0x80..0x9F`) or Slave (`0x00..0x1F`, requires mouse awake):

| Command | `[size, class, id]` | Request Args | Response Payload (in `frame[8..]`) |
|---|---|---|---|
| `GET_FIRMWARE` | `[0x02, 0x00, 0x81]` | `00 00` | `frame[8]`: major, `frame[9]`: minor |
| `GET_SERIAL` | `[0x16, 0x00, 0x82]` | 22 zero bytes | Null-terminated ASCII serial string (`frame[8..30]`) |
| `GET_POLLING_RATE` | `[0x01, 0x00, 0x85]` | `00` | `frame[8]`: `1`=1000Hz, `2`=500Hz, `3`=333Hz, `4`=250Hz, `5`=200Hz, `8`=125Hz, `10`=100Hz |
| `GET_HS_POLLING_RATE` | `[0x02, 0x00, 0xC0]` | `arg[0]=0x00` | `frame[9]`: high-speed polling enum (up to 8000 Hz on HyperPolling receivers) |
| `GET_DPI_XY` | `[0x07, 0x04, 0x85]` | `00..` | `u16 BE [frame[9], frame[10]]` (DPI X), `[frame[11], frame[12]]` (DPI Y) |
| `GET_DPI_STAGES` | `[0x50, 0x04, 0x86]` | `arg[0]=0x01` (varstore) | Active stage + stage list (`7` bytes per stage starting at `frame[11]` / `data[3]`) |
| `GET_BATTERY` | `[0x02, 0x07, 0x80]` | `arg[0]=0x00` | `frame[8]`: batteryId, `frame[9]`: raw `0..=255` (`round(raw * 100 / 255)`) |
| `GET_LOW_BATT_THRESHOLD` | `[0x01, 0x07, 0x82]` | `00` | `frame[8]`: raw `0..=255` (`0xff` sentinel on some keyboards) |
| `GET_IDLE_TIMER` | `[0x02, 0x07, 0x83]` | `00 00` | `u16 BE [frame[8], frame[9]]` (idle timeout in seconds) |
| `GET_CHARGING` | `[0x02, 0x07, 0x84]` | `arg[0]=0x00` | `frame[8]`: batteryId, `frame[9]`: `0` (not charging) / `1` (charging) |

### 5.3 Asynchronous HID Wake / Connect Notification
When a paired secondary device connects or wakes from sleep, the dongle emits a 16-byte HID event:
```text
[0x09, 0x35, 0x03, <device_type>, <pid_hi>, <pid_lo>, 0x00, ...]
```
Observed for DeathAdder V3 Pro (`0x00B7`, Mouse `0x01`):
```text
09 35 03 01 00 B7 00 00 00 00 00 00 00 00 00 00
```
*(Polling `0x00/0xBF` is simpler on startup because it works even if the mouse woke before the tool started.)*

### 5.4 Write (`SET_*`) Safety Note
Commands with `cmd_id < 0x80` mutate hardware state (e.g., `0x04/0x05` DPI, `0x00/0x05` polling rate). If implementing dynamic profile switching (e.g., GameMode triggers):
* Prefer `NOSTORE (0x00)` RAM-only writes where supported (such as `0x04/0x05` DPI) to avoid NVRAM/flash wear (`0x00/0x05` polling rate does not take a store byte).
* Gate writes on `0x00/0xBF` reporting `status == 1` (connected/awake).

---

## 6. Ground-Truth Packet Captures & Linux Test Vectors

### Vector A: `0x00 / 0xBF` (`Get Multiple Device Wireless Connection Status V2`)
* **TX (90 bytes):**
  ```text
  00 92 00 00 00 50 00 BF [80 x 00] EF 00
  ```
* **RX (90 bytes):**
  ```text
  02 92 00 00 00 50 00 BF 02 00 00 B7 01 02 90 [73 x 00] C9 00
  ```
* **CRC:** TX `0x50 ^ 0x00 ^ 0xBF = 0xEF`; RX `0x50 ^ 0x00 ^ 0xBF ^ 0x02 ^ 0x00 ^ 0x00 ^ 0xB7 ^ 0x01 ^ 0x02 ^ 0x90 = 0xC9`.
* **Decoded:** `deviceCount = 2` -> `0x00B7` (`status=0` asleep/disconnected), `0x0290` (`status=1` connected).

### Vector B: `0x00 / 0xC5` (`Get Multiple Device Primary Device`)
* **TX (90 bytes):**
  ```text
  00 93 00 00 00 03 00 C5 [80 x 00] C6 00
  ```
* **RX (90 bytes):**
  ```text
  02 93 00 00 00 03 00 C5 02 02 90 [77 x 00] 56 00
  ```
* **CRC:** TX `0x03 ^ 0x00 ^ 0xC5 = 0xC6`; RX `0x03 ^ 0x00 ^ 0xC5 ^ 0x02 ^ 0x02 ^ 0x90 = 0x56`.
* **Decoded:** `type = 2` (`Keyboard`), `productId = 0x0290`.

### Observed Linux `/dev/hidraw` Responses (`1532:0290`, Interface `02`)
* **Mouse awake:**
  * `tx=0x9f` (Keyboard): `status=0x02`, `fw=v1.05`, `polling=0x01 (1000 Hz)`, `idle=900 s`, `battery=159/255 (62%)`, `charging=0`
  * `tx=0x1f` (Mouse): `status=0x02`, `fw=v2.01`, `polling=0x02 (500 Hz)`, `dpi=800x800`, `idle=300 s`, `low_batt=0x55`, `battery=255/255 (100%)`, `charging=0`
* **Mouse physically switched OFF:**
  * `tx=0x1f` returns `status=0x01` (`BUSY`), empty `serial`, `fw=v0.0`, `battery=0/255` (`0x00/0xBF` still returns `0x00B7` with `status=0`).
* **Idle Sleep & Wake Timing (`60 s` `0x00/0xBF` heartbeat over `1050 s` zero-input):**
  * `+300.8 s`: `0x00/0xBF` transitions `0x00B7` `connected: true -> false` (matching mouse `300 s` idle timer).
  * `+902.4 s`: `0x00/0xBF` transitions `0x0290` `connected: true -> false` (matching keyboard `900 s` idle timer and `razerkbd/charge_level == 0`), proving `60 s` `0x00/0xBF` polls do not reset idle timers.
  * **Wake settle:** Upon `0x00/0xBF` flipping `false -> true` on input, `0x07/0x80` (`GET_BATTERY`) returned `status=0x02` at `+26 ms` with no settle delay required.

---

## 7. PID-to-Name Resolution on Linux

| PID (Hex) | Category | Model Name | Mode |
|---|---|---|---|
| `0x00B6` | Mouse | Razer DeathAdder V3 Pro | Wired |
| `0x00B7` | Mouse | Razer DeathAdder V3 Pro | Wireless / DualLink |
| `0x0290` | Keyboard | Razer DeathStalker V2 Pro | Wireless Dongle |
| `0x0291` | Keyboard | Razer DeathStalker V2 Pro | Bluetooth |
| `0x0292` | Keyboard | Razer DeathStalker V2 Pro | Wired |

**Important Linux Note:** On Arch/EndeavourOS, `/usr/share/hwdata/usb.ids` does not currently list newer PIDs like `0x00B7` or `0x0290` under vendor `1532`. Tools should check a local/user override or built-in HyperSpeed PID map first, then fall back to `/usr/share/hwdata/usb.ids`, and finally `"Razer <Type> (0xXXXX)"`.

---

## 8. License

MIT License — see [`LICENSE`](LICENSE). Published by `Gbur79`.
