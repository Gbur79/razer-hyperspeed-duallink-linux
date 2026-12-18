#!/usr/bin/env python3
"""Read-only Razer HyperSpeed DualLink battery/telemetry reader via Linux hidraw."""

import fcntl
import glob
import os
import time
from dataclasses import dataclass
from typing import Dict, List, Tuple

RAZER_VID = "1532"
STATUS_BUSY = 0x01
STATUS_SUCCESS = 0x02
STATUS_NOT_SUPPORTED = 0x05

DEVICE_TYPES: Dict[int, str] = {
    0: "Reserved",
    1: "Mouse",
    2: "Keyboard",
    3: "Headset",
    4: "GameController1",
    5: "GameController2",
    6: "GameController3",
    7: "GameController4",
}

KNOWN_PIDS: Dict[int, str] = {
    0x00B6: "Razer DeathAdder V3 Pro (Wired)",
    0x00B7: "Razer DeathAdder V3 Pro",
    0x0290: "Razer DeathStalker V2 Pro (Dongle)",
    0x0291: "Razer DeathStalker V2 Pro (Bluetooth)",
    0x0292: "Razer DeathStalker V2 Pro (Wired)",
}

WIRED_TO_WIRELESS_SIBLING: Dict[int, int] = {
    0x00B6: 0x00B7,
    0x0292: 0x0290,
}

LEGACY_DIRECT_TX = 0x1F

POLLING_HZ: Dict[int, int] = {
    1: 1000,
    2: 500,
    3: 333,
    4: 250,
    5: 200,
    8: 125,
    10: 100,
}


def _ioc(direction: int, type_char: str, nr: int, size: int) -> int:
    return (direction << 30) | (size << 16) | (ord(type_char) << 8) | nr


HIDIOCSFEATURE_91 = _ioc(3, "H", 0x06, 91)
HIDIOCGFEATURE_91 = _ioc(3, "H", 0x07, 91)


def compute_crc(frame_90: bytes) -> int:
    crc = 0
    for b in frame_90[2:88]:
        crc ^= b
    return crc


def build_frame(tx_id: int, data_size: int, cmd_class: int, cmd_id: int, args: bytes = b"") -> bytes:
    buf = bytearray(90)
    buf[1] = tx_id & 0xFF
    buf[5] = data_size & 0xFF
    buf[6] = cmd_class & 0xFF
    buf[7] = cmd_id & 0xFF
    n = min(len(args), data_size, 80)
    buf[8 : 8 + n] = args[:n]
    buf[88] = compute_crc(buf)
    return bytes(buf)


def find_razer_control_hidraw() -> List[Tuple[str, int]]:
    """Find /dev/hidraw* nodes for Razer VID 1532 on control interface 02."""
    matches: List[Tuple[str, int]] = []
    for sys_path in sorted(glob.glob("/sys/class/hidraw/hidraw*")):
        name = os.path.basename(sys_path)
        iface_dir = os.path.realpath(os.path.join(sys_path, "device", ".."))
        usb_dev_dir = os.path.realpath(os.path.join(iface_dir, ".."))
        try:
            with open(os.path.join(usb_dev_dir, "idVendor"), encoding="ascii") as f:
                vid = f.read().strip().lower()
            with open(os.path.join(usb_dev_dir, "idProduct"), encoding="ascii") as f:
                pid = int(f.read().strip(), 16)
            with open(os.path.join(iface_dir, "bInterfaceNumber"), encoding="ascii") as f:
                bnum = f.read().strip()
            with open(os.path.join(iface_dir, "bInterfaceProtocol"), encoding="ascii") as f:
                bproto = f.read().strip()
        except (OSError, ValueError):
            continue
        if vid == RAZER_VID and bnum == "02" and bproto != "01":
            dev_node = f"/dev/{name}"
            if os.path.exists(dev_node):
                matches.append((dev_node, pid))
    return matches


def send_cmd(
    fd: int,
    tx_id: int,
    data_size: int,
    cmd_class: int,
    cmd_id: int,
    args: bytes = b"",
    max_retry_out: int = 3,
    max_retry_in: int = 6,
) -> bytes:
    req = build_frame(tx_id, data_size, cmd_class, cmd_id, args)
    out_buf = bytearray(b"\x00" + req)
    for _ in range(max_retry_out):
        fcntl.ioctl(fd, HIDIOCSFEATURE_91, out_buf)
        time.sleep(0.025)
        for _ in range(max_retry_in):
            in_buf = bytearray(91)
            fcntl.ioctl(fd, HIDIOCGFEATURE_91, in_buf)
            resp = bytes(in_buf[1:91])
            if resp[1] != req[1] or resp[6] != req[6] or resp[7] != req[7]:
                break
            if resp[88] != compute_crc(resp):
                break
            if resp[0] == STATUS_SUCCESS:
                return resp
            if resp[0] == STATUS_BUSY:
                time.sleep(0.025)
                continue
            if resp[0] == STATUS_NOT_SUPPORTED:
                raise NotImplementedError(f"Command 0x{cmd_class:02X}/0x{cmd_id:02X} unsupported")
            break
        time.sleep(0.025)
    raise TimeoutError(f"Command 0x{cmd_class:02X}/0x{cmd_id:02X} failed/timed out")


@dataclass
class PairedEntry:
    pid: int
    connected: bool


def parse_multidevice_status(resp: bytes) -> List[PairedEntry]:
    data_size = min(resp[5], 80)
    data = resp[8 : 8 + data_size]
    if not data:
        return []
    max_entries = min(26, (len(data) - 1) // 3)
    count = min(data[0], max_entries)
    out: List[PairedEntry] = []
    for i in range(count):
        off = 1 + 3 * i
        out.append(PairedEntry(connected=(data[off] == 1), pid=(data[off + 1] << 8) | data[off + 2]))
    return out


def probe_direct_device(fd: int, pid: int, slot: str) -> None:
    name = KNOWN_PIDS.get(pid, f"Razer Device (0x{pid:04X})")
    try:
        bat = send_cmd(fd, LEGACY_DIRECT_TX, 0x02, 0x07, 0x80)
        pct = round(bat[9] * 100 / 255)
        chg = send_cmd(fd, LEGACY_DIRECT_TX, 0x02, 0x07, 0x84)
        print(f"  [{slot}] {name} (0x{pid:04X}): {pct}% (charging={bool(chg[9])})")
    except (NotImplementedError, TimeoutError, OSError) as exc:
        print(f"  [{slot}] {name} (0x{pid:04X}): telemetry unavailable ({exc})")


def main() -> None:
    nodes = find_razer_control_hidraw()
    if not nodes:
        print("No Razer control hidraw (interface 02) found.")
        return

    wired_nodes = [(p, pid) for p, pid in nodes if pid in WIRED_TO_WIRELESS_SIBLING]
    wireless_nodes = [(p, pid) for p, pid in nodes if pid not in WIRED_TO_WIRELESS_SIBLING]
    active_wired_siblings = {WIRED_TO_WIRELESS_SIBLING[pid] for _, pid in wired_nodes}

    for dev_path, pid in wired_nodes:
        print(f"=== {dev_path} (wired PID 0x{pid:04X}) ===")
        try:
            fd = os.open(dev_path, os.O_RDWR)
        except OSError as exc:
            print(f"  [Wired] cannot open {dev_path}: {exc}")
            continue
        try:
            probe_direct_device(fd, pid, "Wired")
        finally:
            os.close(fd)

    seq = 1
    for dev_path, dongle_pid in wireless_nodes:
        print(f"=== {dev_path} (dongle PID 0x{dongle_pid:04X}) ===")
        try:
            fd = os.open(dev_path, os.O_RDWR)
        except OSError as exc:
            print(f"  [Dongle] cannot open {dev_path}: {exc}")
            continue
        try:
            try:
                st_resp = send_cmd(fd, 0x80 | (seq % 31), 0x50, 0x00, 0xBF)
                seq += 1
                entries = parse_multidevice_status(st_resp)
            except (NotImplementedError, TimeoutError):
                probe_direct_device(fd, dongle_pid, "Direct")
                continue

            try:
                pr_resp = send_cmd(fd, 0x80 | (seq % 31), 0x03, 0x00, 0xC5)
                seq += 1
                primary_pid = (pr_resp[9] << 8) | pr_resp[10]
            except (NotImplementedError, TimeoutError):
                primary_pid = dongle_pid

            for e in entries:
                is_primary = e.pid == primary_pid
                slot = "Primary" if is_primary else "Secondary"
                name = KNOWN_PIDS.get(e.pid, f"Razer Device (0x{e.pid:04X})")
                if not e.connected:
                    if e.pid in active_wired_siblings:
                        print(f"  [{slot}] {name} (0x{e.pid:04X}): OFFLINE (wired USB sibling active)")
                    else:
                        print(f"  [{slot}] {name} (0x{e.pid:04X}): OFFLINE / ASLEEP")
                    continue

                tx = (0x80 | (seq % 31)) if is_primary else (seq % 31)
                seq += 1
                bat = send_cmd(fd, tx, 0x02, 0x07, 0x80)
                pct = round(bat[9] * 100 / 255)
                tx_chg = (0x80 | (seq % 31)) if is_primary else (seq % 31)
                seq += 1
                chg = send_cmd(fd, tx_chg, 0x02, 0x07, 0x84)
                print(f"  [{slot}] {name} (0x{e.pid:04X}): {pct}% (charging={bool(chg[9])})")
        finally:
            os.close(fd)


if __name__ == "__main__":
    main()
