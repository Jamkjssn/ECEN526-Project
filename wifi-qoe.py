#!/usr/bin/env python3

from scapy.all import (
    sniff,
    Dot11,
    Dot11Beacon,
    Dot11ProbeResp,
    Dot11Elt
)
from collections import defaultdict, deque
from evdev import InputDevice, list_devices, ecodes
import time
import threading
import subprocess
import curses
import string

# =========================
# Configuration
# =========================

INTERFACE = "wlan1mon"

CHANNELS = [1, 6, 11]
DWELL_TIME = 8            # Seconds per channel
PACKET_LIFE = 8           # Packet lifetime

PHY_RATE = 6_000_000      # Estimated PHY Rate, work more on this later if theres time

MAX_NETWORKS_DISPLAYED = 8 # Number of networks to put on display

# =========================
# Global State
# =========================

packets = defaultdict(deque)   # BSSID -> deque of packets
essids = {}                    # BSSID -> ESSID

lock = threading.Lock()        # Thread locking

#Value Initializations
current_channel = None
channel_index = 0
scan_enabled = True
touch_x = None
touch_y = None
touch_active = False
screen_width = 1
screen_height = 1

# =========================
# Touchscreen Handling
# =========================

def find_touchscreen():
    for path in list_devices():
        dev = InputDevice(path)
        if "FT5x06" in dev.name or "ft5x06" in dev.name:
            return dev
    raise RuntimeError("Touchscreen device not found")

def map_touch_to_screen(x, y, abs_x_max, abs_y_max):
    col = int(x / abs_x_max * (screen_width - 1))
    row = int(y / abs_y_max * (screen_height - 1))
    return col, row

def touchscreen_thread():
    global touch_x, touch_y, touch_active

    # Get touchscreen
    dev = find_touchscreen()
    dev.grab()

    abs_x_max = dev.absinfo(ecodes.ABS_MT_POSITION_X).max
    abs_y_max = dev.absinfo(ecodes.ABS_MT_POSITION_Y).max

    cur_x = cur_y = None

    # Event Handling
    for event in dev.read_loop():
        if event.type == ecodes.EV_ABS:
            if event.code == ecodes.ABS_MT_POSITION_X:
                cur_x = event.value
            elif event.code == ecodes.ABS_MT_POSITION_Y:
                cur_y = event.value

            if cur_x is not None and cur_y is not None:
                touch_x = cur_x
                touch_y = cur_y

        elif event.type == ecodes.EV_KEY:
            if event.code == ecodes.BTN_TOUCH:
                touch_active = event.value == 1  # 1 = down, 0 = up

                # Trigger click on finger release
                if event.value == 0 and touch_x is not None and touch_y is not None:
                    col, row = map_touch_to_screen(
                        touch_x, touch_y, abs_x_max, abs_y_max
                    )
                    with lock:
                        handle_click(col, row, get_button_locations(screen_height, screen_width))

        elif event.type == ecodes.EV_SYN:
            continue

def get_button_locations(height, width):
    y = height - 2
    tol = 1  # tolerance for touch detection
    buttons = {
        "Scan/Pause": {"x1": 2, "x2": 12, "y1": y- tol, "y2": y + tol},
        "Ch1": {"x1": width // 4 - 4, "x2": width // 4 + 4, "y1": y - tol, "y2": y + tol},
        "Ch6": {"x1": width // 2 - 4, "x2": width // 2 + 4, "y1": y - tol, "y2": y + tol},
        "Ch11": {"x1": 3 * width // 4 - 4, "x2": 3 * width // 4 + 4, "y1": y - tol, "y2": y + tol},
        "Shutdown": {"x1": width - 14, "x2": width - 2, "y1": y - tol, "y2": y + tol}
    }
    return buttons

def handle_click(x, y, regions):
    global scan_enabled, current_channel, channel_index
    
    for button, coords in regions.items():
        if coords["y1"] <= y <= coords["y2"] and coords["x1"] <= x <= coords["x2"]:
            if button == "Scan/Pause":
                scan_enabled = not scan_enabled
            elif button == "Ch1":
                current_channel = 1
                channel_index = 0
                scan_enabled = False
            elif button == "Ch6":
                current_channel = 6
                channel_index = 1
                scan_enabled = False
            elif button == "Ch11":
                current_channel = 11
                channel_index = 2
                scan_enabled = False
            elif button == "Shutdown":
                curses.endwin()
                subprocess.run(["shutdown", "now"])

# =========================
# Display/UI
# =========================

def sanitize_text(s):
    return "".join(c for c in s if c in string.printable and c != "\x00")

def ui_loop(stdscr):
    global current_channel, scan_enabled, screen_width, screen_height

    curses.curs_set(0)
    stdscr.nodelay(True)
    stdscr.timeout(200)
    stdscr.keypad(True)

    while True:
        screen_height, screen_width = stdscr.getmaxyx()

        HEADER_HEIGHT = 5
        FOOTER_HEIGHT = 2
        TABLE_HEIGHT = screen_height - HEADER_HEIGHT - FOOTER_HEIGHT

        # Compute metrics
        metrics = compute_metrics()

        sorted_items = sorted(
            metrics.items(),
            key=lambda x: x[1]["qoe"],
            reverse=True
        )

        # After sorting cut down to desired number of networks displayed
        visible_items = sorted_items[:min(MAX_NETWORKS_DISPLAYED, TABLE_HEIGHT)]

        # Erase Screen
        stdscr.erase()

        # Draw Header
        stdscr.addstr(0, 0, "Passive Wi-Fi QoE Monitor")
        stdscr.addstr(
            1, 0,
            f"Channel: {current_channel} | "
            f"Scan: {'ON' if scan_enabled else 'OFF'}"
        )
        stdscr.addstr(
            3, 0,
            f"{'ESSID':<22}  {'BSSID':<18}  {'QoE':>6}  {' RSSI':>9}  {'Pkt/s':>8}  {'Retry%':>8}  {'Util%':>8}"
        )
        stdscr.addstr(4, 0, "-" * (screen_width - 1))


        # Networks Table
        row = HEADER_HEIGHT
        for i, (bssid, m) in enumerate(visible_items):
            # Clean up and format fields
            essid = sanitize_text(m["essid"][:22]) if m["essid"] else "<hidden>"
            bssid = bssid if bssid else "<unknown>"
            qoe = f"{m['qoe']:.2f}"
            rssi = f"{m['rssi']:.1f}" if m["rssi"] is not None else "N/A"
            pps = f"{m['pps']:.1f}"
            retry = f"{m['retry_pct']:.2f}"
            util = f"{m['util'] * 100:.2f}"
            
            stdscr.addstr(
                row + i, 0,
                f"{essid:<22}  {bssid:<18}  {qoe:>6}  {rssi:>9}  {pps:>8}  {retry:>8}  {util:>8}"
            )

        # Buttons(Bottom row)
        button_row = screen_height - 2
        stdscr.addstr(button_row, 2, "[ SCAN/PAUSE ]")
        stdscr.addstr(button_row, screen_width // 4 - 4, "[ Ch1 ]")
        stdscr.addstr(button_row, screen_width // 2 - 4, "[ Ch6 ]")
        stdscr.addstr(button_row, 3 * screen_width // 4 - 4, "[ Ch11 ]")
        stdscr.addstr(button_row, screen_width - 14, "[ SHUTDOWN ]")
        time.sleep(0.1)
        stdscr.refresh()

# =========================
# Packet Handler
# =========================

def handle_packet(pkt):
    # Only grab 802.11
    if not pkt.haslayer(Dot11):
        return

    # addr3 == BSSID
    bssid = pkt.addr3
    if bssid is None:
        return

    # Store time value for packet lifetime later
    now = time.time()

    # RSSI
    rssi = None
    if hasattr(pkt, "dBm_AntSignal") and pkt.dBm_AntSignal is not None:
        rssi = pkt.dBm_AntSignal

    # Retry flag
    retry = bool(pkt.FCfield & 0x08)

    # Airtime estimate
    frame_bits = len(pkt) * 8
    airtime = frame_bits / PHY_RATE

    with lock:
        packets[bssid].append((now, rssi, retry, airtime))

        # Extract ESSID
        if pkt.haslayer(Dot11Beacon) or pkt.haslayer(Dot11ProbeResp):
            elt = pkt.getlayer(Dot11Elt)
            while elt:
                if elt.ID == 0:
                    essids[bssid] = elt.info.decode(errors="ignore") or "<hidden>"
                    break
                elt = elt.payload

# =========================
# QoE Scoring
# =========================

def compute_qoe(m):
    if m["rssi"] is None:
        rssi_norm = 0
    else:
        rssi_norm = min(max((m["rssi"] + 90) / 60, 0), 1)

    util_good = 1 - min(m["util"], 1)
    retry_good = 1 - (m["retry_pct"] / 100)

    return (
        0.5 * rssi_norm +
        0.3 * util_good +
        0.2 * retry_good
    )

# =========================
# Metric Computation
# =========================

def compute_metrics():
    now = time.time()
    results = {}

    with lock:
        for bssid, pkts in list(packets.items()):
            while pkts and pkts[0][0] < now - PACKET_LIFE:
                pkts.popleft()

            if not pkts:
                del packets[bssid]
                continue

            rssis = [p[1] for p in pkts if p[1] is not None]
            retries = sum(1 for p in pkts if p[2])
            airtime_sum = sum(p[3] for p in pkts)

            m = {
                "essid": essids.get(bssid, "<unknown>"),
                "rssi": sum(rssis) / len(rssis) if rssis else None,
                "pps": len(pkts) / PACKET_LIFE,
                "retry_pct": (retries / len(pkts)) * 100,
                "util": airtime_sum / PACKET_LIFE
            }

            m["qoe"] = compute_qoe(m)
            results[bssid] = m

    return results

# =========================
# Channel Hopping
# =========================

def set_channel(ch):
    subprocess.run(
        ["iw", "dev", INTERFACE, "set", "channel", str(ch)],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL
    )

def channel_hopper():
    global current_channel, channel_index, scan_enabled

    while True:
        if scan_enabled:
            ch = CHANNELS[channel_index]
            current_channel = ch

            with lock:
                packets.clear()

            set_channel(ch)
            time.sleep(DWELL_TIME)

            channel_index = (channel_index + 1) % len(CHANNELS)
        else:
            if current_channel is not None:
                set_channel(current_channel)
            time.sleep(1)

# =========================
# Main
# =========================

def sniff_thread():
    sniff(iface=INTERFACE, prn=handle_packet, store=0)


if __name__ == "__main__":
    t_sniff = threading.Thread(target=sniff_thread, daemon=True)
    t_hop = threading.Thread(target=channel_hopper, daemon=True)
    t_touch = threading.Thread(target=touchscreen_thread, daemon=True)

    t_sniff.start()
    t_hop.start()
    t_touch.start()

    curses.wrapper(ui_loop)