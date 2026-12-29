#!/usr/bin/env python3
r"""Windows smoke test for PuTTYTab resizing (#180).

Run 'py puttytab_resize.py path\to\puttytab.exe' with putty.exe alongside
it and the default resize policy (change terminal rows and columns).
Only the test's loopback Telnet listener is needed.
"""

import ctypes as ct
from ctypes import wintypes
import os
from pathlib import Path
import re
import select
import socket
import struct
import subprocess
import sys
import time

WM_COMMAND, WM_CLOSE = 0x111, 0x10
IDM_VIEW_FULLSCREEN = 304  # tab/puttytab-rc.h
SW_MAXIMIZE, SW_MINIMIZE, SW_RESTORE = 3, 6, 9
SWP_NOMOVE, SWP_NOZORDER, SWP_NOACTIVATE = 2, 4, 16


def load_user32():
    user = ct.WinDLL("user32", use_last_error=True)
    hwnd, i, u = wintypes.HWND, wintypes.INT, wintypes.UINT
    specs = {
        "FindWindowExW": ([hwnd, hwnd, wintypes.LPCWSTR, wintypes.LPCWSTR], hwnd),
        "GetWindowThreadProcessId": ([hwnd, wintypes.LPDWORD], wintypes.DWORD),
        "ShowWindow": ([hwnd, i], wintypes.BOOL),
        "IsIconic": ([hwnd], wintypes.BOOL),
        "IsZoomed": ([hwnd], wintypes.BOOL),
        "SetWindowPos": ([hwnd, hwnd, i, i, i, i, u], wintypes.BOOL),
        "SendMessageW": ([hwnd, u, wintypes.WPARAM, wintypes.LPARAM], wintypes.LPARAM),
        "PostMessageW": ([hwnd, u, wintypes.WPARAM, wintypes.LPARAM], wintypes.BOOL),
        "GetMenu": ([hwnd], wintypes.HMENU),
    }
    for name, (argtypes, restype) in specs.items():
        fn = getattr(user, name)
        fn.argtypes, fn.restype = argtypes, restype
    return user


def find_frame(user, pid):
    after = None
    owner = wintypes.DWORD()
    while handle := user.FindWindowExW(None, after, "PuTTYTab", None):
        after = wintypes.HWND(handle)
        user.GetWindowThreadProcessId(after, ct.byref(owner))
        if owner.value == pid:
            return after
    raise RuntimeError("PuTTYTab frame not found")


# Telnet NAWS reports every resize, even when the final size is unchanged.
# The four payload bytes are big endian, with each 0xff escaped by doubling.
NAWS = re.compile(rb"\xff\xfa\x1f((?:[^\xff]|\xff\xff){4})\xff\xf0")


def check_session(user, frame, conn):
    data = bytearray()
    conn.sendall(b"\xff\xfd\x1f")  # IAC DO NAWS

    def sample(action, duration=0.65):
        # Allow multiple 200 ms host polling intervals and retain partial frames.
        end = time.monotonic() + duration
        while (remaining := end - time.monotonic()) > 0:
            if not select.select([conn], [], [], remaining)[0]:
                break
            chunk = conn.recv(4096)
            if not chunk:
                raise RuntimeError("Telnet session closed during " + action)
            data.extend(chunk)
        sizes = [struct.unpack("!HH", raw.replace(b"\xff\xff", b"\xff"))
                 for raw in NAWS.findall(data)]
        print(action, sizes)
        if not sizes or any(min(size) <= 1 for size in sizes):
            raise AssertionError(f"{action} reported invalid terminal sizes {sizes}")
        return sizes

    def cycle(mode, normal=None):
        before = sample(mode)
        if normal is not None:
            cols, rows = before[-1]
            if cols <= normal[0] or rows <= normal[1]:
                raise AssertionError(f"{mode} failed to expand both dimensions from {normal} to {before[-1]}")
        user.ShowWindow(frame, SW_MINIMIZE)
        if not user.IsIconic(frame):
            raise AssertionError("Window did not minimize")
        conn.sendall(b"output while minimized\r\n" * 50)
        during = sample("minimized")
        user.ShowWindow(frame, SW_RESTORE)
        after = sample("restored")
        if user.IsIconic(frame) or during != before or after != before:
            raise AssertionError("Minimize/restore changed the terminal size")

    def resize(width, height):
        flags = SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE
        if not user.SetWindowPos(frame, None, 0, 0, width, height, flags):
            raise ct.WinError(ct.get_last_error())
        return sample("resize")[-1]

    sample("attach", 1.5)
    # Leave room for both dimensions to grow on maximize and fullscreen.
    large = resize(1200, 850)
    normal = resize(640, 480)
    if large == normal:
        raise AssertionError("Resizing the host did not resize the terminal")
    cycle("normal")
    user.ShowWindow(frame, SW_MAXIMIZE)
    cycle("maximized", normal)
    if not user.IsZoomed(frame):
        raise AssertionError("Lost maximized state")
    user.ShowWindow(frame, SW_RESTORE)
    if sample("normal")[-1] != normal:
        raise AssertionError("Lost the original window size")
    user.SendMessageW(frame, WM_COMMAND, IDM_VIEW_FULLSCREEN, 0)
    if user.GetMenu(frame):
        raise AssertionError("Did not enter fullscreen")
    cycle("fullscreen", normal)
    user.SendMessageW(frame, WM_COMMAND, IDM_VIEW_FULLSCREEN, 0)
    if not user.GetMenu(frame) or sample("exit fullscreen")[-1] != normal:
        raise AssertionError("Failed to restore the window after fullscreen")


def close_host(user, frame, host):
    if host.poll() is not None:
        return
    if frame:
        # Allow the host to notice that the loopback session closed.
        time.sleep(0.65)
        user.PostMessageW(frame, WM_CLOSE, 0, 0)
        try:
            host.wait(timeout=3)
            return
        except subprocess.TimeoutExpired:
            pass

    # Stop the test's process tree while its parent PID still identifies it.
    if host.poll() is None:
        taskkill = Path(os.environ["SystemRoot"]) / "System32" / "taskkill.exe"
        try:
            subprocess.run([taskkill, "/PID", str(host.pid), "/T", "/F"], check=True, timeout=5)
        except (OSError, subprocess.SubprocessError) as error:
            if host.poll() is None:
                print(f"Could not stop the PuTTYTab process tree ({error})", file=sys.stderr)
                host.terminate()
        host.wait(timeout=3)


def main():
    if len(sys.argv) != 2 or sys.platform != "win32":
        sys.exit("Run on Windows with py puttytab_resize.py path-to-puttytab.exe")
    user = load_user32()
    exe = Path(sys.argv[1]).resolve()
    with socket.create_server(("127.0.0.1", 0)) as server:
        server.settimeout(10)
        port = str(server.getsockname()[1])
        host = subprocess.Popen([exe, "-telnet", "-P", port, "127.0.0.1"])
        frame = None
        try:
            conn, _ = server.accept()
            with conn:
                frame = find_frame(user, host.pid)
                check_session(user, frame, conn)
        finally:
            close_host(user, frame, host)


if __name__ == "__main__":
    main()
