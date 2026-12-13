"""Optional Windows keyboard *connection* notices only. No keyboard input APIs."""

from __future__ import annotations

import argparse
import ctypes as ct
import queue
import sys
import time
from uuid import UUID

DWORD = ct.c_uint32
PTR = ct.c_void_p
INTERFACE = UUID("884b96c3-56ef-11d1-bc8c-00a0c91405dd")


class _Data(ct.Union):
    _fields_ = [("guid", ct.c_ubyte * 16), ("handle", PTR), ("instance", ct.c_wchar * 200)]


class _Filter(ct.Structure):
    _fields_ = [
        ("size", DWORD),
        ("flags", DWORD),
        ("kind", DWORD),
        ("reserved", DWORD),
        ("data", _Data),
    ]


def watch(seconds: int) -> None:
    if sys.platform != "win32":
        raise SystemExit("Windows only.")
    if ct.sizeof(_Filter) != 416:
        raise RuntimeError("Unexpected cfgmgr32 layout")
    cfg = ct.WinDLL("cfgmgr32.dll", winmode=0x800)
    notice = ct.WINFUNCTYPE(DWORD, PTR, PTR, DWORD, PTR, DWORD)
    events: queue.Queue[int] = queue.Queue(maxsize=32)

    @notice
    def receive(_handle, _context, action, _ignored, _size):
        # Only CM_NOTIFY_ACTION_DEVICEINTERFACEARRIVAL / ...REMOVAL.
        # Never dereference the event data, even if a device exposes a serial number.
        if action in (0, 1):
            try:
                events.put_nowait(action)
            except queue.Full:
                pass
        return 0

    register = cfg.CM_Register_Notification
    register.argtypes = [ct.POINTER(_Filter), PTR, notice, ct.POINTER(PTR)]
    register.restype = DWORD
    release = cfg.CM_Unregister_Notification
    release.argtypes = [PTR]
    release.restype = DWORD
    settings = _Filter()
    settings.size = ct.sizeof(settings)
    settings.data.guid[:] = INTERFACE.bytes_le
    handle = PTR()
    if register(ct.byref(settings), None, receive, ct.byref(handle)):
        raise RuntimeError("Device change notifications unavailable")
    try:
        if seconds:
            print("Watching keyboard interface changes only. Ctrl+C to stop.", flush=True)
            end = time.monotonic() + seconds
            while (remaining := end - time.monotonic()) > 0:
                try:
                    event = events.get(timeout=min(remaining, 0.5))
                except queue.Empty:
                    continue
                print("Keyboard interface", ("connected", "disconnected")[event], flush=True)
    except KeyboardInterrupt:
        pass
    finally:
        if release(handle):
            raise RuntimeError("Could not release registration")
    print("Registration closed.")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--check", action="store_true", help="Register then immediately unregister")
    group.add_argument(
        "--seconds", type=int, help="Monitor foreground events for 1 to 3600 seconds"
    )
    args = parser.parse_args()
    if args.seconds is not None and not 1 <= args.seconds <= 3600:
        parser.error("seconds must be between 1 and 3600")
    watch(0 if args.check else args.seconds)


if __name__ == "__main__":
    main()
