#!/usr/bin/env python3
"""
usb_clamav_guard.py

Watches for newly connected/mounted USB drives and scans them with the
real ClamAV engine (clamscan / clamdscan). Infected files are moved into
a quarantine folder instead of being deleted, so nothing is destroyed
without your review.

This is a WRAPPER around ClamAV. It does not contain any malware
detection logic of its own -- all scanning, signature matching, and
heuristics are done by ClamAV, which you must install separately.

Requirements
------------
Linux:
    sudo apt install clamav clamav-daemon      # Debian/Ubuntu
    sudo freshclam                              # update virus definitions
    pip install pyudev

Windows:
    Install ClamAV for Windows (https://www.clamav.net/downloads)
    and make sure clamscan.exe is on your PATH, or set --clamscan-path.
    pip install pywin32

Usage
-----
    python usb_clamav_guard.py                  # run continuously
    python usb_clamav_guard.py --scan-existing  # also scan drives already
                                                 # plugged in at startup
    python usb_clamav_guard.py --quarantine-dir D:\\Quarantine
"""

import argparse
import logging
import os
import platform
import shutil
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

LOG = logging.getLogger("usb_clamav_guard")

DEFAULT_QUARANTINE_LINUX = Path.home() / "usb_quarantine"
DEFAULT_QUARANTINE_WINDOWS = Path(os.environ.get("USERPROFILE", "C:\\")) / "usb_quarantine"


def setup_logging(verbose: bool) -> None:
    level = logging.DEBUG if verbose else logging.INFO
    logging.basicConfig(
        level=level,
        format="%(asctime)s [%(levelname)s] %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )


def find_clamscan(explicit_path: str | None) -> str:
    """Locate the clamscan binary, or exit with a clear error."""
    if explicit_path:
        if shutil.which(explicit_path) or Path(explicit_path).exists():
            return explicit_path
        LOG.error("clamscan not found at provided path: %s", explicit_path)
        sys.exit(1)

    candidate = shutil.which("clamscan") or shutil.which("clamscan.exe")
    if candidate:
        return candidate

    LOG.error(
        "Could not find clamscan on PATH. Install ClamAV and/or pass "
        "--clamscan-path C:\\path\\to\\clamscan.exe (Windows) or "
        "/usr/bin/clamscan (Linux)."
    )
    sys.exit(1)


def scan_path(clamscan_path: str, target: Path, quarantine_dir: Path) -> tuple[int, str]:
    """
    Run clamscan recursively against target, moving any infected file
    into quarantine_dir. Returns (return_code, raw_output).

    clamscan return codes: 0 = clean, 1 = virus(es) found, 2 = error.
    """
    quarantine_dir.mkdir(parents=True, exist_ok=True)

    cmd = [
        clamscan_path,
        "--recursive",
        "--infected",          # only list infected files
        "--move=" + str(quarantine_dir),
        str(target),
    ]

    LOG.info("Scanning %s ...", target)
    try:
        result = subprocess.run(
            cmd, capture_output=True, text=True, timeout=60 * 30
        )
    except subprocess.TimeoutExpired:
        LOG.error("Scan of %s timed out.", target)
        return 2, "timeout"
    except FileNotFoundError:
        LOG.error("clamscan executable not found when running scan.")
        return 2, "clamscan not found"

    output = (result.stdout or "") + (result.stderr or "")
    return result.returncode, output


def handle_scan_result(target: Path, returncode: int, output: str, quarantine_dir: Path) -> None:
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    if returncode == 0:
        LOG.info("[CLEAN] %s — no threats found (%s)", target, ts)
    elif returncode == 1:
        LOG.warning(
            "[INFECTED] Threats found on %s — infected files moved to %s",
            target, quarantine_dir,
        )
        for line in output.splitlines():
            if "FOUND" in line:
                LOG.warning("  %s", line.strip())
    else:
        LOG.error("[ERROR] Scan of %s failed (code %s).", target, returncode)
        LOG.debug(output)


# --------------------------------------------------------------------------
# Linux: detect USB mounts via pyudev
# --------------------------------------------------------------------------
def watch_linux(clamscan_path: str, quarantine_dir: Path, scan_existing: bool) -> None:
    try:
        import pyudev
    except ImportError:
        LOG.error("pyudev is required on Linux. Install with: pip install pyudev")
        sys.exit(1)

    context = pyudev.Context()

    def get_mountpoints(device) -> list[Path]:
        mounts = []
        try:
            with open("/proc/mounts") as f:
                for line in f:
                    parts = line.split()
                    if len(parts) >= 2 and parts[0].startswith("/dev/"):
                        dev_name = parts[0].split("/")[-1]
                        if device.sys_name in dev_name or dev_name in device.sys_name:
                            mounts.append(Path(parts[1]))
        except FileNotFoundError:
            pass
        return mounts

    if scan_existing:
        for device in context.list_devices(subsystem="block", DEVTYPE="partition"):
            if device.get("ID_BUS") == "usb":
                for mp in get_mountpoints(device):
                    rc, out = scan_path(clamscan_path, mp, quarantine_dir)
                    handle_scan_result(mp, rc, out, quarantine_dir)

    monitor = pyudev.Monitor.from_netlink(context)
    monitor.filter_by(subsystem="block")

    LOG.info("Watching for USB drives (Linux)... Ctrl+C to stop.")
    for device in iter(monitor.poll, None):
        if device.action != "add" or device.get("ID_BUS") != "usb":
            continue
        if device.get("DEVTYPE") != "partition":
            continue

        # Give the OS a moment to finish mounting.
        time.sleep(3)
        mountpoints = get_mountpoints(device)
        if not mountpoints:
            LOG.info("USB partition %s detected but not yet mounted; skipping.", device.sys_name)
            continue

        for mp in mountpoints:
            rc, out = scan_path(clamscan_path, mp, quarantine_dir)
            handle_scan_result(mp, rc, out, quarantine_dir)


# --------------------------------------------------------------------------
# Windows: detect USB drive letters by polling
# --------------------------------------------------------------------------
def watch_windows(clamscan_path: str, quarantine_dir: Path, scan_existing: bool, poll_seconds: int) -> None:
    try:
        import win32api
        import win32file
    except ImportError:
        LOG.error("pywin32 is required on Windows. Install with: pip install pywin32")
        sys.exit(1)

    DRIVE_REMOVABLE = 2

    def removable_drives() -> set[str]:
        drives = set()
        for letter in win32api.GetLogicalDriveStrings().split("\x00"):
            if not letter:
                continue
            try:
                if win32file.GetDriveType(letter) == DRIVE_REMOVABLE:
                    drives.add(letter)
            except Exception:
                continue
        return drives

    known = set() if scan_existing else removable_drives()
    if scan_existing:
        for drive in removable_drives():
            rc, out = scan_path(clamscan_path, Path(drive), quarantine_dir)
            handle_scan_result(Path(drive), rc, out, quarantine_dir)
        known = removable_drives()

    LOG.info("Watching for USB drives (Windows)... Ctrl+C to stop.")
    while True:
        time.sleep(poll_seconds)
        current = removable_drives()
        new_drives = current - known
        for drive in new_drives:
            time.sleep(2)  # let Windows finish mounting
            rc, out = scan_path(clamscan_path, Path(drive), quarantine_dir)
            handle_scan_result(Path(drive), rc, out, quarantine_dir)
        known = current


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--clamscan-path", help="Path to clamscan binary if not on PATH.")
    parser.add_argument("--quarantine-dir", help="Where infected files are moved.")
    parser.add_argument("--scan-existing", action="store_true", help="Scan already-connected USB drives at startup.")
    parser.add_argument("--poll-seconds", type=int, default=5, help="Windows only: how often to check for new drives.")
    parser.add_argument("-v", "--verbose", action="store_true")
    args = parser.parse_args()

    setup_logging(args.verbose)

    system = platform.system()
    clamscan_path = find_clamscan(args.clamscan_path)

    if args.quarantine_dir:
        quarantine_dir = Path(args.quarantine_dir)
    else:
        quarantine_dir = DEFAULT_QUARANTINE_WINDOWS if system == "Windows" else DEFAULT_QUARANTINE_LINUX

    LOG.info("Using clamscan: %s", clamscan_path)
    LOG.info("Quarantine directory: %s", quarantine_dir)

    try:
        if system == "Linux":
            watch_linux(clamscan_path, quarantine_dir, args.scan_existing)
        elif system == "Windows":
            watch_windows(clamscan_path, quarantine_dir, args.scan_existing, args.poll_seconds)
        else:
            LOG.error("Unsupported OS: %s", system)
            sys.exit(1)
    except KeyboardInterrupt:
        LOG.info("Stopped.")


if _name_ == "_main_":
    main()