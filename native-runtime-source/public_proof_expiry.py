"""Independent root watchdog for volatile Nginx challenge authorization."""
import os
from pathlib import Path
import socket
import sys
import time

sys.path.insert(0,str(Path(__file__).resolve().parent))
from public_edge_reconcile import remove_expired_markers


def notify(message):
    remote=os.environ.get("NOTIFY_SOCKET","")
    if remote.startswith("@"):
        remote="\0"+remote[1:]
    if not (remote.startswith("/") or remote.startswith("\0")):
        raise RuntimeError("systemd watchdog is required")
    with socket.socket(socket.AF_UNIX,socket.SOCK_DGRAM) as s:
        s.settimeout(1)
        s.sendto(message.encode(),remote)


def main():
    run=Path("/run/oa-ops-edge")
    watch=int(os.environ["WATCHDOG_USEC"])
    if os.geteuid()!=0 or not 3_000_000 <= watch <= 30_000_000:
        raise RuntimeError("invalid root systemd watchdog configuration")
    allow=run/"allow"
    allow.mkdir(mode=0o755,exist_ok=True)
    remove_expired_markers(run)
    notify("READY=1")
    # Keep the proof exposure after expiry bounded by the small scan interval
    # while healthy. systemd stops the dependent proof service on watchdog
    # failure; proof paths also disappear with this runtime directory.
    while True:
        remove_expired_markers(run)
        notify("WATCHDOG=1")
        time.sleep(.5)


if __name__=="__main__":
    main()
