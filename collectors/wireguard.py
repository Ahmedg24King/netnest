#!/usr/bin/env python3
"""Poll a local WireGuard interface and post per-peer counter deltas."""

import json
import os
import subprocess
import time
import urllib.error
import urllib.request


def parse_dump(output: str) -> list[dict[str, int | str]]:
    peers = []
    for line in output.splitlines()[1:]:
        fields = line.split("\t")
        if len(fields) < 8:
            continue
        peers.append(
            {
                "public_key": fields[0],
                "rx_bytes": int(fields[5]),
                "tx_bytes": int(fields[6]),
            }
        )
    return peers


def main() -> None:
    interface = os.environ.get("WG_INTERFACE", "wg0")
    endpoint = os.environ.get("FAMILY_COLLECTOR_URL", "http://127.0.0.1:8080/api/collect/wireguard")
    token = os.environ.get("FAMILY_INGEST_TOKEN", "")
    interval = int(os.environ.get("WG_POLL_SECONDS", "60"))
    if not token:
        raise SystemExit("Set FAMILY_INGEST_TOKEN to the same secret used by the app.")
    if interval < 15:
        raise SystemExit("WG_POLL_SECONDS must be at least 15 seconds.")
    print(f"Collecting WireGuard peer counters for {interface} every {interval}s")
    while True:
        try:
            result = subprocess.run(
                ["wg", "show", interface, "dump"],
                check=True,
                capture_output=True,
                text=True,
                timeout=10,
            )
            peers = parse_dump(result.stdout)
            payload = json.dumps({"peers": peers}).encode("utf-8")
            request = urllib.request.Request(
                endpoint,
                data=payload,
                headers={"Content-Type": "application/json", "Authorization": f"Bearer {token}"},
                method="POST",
            )
            with urllib.request.urlopen(request, timeout=10) as response:
                print(response.read().decode("utf-8"))
        except (OSError, ValueError, subprocess.SubprocessError, urllib.error.URLError) as exc:
            print(f"Collector error: {exc}")
        time.sleep(interval)


if __name__ == "__main__":
    main()
