#!/usr/bin/env python3
"""Run the real NetNest server with temporary, clearly labeled sample data."""

from __future__ import annotations

import datetime as dt
import os
from pathlib import Path

import server


ROOT = Path(__file__).resolve().parent
PREVIEW_DB = Path(os.environ.get("NETNEST_PREVIEW_DB", str(ROOT / "data" / "preview.sqlite3")))


def seed_preview_data() -> None:
    today = dt.date.today().isoformat()
    with server.connect_db() as db:
        if db.execute("SELECT COUNT(*) AS count FROM devices").fetchone()["count"]:
            return
        seeds = [
            ("Maya phone", "Phone", 2840000000, 370000000),
            ("Living room TV", "TV & streaming", 1930000000, 62000000),
            ("Family laptop", "Computer", 870000000, 248000000),
        ]
        for name, category, download, upload in seeds:
            cursor = db.execute(
                "INSERT INTO devices (name, category, wg_public_key, created_at) VALUES (?, ?, NULL, ?)",
                (name, category, dt.datetime.now(dt.timezone.utc).isoformat()),
            )
            db.execute(
                "INSERT INTO usage (device_id, day, download_bytes, upload_bytes) VALUES (?, ?, ?, ?)",
                (cursor.lastrowid, today, download, upload),
            )


def main() -> None:
    server.DB_PATH = PREVIEW_DB
    server.HOST = os.environ.get("FAMILY_HOST", "127.0.0.1")
    server.PORT = int(os.environ.get("FAMILY_PORT", "8765"))
    server.ADMIN_PASSWORD = os.environ.get("NETNEST_PREVIEW_PASSWORD", "demo-preview")
    server.INGEST_TOKEN = ""
    server.BILLING_MODE = "disabled"
    server.COOKIE_SECURE = False
    server.initialize_db()
    seed_preview_data()
    app = server.ThreadingHTTPServer((server.HOST, server.PORT), server.Handler)
    print(f"NetNest local demo preview: http://127.0.0.1:{server.PORT}/")
    print("Demo password: demo-preview (or NETNEST_PREVIEW_PASSWORD)")
    print("This preview uses temporary sample data and no production secret or payment.")
    try:
        app.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping NetNest preview")
    finally:
        app.server_close()


if __name__ == "__main__":
    main()
