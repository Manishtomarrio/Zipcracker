#!/usr/bin/env python3
"""ZipCrack - web application for auditing ZIP password strength.

Run with::

    python3 app.py --host 127.0.0.1 --port 8080

The server only uses the Python standard library.  WinZip AES archives
additionally require the optional ``cryptography`` package.
"""

from __future__ import annotations

import argparse
import os
import sys
import webbrowser

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from zipcrack.api import Api, build_router  # noqa: E402
from zipcrack.server import DEFAULT_MAX_UPLOAD, ZipCrackHTTPServer, make_handler  # noqa: E402

BASE_DIR = os.path.dirname(os.path.abspath(__file__))


def parse_args(argv=None):
    parser = argparse.ArgumentParser(
        prog="zipcrack",
        description="Web application that recovers ZIP archive passwords from a word list.",
    )
    parser.add_argument("--host", default="127.0.0.1", help="interface to bind (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8080, help="port to listen on (default: 8080)")
    parser.add_argument("--data-dir", default=os.path.join(BASE_DIR, "data"), help="directory for uploads and results")
    parser.add_argument("--static-dir", default=os.path.join(BASE_DIR, "web"), help="directory with the UI files")
    parser.add_argument("--max-upload-mb", type=int, default=512, help="maximum upload size in MiB (default: 512)")
    parser.add_argument("--open", action="store_true", help="open the dashboard in a browser after starting")
    parser.add_argument("--reset", action="store_true", help="delete previously stored uploads and results")
    return parser.parse_args(argv)


def main(argv=None) -> int:
    args = parse_args(argv)

    data_dir = os.path.abspath(args.data_dir)
    upload_dir = os.path.join(data_dir, "uploads")
    static_dir = os.path.abspath(args.static_dir)
    os.makedirs(upload_dir, exist_ok=True)

    if args.reset:
        import shutil

        shutil.rmtree(os.path.join(data_dir, "jobs"), ignore_errors=True)
        for name in os.listdir(upload_dir):
            try:
                os.remove(os.path.join(upload_dir, name))
            except OSError:
                pass

    api = Api(data_dir=data_dir, upload_dir=upload_dir)
    router = build_router(api)
    handler = make_handler(router, static_dir, upload_dir, args.max_upload_mb * 1024 * 1024)

    server = ZipCrackHTTPServer((args.host, args.port), handler)
    url = f"http://{args.host}:{args.port}/"

    print("=" * 68)
    print("  ZipCrack - ZIP password audit console")
    print("=" * 68)
    print(f"  Dashboard : {url}")
    print(f"  Data dir  : {data_dir}")
    print(f"  Cores     : {os.cpu_count() or 1}")
    caps = api._capabilities()
    print(f"  AES backend: {caps['aes_backend']}")
    if caps["aes_backend"] == "none":
        print("  ! WinZip AES archives need 'pip install cryptography'")
    print("  Use only on archives you are authorised to test.")
    print("  Press Ctrl+C to stop.")
    print("=" * 68)

    if args.open:
        try:
            webbrowser.open(url)
        except Exception:
            pass

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down...")
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
