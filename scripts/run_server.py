"""CLI entry point to launch the aiohttp Email Spam Detection server with auto-port fallback."""

from __future__ import annotations

import argparse
import os
import socket
import sys
from pathlib import Path

from aiohttp import web
from dotenv import load_dotenv

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from src.config import MODEL_PATH
from src.modeling.train import train_and_select
from src.server.app import create_app


def is_port_in_use(port: int, host: str = "127.0.0.1") -> bool:
    """Check if a TCP port is already open/bound by another process."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(0.5)
        return s.connect_ex((host, port)) == 0


def find_available_port(starting_port: int, host: str = "127.0.0.1", max_attempts: int = 15) -> int:
    """Find the next available port if the default port is already in use."""
    port = starting_port
    for _ in range(max_attempts):
        if not is_port_in_use(port, host):
            return port
        port += 1
    return starting_port


def main() -> None:
    # Always set working directory to project root regardless of where the script was invoked from
    os.chdir(ROOT_DIR)
    
    parser = argparse.ArgumentParser(description="MailShield AI Web Application")
    parser.add_argument("--port", type=int, default=None, help="Server port (default: 8080 or next free port)")
    parser.add_argument("--host", type=str, default=None, help="Server host (default: 127.0.0.1)")
    args = parser.parse_args()

    load_dotenv(dotenv_path=ROOT_DIR / ".env")
    if not MODEL_PATH.exists():
        print("No trained model found. Running initial training pipeline...")
        train_and_select()

    host = args.host or os.getenv("HOST", "127.0.0.1")
    requested_port = args.port or int(os.getenv("PORT", "8080"))

    if is_port_in_use(requested_port, host):
        available_port = find_available_port(requested_port + 1, host)
        print(f"[*] Port {requested_port} is already in use by another instance.")
        print(f"[*] Automatically switching to available port: {available_port}")
        port = available_port
    else:
        port = requested_port

    print("\n" + "=" * 58)
    print("  MAILSHIELD AI - ENTERPRISE THREAT FORENSIC SUITE")
    print("=" * 58)
    print(f"  Web Dashboard : http://{host}:{port}")
    print(f"  Health API    : http://{host}:{port}/api/health")
    print(f"  Single Scan   : http://{host}:{port}/api/analyze")
    print(f"  Batch Scan    : http://{host}:{port}/api/batch")
    print("=" * 58 + "\n")

    app = create_app()
    web.run_app(app, host=host, port=port, print=None)


if __name__ == "__main__":
    main()
