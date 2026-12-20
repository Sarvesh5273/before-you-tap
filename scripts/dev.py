#!/usr/bin/env python3
"""Run the loopback-only application and clean up every spawned process."""

import argparse
import http.client
import os
from pathlib import Path
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time

ROOT = Path(__file__).resolve().parent.parent
APP = ROOT / "app"
TIMEOUT_SECONDS = 8.0


def stop_all(processes):
    running = [process for process in processes if process.poll() is None]
    for process in running:
        try:
            os.killpg(process.pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
    deadline = time.monotonic() + TIMEOUT_SECONDS
    for process in running:
        try:
            process.wait(timeout=max(0.1, deadline - time.monotonic()))
        except subprocess.TimeoutExpired:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            process.wait()


def responds(port, path):
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=0.4)
    try:
        connection.request("GET", path)
        response = connection.getresponse()
        response.read()
        return response.status == 200
    except OSError:
        return False
    finally:
        connection.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inspection-port", type=int, default=8787)
    parser.add_argument("--app-port", type=int, default=3001)
    parser.add_argument("--web-port", type=int, default=5173)
    args = parser.parse_args()
    ports = (args.inspection_port, args.app_port, args.web_port)
    if any(port < 1024 or port > 65535 for port in ports) or len(set(ports)) != len(ports):
        parser.error("ports must be distinct integers from 1024 through 65535")

    node = shutil.which("node")
    required = [
        APP / "node_modules/tsx/dist/cli.mjs",
        APP / "node_modules/vite/bin/vite.js",
    ]
    if node is None or any(not path.is_file() for path in required):
        print("Setup required: install Node.js and run `npm --prefix app ci` first.", file=sys.stderr)
        return 2

    listeners = []
    for port in ports:
        probe = socket.socket()
        try:
            probe.settimeout(0.25)
            if probe.connect_ex(("127.0.0.1", port)) == 0:
                listeners.append(port)
        finally:
            probe.close()
    if listeners:
        print("Refusing to replace existing local listeners on ports: " + ", ".join(map(str, listeners)), file=sys.stderr)
        print("Choose different --inspection-port, --app-port, or --web-port values.", file=sys.stderr)
        return 2

    os.environ.update({
        "NODE_ENV": "development",
        "PORT": str(args.app_port),
        "INSPECTION_SERVICE_URL": "http://127.0.0.1:%d" % args.inspection_port,
        "BYT_APP_PORT": str(args.app_port),
        "BYT_WEB_PORT": str(args.web_port),
    })
    commands = [
        ("local inspection", [sys.executable, str(ROOT / "scripts/dev-inspection.py"), str(args.inspection_port)], ROOT),
        ("application API", [node, str(required[0]), "watch", "server/index.ts"], APP),
        ("web development server", [node, str(required[1]), str(APP), "--config", str(ROOT / "scripts/dev-vite.config.ts")], ROOT),
    ]
    processes = []
    stopped = threading.Event()

    def request_stop(_signum, _frame):
        stopped.set()

    previous_handlers = {}
    for signum in (signal.SIGINT, signal.SIGTERM):
        previous_handlers[signum] = signal.signal(signum, request_stop)

    status = 0
    try:
        try:
            for name, command, cwd in commands:
                processes.append(subprocess.Popen(
                    command,
                    cwd=str(cwd),
                    start_new_session=True,
                ))
                if processes[-1].poll() is not None:
                    raise RuntimeError(name + " failed to start")
        except (OSError, RuntimeError) as error:
            print(str(error), file=sys.stderr)
            return 1

        readiness = [
            (args.inspection_port, "/health"),
            (args.app_port, "/api/health"),
            (args.web_port, "/"),
        ]
        ready = [False] * len(commands)
        deadline = time.monotonic() + 25.0
        while not all(ready) and not stopped.is_set():
            for index, ((name, _command, _cwd), process) in enumerate(zip(commands, processes)):
                if process.poll() is not None:
                    print(name + " failed during startup; shutting down the remaining services.", file=sys.stderr)
                    return 1
                ready[index] = ready[index] or responds(*readiness[index])
            if not all(ready) and time.monotonic() >= deadline:
                print("Local services did not all become ready within 25 seconds; shutting them down.", file=sys.stderr)
                return 1
            stopped.wait(0.15)
        if stopped.is_set():
            return 0

        print("Before You Tap: http://127.0.0.1:%d" % args.web_port, flush=True)
        print("Inspection runs locally; authorized replay makes no new Monid calls. OpenUI uses the app's normal local configuration.", flush=True)
        print("Press Ctrl-C to stop only the services spawned here.", flush=True)
        while not stopped.wait(0.25):
            for (name, _command, _cwd), process in zip(commands, processes):
                returncode = process.poll()
                if returncode is not None:
                    print(name + " stopped unexpectedly; shutting down the remaining services.", file=sys.stderr)
                    status = returncode or 1
                    return status
    finally:
        stop_all(processes)
        for signum, handler in previous_handlers.items():
            signal.signal(signum, handler)

    return status


if __name__ == "__main__":
    raise SystemExit(main())
