#!/usr/bin/env python3
"""Serve the controlled inspection fixture on the launcher-selected port."""

from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from inspection.server import create_server


def main():
    server = create_server(port=int(sys.argv[1]))
    try:
        mode = getattr(server.inspection_service.provider, "evidence_mode", "controlled_demo")
        print("Inspection listening on 127.0.0.1:%d; evidence mode: %s" % (server.server_port, mode), flush=True)
        server.serve_forever(poll_interval=0.25)
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    raise SystemExit(main())
