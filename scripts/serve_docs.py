"""Serve the docs on loopback and open them in the browser.

The repository root is served (so links from docs/ to ../proto work) and docs/ is opened.

Tries PORT (default 8000) and, if it is taken, the next ports up to PORT + 20.
Usage: python3 scripts/serve_docs.py [PORT] [--no-open]
"""
import functools
import http.server
import pathlib
import sys
import threading
import webbrowser

HOST = "127.0.0.1"
ROOT = pathlib.Path(__file__).resolve().parent.parent


class Handler(http.server.SimpleHTTPRequestHandler):
    # Show source files in the browser instead of downloading them.
    extensions_map = {**http.server.SimpleHTTPRequestHandler.extensions_map,
                      ".proto": "text/plain; charset=utf-8", ".md": "text/plain; charset=utf-8"}

    def log_message(self, *args) -> None:  # keep the terminal quiet
        pass


def main() -> None:
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    start = int(args[0]) if args else 8000
    handler = functools.partial(Handler, directory=str(ROOT))

    for port in range(start, start + 21):
        try:
            server = http.server.ThreadingHTTPServer((HOST, port), handler)
            break
        except OSError:
            continue
    else:
        sys.exit(f"error: no free port between {start} and {start + 20}; pass PORT=...")

    url = f"http://{HOST}:{port}/docs/"
    if port != start:
        print(f"port {start} is in use, using {port}")
    print(f"Serving the docs at {url}  (Ctrl+C to stop)", flush=True)
    if "--no-open" not in sys.argv:
        threading.Timer(0.5, webbrowser.open, args=(url,)).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print()
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
