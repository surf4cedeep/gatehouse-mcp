"""Keeps the HTTP answer of a slow tool call alive.

A call that waits for the owner used to leave the connection silent. The tunnel gives up on
30 s without an answer and the AI gives up soon after, so the owner's decision had nobody to
go back to. A CallLink opens the answer early and keeps it moving until the result is ready:

  * client that accepts SSE and sent a progressToken: notifications/progress;
  * client that accepts SSE without a token: SSE comments, ignored by every SSE reader;
  * client that only reads JSON: blank spaces before the JSON, which JSON allows.

It also tells whether the client is still there, so that an action approved after the client
left is not executed behind everyone's back. A call answered quickly never opens the link and
its answer is byte for byte what it always was.
"""
from __future__ import annotations

import json
import select
import socket
import threading
import time

BEAT_S = 5.0         # between two signs of life
OPEN_AFTER_S = 10.0  # a call running for this long also starts giving them
TICK_S = 0.5

WAITING = "aguardando decisão do dono"
RUNNING = "ação em andamento"

_here = threading.local()


def current() -> "CallLink | None":
    """The link of the tool call being answered by this thread, if any."""
    return getattr(_here, "link", None)


def bind(link: "CallLink | None") -> None:
    _here.link = link


def sse_event(msg: dict) -> bytes:
    return f"event: message\ndata: {json.dumps(msg, ensure_ascii=False)}\n\n".encode("utf-8")


class CallLink:
    def __init__(self, handler, headers: dict, *, token=None, sse: bool = False) -> None:
        self._handler = handler
        self._headers = headers
        self._token = token if isinstance(token, (str, int)) and not isinstance(token, bool) else None
        self._sse = sse
        self._lock = threading.Lock()
        self._born = self._last = time.monotonic()
        self._beats = 0
        self._text = RUNNING
        self._done = False
        self._gone = False
        self.opened = False
        self.broken = False  # a write failed: what was being sent did not arrive
        self.wire_bytes = 0

    # ---------------------------------------------------------------- state
    def wait_for_owner(self) -> None:
        with self._lock:
            self._text = WAITING
            self._beat()

    def resume(self) -> None:
        with self._lock:
            self._text = RUNNING

    def gone(self) -> bool:
        """Did the client close the connection? Checked now, not remembered from the last beat."""
        with self._lock:
            return self._look()

    def tick(self, now: float) -> None:
        with self._lock:
            if self._done or self._look():
                return
            if now - (self._last if self.opened else self._born) >= (BEAT_S if self.opened else OPEN_AFTER_S):
                self._beat()

    def finish(self, messages: list[dict]) -> int | None:
        """Send the result. None when the link never opened: the caller answers as usual."""
        with self._lock:
            self._done = True
            if not self.opened:
                return None
            body = (b"".join(sse_event(m) for m in messages) if self._sse
                    else json.dumps(messages[-1], ensure_ascii=False).encode("utf-8"))
            self._write(body, last=True)
            return self.wire_bytes

    # ---------------------------------------------------------------- socket (lock held)
    def _look(self) -> bool:
        if not self._gone:
            sock = self._handler.connection
            try:
                if select.select([sock], [], [], 0)[0] and sock.recv(1, socket.MSG_PEEK) == b"":
                    self._gone = True
            except (BlockingIOError, TimeoutError):
                pass
            except (OSError, ValueError):
                self._gone = True
        return self._gone

    def _beat(self) -> None:
        self._beats += 1
        self._last = time.monotonic()
        if not self._sse:
            data = b" "
        elif self._token is None:
            data = f": {self._text}\n\n".encode("utf-8")
        else:
            data = sse_event({"jsonrpc": "2.0", "method": "notifications/progress", "params": {
                "progressToken": self._token, "progress": self._beats, "message": self._text}})
        self._write(data)

    def _write(self, data: bytes, last: bool = False) -> None:
        if self._gone:
            return
        h = self._handler
        chunked = h.request_version == "HTTP/1.1"
        try:
            if not self.opened:
                self.opened = True
                h.close_connection = True
                h.send_response(200)
                h.send_header("Content-Type", ("text/event-stream" if self._sse else "application/json") + "; charset=utf-8")
                h.send_header("Cache-Control", "no-cache, no-store")
                h.send_header("X-Accel-Buffering", "no")
                h.send_header("Connection", "close")
                if chunked:
                    h.send_header("Transfer-Encoding", "chunked")
                for k, v in self._headers.items():
                    h.send_header(k, v)
                self.wire_bytes += sum(len(line) for line in h._headers_buffer) + 2
                h.end_headers()
            if chunked:
                data = f"{len(data):x}\r\n".encode("ascii") + data + b"\r\n" + (b"0\r\n\r\n" if last else b"")
            h.wfile.write(data)
            h.wfile.flush()
            self.wire_bytes += len(data)
        except (OSError, ValueError):
            self._gone = self.broken = True


class Pump:
    """One thread gives the beats of every open call; it sleeps while there is none."""

    def __init__(self) -> None:
        self._links: set[CallLink] = set()
        self._lock = threading.Lock()
        self._wake = threading.Event()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def add(self, link: CallLink) -> None:
        with self._lock:
            self._links.add(link)
            if self._thread is None and not self._stop.is_set():
                self._thread = threading.Thread(target=self._run, name="gh-calls", daemon=True)
                self._thread.start()
        self._wake.set()

    def remove(self, link: CallLink) -> None:
        with self._lock:
            self._links.discard(link)

    def stop(self) -> None:
        self._stop.set()
        self._wake.set()

    def _run(self) -> None:
        while not self._stop.wait(TICK_S):
            with self._lock:
                links = list(self._links)
                if not links:
                    self._wake.clear()
            if not links:
                self._wake.wait()
                continue
            now = time.monotonic()
            for link in links:
                link.tick(now)
