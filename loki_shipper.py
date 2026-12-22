# loki_shipper.py
import os
import threading
import time
import requests


class LokiFileShipper:
    def __init__(
        self,
        log_file: str,
        loki_url: str,
        username: str | None = None,
        password: str | None = None,
        labels: dict | None = None,
        interval: float = 2.0,
        batch_size: int = 50,
        from_end: bool = True,
    ):
        self.log_file = log_file
        self.loki_url = loki_url
        self.auth = (username, password) if username and password else None
        self.labels = labels or {"job": "Deployin"}
        self.interval = interval
        self.batch_size = batch_size
        self.from_end = from_end
        self._stop_event = threading.Event()
        self._thread = None

    def start(self):
        if self._thread and self._thread.is_alive():
            return
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def stop(self):
        self._stop_event.set()
        if self._thread:
            self._thread.join(timeout=3)

    def _push(self, lines: list[tuple[str, str]]):
        if not lines:
            return
        payload = {
            "streams": [
                {
                    "stream": self.labels,
                    "values": lines,
                }
            ]
        }
        try:
            resp = requests.post(
                self.loki_url,
                json=payload,
                auth=self.auth,
                timeout=10,
            )
            if resp.status_code not in (200, 204):
                print(f"[LokiShipper] Push gagal ({resp.status_code}): {resp.text[:200]}")
        except Exception as e:
            print(f"[LokiShipper] Error kirim ke Loki: {e}")

    def _run(self):
        while not os.path.exists(self.log_file) and not self._stop_event.is_set():
            time.sleep(1)

        with open(self.log_file, "r", encoding="utf-8", errors="replace") as f:
            if self.from_end:
                f.seek(0, os.SEEK_END)

            buffer: list[tuple[str, str]] = []
            last_flush = time.time()

            while not self._stop_event.is_set():
                line = f.readline()
                if line:
                    ts_ns = str(time.time_ns())
                    buffer.append((ts_ns, line.rstrip("\n")))
                else:
                    time.sleep(0.3)

                if buffer and (len(buffer) >= self.batch_size or time.time() - last_flush >= self.interval):
                    self._push(buffer)
                    buffer.clear()
                    last_flush = time.time()

            if buffer:
                self._push(buffer)