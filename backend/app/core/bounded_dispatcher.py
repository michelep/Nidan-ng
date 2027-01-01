# Nidan.ng
# Author: Michele "o-zone@zerozone.it" Pinassi
# License: GPL3
#
# Bounded in-memory dispatcher with explicit backpressure/rejection and worker logging.

from __future__ import annotations

import logging
import queue
import threading
import time
from typing import Any, Callable

logger = logging.getLogger("nidan.dispatch")


class BoundedDispatcher:
    def __init__(
        self,
        name: str,
        handler: Callable[[dict[str, Any]], None],
        *,
        maxsize: int = 500,
        workers: int = 4,
    ) -> None:
        self.name = name
        self.handler = handler
        self.maxsize = max(1, int(maxsize or 1))
        self.workers = max(1, int(workers or 1))
        self._queue: queue.Queue[dict[str, Any]] = queue.Queue(maxsize=self.maxsize)
        self._threads: list[threading.Thread] = []
        self._started = False
        self._lock = threading.Lock()

    def start(self) -> None:
        if self._started:
            return
        with self._lock:
            if self._started:
                return
            for index in range(self.workers):
                thread = threading.Thread(
                    target=self._worker,
                    name=f"nidan-{self.name}-{index + 1}",
                    daemon=True,
                )
                thread.start()
                self._threads.append(thread)
            self._started = True

    def _worker(self) -> None:
        while True:
            payload = self._queue.get()
            try:
                self.handler(payload)
            except Exception as exc:
                logger.exception("Dispatcher %s: errore gestione job: %s", self.name, exc)
            finally:
                self._queue.task_done()

    def submit(self, payload: dict[str, Any]) -> bool:
        self.start()
        try:
            self._queue.put_nowait(payload)
            return True
        except queue.Full:
            logger.warning(
                "Dispatcher %s: coda piena (maxsize=%s), job rifiutato: %s",
                self.name,
                self.maxsize,
                {k: payload.get(k) for k in ("webhook_id", "monitor_id", "event", "delivery_id") if k in payload},
            )
            return False

    def pending(self) -> int:
        try:
            return int(self._queue.unfinished_tasks)
        except Exception:
            return 0

    def flush(self, timeout: float | None = None) -> bool:
        deadline = None if timeout is None else time.monotonic() + max(0.0, float(timeout))
        while self._queue.unfinished_tasks > 0:
            if deadline is not None and time.monotonic() >= deadline:
                return False
            time.sleep(0.02)
        return True
