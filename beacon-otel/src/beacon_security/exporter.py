from __future__ import annotations

import json
import os
import queue
import sys
import threading
import time
from collections import deque
from collections.abc import Mapping
from concurrent.futures import Future
from concurrent.futures import TimeoutError as FutureTimeoutError
from dataclasses import dataclass
from dataclasses import field as dataclass_field
from pathlib import Path
from typing import Any

from . import config, log_binding, wire
from .ledger import RuntimeLedger
from .schema import event_record
from .telemetry import FINDING, INVENTORY, project_event
from .transport import DisabledTransport, SecurityTransport, create_transport


def _json_default(value: Any) -> Any:
    if isinstance(value, Path):
        return str(value)
    if isinstance(value, (set, tuple)):
        return list(value)
    return str(value)


def _encode_json(value: Mapping[str, Any]) -> bytes:
    return json.dumps(
        value,
        ensure_ascii=False,
        separators=(",", ":"),
        default=_json_default,
    ).encode("utf-8")


@dataclass(frozen=True, slots=True)
class _Entry:
    event: dict[str, Any]
    span_context: Any
    evidence: bool
    priority: int = dataclass_field(init=False)

    def __post_init__(self) -> None:
        object.__setattr__(self, "priority", _priority(self.event))


def _priority(event: Mapping[str, Any]) -> int:
    attack = event.get("attack_evidence")
    if event.get("event_name") == "beacon.security.finding" and (
        isinstance(attack, Mapping) and attack.get("status") == "suspected"
    ):
        return 1
    return 0


class _SecurityQueue(queue.Queue):
    """FIFO within each priority; only higher priority can evict a queued entry."""

    def _init(self, maxsize: int) -> None:
        self.queue = (deque(), deque())

    def _qsize(self) -> int:
        return sum(map(len, self.queue))

    def _put(self, entry: _Entry) -> None:
        self.queue[entry.priority].append(entry)

    def _get(self) -> _Entry:
        for entries in reversed(self.queue):
            if entries:
                return entries.popleft()
        raise queue.Empty

    def offer(self, entry: _Entry) -> _Entry | None:
        with self.not_full:
            evicted = None
            if self.maxsize > 0 and self._qsize() >= self.maxsize:
                for priority in range(entry.priority):
                    if self.queue[priority]:
                        evicted = self.queue[priority].popleft()
                        break
                if evicted is None:
                    raise queue.Full
            self._put(entry)
            if evicted is None:
                self.unfinished_tasks += 1
            self.not_empty.notify()
            return evicted


class _PriorityBudget:
    """Reserve 20% for stronger attack evidence.

    Higher priorities may use unused lower pools, never the reverse. Event and
    byte limits remain hard totals.
    """

    events: list[int]
    bytes: list[int]

    def __init__(self, events: int, size: int) -> None:
        self.events = self._pools(events)
        self.bytes = self._pools(size)

    @staticmethod
    def _pools(limit: int) -> list[int]:
        attack = min(limit, max(1, limit // 5))
        return [limit - attack, attack]

    @staticmethod
    def _consume(pools: list[int], priority: int, amount: int) -> None:
        for index in range(priority, -1, -1):
            take = min(pools[index], amount)
            pools[index] -= take
            amount -= take

    def admit(self, priority: int, size: int) -> bool:
        if (
            sum(self.events[: priority + 1]) < 1
            or sum(self.bytes[: priority + 1]) < size
        ):
            return False
        self._consume(self.events, priority, 1)
        self._consume(self.bytes, priority, size)
        return True


class Exporter:
    """Independent bounded Security transport and local evidence workers."""

    def __init__(
        self,
        identity: dict,
        profile: str,
        output: Path,
        *,
        transport: SecurityTransport | None = None,
    ) -> None:
        self.identity = dict(identity or {})
        self.profile = str(profile or "")
        self.output = Path(output).expanduser().absolute()
        self.ledger = RuntimeLedger(self.identity, self.profile, self.output)

        self._security_queue = _SecurityQueue(
            maxsize=config.limit("beacon.security.export.queue.size", 1024)
        )
        self._sbom_queue: queue.Queue[_Entry] = queue.Queue(
            maxsize=config.limit("beacon.security.export.sbom.queue.size", 256)
        )
        self._counters: dict[str, int] = {}
        self._counter_lock = threading.Lock()
        self._loss_lock = threading.Lock()
        self._dropped = 0
        self._dropped_by_channel = {"security": 0, "sbom": 0}
        self._running = True
        self._closed = False
        self._close_lock = threading.Lock()
        self._closing = False
        self._close_deadline = None
        self._flush_task = None
        self._flush_queue = queue.Queue(maxsize=1)
        self._monitor_stop = threading.Event()
        self._last_file_success = 0.0
        self._last_transport_success = 0.0
        self._last_error = 0.0

        local_output_enabled = config.flag(
            "beacon.security.local-output.enabled", False
        )
        configured_file = config.text("beacon.security.evidence.file", "")
        self._file = (
            Path(configured_file).expanduser().absolute()
            if configured_file
            else None
        )
        self._max_bytes = config.limit(
            "beacon.security.evidence.max.bytes", 65536
        )
        self._rotate_bytes = config.limit(
            "beacon.security.evidence.file.max.bytes", 10 * 1024 * 1024
        )
        self._backups = min(
            20, config.limit("beacon.security.evidence.file.backups", 3)
        )
        self._writer = None
        self._file_bytes = 0
        self._writer_lock = threading.RLock()

        self._flush_requested = threading.Event()
        self._active_lock = threading.Lock()
        self._active_entries: dict[str, dict[int, _Entry]] = {
            "security": {},
            "sbom": {},
        }
        try:
            self._transport = transport or create_transport(
                wire.export_context(self.identity),
                lambda: self._close_deadline,
            )
        except Exception as error:
            self._transport = DisabledTransport(status="configuration_error")
            self._diagnostic(error)

        self._security_worker = threading.Thread(
            target=self._run_channel,
            args=(self._security_queue, "security"),
            name="BeaconSecurity-export",
            daemon=True,
        )
        self._sbom_worker = threading.Thread(
            target=self._run_channel,
            args=(self._sbom_queue, "sbom"),
            name="BeaconSecurity-sbom-export",
            daemon=True,
        )
        self._monitor = (
            threading.Thread(
                target=self._monitor_loop,
                name="BeaconSecurity-health",
                daemon=True,
            )
            if local_output_enabled
            else None
        )
        self._flush_worker = threading.Thread(
            target=self._flush_loop,
            name="BeaconSecurity-flush",
            daemon=True,
        )
        # Python 3.12+ forbids starting threads inside atexit callbacks.
        self._flush_worker.start()
        self._security_worker.start()
        self._sbom_worker.start()
        if self._monitor is not None:
            self._monitor.start()

    def emit(
        self,
        event: dict,
        span_context: Any = None,
        evidence: bool = False,
    ) -> bool:
        """Enqueue one event without blocking and report admission."""

        try:
            copied = project_event(
                event_record(dict(event), self.ledger.identity)
            )
        except BaseException:
            self._loss("beacon.security.invalid_event")
            return False
        if copied is None:
            return False
        if (
            copied.get("event_name") == FINDING
            and copied["attack_evidence"]["status"] == "no_evidence"
            and not config.flag(
                "beacon.security.export.no-evidence.enabled", False
            )
        ):
            return False
        try:
            channel = (
                "sbom" if copied.get("event_name") == INVENTORY else "security"
            )
        except BaseException:
            self._loss("beacon.security.invalid_event")
            return False
        target = (
            self._sbom_queue if channel == "sbom" else self._security_queue
        )
        frozen_context = self._freeze_context(span_context, copied)
        try:
            with self._close_lock:
                if not self._running:
                    self._loss(channel + ".closed", copied)
                    return False
                entry = _Entry(copied, frozen_context, bool(evidence))
                if channel == "security":
                    evicted = self._security_queue.offer(entry)
                    if evicted is not None:
                        self._loss("security.priority_evicted", evicted.event)
                else:
                    target.put_nowait(entry)
        except queue.Full:
            self._loss(channel + ".queue_full", copied)
        except BaseException:
            self._loss(channel + ".enqueue_failed", copied)
        else:
            self._count(channel + ".queued")
            return True
        return False

    def delivery(self) -> dict:
        with self._counter_lock:
            counters = dict(sorted(self._counters.items()))
        with self._loss_lock:
            dropped = self._dropped
            dropped_by_channel = dict(self._dropped_by_channel)
        return {
            "counters": counters,
            "dropped": dropped,
            "security_dropped": dropped_by_channel["security"],
            "sbom_dropped": dropped_by_channel["sbom"],
            "security_queue_depth": self._security_queue.qsize(),
            "sbom_queue_depth": self._sbom_queue.qsize(),
            "last_file_write_at": self._stamp_millis(self._last_file_success),
            "last_transport_success_at": self._stamp_millis(
                self._last_transport_success
            ),
            "evidence_file": "disabled"
            if self._file is None
            else str(self._file),
            "transport": self._transport.mode,
            "transport_status": self._transport.status,
            "backend_acknowledgement": "receiver_acceptance_only",
            "delivery_guarantee": "bounded_best_effort_no_agent_replay",
            "file_write_semantics": "flushed_not_fsynced",
        }

    def flush(self, timeout: float = 1.5) -> bool:
        """Request immediate batches and wait within the caller's time budget."""

        deadline = time.monotonic() + max(0.0, timeout)
        self._flush_requested.set()
        while time.monotonic() < deadline:
            if (
                self._security_queue.unfinished_tasks == 0
                and self._sbom_queue.unfinished_tasks == 0
            ):
                if not self._closing:
                    self._flush_requested.clear()
                return True
            time.sleep(0.01)
        return (
            self._security_queue.unfinished_tasks == 0
            and self._sbom_queue.unfinished_tasks == 0
        )

    def start_flush(self, deadline: float, *, close: bool = False) -> Future:
        with self._close_lock:
            if close:
                if not self._closing:
                    self._close_deadline = deadline
                self._closing = True
                self._running = False
                self._flush_requested.set()
                self._monitor_stop.set()
            if self._flush_task is not None and (
                not self._flush_task.done() or self._closed
            ):
                return self._flush_task
            task = self._flush_task = Future()
            # One reusable in-flight operation: stalled filesystem/SDK calls may
            # outlive the deadline, but cannot pin the process or spawn a backlog.
            self._flush_queue.put_nowait((task, deadline))
            return task

    def _flush_loop(self) -> None:
        while True:
            task, deadline = self._flush_queue.get()
            self._flush_telemetry(task, deadline)
            self._flush_queue.task_done()
            if self._closed:
                return

    def _flush_telemetry(self, task: Future, deadline: float) -> None:
        from .runtime import suppress

        def remaining() -> float:
            return max(0.0, deadline - time.monotonic())

        drained = False
        with suppress():
            try:
                snapshot = self.ledger.tick(
                    self.delivery(),
                    lambda event: self.emit(event, evidence=True),
                    force=True,
                    deadline=deadline,
                )
                drained = self.flush(timeout=remaining()) and snapshot
                if remaining() > 0:
                    drained = self._transport.flush(deadline) and drained
                drained = bool(drained and remaining() > 0)
                if not drained:
                    self.ledger.shutdown_delivery_uncertain(
                        "shutdown_flush_incomplete"
                    )
            except BaseException:
                drained = False
                self.ledger.shutdown_delivery_uncertain(
                    "shutdown_flush_errors"
                )
            try:
                self.ledger.tick(
                    self.delivery(),
                    lambda _event: None,
                    force=True,
                    deadline=deadline,
                )
            except BaseException:
                drained = False
                self.ledger.shutdown_delivery_uncertain(
                    "shutdown_flush_errors"
                )
            drained = bool(drained and remaining() > 0)
            with self._close_lock:
                if not self._closing:
                    task.set_result(drained)
                    return
                # A short flush may already have expired when close joins it.
                # Its cleanup phase gets the original close caller's budget.
                deadline = self._close_deadline
            try:
                self._running = False
                for worker in (
                    self._monitor,
                    self._security_worker,
                    self._sbom_worker,
                ):
                    if worker is None:
                        continue
                    if worker is not threading.current_thread():
                        worker.join(timeout=remaining())
                self._transport.close()
                self._drop_active()
                self._discard_pending(self._security_queue, "security")
                self._discard_pending(self._sbom_queue, "sbom")
                self._close_writer()
                self.ledger.tick(
                    self.delivery(),
                    lambda _event: None,
                    force=True,
                    deadline=deadline,
                )
            except BaseException:
                drained = False
                self.ledger.shutdown_delivery_uncertain(
                    "shutdown_close_errors"
                )
            finally:
                with self._close_lock:
                    self._closed = True
                    task.set_result(drained)

    def close(self, timeout: float = 1.5) -> None:
        deadline = time.monotonic() + max(0.0, timeout)
        task = self.start_flush(deadline, close=True)
        try:
            task.result(timeout=max(0.0, deadline - time.monotonic()))
        except FutureTimeoutError:
            self._running = False
            self._transport.close()
            self._drop_active()
            self._discard_pending(self._security_queue, "security")
            self._discard_pending(self._sbom_queue, "sbom")
            self.ledger.shutdown_delivery_uncertain("shutdown_close_timeout")

    def _monitor_loop(self) -> None:
        while not self._monitor_stop.is_set():
            try:
                self.ledger.tick(
                    self.delivery(),
                    lambda event: self.emit(event, evidence=True),
                )
            except BaseException as error:
                self._diagnostic(error)
            if self._monitor_stop.wait(1.0):
                return

    def _run_channel(
        self, channel_queue: queue.Queue[_Entry], channel: str
    ) -> None:
        events_limit = config.limit(
            "beacon.security.export." + channel + ".events-per-second",
            100 if channel == "security" else 200,
        )
        bytes_limit = config.limit(
            "beacon.security.export." + channel + ".bytes-per-second",
            524288 if channel == "security" else 262144,
        )
        second = 0
        events = 0
        bytes_used = 0
        priority_budget = _PriorityBudget(events_limit, bytes_limit)
        pending: list[_Entry] = []
        pending_bytes = 0
        due = 0.0
        batch_size = config.limit(
            "beacon.security.exporter.batch.max_events", 1000
        )
        batch_bytes = config.limit(
            "beacon.security.exporter.batch.max_bytes", 1048576
        )
        interval = (
            config.limit(
                "beacon.security.exporter.batch.flush_interval_ms", 5000
            )
            / 1000
        )

        def send_pending() -> None:
            nonlocal pending_bytes
            if not pending:
                return
            try:
                self._send_batch(pending, channel)
            finally:
                with self._active_lock:
                    self._active_entries[channel].clear()
                for _ in pending:
                    channel_queue.task_done()
                pending.clear()
                pending_bytes = 0

        while self._running or not channel_queue.empty() or pending:
            if pending and (
                len(pending) >= batch_size
                or pending_bytes >= batch_bytes
                or time.monotonic() >= due
                or self._closing
                or (self._flush_requested.is_set() and channel_queue.empty())
            ):
                send_pending()
            if not self._running and channel_queue.empty():
                break
            try:
                entry = channel_queue.get(timeout=0.05)
            except queue.Empty:
                continue
            held = False
            active_entry = entry
            with self._active_lock:
                self._active_entries[channel][id(entry)] = entry
            try:
                now_second = int(time.monotonic())
                if now_second != second:
                    second = now_second
                    events = 0
                    bytes_used = 0
                    priority_budget = _PriorityBudget(
                        events_limit, bytes_limit
                    )
                encoded, truncated = self._encode_record_result(entry.event)
                payload = (
                    {
                        **json.loads(encoded),
                        **{
                            key: entry.event[key]
                            for key in ("observed_at", "occurrence_id")
                            if key in entry.event
                        },
                    }
                    if truncated
                    else entry.event
                )
                record_bytes = log_binding.record_size(encoded, payload)
                if truncated:
                    self._record_record_truncation(entry.event, channel)
                if channel == "security" and not priority_budget.admit(
                    entry.priority, record_bytes
                ):
                    self._count(
                        f"security.priority_{entry.priority}.budget_exceeded"
                    )
                    self._finish_entry(entry, channel, "budget_exceeded")
                    continue
                if channel != "security" and (
                    events >= events_limit
                    or bytes_used + record_bytes > bytes_limit
                ):
                    if channel != "sbom" or record_bytes > bytes_limit:
                        self._finish_entry(entry, channel, "budget_exceeded")
                        continue
                    self._count("sbom.budget_deferred")
                    while int(time.monotonic()) == second:
                        if (
                            self._close_deadline is not None
                            and time.monotonic() >= self._close_deadline
                        ):
                            self._finish_entry(
                                entry, channel, "shutdown_pending"
                            )
                            return
                        time.sleep(0.025)
                    second, events, bytes_used = int(time.monotonic()), 0, 0
                events += 1
                bytes_used += record_bytes
                # A byte-budget reduction is still an incomplete security
                # record.  Preserve it in the local evidence stream even if
                # the caller did not mark the original event as evidence;
                # Remote delivery alone cannot preserve local diagnostics.
                export_entry = (
                    _Entry(
                        payload,
                        entry.span_context,
                        entry.evidence or channel == "security",
                    )
                    if truncated
                    else entry
                )
                with self._active_lock:
                    if (
                        self._active_entries[channel].pop(id(entry), None)
                        is None
                    ):
                        continue
                    self._active_entries[channel][id(export_entry)] = (
                        export_entry
                    )
                active_entry = export_entry
                self._write_local(export_entry, encoded, channel)
                with self._active_lock:
                    if id(export_entry) not in self._active_entries[channel]:
                        continue
                if not pending:
                    due = time.monotonic() + interval
                pending.append(export_entry)
                pending_bytes += record_bytes
                held = True
                if channel == "sbom":
                    send_pending()
                self._count(channel + ".processed")
            except BaseException as error:
                self._finish_entry(active_entry, channel, "failed")
                self._diagnostic(error)
            finally:
                if not held:
                    channel_queue.task_done()
        send_pending()
        if channel == "security":
            self._close_writer()

    def _send_batch(self, entries: list[_Entry], channel: str) -> None:
        from .runtime import suppress

        if self._transport.status == "disabled":
            for entry in entries:
                self._finish_entry(entry, channel, "remote_disabled")
            return
        if self._transport.status == "configuration_error":
            for entry in entries:
                self._finish_entry(entry, channel, "configuration_error")
            return
        deadline = (
            time.monotonic()
            + config.limit(
                "beacon.security.exporter.retry.max_elapsed_ms", 30000
            )
            / 1000
        )
        mapped = []
        for entry in entries:
            try:
                message = (
                    wire.snapshot(entry.event)
                    if channel == "sbom"
                    else wire.finding(entry.event)
                )
                mapped.append((entry, message))
            except Exception as error:
                self._finish_entry(entry, channel, "invalid_wire_event")
                self._diagnostic(error)
        if not mapped:
            return
        try:
            with suppress():
                if channel == "sbom":
                    result = self._transport.publish_sbom(
                        mapped[0][1], deadline
                    )
                else:
                    result = self._transport.export_findings(
                        [message for _, message in mapped], deadline
                    )
            self._count(channel + ".transport_attempts", result.attempts)
            for entry, message in mapped:
                outcome = result.failed.get(message.event_id)
                self._finish_entry(
                    entry,
                    channel,
                    outcome
                    or ("remote_disabled" if result.disabled else "exported"),
                )
        except Exception as error:
            for entry, _ in mapped:
                self._finish_entry(entry, channel, "transport_failed")
            self._diagnostic(error)

    def _drop_active(self) -> None:
        with self._active_lock:
            pending = [
                (channel, entry)
                for channel, entries in self._active_entries.items()
                for entry in entries.values()
            ]
        for channel, entry in pending:
            self._finish_entry(entry, channel, "shutdown_pending")

    def _finish_entry(self, entry: _Entry, channel: str, outcome: str) -> None:
        # Removing the active record claims its terminal outcome atomically.
        # Shutdown, mapping failures and transport completion all use this gate.
        with self._active_lock:
            if self._active_entries[channel].pop(id(entry), None) is None:
                return
        if outcome in {"remote_disabled", "exported"}:
            self._count(channel + "." + outcome)
            if outcome == "exported":
                self._last_transport_success = time.time()
        else:
            self._loss(channel + "." + outcome, entry.event)

    def _write_local(
        self, entry: _Entry, encoded: bytes, channel: str
    ) -> None:
        event = entry.event
        body = encoded.decode("utf-8")
        if channel != "security" or self._file is None:
            return
        if not entry.evidence:
            return
        try:
            with self._writer_lock:
                if self._writer is None:
                    self._open_writer()
                diagnostic = _encode_json(
                    {
                        "time_unix_nano": str(
                            log_binding.event_time(event["observed_at"])
                        ),
                        "body": body,
                        "attributes": log_binding.attributes(event),
                    }
                )
                if self._file_bytes + len(diagnostic) + 1 > self._rotate_bytes:
                    self._rotate()
                self._writer.write(diagnostic.decode("utf-8"))
                self._writer.write("\n")
                self._writer.flush()
                self._file_bytes += len(diagnostic) + 1
                self._last_file_success = time.time()
                self._count("beacon.security.file_written")
        except BaseException as error:
            self._count("beacon.security.file_failed")
            self._record_delivery_failure(event)
            self._close_writer()
            self._diagnostic(error)

    def _encode_record(self, event: Mapping[str, Any]) -> bytes:
        return self._encode_record_result(event)[0]

    def _encode_record_result(
        self, event: Mapping[str, Any]
    ) -> tuple[bytes, bool]:
        log_binding.event_time(event["observed_at"])
        log_binding.attributes(event)
        encoded = _encode_json(log_binding.payload(event))
        if len(encoded) <= self._max_bytes:
            return encoded, False

        reduced = dict(event)
        if event.get("event_name") != FINDING:
            raise ValueError("record_limit")
        for field in ("propagation", "ranges", "sources", "stack"):
            reduced.pop(field, None)
        reduced["evidence_sampled"] = False
        reduced["evidence_sample_reason"] = "record_byte_limit"
        reduced["truncated"] = True
        reduced["truncation_reason"] = "record_byte_limit"
        encoded = _encode_json(log_binding.payload(reduced))
        if len(encoded) <= self._max_bytes:
            return encoded, True

        self._count("record_too_small_for_envelope")
        raise ValueError("record_limit")

    def _open_writer(self) -> None:
        if self._file is None:
            return
        self._file.parent.mkdir(parents=True, exist_ok=True)
        self._file_bytes = (
            self._file.stat().st_size if self._file.exists() else 0
        )
        self._writer = self._file.open("a", encoding="utf-8")

    def _rotate(self) -> None:
        if self._file is None:
            return
        self._close_writer()
        for index in range(self._backups, 0, -1):
            destination = Path(str(self._file) + "." + str(index))
            source = (
                self._file
                if index == 1
                else Path(str(self._file) + "." + str(index - 1))
            )
            if source.exists():
                os.replace(source, destination)
        self._open_writer()

    def _close_writer(self) -> None:
        with self._writer_lock:
            writer = self._writer
            self._writer = None
            if writer is not None:
                try:
                    writer.close()
                except BaseException:
                    pass

    def _loss(
        self, reason: str, event: Mapping[str, Any] | None = None
    ) -> None:
        channel = "sbom" if str(reason).startswith("sbom.") else "security"
        with self._loss_lock:
            self._dropped += 1
            self._dropped_by_channel[channel] += 1
        self._count(reason)
        if channel == "security":
            try:
                self.ledger.count("delivery_loss")
                self.ledger.record_delivery_loss(event)
            except BaseException:
                pass

    def _record_delivery_failure(
        self, event: Mapping[str, Any] | None = None
    ) -> None:
        if not self._is_security_event(event):
            return
        try:
            self.ledger.count("delivery_failure")
            self.ledger.record_delivery_loss(event)
        except BaseException:
            pass

    def _record_record_truncation(
        self, event: Mapping[str, Any], channel: str
    ) -> None:
        self._count(channel + ".record_truncated")
        if channel != "security":
            return
        try:
            self.ledger.count("delivery_loss")
            self.ledger.record_delivery_loss(event)
        except BaseException:
            pass

    def _discard_pending(
        self, channel_queue: queue.Queue[_Entry], channel: str
    ) -> None:
        pending: list[_Entry] = []
        while True:
            try:
                pending.append(channel_queue.get_nowait())
            except queue.Empty:
                break
        if not pending:
            return
        amount = len(pending)
        self._count(channel + ".shutdown_pending", amount)
        with self._loss_lock:
            self._dropped += amount
            self._dropped_by_channel[channel] += amount
        try:
            if channel == "security":
                try:
                    self.ledger.count("delivery_loss", amount)
                    for entry in pending:
                        self.ledger.record_delivery_loss(entry.event)
                except BaseException:
                    pass
        finally:
            for _ in pending:
                channel_queue.task_done()

    def _count(self, name: str, amount: int = 1) -> None:
        with self._counter_lock:
            self._counters[name] = self._counters.get(name, 0) + int(amount)

    def _diagnostic(self, error: BaseException) -> None:
        now = time.monotonic()
        if now - self._last_error < 30.0:
            return
        self._last_error = now
        try:
            print(
                "[Beacon Security] export failure: " + type(error).__name__,
                file=sys.stderr,
            )
        except BaseException:
            pass

    @staticmethod
    def _stamp_millis(value: float) -> str | None:
        if not value:
            return None
        return time.strftime(
            "%Y-%m-%dT%H:%M:%S", time.gmtime(value)
        ) + ".%03dZ" % int((value - int(value)) * 1000)

    @staticmethod
    def _is_security_event(event: Mapping[str, Any] | None) -> bool:
        if not isinstance(event, Mapping):
            return True
        return event.get("event_name") == FINDING

    @staticmethod
    def _freeze_context(span_context: Any, event: Mapping[str, Any]) -> Any:
        try:
            return Exporter._otel_context(span_context, event)
        except BaseException:
            return None

    @staticmethod
    def _otel_context(span_context: Any, event: Mapping[str, Any]) -> Any:
        try:
            from opentelemetry.context import Context
            from opentelemetry.trace import (
                INVALID_SPAN,
                NonRecordingSpan,
                SpanContext,
                TraceFlags,
                TraceState,
                set_span_in_context,
            )
        except BaseException:
            return None

        # The finding belongs to the span active at detection, even when
        # request completion supplies the enclosing server span as context.
        detected = Exporter._span_context_from_values(
            event.get("trace_id"),
            event.get("span_id"),
            SpanContext,
            TraceFlags,
            TraceState,
            event.get("trace_flags", 0),
        )
        if detected is not None and detected.is_valid:
            return set_span_in_context(NonRecordingSpan(detected), Context())

        if isinstance(span_context, Context):
            # ``LogRecord`` falls back to the worker's current context when
            # handed a falsy Context.  Keep the bridge explicit even for a
            # record without valid trace IDs.
            return (
                span_context
                if span_context
                else set_span_in_context(INVALID_SPAN, Context())
            )
        candidate = span_context
        if candidate is not None and not isinstance(candidate, SpanContext):
            getter = getattr(candidate, "get_span_context", None)
            if callable(getter):
                try:
                    candidate = getter()
                except BaseException:
                    candidate = None
        if isinstance(candidate, Mapping):
            candidate = Exporter._span_context_from_values(
                candidate.get("trace_id"),
                candidate.get("span_id"),
                SpanContext,
                TraceFlags,
                TraceState,
                candidate.get("trace_flags", 0),
            )
        if not isinstance(candidate, SpanContext):
            candidate = Exporter._span_context_from_values(
                event.get("trace_id"),
                event.get("span_id"),
                SpanContext,
                TraceFlags,
                TraceState,
                event.get("trace_flags", 0),
            )
        if isinstance(candidate, SpanContext) and candidate.is_valid:
            return set_span_in_context(NonRecordingSpan(candidate), Context())
        return set_span_in_context(INVALID_SPAN, Context())

    @staticmethod
    def _span_context_from_values(
        trace_id: Any,
        span_id: Any,
        span_context_type: Any,
        trace_flags_type: Any,
        trace_state_type: Any,
        trace_flags: Any = 0,
    ) -> Any:
        try:
            trace_text = str(trace_id or "").lower()
            span_text = str(span_id or "").lower()
            if len(trace_text) != 32 or len(span_text) != 16:
                return None
            if any(
                char not in "0123456789abcdef"
                for char in trace_text + span_text
            ):
                return None
            return span_context_type(
                trace_id=int(trace_text, 16),
                span_id=int(span_text, 16),
                is_remote=False,
                trace_flags=trace_flags_type(int(trace_flags) & 255),
                trace_state=trace_state_type(),
            )
        except BaseException:
            return None
