"""Acceptance and edge tests for the same-port rolling worker replacement."""
import os
import socket
import time
import unittest
import zlib

from fragments import (CONTROL_REPLY, CONTROL_REQUEST, DELIVERED_FLAG,
                       REQUEST_KIND, REQUEST_MAGIC, REPLY_MAGIC, Result,
                       RollingReceiver, RollingStep, packets)


def loopback_sender():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(('127.0.0.1', 0))
    sock.settimeout(3)
    return sock


def pid_alive(pid):
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def query(message_id, payload, *, nonce=1, count=None):
    if count is None:
        count = max(1, (len(payload) + (1200 - 16) - 1) // (1200 - 16))
    return CONTROL_REQUEST.pack(REQUEST_MAGIC, REQUEST_KIND, nonce,
                                message_id, count, zlib.crc32(payload))


def reply_view(reply):
    magic, flags, nonce, identity, count, crc, expires, bits = CONTROL_REPLY.unpack(reply)
    held = tuple(i for i in range(count) if bits[i >> 3] & (1 << (i & 7)))
    return {'magic': magic, 'flags': flags, 'nonce': nonce, 'id': identity,
            'count': count, 'crc': crc, 'ttl': expires, 'held': held}


def settle():
    # Let loopback softirq delivery reach the worker socket queue.
    time.sleep(0.08)


class RollingAcceptanceTests(unittest.TestCase):
    """The exact maintenance-window scenario from the task specification."""

    def setUp(self):
        self.a = loopback_sender()
        self.b = loopback_sender()
        self.rr = RollingReceiver(budget=8, capacity=3, ttl=10)
        self.endpoint = self.rr.endpoint
        self.old_pid = self.rr.worker_pid

    def tearDown(self):
        self.rr.close()
        self.a.close()
        self.b.close()

    def test_full_rolling_replacement_scenario(self):
        a_ep = self.a.getsockname()
        b_ep = self.b.getsockname()

        # Moment 0: A sends the first fragment of ID 11 'abcdef', MTU 19
        # (16-byte header -> 3 payload bytes per fragment -> two parts).
        f11 = packets(11, b'abcdef', mtu=19)
        self.assertEqual(len(f11), 2)
        self.a.sendto(f11[0], self.endpoint)
        item = self.rr.step(0)
        self.assertIsInstance(item, RollingStep)
        self.assertEqual(item.kind, 'data')
        self.assertEqual(item.peer, a_ep)
        self.assertEqual(item.worker_pid, self.old_pid)
        self.assertEqual(item.result, Result('pending'))
        self.assertIsNone(item.reply)

        # Moment 1: B delivers a complete different message under the same ID.
        f_b11 = packets(11, b'YZ')
        self.assertEqual(len(f_b11), 1)
        self.b.sendto(f_b11[0], self.endpoint)
        item = self.rr.step(1)
        self.assertEqual(item.peer, b_ep)
        self.assertEqual(item.result, Result('delivered', b'YZ'))

        # Moment 2: A sends the first fragment of ID 12 'xy', MTU 17
        # (one payload byte per fragment).
        f12 = packets(12, b'xy', mtu=17)
        self.assertEqual(len(f12), 2)
        self.a.sendto(f12[0], self.endpoint)
        item = self.rr.step(2)
        self.assertEqual(item.result, Result('pending'))
        self.assertEqual(self.rr.endpoint, ('127.0.0.1', self.endpoint[1]))

        # Moment 4: pause; A sends the final ID-11 fragment and its query.
        self.rr.begin_handoff(4)
        self.a.sendto(f11[1], self.endpoint)
        q11 = query(11, b'abcdef', nonce=0x1111, count=2)
        self.a.sendto(q11, self.endpoint)
        settle()

        # Lower only the byte quota to 2: rejected before the trial and the
        # callback must never run; the old worker and endpoint stay in charge.
        callbacks = []

        def never_approve(trial):
            callbacks.append(trial)
            return False

        self.assertFalse(self.rr.finish_handoff(
            4, budget=2, capacity=3, approve=never_approve))
        self.assertEqual(callbacks, [])
        self.assertEqual(self.rr.worker_pid, self.old_pid)
        self.assertEqual(self.rr.endpoint, self.endpoint)
        self.assertTrue(pid_alive(self.old_pid))

        # Lower only the slot quota to 2: same pre-trial rejection.
        self.rr.begin_handoff(4)
        self.assertFalse(self.rr.finish_handoff(
            4, budget=8, capacity=2, approve=never_approve))
        self.assertEqual(callbacks, [])
        self.assertEqual(self.rr.worker_pid, self.old_pid)

        # A fitting quota: the trial of the front packet must reconstruct
        # the whole 'abcdef' and the callback rejects the takeover.
        trials_one = []

        def reject_one(trial):
            trials_one.append(trial)
            return False

        self.rr.begin_handoff(4)
        self.assertFalse(self.rr.finish_handoff(
            4, budget=8, capacity=3, approve=reject_one))
        self.assertEqual(len(trials_one), 1)
        trial = trials_one[0]
        self.assertEqual(trial.kind, 'data')
        self.assertEqual(trial.peer, a_ep)
        self.assertEqual(trial.result, Result('delivered', b'abcdef'))
        self.assertIsNone(trial.reply)
        trial_pid_one = trial.worker_pid
        self.assertNotEqual(trial_pid_one, self.old_pid)
        self.assertFalse(pid_alive(trial_pid_one))  # rehearsal reaped
        self.assertEqual(self.rr.worker_pid, self.old_pid)

        # Without processing anything, another attempt yields the same full
        # result for the same front packet.
        trials_two = []

        def reject_two(trial):
            trials_two.append(trial)
            return False

        self.rr.begin_handoff(4)
        self.assertFalse(self.rr.finish_handoff(
            4, budget=8, capacity=3, approve=reject_two))
        self.assertEqual(len(trials_two), 1)
        self.assertEqual(trials_two[0].result, Result('delivered', b'abcdef'))
        self.assertEqual(trials_two[0].peer, a_ep)
        self.assertNotEqual(trials_two[0].worker_pid, trial_pid_one)

        # Recovery: the formal old worker delivers abcdef exactly once, then
        # answers the real UDP query with the delivered flag.
        item = self.rr.step(4)
        self.assertEqual(item.kind, 'data')
        self.assertEqual(item.worker_pid, self.old_pid)
        self.assertEqual(item.result, Result('delivered', b'abcdef'))

        item = self.rr.step(4)
        self.assertEqual(item.kind, 'feedback')
        self.assertIsNone(item.result)
        self.assertIsNotNone(item.reply)
        view = reply_view(item.reply)
        self.assertEqual(view['magic'], REPLY_MAGIC)
        self.assertTrue(view['flags'] & DELIVERED_FLAG)
        self.assertEqual((view['id'], view['count'], view['crc']),
                         (11, 2, zlib.crc32(b'abcdef')))
        # The reply really travels over UDP from the shared endpoint.
        data, source = self.a.recvfrom(2048)
        self.assertEqual(data, item.reply)
        self.assertEqual(source, self.endpoint)

        # B's same ID stays deduped inside its TTL window.
        self.b.sendto(f_b11[0], self.endpoint)
        item = self.rr.step(4)
        self.assertEqual(item.kind, 'data')
        self.assertEqual(item.result, Result('already delivered'))
        self.assertEqual(item.worker_pid, self.old_pid)

        # Moment 5: pause again and let A send the ID-12 control query.  The
        # retained assembly load is now just the one byte of ID-12 part 0.
        self.rr.begin_handoff(5)
        q12 = query(12, b'xy', nonce=0x2222, count=2)
        self.a.sendto(q12, self.endpoint)
        settle()

        callback_view = {}

        def approve_id12(trial):
            self.assertEqual(trial.kind, 'feedback')
            self.assertIsNone(trial.result)
            callback_view['item'] = trial
            callback_view['reply'] = reply_view(trial.reply)
            return (callback_view['reply']['ttl'] == 7
                    and callback_view['reply']['held'] == (0,))

        self.assertTrue(self.rr.finish_handoff(
            5, budget=2, capacity=3, approve=approve_id12))
        new_pid = self.rr.worker_pid
        self.assertNotEqual(new_pid, self.old_pid)
        # The replacement process that ran the trial is the one promoted.
        self.assertEqual(callback_view['item'].worker_pid, new_pid)
        self.assertFalse(pid_alive(self.old_pid))  # old worker reaped
        self.assertTrue(pid_alive(new_pid))
        self.assertEqual(callback_view['reply']['held'], (0,))
        self.assertEqual(callback_view['reply']['ttl'], 7)
        self.assertEqual(callback_view['reply']['flags'], 0)
        self.assertEqual(callback_view['reply']['id'], 12)

        # The trial never sent anything: A has no premature reply.
        self.a.setblocking(False)
        with self.assertRaises(BlockingIOError):
            self.a.recvfrom(2048)
        self.a.settimeout(3)

        # Moment 6: the queued query is processed exactly once by the NEW
        # worker, which really replies from the unchanged endpoint.
        item = self.rr.step(6)
        self.assertEqual(item.kind, 'feedback')
        self.assertEqual(item.worker_pid, new_pid)
        view = reply_view(item.reply)
        self.assertEqual((view['id'], view['count']), (12, 2))
        self.assertEqual(view['ttl'], 6)
        self.assertEqual(view['held'], (0,))
        self.assertEqual(view['flags'], 0)
        data, source = self.a.recvfrom(2048)
        self.assertEqual(data, item.reply)
        self.assertEqual(source, self.endpoint)
        self.assertEqual(self.rr.endpoint, self.endpoint)

        # Moment 11: B's ID-11 dedup slot has expired; a new two-byte message
        # is rejected by the NEW byte quota (budget 2, one retained byte).
        f_new = packets(21, b'QQ')
        self.b.sendto(f_new[0], self.endpoint)
        item = self.rr.step(11)
        self.assertEqual(item.worker_pid, new_pid)
        self.assertEqual(item.result, Result('no byte capacity'))

        # Moment 12: ID-12's old first fragment reached its absolute expiry
        # (created at t=2 with ttl=10); the late last fragment starts a fresh
        # assembly and reports pending.
        self.a.sendto(f12[1], self.endpoint)
        item = self.rr.step(12)
        self.assertEqual(item.worker_pid, new_pid)
        self.assertEqual(item.result, Result('pending'))

        # Resending the first fragment completes 'xy' ...
        self.a.sendto(f12[0], self.endpoint)
        item = self.rr.step(12)
        self.assertEqual(item.result, Result('delivered', b'xy'))

        # ... and the immediate repeat is deduped.
        self.a.sendto(f12[0], self.endpoint)
        item = self.rr.step(12)
        self.assertEqual(item.result, Result('already delivered'))

        # Final process/endpoint accounting.
        self.assertEqual(self.rr.worker_pid, new_pid)
        self.assertTrue(pid_alive(new_pid))
        self.assertFalse(pid_alive(self.old_pid))


class RollingBasicTests(unittest.TestCase):
    def test_empty_step_and_real_data_plus_feedback_round_trip(self):
        sender = loopback_sender()
        try:
            with RollingReceiver(budget=64, capacity=4, ttl=10) as rr:
                pid = rr.worker_pid
                self.assertIsNone(rr.step(0))

                frames = packets(7, b'hello', mtu=20)  # 4-byte payload parts
                self.assertGreater(len(frames), 1)
                sender.sendto(frames[0], rr.endpoint)
                item = rr.step(0)
                self.assertEqual(item.kind, 'data')
                self.assertEqual(item.peer, sender.getsockname())
                self.assertEqual(item.worker_pid, pid)
                self.assertEqual(item.result, Result('pending'))

                for frame in frames[1:]:
                    sender.sendto(frame, rr.endpoint)
                    item = rr.step(1)
                self.assertEqual(item.result, Result('delivered', b'hello'))

                q = query(7, b'hello', nonce=9, count=len(frames))
                sender.sendto(q, rr.endpoint)
                item = rr.step(2)
                self.assertEqual(item.kind, 'feedback')
                self.assertIsNone(item.result)
                view = reply_view(item.reply)
                self.assertTrue(view['flags'] & DELIVERED_FLAG)
                self.assertEqual(view['nonce'], 9)
                data, source = sender.recvfrom(2048)
                self.assertEqual(data, item.reply)
                self.assertEqual(source, rr.endpoint)
            self.assertFalse(pid_alive(pid))
        finally:
            sender.close()

    def test_feedback_without_answer_returns_none_reply(self):
        sender = loopback_sender()
        try:
            with RollingReceiver(budget=8, capacity=3, ttl=10) as rr:
                # Well-formed magic but unknown identity: original rules
                # still answer with an empty bitmap (no state at all).
                q = CONTROL_REQUEST.pack(REQUEST_MAGIC, REQUEST_KIND, 5, 999,
                                         2, zlib.crc32(b'nope'))
                sender.sendto(q, rr.endpoint)
                item = rr.step(0)
                self.assertEqual(item.kind, 'feedback')
                self.assertIsNone(item.result)
                self.assertIsNotNone(item.reply)
                view = reply_view(item.reply)
                self.assertEqual(view['ttl'], 0)
                self.assertEqual(view['held'], ())

                # Malformed request -> feedback item with reply None.
                sender.sendto(b'FBQ1' + b'\x00' * 5, rr.endpoint)
                item = rr.step(1)
                self.assertEqual(item.kind, 'feedback')
                self.assertIsNone(item.reply)
        finally:
            sender.close()


class RollingValidationTests(unittest.TestCase):
    def test_constructor_config_validation(self):
        good = dict(budget=1, capacity=1, ttl=1)
        rr = RollingReceiver(**good)
        rr.close()
        for kwargs in (
                dict(budget=0, capacity=1, ttl=1),
                dict(budget=65537, capacity=1, ttl=1),
                dict(budget=True, capacity=1, ttl=1),
                dict(budget=8, capacity=0, ttl=1),
                dict(budget=8, capacity=65, ttl=1),
                dict(budget=8, capacity=True, ttl=1),
                dict(budget=8, capacity=3, ttl=0),
                dict(budget=8, capacity=3, ttl=86401),
                dict(budget=8, capacity=3, ttl=True),
                dict(budget='8', capacity=3, ttl=1),
                dict(budget=8.0, capacity=3, ttl=1)):
            with self.assertRaises(ValueError):
                RollingReceiver(**kwargs)

    def test_time_parameter_validation(self):
        rr = RollingReceiver(budget=8, capacity=3, ttl=10)
        try:
            for bad in (True, False, -1, 2 ** 31, 1.0, '4', None):
                with self.assertRaises(ValueError):
                    rr.step(bad)
                with self.assertRaises(ValueError):
                    rr.begin_handoff(bad)
                with self.assertRaises(ValueError):
                    rr.finish_handoff(bad, budget=8, capacity=3,
                                       approve=lambda item: True)
            # A bad finish quota is a ValueError and changes no phase.
            rr.begin_handoff(0)
            with self.assertRaises(ValueError):
                rr.finish_handoff(0, budget=0, capacity=3,
                                  approve=lambda item: True)
            with self.assertRaises(ValueError):
                rr.finish_handoff(0, budget=8, capacity=True,
                                  approve=lambda item: True)
            # Still paused and usable; closing works from this phase.
            rr.close()
        finally:
            rr.close()

    def test_phase_errors(self):
        rr = RollingReceiver(budget=8, capacity=3, ttl=10)
        try:
            with self.assertRaises(RuntimeError):
                rr.finish_handoff(0, budget=8, capacity=3,
                                  approve=lambda item: True)
            rr.begin_handoff(0)
            with self.assertRaises(RuntimeError):
                rr.begin_handoff(1)
            with self.assertRaises(RuntimeError):
                rr.step(1)
            rr.close()
            with self.assertRaises(RuntimeError):
                rr.step(0)
            with self.assertRaises(RuntimeError):
                rr.begin_handoff(0)
            rr.close()  # repeat close is a no-op
        finally:
            rr.close()

    def test_close_while_paused_reaps_worker(self):
        rr = RollingReceiver(budget=8, capacity=3, ttl=10)
        pid = rr.worker_pid
        rr.begin_handoff(0)
        rr.close()
        rr.close()
        self.assertFalse(pid_alive(pid))


class RollingHandoffEdgeTests(unittest.TestCase):
    def test_callback_exception_restores_old_worker_and_queue(self):
        sender = loopback_sender()
        rr = RollingReceiver(budget=8, capacity=3, ttl=10)
        old_pid = rr.worker_pid
        try:
            frames = packets(5, b'abcdef', mtu=19)
            sender.sendto(frames[0], rr.endpoint)
            self.assertEqual(rr.step(0).result, Result('pending'))

            rr.begin_handoff(4)
            sender.sendto(frames[1], rr.endpoint)
            settle()

            def boom(trial):
                raise RuntimeError('callback boom')

            with self.assertRaises(RuntimeError) as caught:
                rr.finish_handoff(4, budget=8, capacity=3, approve=boom)
            self.assertEqual(str(caught.exception), 'callback boom')

            self.assertEqual(rr.worker_pid, old_pid)
            self.assertTrue(pid_alive(old_pid))
            # The rehearsed packet is still the next one and is processed
            # exactly once by the restored formal worker.
            item = rr.step(4)
            self.assertEqual(item.worker_pid, old_pid)
            self.assertEqual(item.result, Result('delivered', b'abcdef'))
        finally:
            rr.close()
            sender.close()

    def test_empty_queue_callback_none_and_approval_switch(self):
        rr = RollingReceiver(budget=8, capacity=3, ttl=10)
        old_pid = rr.worker_pid
        seen = []

        def approve(item):
            seen.append(item)
            return True

        try:
            rr.begin_handoff(0)
            self.assertTrue(rr.finish_handoff(
                0, budget=4, capacity=2, approve=approve))
            self.assertEqual(seen, [None])
            new_pid = rr.worker_pid
            self.assertNotEqual(new_pid, old_pid)
            self.assertFalse(pid_alive(old_pid))

            sender = loopback_sender()
            try:
                sender.sendto(packets(9, b'z')[0], rr.endpoint)
                item = rr.step(1)
                self.assertEqual(item.result, Result('delivered', b'z'))
                self.assertEqual(item.worker_pid, new_pid)
            finally:
                sender.close()
        finally:
            rr.close()

    def test_empty_queue_rejection_restores_old_worker(self):
        rr = RollingReceiver(budget=8, capacity=3, ttl=10)
        old_pid = rr.worker_pid
        seen = []
        try:
            rr.begin_handoff(0)
            self.assertFalse(rr.finish_handoff(
                0, budget=8, capacity=3,
                approve=lambda item: seen.append(item) or False))
            self.assertEqual(seen, [None])
            self.assertEqual(rr.worker_pid, old_pid)
            self.assertTrue(pid_alive(old_pid))
            self.assertIsNone(rr.step(0))
        finally:
            rr.close()

    def test_repeated_failed_attempts_keep_front_packet(self):
        sender = loopback_sender()
        rr = RollingReceiver(budget=8, capacity=3, ttl=10)
        try:
            frames = packets(3, b'abcdef', mtu=19)
            sender.sendto(frames[0], rr.endpoint)
            self.assertEqual(rr.step(0).result, Result('pending'))

            # The window holds exactly the last fragment; three immediate
            # failed attempts must always rehearse that same front packet.
            rr.begin_handoff(4)
            sender.sendto(frames[1], rr.endpoint)
            settle()
            def reject(item):
                trials.append(item)
                return False

            for round_index in range(3):
                trials = []
                if round_index > 0:
                    rr.begin_handoff(4)   # prior rejection resumed running
                ok = rr.finish_handoff(4, budget=8, capacity=3,
                                       approve=reject)
                self.assertFalse(ok)
                self.assertEqual(trials[0].result,
                                 Result('delivered', b'abcdef'))

            # The same front packet is then processed exactly once by the
            # restored formal worker.
            item = rr.step(4)
            self.assertEqual(item.result, Result('delivered', b'abcdef'))
            # A fresh copy of the consumed fragment is now deduped.
            sender.sendto(frames[1], rr.endpoint)
            item = rr.step(4)
            self.assertEqual(item.result, Result('already delivered'))
        finally:
            rr.close()
            sender.close()

    def test_same_source_order_is_preserved(self):
        sender = loopback_sender()
        rr = RollingReceiver(budget=64, capacity=8, ttl=10)
        try:
            messages = [(1, b'first'), (2, b'second'), (3, b'third')]
            frames_by_id = {mid: packets(mid, body) for mid, body in messages}
            for mid, _ in messages:
                for frame in frames_by_id[mid]:
                    sender.sendto(frame, rr.endpoint)
            for index, (mid, body) in enumerate(messages):
                item = rr.step(index)
                self.assertEqual(item.kind, 'data')
                self.assertEqual(item.result, Result('delivered', body))
                self.assertEqual(item.peer, sender.getsockname())
        finally:
            rr.close()
            sender.close()


if __name__ == '__main__':
    unittest.main(verbosity=2)
