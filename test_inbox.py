"""Acceptance tests for the durable two-consumer payload inbox.

Every test uses only IPv4 loopback UDP sockets and temporary directories.
"""
import errno
import os
import shutil
import socket
import tempfile
import unittest
import zlib

from fragments import (DELIVERED_FLAG, CONTROL_REPLY, HEADER, Inbox,
                      Receiver, RepairSender, Result, packets)

PAYLOADS = {1: b'ID-1', 2: b'ID-2', 3: b'ID-3'}
ID4_PAYLOAD = b'ID4-DATA'


class Clock:
    def __init__(self, now=0):
        self.now = now

    def __call__(self):
        return self.now


def sock():
    s = socket.socket(type=socket.SOCK_DGRAM)
    s.bind(('127.0.0.1', 0))
    s.settimeout(1)
    return s


def bits(*indices):
    out = bytearray(32)
    for i in indices:
        out[i >> 3] |= 1 << (i & 7)
    return bytes(out)


def parsed(reply):
    return CONTROL_REPLY.unpack(reply)  # magic, flags, nonce, id, count, crc, expires, bits


def control_request(message_id, count, crc, nonce=0):
    from fragments import CONTROL_REQUEST, REQUEST_MAGIC, REQUEST_KIND
    return CONTROL_REQUEST.pack(REQUEST_MAGIC, REQUEST_KIND, nonce,
                                message_id, count, crc)


class FaultyPayload:
    """Payload file wrapper that fails one write after a partial write."""

    def __init__(self, path, fault):
        self._raw = open(path, 'r+b')
        self._fault = fault

    def write(self, data):
        fault = self._fault
        if fault.get('armed') and data:
            cut = max(1, len(data) // 2)
            self._raw.write(data[:cut])
            fault['armed'] = False
            fault['fired'] = True
            fault['partial'] = fault.get('partial', 0) + cut
            raise OSError(errno.EIO, 'injected payload write failure')
        return self._raw.write(data)

    def seek(self, offset, whence=os.SEEK_SET):
        return self._raw.seek(offset, whence)

    def read(self, size=-1):
        return self._raw.read(size)

    def flush(self):
        return self._raw.flush()

    def close(self):
        return self._raw.close()


def faulty_opener(fault):
    def open_payload(path):
        return FaultyPayload(path, fault)
    return open_payload


def make_payload_file(directory, size=12, fill=b'\x00'):
    os.makedirs(directory, exist_ok=True)
    path = os.path.join(directory, 'payload.bin')
    with open(path, 'wb') as handle:
        handle.write((fill * ((size // len(fill)) + 1))[:size])
    return path


def build_stuffed_directory(root):
    """Create the initially full, normally closed directory from paragraph 1."""
    directory = os.path.join(root, 'stuffed')
    make_payload_file(directory, 12)
    sink = sock()
    source = sock()
    inbox = Inbox(directory, capacity=3)
    receiver = Receiver(sink, budget=4096, capacity=8, ttl=1000,
                        clock=Clock(0), inbox=inbox)
    target = sink.getsockname()
    try:
        for message_id in (1, 2, 3):
            frames = packets(message_id, PAYLOADS[message_id], mtu=20)
            last = None
            for frame in frames:
                source.sendto(frame, target)
                last = receiver.collect()
            assert last == Result('delivered', PAYLOADS[message_id]), last
        archive = inbox.peek('archive')
        assert [r.message_id for r in archive] == [1, 2, 3]
        for record in archive:
            assert inbox.ack('archive', record.receipt) is True
        assert inbox.peek('archive') == ()
        receipts = {r.message_id: r.receipt for r in inbox.peek('forward')}
    finally:
        inbox.close()
        sink.close()
        source.close()
    return directory, receipts


class InboxAcceptanceTests(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp(prefix='frg1-inbox-')
        self.addCleanup(shutil.rmtree, self.root, ignore_errors=True)
        self.sink = sock()
        self.source = sock()
        self.target = self.sink.getsockname()
        self.addCleanup(self.sink.close)
        self.addCleanup(self.source.close)

    def ask(self, receiver, request_bytes):
        self.source.sendto(request_bytes, self.target)
        data, peer = self.sink.recvfrom(1201)
        return receiver.feedback(peer, data)

    def send_frames(self, frames, receiver):
        last = None
        for frame in frames:
            self.source.sendto(frame, self.target)
            last = receiver.collect()
        return last

    # -- paragraph 1: three messages fill the 12-byte inbox, ID4 overflows --
    def test_three_messages_then_id4_inbox_full(self):
        directory = os.path.join(self.root, 'first')
        make_payload_file(directory, 12, fill=bytes(range(12)))
        clock = Clock(0)
        inbox = Inbox(directory, capacity=3)
        receiver = Receiver(self.sink, budget=4096, capacity=8, ttl=1000,
                            clock=clock, inbox=inbox)

        for message_id in (1, 2, 3):
            frames = packets(message_id, PAYLOADS[message_id], mtu=20)
            self.assertEqual(len(frames), 1)  # 4 payload bytes fit one mtu=20 frame
            last = self.send_frames(frames, receiver)
            self.assertEqual(last, Result('delivered', PAYLOADS[message_id]))

        archive = inbox.peek('archive')
        forward = inbox.peek('forward')
        self.assertEqual([r.message_id for r in archive], [1, 2, 3])
        self.assertEqual([r.message_id for r in forward], [1, 2, 3])
        for records in (archive, forward):
            for record in records:
                self.assertIsInstance(record.receipt, str)
                self.assertTrue(record.receipt)
                self.assertEqual(record.peer, self.source.getsockname())
        self.assertEqual([r.payload for r in archive],
                         [PAYLOADS[1], PAYLOADS[2], PAYLOADS[3]])
        self.assertEqual([r.payload for r in forward],
                         [PAYLOADS[1], PAYLOADS[2], PAYLOADS[3]])

        for record in archive:
            self.assertTrue(inbox.ack('archive', record.receipt))
        self.assertEqual(inbox.peek('archive'), ())
        self.assertEqual([r.message_id for r in inbox.peek('forward')],
                         [1, 2, 3])

        sender = RepairSender(self.target, budget=4096, capacity=4)
        frames4 = sender.remember(4, ID4_PAYLOAD, mtu=20)
        self.assertEqual(len(frames4), 2)

        self.source.sendto(frames4[0], self.target)
        self.assertEqual(receiver.collect(), Result('pending'))
        self.assertEqual(receiver.reserved, 4)

        request = sender.poll(4, max_bytes=1200)
        reply = self.ask(receiver, request)
        decoded = parsed(reply)
        self.assertEqual(decoded[1] & DELIVERED_FLAG, 0)
        self.assertEqual(decoded[7], bits(0))
        repaired = sender.repair(self.target, reply)
        self.assertEqual(repaired, (frames4[1],))

        self.source.sendto(frames4[1], self.target)
        self.assertEqual(receiver.collect(), Result('inbox full'))

        # The prefix is still available: a fresh query still reports only the
        # last fragment missing, and the same last frame is reparable.
        request2 = sender.poll(4, max_bytes=1200)
        reply2 = self.ask(receiver, request2)
        decoded2 = parsed(reply2)
        self.assertEqual(decoded2[1] & DELIVERED_FLAG, 0)
        self.assertEqual(decoded2[7], bits(0))
        self.assertGreater(decoded2[6], 0)
        self.assertEqual(sender.repair(self.target, reply2), (frames4[1],))

        # Archive's acknowledgements did not affect forward's three records.
        self.assertEqual([r.message_id for r in inbox.peek('archive')], [])
        self.assertEqual([r.message_id for r in inbox.peek('forward')],
                         [1, 2, 3])
        self.assertEqual(os.path.getsize(os.path.join(directory, 'payload.bin')), 12)
        self.assertEqual(receiver.reserved, 4)
        inbox.close()

    # -- paragraph 2: three replicas each keeping one old record ------------
    def test_three_replicas_each_accept_id4(self):
        base, base_receipts = build_stuffed_directory(self.root)
        id4_payloads = {
            1: b'REP1DAT1',
            2: b'REP2DAT2',
            3: b'REP3DAT3',
        }
        for leftover in (1, 2, 3):
            with self.subTest(leftover=leftover):
                replica = os.path.join(self.root, 'replica-%d' % leftover)
                shutil.copytree(base, replica)

                inbox = Inbox(replica, capacity=3)
                forward = inbox.peek('forward')
                self.assertEqual([r.message_id for r in forward], [1, 2, 3])
                kept_receipt = None
                for record in forward:
                    if record.message_id == leftover:
                        kept_receipt = record.receipt
                    else:
                        self.assertTrue(inbox.ack('forward', record.receipt))
                        self.assertFalse(inbox.ack('forward', record.receipt))
                self.assertFalse(inbox.ack('forward', 'does-not-exist'))
                self.assertEqual(kept_receipt, base_receipts[leftover])
                inbox.close()

                sink = sock()
                source = sock()
                self.addCleanup(sink.close)
                self.addCleanup(source.close)
                target = sink.getsockname()
                clock = Clock(0)
                reopened = Inbox(replica, capacity=3)
                receiver = Receiver(sink, budget=4096, capacity=8, ttl=1000,
                                    clock=clock, inbox=reopened)

                payload4 = id4_payloads[leftover]
                sender = RepairSender(target, budget=4096, capacity=2)
                frames4 = sender.remember(4, payload4, mtu=20)
                source.sendto(frames4[0], target)
                self.assertEqual(receiver.collect(), Result('pending'))
                request = sender.poll(4, max_bytes=1200)
                source.sendto(request, target)
                data, peer = sink.recvfrom(1201)
                reply = receiver.feedback(peer, data)
                self.assertEqual(parsed(reply)[7], bits(0))
                missing = sender.repair(target, reply)
                self.assertEqual(missing, (frames4[1],))
                source.sendto(missing[0], target)
                self.assertEqual(receiver.collect(), Result('delivered', payload4))

                archive_view = reopened.peek('archive')
                self.assertEqual([r.message_id for r in archive_view], [4])
                self.assertEqual(archive_view[0].payload, payload4)

                forward_view = reopened.peek('forward')
                self.assertEqual([r.message_id for r in forward_view],
                                 [leftover, 4])
                self.assertEqual(forward_view[0].receipt, kept_receipt)
                self.assertEqual(forward_view[0].payload, PAYLOADS[leftover])
                self.assertEqual(forward_view[1].payload, payload4)
                self.assertEqual(
                    os.path.getsize(os.path.join(replica, 'payload.bin')), 12)
                reopened.close()

    # -- paragraph 3a: injected partial write, restart, then full resend ----
    def test_io_error_restart_recovery_then_resend(self):
        base, receipts = build_stuffed_directory(self.root)
        replica = os.path.join(self.root, 'fault-restart')
        shutil.copytree(base, replica)

        pre = Inbox(replica, capacity=3)
        for record in pre.peek('forward'):
            if record.message_id in (1, 3):
                self.assertTrue(pre.ack('forward', record.receipt))
        pre.close()

        fault = {'armed': True, 'fired': False, 'partial': 0}
        inbox = Inbox(replica, capacity=3, open_payload=faulty_opener(fault))
        receiver = Receiver(self.sink, budget=4096, capacity=8, ttl=1000,
                           clock=Clock(0), inbox=inbox)
        payload4 = b'FLT-RST1'  # exactly 8 bytes -> two fragments at mtu=20
        sender = RepairSender(self.target, budget=4096, capacity=2)
        frames4 = sender.remember(4, payload4, mtu=20)

        self.source.sendto(frames4[0], self.target)
        self.assertEqual(receiver.collect(), Result('pending'))
        request = sender.poll(4, max_bytes=1200)
        reply = self.ask(receiver, request)
        self.assertEqual(parsed(reply)[7], bits(0))
        self.assertEqual(sender.repair(self.target, reply), (frames4[1],))

        self.source.sendto(frames4[1], self.target)
        self.assertEqual(receiver.collect(), Result('inbox io error'))
        self.assertTrue(fault['fired'])
        self.assertGreater(fault['partial'], 0)

        # Old payloads and acknowledgements are intact; ID4 never became a
        # readable record.
        forward_view = inbox.peek('forward')
        self.assertEqual([r.message_id for r in forward_view], [2])
        self.assertEqual(forward_view[0].payload, PAYLOADS[2])
        self.assertEqual(inbox.peek('archive'), ())

        key = (self.source.getsockname(), 4)
        self.assertIn(key, receiver._pending)
        self.assertEqual(set(receiver._pending[key].parts), {0})
        self.assertEqual(receiver.reserved, 4)

        # Same-process control answer still reports only the last fragment.
        request2 = sender.poll(4, max_bytes=1200)
        reply2 = self.ask(receiver, request2)
        decoded2 = parsed(reply2)
        self.assertEqual(decoded2[1] & DELIVERED_FLAG, 0)
        self.assertEqual(decoded2[7], bits(0))

        inbox.close()

        # Reopen: the failed commit is absent and the old ack state survives.
        reopened = Inbox(replica, capacity=3)
        receiver2 = Receiver(self.sink, budget=4096, capacity=8, ttl=1000,
                            clock=Clock(0), inbox=reopened)
        forward_after = reopened.peek('forward')
        self.assertEqual([r.message_id for r in forward_after], [2])
        self.assertEqual(forward_after[0].payload, PAYLOADS[2])
        self.assertEqual(reopened.peek('archive'), ())
        # ID1 and ID3 were forward-acknowledged before the fault; their old
        # receipts now report already-acknowledged (False).  ID2 stays pending.
        self.assertFalse(reopened.ack('forward', receipts[1]))
        self.assertFalse(reopened.ack('forward', receipts[3]))
        self.assertEqual([r.message_id for r in reopened.peek('forward')], [2])

        # Unfinished fragments are not restored: resend the whole message.
        self.assertEqual(self.send_frames(frames4, receiver2),
                         Result('delivered', payload4))
        self.assertEqual([r.message_id for r in reopened.peek('forward')], [2, 4])
        self.assertEqual(reopened.peek('forward')[1].payload, payload4)
        self.assertEqual([r.message_id for r in reopened.peek('archive')], [4])
        self.assertEqual(os.path.getsize(os.path.join(replica, 'payload.bin')), 12)

        # The original RepairSender consumes the delivered reply and frees.
        request3 = sender.poll(4, max_bytes=1200)
        reply3 = self.ask(receiver2, request3)
        self.assertEqual(parsed(reply3)[1] & DELIVERED_FLAG, DELIVERED_FLAG)
        self.assertEqual(sender.repair(self.target, reply3), ())
        with self.assertRaises(KeyError):
            sender.poll(4, max_bytes=1)
        reopened.close()

    # -- paragraph 3b: same-process retry of only the last fragment --------
    def test_io_error_same_process_last_fragment_retry(self):
        base, _ = build_stuffed_directory(self.root)
        replica = os.path.join(self.root, 'fault-retry')
        shutil.copytree(base, replica)

        pre = Inbox(replica, capacity=3)
        for record in pre.peek('forward'):
            if record.message_id in (1, 3):
                self.assertTrue(pre.ack('forward', record.receipt))
        pre.close()

        fault = {'armed': True, 'fired': False, 'partial': 0}
        inbox = Inbox(replica, capacity=3, open_payload=faulty_opener(fault))
        receiver = Receiver(self.sink, budget=4096, capacity=8, ttl=1000,
                           clock=Clock(0), inbox=inbox)
        payload4 = b'RETRY-04'  # exactly 8 bytes -> two fragments at mtu=20
        sender = RepairSender(self.target, budget=4096, capacity=2)
        frames4 = sender.remember(4, payload4, mtu=20)

        self.source.sendto(frames4[0], self.target)
        self.assertEqual(receiver.collect(), Result('pending'))
        request = sender.poll(4, max_bytes=1200)
        reply = self.ask(receiver, request)
        self.assertEqual(sender.repair(self.target, reply), (frames4[1],))

        self.source.sendto(frames4[1], self.target)
        self.assertEqual(receiver.collect(), Result('inbox io error'))
        self.assertTrue(fault['fired'])

        # Re-query and repair in the same process, then resend ONLY the last
        # fragment; the one-shot fault has cleared and the commit succeeds.
        request2 = sender.poll(4, max_bytes=1200)
        reply2 = self.ask(receiver, request2)
        self.assertEqual(parsed(reply2)[7], bits(0))
        repaired = sender.repair(self.target, reply2)
        self.assertEqual(repaired, (frames4[1],))
        self.source.sendto(repaired[0], self.target)
        self.assertEqual(receiver.collect(), Result('delivered', payload4))

        forward_view = inbox.peek('forward')
        self.assertEqual([r.message_id for r in forward_view], [2, 4])
        self.assertEqual(forward_view[0].payload, PAYLOADS[2])
        self.assertEqual(forward_view[1].payload, payload4)
        self.assertEqual([r.message_id for r in inbox.peek('archive')], [4])
        self.assertEqual(os.path.getsize(os.path.join(replica, 'payload.bin')), 12)

        request3 = sender.poll(4, max_bytes=1200)
        reply3 = self.ask(receiver, request3)
        self.assertEqual(parsed(reply3)[1] & DELIVERED_FLAG, DELIVERED_FLAG)
        self.assertEqual(sender.repair(self.target, reply3), ())
        with self.assertRaises(KeyError):
            sender.poll(4, max_bytes=1)
        inbox.close()

    # -- paragraph 4: controllable clock, restart dedup and ID reuse --------
    def test_clock_ttl_restart_and_receipt_reuse(self):
        # (a) Double-acknowledged within TTL, reopened on the same clock:
        # the message must not be delivered again.
        dir_a = os.path.join(self.root, 'clock-a')
        make_payload_file(dir_a, 64)
        clock_a = Clock(0)
        inbox_a = Inbox(dir_a, capacity=4)
        receiver_a = Receiver(self.sink, budget=4096, capacity=8, ttl=10,
                              clock=clock_a, inbox=inbox_a)
        old_payload = b'WITHIN-TTL!!'
        frame_a = packets(100, old_payload)[0]
        self.source.sendto(frame_a, self.target)
        self.assertEqual(receiver_a.collect(), Result('delivered', old_payload))
        record_a = inbox_a.peek('forward')[0]
        self.assertTrue(inbox_a.ack('archive', record_a.receipt))
        self.assertTrue(inbox_a.ack('forward', record_a.receipt))
        inbox_a.close()

        inbox_a2 = Inbox(dir_a, capacity=4)
        receiver_a2 = Receiver(self.sink, budget=4096, capacity=8, ttl=10,
                               clock=Clock(0), inbox=inbox_a2)
        self.source.sendto(frame_a, self.target)
        self.assertEqual(receiver_a2.collect(), Result('already delivered'))
        self.assertIn((self.source.getsockname(), 100), receiver_a2._delivered)
        self.assertEqual(inbox_a2.peek('archive'), ())
        self.assertEqual(inbox_a2.peek('forward'), ())
        inbox_a2.close()

        # (b) Past TTL but forward never acked: no duplicate submission and
        # feedback still answers delivered with remaining TTL 0.
        dir_b = os.path.join(self.root, 'clock-b')
        make_payload_file(dir_b, 64)
        clock_b = Clock(0)
        inbox_b = Inbox(dir_b, capacity=4)
        receiver_b = Receiver(self.sink, budget=4096, capacity=8, ttl=10,
                             clock=clock_b, inbox=inbox_b)
        pending_payload = b'UNACKED-OLD'
        crc_old = zlib.crc32(pending_payload)
        frame_b = packets(200, pending_payload)[0]
        self.source.sendto(frame_b, self.target)
        self.assertEqual(receiver_b.collect(),
                         Result('delivered', pending_payload))
        old_receipt = inbox_b.peek('forward')[0].receipt
        self.assertTrue(inbox_b.ack('archive', old_receipt))
        inbox_b.close()

        inbox_b2 = Inbox(dir_b, capacity=4)
        clock_b.now = 0
        receiver_b2 = Receiver(self.sink, budget=4096, capacity=8, ttl=10,
                                clock=clock_b, inbox=inbox_b2)
        # Within TTL after restart: suppressed by restored dedup record.
        self.source.sendto(frame_b, self.target)
        self.assertEqual(receiver_b2.collect(), Result('already delivered'))

        clock_b.now = 11
        self.source.sendto(frame_b, self.target)
        self.assertEqual(receiver_b2.collect(), Result('already delivered'))
        forward_old = inbox_b2.peek('forward')
        self.assertEqual([r.message_id for r in forward_old], [200])
        self.assertEqual(forward_old[0].payload, pending_payload)

        request = control_request(200, 1, crc_old, nonce=42)
        reply = self.ask(receiver_b2, request)
        decoded = parsed(reply)
        self.assertEqual(decoded[1] & DELIVERED_FLAG, DELIVERED_FLAG)
        self.assertEqual(decoded[6], 0)  # remaining TTL

        # The second consumer confirms the expired old record; the ID is then
        # reusable with new content and the stale receipt cannot touch it.
        self.assertTrue(inbox_b2.ack('forward', old_receipt))
        new_payload = b'NEW-CONTENT!'
        new_frame = packets(200, new_payload)[0]
        self.source.sendto(new_frame, self.target)
        self.assertEqual(receiver_b2.collect(),
                         Result('delivered', new_payload))

        new_forward = inbox_b2.peek('forward')
        self.assertEqual(len(new_forward), 1)
        new_record = new_forward[0]
        self.assertEqual(new_record.message_id, 200)
        self.assertEqual(new_record.payload, new_payload)
        self.assertNotEqual(new_record.receipt, old_receipt)
        self.assertEqual(inbox_b2.peek('archive')[0].payload, new_payload)

        self.assertFalse(inbox_b2.ack('forward', old_receipt))
        self.assertEqual(inbox_b2.peek('forward')[0].receipt, new_record.receipt)
        self.assertTrue(inbox_b2.ack('forward', new_record.receipt))
        self.assertEqual(inbox_b2.peek('forward'), ())
        self.assertEqual(os.path.getsize(os.path.join(dir_b, 'payload.bin')), 64)
        inbox_b2.close()

    # -- receiver quotas still take precedence over inbox quotas -------------
    def test_receiver_byte_quota_error_precedes_inbox_full(self):
        directory = os.path.join(self.root, 'quota')
        make_payload_file(directory, 4)
        inbox = Inbox(directory, capacity=1)
        inbox.commit(('127.0.0.1', 9999), 1, 1, zlib.crc32(b'bbbb'), b'bbbb', 0)
        receiver = Receiver(self.sink, budget=3, capacity=2, ttl=1000,
                            clock=Clock(0), inbox=inbox)
        frames = packets(2, b'abcd', mtu=18)  # two 2-byte payload fragments
        self.source.sendto(frames[0], self.target)
        self.assertEqual(receiver.collect(), Result('pending'))
        self.assertEqual(receiver.reserved, 2)
        self.source.sendto(frames[1], self.target)
        self.assertEqual(receiver.collect(), Result('no byte capacity'))
        self.assertEqual(receiver.reserved, 2)
        self.assertIn((self.source.getsockname(), 2), receiver._pending)

        request = control_request(2, 2, zlib.crc32(b'abcd'))
        reply = self.ask(receiver, request)
        self.assertEqual(parsed(reply)[7], bits(0))
        self.assertEqual([r.message_id for r in inbox.peek('forward')], [1])
        self.assertEqual(os.path.getsize(os.path.join(directory, 'payload.bin')), 4)
        inbox.close()

    # -- urgent reclamation is deferred until the inbox commit succeeds ------
    def test_urgent_eviction_only_after_inbox_commit(self):
        directory = os.path.join(self.root, 'urgent-inbox')
        make_payload_file(directory, 4)
        inbox = Inbox(directory, capacity=1)
        pre_receipt = inbox.commit(('127.0.0.1', 9999), 1, 1,
                                    zlib.crc32(b'bbbb'), b'bbbb', 0).receipt

        urgent = sock()
        ordinary = sock()
        self.addCleanup(urgent.close)
        self.addCleanup(ordinary.close)
        receiver = Receiver(self.sink, budget=1000, capacity=2, ttl=1000,
                            clock=Clock(0), inbox=inbox,
                            urgent_peers=[urgent.getsockname()])

        # One ordinary in-progress assembly plus the restored delivered tomb
        # fills the two receiver slots, so a new urgent message needs a slot.
        ordinary_frames = packets(10, b'abcdefghij', mtu=20)
        for frame in ordinary_frames[:2]:
            ordinary.sendto(frame, self.target)
            self.assertEqual(receiver.collect(), Result('pending'))
        ordinary_key = (ordinary.getsockname(), 10)
        self.assertIn(ordinary_key, receiver._pending)

        urgent_frame = packets(11, b'OK')[0]
        urgent.sendto(urgent_frame, self.target)
        self.assertEqual(receiver.collect(), Result('inbox full'))
        # Nothing was reclaimed and the ordinary prefix survives.
        self.assertIn(ordinary_key, receiver._pending)
        self.assertEqual(receiver.reserved, 8)

        # Free the inbox record (both consumers) and retry the same urgent
        # fragment: commit succeeds first, then the original urgent reclaim
        # runs and the message is delivered.
        self.assertTrue(inbox.ack('archive', pre_receipt))
        self.assertTrue(inbox.ack('forward', pre_receipt))
        urgent.sendto(urgent_frame, self.target)
        self.assertEqual(receiver.collect(), Result('delivered', b'OK'))
        self.assertNotIn(ordinary_key, receiver._pending)
        inbox.close()


if __name__ == '__main__':
    unittest.main()
