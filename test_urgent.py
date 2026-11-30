"""Acceptance tests for urgent admission and repair queries over real UDP."""
import socket
import unittest
import zlib

import fragments
from fragments import (CONTROL_REPLY, CONTROL_REQUEST, DELIVERED_FLAG, HEADER,
                       MAX_PARTS, MAX_PACKET, REPLY_MAGIC, REQUEST_MAGIC,
                       Receiver, RepairSender, Result, packets)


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


def request(message_id, count, crc, nonce=0):
    return CONTROL_REQUEST.pack(REQUEST_MAGIC, 0, nonce, message_id, count, crc)


def parsed(reply):
    return CONTROL_REPLY.unpack(reply)  # magic, flags, nonce, id, count, crc, expires, bits


class AcceptanceTests(unittest.TestCase):
    def setUp(self):
        self.urgent = sock()
        self.a = sock()
        self.b = sock()
        self.sink = sock()
        self.clock = Clock()
        self.receiver = Receiver(
            self.sink, budget=10, capacity=2, ttl=10, clock=self.clock,
            urgent_peers=[self.urgent.getsockname()])

    def tearDown(self):
        for s in (self.urgent, self.a, self.b, self.sink):
            s.close()

    def feed(self, source, frames):
        last = None
        for frame in frames:
            source.sendto(frame, self.sink.getsockname())
            last = self.receiver.collect()
        return last

    def ask(self, source, request_bytes):
        source.sendto(request_bytes, self.sink.getsockname())
        data, peer = self.sink.recvfrom(MAX_PACKET + 1)
        return self.receiver.feedback(peer, data)

    # -- the acceptance scenario -------------------------------------------
    def test_urgent_reclaim_then_repair(self):
        frames_a = packets(1, b'abcdefghij', mtu=20)
        self.assertEqual([len(f) for f in frames_a], [20, 20, 18])
        self.assertEqual(self.feed(self.a, frames_a[:2]), Result('pending'))
        self.assertEqual(self.receiver.reserved, 8)

        self.clock.now = 1
        frames_b = packets(1, b'qrst', mtu=18)
        self.assertEqual(self.feed(self.b, frames_b[:1]), Result('pending'))
        self.assertEqual(self.receiver.reserved, 10)
        self.assertEqual(len(self.receiver._pending) + len(self.receiver._delivered),
                         self.receiver.capacity)

        crc_a = HEADER.unpack_from(frames_a[0])[4]
        held = self.ask(self.a, request(1, 3, crc_a, nonce=7))
        self.assertEqual(parsed(held)[1], 0)
        self.assertEqual(parsed(held)[7], bits(0, 1))

        # Urgent: 2-byte first fragment needs one slot and two bytes.
        self.clock.now = 2
        urgent = packets(9, b'OK!!', mtu=18)
        self.assertEqual(self.feed(self.urgent, urgent[:1]), Result('pending'))
        self.assertEqual(self.receiver.reserved, 4)
        self.assertNotIn((self.a.getsockname(), 1), self.receiver._pending)
        self.assertIn((self.b.getsockname(), 1), self.receiver._pending)
        self.assertIn((self.urgent.getsockname(), 9), self.receiver._pending)

        # A 10-byte single-fragment message: only B could be reclaimed and that
        # frees two bytes, so bytes remain short.
        big = packets(10, b'0123456789')  # default MTU, one frame
        self.assertEqual(len(big), 1)
        self.assertEqual(self.feed(self.urgent, big), Result('no byte capacity'))

        # A small single fragment that would fit after reclaiming B, but its
        # content is corrupt: no reclaim happens.
        broken = packets(11, b'xy')[0]
        self.assertEqual(len(broken), 18)
        broken = broken[:-1] + bytes([broken[-1] ^ 0xff])
        self.assertEqual(self.feed(self.urgent, [broken]), Result('checksum mismatch'))
        self.assertEqual(self.receiver.reserved, 4)
        self.assertIn((self.b.getsockname(), 1), self.receiver._pending)
        self.assertIn((self.urgent.getsockname(), 9), self.receiver._pending)

        # B's state is intact and its query asks for index 1 only.
        crc_b = HEADER.unpack_from(frames_b[0])[4]
        reply_b = self.ask(self.b, request(1, 2, crc_b, nonce=8))
        self.assertEqual(parsed(reply_b)[7], bits(0))

        self.assertEqual(self.feed(self.urgent, urgent[1:]), Result('delivered', b'OK!!'))

    def test_stale_and_repeated_replies(self):
        frames_a = packets(1, b'abcdefghij', mtu=20)
        self.feed(self.a, frames_a[:2])
        crc_a = HEADER.unpack_from(frames_a[0])[4]
        self.clock.now = 1
        self.feed(self.b, packets(1, b'qrst', mtu=18)[:1])

        # A reply captured while A was still whole and before the reclaim.
        old_reply = self.ask(self.a, request(1, 3, crc_a, nonce=1))
        self.assertEqual(parsed(old_reply)[7], bits(0, 1))

        self.clock.now = 2
        urgent = packets(9, b'OK!!', mtu=18)
        self.assertEqual(self.feed(self.urgent, urgent[:1]), Result('pending'))
        self.assertEqual(self.feed(self.urgent, packets(10, b'0123456789')),
                         Result('no byte capacity'))
        broken = packets(11, b'xy')[0][:-1] + bytes([packets(11, b'xy')[0][-1] ^ 0xff])
        self.assertEqual(self.feed(self.urgent, [broken]), Result('checksum mismatch'))
        self.assertEqual(self.feed(self.urgent, urgent[1:]), Result('delivered', b'OK!!'))
        self.assertEqual(self.receiver.reserved, 2)

        # At time 11 B expired; the urgent delivery is still in its dedup
        # window; A's original index 0 arrives late.
        self.clock.now = 11
        self.assertEqual(self.feed(self.a, frames_a[:1]), Result('pending'))
        self.assertEqual(self.receiver.reserved, 4)
        self.assertIn((self.urgent.getsockname(), 9), self.receiver._delivered)
        self.assertNotIn((self.b.getsockname(), 1), self.receiver._pending)

        sender = RepairSender(self.sink.getsockname(), budget=100, capacity=1)
        sent = sender.remember(1, b'abcdefghij', mtu=20)
        self.assertEqual(len(sent), 3)

        req = sender.poll(1, max_bytes=18)
        fresh = self.ask(self.a, req)
        self.assertEqual(parsed(fresh)[7], bits(0))
        repaired = sender.repair(self.sink.getsockname(), fresh)
        self.assertEqual(repaired, (sent[2],))
        self.assertEqual(sum(len(f) for f in repaired), 18)

        # The old reply (different query nonce) and a repeat of the fresh one
        # are both ignored and do not consume a further round.
        self.assertEqual(sender.repair(self.sink.getsockname(), old_reply), ())
        self.assertEqual(sender.repair(self.sink.getsockname(), fresh), ())

        # Delivering index 2 leaves 0 and 2 held: only index 1 is missing.
        self.assertEqual(self.feed(self.a, [sent[2]]), Result('pending'))
        req = sender.poll(1, max_bytes=20)
        reply = self.ask(self.a, req)
        self.assertEqual(parsed(reply)[7], bits(0, 2))
        reply_bytes = sender.repair(self.sink.getsockname(), reply)
        self.assertEqual(reply_bytes, (sent[1],))
        self.assertEqual(sum(len(f) for f in reply_bytes), 20)
        self.assertEqual(self.feed(self.a, reply_bytes), Result('delivered', b'abcdefghij'))

        # Repeats of the urgent and ordinary messages report delivered.
        self.assertEqual(self.feed(self.urgent, urgent[:1]), Result('already delivered'))
        self.assertEqual(self.feed(self.a, frames_a[:1]), Result('already delivered'))

        # A query now reports delivery; the sender drops its cache, and the
        # old reply cannot resurrect it.
        req = sender.poll(1, max_bytes=MAX_PARTS * MAX_PACKET)
        reply = self.ask(self.a, req)
        self.assertEqual(parsed(reply)[1] & DELIVERED_FLAG, DELIVERED_FLAG)
        self.assertEqual(sender.repair(self.sink.getsockname(), reply), ())
        self.assertEqual(sender.repair(self.sink.getsockname(), old_reply), ())
        with self.assertRaises(KeyError):
            sender.poll(1, max_bytes=1)

    # -- query state, expiry and no records --------------------------------
    def test_expiry_and_missing_record(self):
        frames = packets(2, b'abcd', mtu=18)
        self.feed(self.a, frames[:1])
        crc = HEADER.unpack_from(frames[0])[4]
        reply = self.ask(self.a, request(2, 2, crc, nonce=5))
        self.assertEqual(parsed(reply)[7], bits(0))
        # Querying at the expiry instant applies the TTL rule and does not
        # refresh the record.
        self.clock.now = 10
        reply = self.ask(self.a, request(2, 2, crc, nonce=6))
        self.assertIsNotNone(reply)
        self.assertEqual(parsed(reply)[7], bits())
        self.assertEqual(self.receiver.reserved, 0)
        self.assertEqual(self.receiver._pending, {})

        # No record at all: every part is reported missing.
        reply = self.ask(self.a, request(3, 4, zlib.crc32(b'wxyz'), nonce=7))
        self.assertIsNotNone(reply)
        self.assertEqual(parsed(reply)[7], bits())

    def test_invalid_requests(self):
        frames = packets(3, b'wxyz', mtu=18)
        self.feed(self.a, frames[:1])
        crc = HEADER.unpack_from(frames[0])[4]
        peer = self.a.getsockname()
        self.assertIsNone(self.receiver.feedback(peer, b'junk'))
        self.assertIsNone(self.receiver.feedback(peer, b'\x00' * 19))
        self.assertIsNone(self.receiver.feedback(
            peer, CONTROL_REQUEST.pack(b'NOPE', 0, 0, 3, 2, crc)))
        self.assertIsNone(self.receiver.feedback(
            peer, CONTROL_REQUEST.pack(REQUEST_MAGIC, 5, 0, 3, 2, crc)))
        self.assertIsNone(self.receiver.feedback(peer, request(3, 0, crc)))
        self.assertIsNone(self.receiver.feedback(peer, request(3, 257, crc)))
        # Count and checksum conflict with the pending record.
        self.assertIsNone(self.receiver.feedback(peer, request(3, 3, crc)))
        self.assertIsNone(self.receiver.feedback(peer, request(3, 2, crc ^ 1)))
        # A different sender has a different identity.
        self.assertIsNotNone(self.receiver.feedback(
            self.b.getsockname(), request(3, 2, crc)))

    # -- control limits and skipped fragments ------------------------------
    def test_256_parts_and_allowance(self):
        payload = b'A' * 511  # 256 parts at MTU 18
        frames = packets(1, payload, mtu=18)
        self.assertEqual(len(frames), MAX_PARTS)
        total = sum(len(f) for f in frames)
        sender = RepairSender(self.sink.getsockname(), budget=total, capacity=1)
        self.assertEqual(sender.remember(1, payload, mtu=18), frames)
        crc = HEADER.unpack_from(frames[0])[4]

        req = sender.poll(1, max_bytes=MAX_PARTS * MAX_PACKET)
        self.assertEqual(len(req), CONTROL_REQUEST.size)
        reply = self.ask(self.a, req)
        self.assertEqual(len(reply), CONTROL_REPLY.size)
        self.assertLessEqual(len(req), 96)
        self.assertLessEqual(len(reply), 96)
        self.assertEqual(len(sender.repair(self.sink.getsockname(), reply)), MAX_PARTS)

        # 35 bytes fit index 0 (18) and index 255 (17); index 1 is skipped.
        req = sender.poll(1, max_bytes=35)
        reply = self.ask(self.a, req)
        out = sender.repair(self.sink.getsockname(), reply)
        self.assertEqual(out, (frames[0], frames[255]))
        self.assertEqual(sum(len(f) for f in out), 35)

        # Too little for any fragment.
        req = sender.poll(1, max_bytes=16)
        reply = self.ask(self.a, req)
        self.assertEqual(sender.repair(self.sink.getsockname(), reply), ())

        for bad in (-1, MAX_PARTS * MAX_PACKET + 1, 1.5, True):
            with self.assertRaises(ValueError):
                sender.poll(1, max_bytes=bad)
        with self.assertRaises(KeyError):
            sender.poll(99, max_bytes=1)

    def test_repair_cache_limits(self):
        sender = RepairSender(self.sink.getsockname(), budget=50, capacity=2)
        self.assertEqual(sender.remember(1, b'ab', mtu=18), packets(1, b'ab', mtu=18))
        with self.assertRaises(ValueError):
            sender.remember(1, b'ab', mtu=18)
        with self.assertRaises(ValueError):
            sender.remember(2, b'q' * 40, mtu=18)       # over the byte budget
        with self.assertRaises(ValueError):
            sender.remember(2, b'ab', mtu=12)           # invalid MTU
        self.assertEqual(sender.remember(2, b'ab', mtu=18), packets(2, b'ab', mtu=18))
        # 18 + 18 cached; a 24-byte message would exceed the 50-byte budget.
        with self.assertRaises(ValueError):
            sender.remember(3, b'wxyz1234', mtu=18)     # cumulative budget
        with self.assertRaises(ValueError):
            sender.remember(4, b'ab', mtu=18)           # over the slot budget
        sender.discard(1)
        sender.discard(99)                              # unknown is allowed
        self.assertEqual(sender.remember(4, b'ab', mtu=18), packets(4, b'ab', mtu=18))
        sender.discard(4)
        sender.remember(4, b'zz', mtu=18)
        with self.assertRaises(KeyError):
            sender.poll(1, max_bytes=1)

    def test_foreign_and_malformed_replies_do_not_consume_round(self):
        frames = packets(4, b'abcd', mtu=18)
        self.feed(self.a, frames[:1])
        sender = RepairSender(self.sink.getsockname(), budget=100, capacity=1)
        sender.remember(4, b'abcd', mtu=18)
        req = sender.poll(4, max_bytes=MAX_PACKET)
        nonce = CONTROL_REQUEST.unpack(req)[2]
        crc = HEADER.unpack_from(frames[0])[4]
        reply = self.ask(self.a, req)
        self.assertEqual(len(reply), CONTROL_REPLY.size)
        # Wrong source endpoint, truncation, wrong magic, wrong nonce, wrong
        # identity: all ignored, and the round is still usable.
        self.assertEqual(sender.repair(self.a.getsockname(), reply), ())
        self.assertEqual(sender.repair(self.sink.getsockname(), reply[:-1]), ())
        bad_magic = CONTROL_REPLY.pack(b'XXXX', 0, nonce, 4, 2, crc, 0, bits())
        self.assertEqual(sender.repair(self.sink.getsockname(), bad_magic), ())
        wrong_nonce = CONTROL_REPLY.pack(REPLY_MAGIC, 0, nonce ^ 1, 4, 2, crc, 0, bits())
        self.assertEqual(sender.repair(self.sink.getsockname(), wrong_nonce), ())
        wrong_id = CONTROL_REPLY.pack(REPLY_MAGIC, 0, nonce, 5, 2, crc, 0, bits())
        self.assertEqual(sender.repair(self.sink.getsockname(), wrong_id), ())
        self.assertEqual(sender.repair(self.sink.getsockname(), reply), (frames[1],))

    def test_lost_repair_fragment_then_repoll(self):
        frames = packets(5, b'abcdefghij', mtu=20)
        self.feed(self.a, frames[:2])
        crc = HEADER.unpack_from(frames[0])[4]
        sender = RepairSender(self.sink.getsockname(), budget=100, capacity=1)
        sender.remember(5, b'abcdefghij', mtu=20)
        req = sender.poll(5, max_bytes=18)
        reply = self.ask(self.a, req)
        out = sender.repair(self.sink.getsockname(), reply)
        self.assertEqual(out, (frames[2],))
        # Lose that fragment: re-query and still get index 2.
        req = sender.poll(5, max_bytes=18)
        reply = self.ask(self.a, req)
        self.assertEqual(parsed(reply)[7], bits(0, 1))
        self.assertEqual(sender.repair(self.sink.getsockname(), reply), (frames[2],))

    def test_repoll_invalidates_earlier_reply(self):
        frames = packets(6, b'abcdef', mtu=19)
        self.feed(self.a, frames[:1])
        crc = HEADER.unpack_from(frames[0])[4]
        sender = RepairSender(self.sink.getsockname(), budget=100, capacity=1)
        sender.remember(6, b'abcdef', mtu=19)
        first_req = sender.poll(6, max_bytes=MAX_PACKET)
        first_reply = self.ask(self.a, first_req)
        self.assertEqual(parsed(first_reply)[7], bits(0))
        # A fresh poll replaces the query; the first reply is now stale.
        second_req = sender.poll(6, max_bytes=MAX_PACKET)
        self.assertNotEqual(CONTROL_REQUEST.unpack(first_req)[2],
                            CONTROL_REQUEST.unpack(second_req)[2])
        self.assertEqual(sender.repair(self.sink.getsockname(), first_reply), ())
        second_reply = self.ask(self.a, second_req)
        self.assertEqual(sender.repair(self.sink.getsockname(), second_reply), (frames[1],))

    def test_urgent_peer_limit_and_normalization(self):
        peer = ('127.0.0.1', 9)
        receiver = Receiver(self.sink, budget=10, capacity=4, ttl=2,
                            clock=self.clock, urgent_peers=[list(peer) for _ in range(64)])
        self.assertEqual(receiver.urgent_peers[0], peer)
        with self.assertRaises(ValueError):
            Receiver(self.sink, budget=10, capacity=4, ttl=2,
                     clock=self.clock, urgent_peers=[peer] * 65)

    # -- failure classification -------------------------------------------
    def test_both_quotas_short_returns_no_message_slots(self):
        # Two urgent partial messages fill the byte budget and both slots;
        # neither can be reclaimed for a third urgent fragment, so both
        # quotas are short at once.
        self.feed(self.urgent, packets(21, b'abcdefghij', mtu=21)[:1])
        self.feed(self.urgent, packets(22, b'klmnopqrst', mtu=21)[:1])
        self.assertEqual(self.receiver.reserved, 10)
        self.assertEqual(len(self.receiver._pending), 2)
        third = packets(23, b'uvwxyz0123', mtu=21)[:1]
        self.assertEqual(self.feed(self.urgent, third), Result('no message slots'))
        self.assertEqual(self.receiver.reserved, 10)
        self.assertEqual(len(self.receiver._pending), 2)

    def test_slot_short_with_delivered_records(self):
        tiny = packets(31, b'hi')[0]
        self.assertEqual(self.feed(self.b, [tiny]), Result('delivered', b'hi'))
        self.assertEqual(self.feed(self.a, [packets(32, b'ho')[0]]),
                         Result('delivered', b'ho'))
        self.assertEqual(self.feed(self.urgent, [packets(33, b'up')[0]]),
                         Result('no message slots'))
        self.assertEqual(self.receiver.reserved, 0)
        self.assertEqual(len(self.receiver._delivered), 2)


if __name__ == '__main__':
    unittest.main()
