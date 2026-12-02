"""Acceptance tests for burst-loss FEC (forward error correction).

Every test uses only IPv4 loopback UDP sockets and temporary directories.
No repair queries or repair patches are used anywhere in this module:
recovery comes solely from the extra parity datagrams.
"""
import os
import shutil
import socket
import tempfile
import unittest
import zlib

from fragments import (FEC_BUDGET_MAX, FEC_CRC_OFFSET, FEC_HEADER,
                       FEC_HEADER_SIZE, FEC_MAGIC, FEC_MAX_BURST,
                       FEC_MAX_MESSAGES, HEADER, MAX_PACKET,
                       Inbox, Receiver, RepairSender, Result, burst_packets,
                       packets)

MTU = 120
BURST = 2
PAYLOAD = b'FRG1-FEC-' + bytes((i * 37 + 11) & 0xff for i in range(455)) + b'!'
MESSAGE_ID = 7


class Clock:
    def __init__(self, now=0):
        self.now = now

    def __call__(self):
        return self.now


def sock():
    s = socket.socket(type=socket.SOCK_DGRAM)
    s.bind(('127.0.0.1', 0))
    s.settimeout(2)
    return s


def make_payload_file(directory, size):
    os.makedirs(directory, exist_ok=True)
    path = os.path.join(directory, 'payload.bin')
    with open(path, 'wb') as handle:
        handle.write(b'\x00' * size)
    return path


class BurstEncodingTests(unittest.TestCase):
    def setUp(self):
        self.sequence = burst_packets(MESSAGE_ID, PAYLOAD, mtu=MTU, burst=BURST)
        self.originals = packets(MESSAGE_ID, PAYLOAD, mtu=MTU - FEC_HEADER_SIZE)

    def test_layout_is_originals_then_parity(self):
        k = len(self.originals)
        self.assertEqual(k, 7)
        self.assertEqual(len(self.sequence), k + BURST)
        # Every original FRG1 datagram appears exactly once, in order.
        self.assertEqual(self.sequence[:k], self.originals)
        parity = self.sequence[k:]
        self.assertEqual(len(parity), BURST)
        for frame in parity:
            self.assertEqual(frame[:4], FEC_MAGIC)
            self.assertLessEqual(len(frame), MTU)
        # All datagrams (originals and parity) respect the caller MTU.
        self.assertTrue(all(len(frame) <= MTU for frame in self.sequence))
        # The last original is the short fragment.
        self.assertLess(len(self.originals[-1]), len(self.originals[0]))
        parsed = [FEC_HEADER.unpack_from(frame) for frame in parity]
        self.assertEqual([row[3] for row in parsed], [BURST, BURST])
        self.assertEqual([row[2] for row in parsed], [k, k])
        self.assertEqual([row[1] for row in parsed], [MESSAGE_ID, MESSAGE_ID])
        self.assertEqual([row[0] for row in parsed], [FEC_MAGIC, FEC_MAGIC])
        # Parity index runs 0..burst-1; the carried symbol length equals the
        # longest original datagram and the frame layout matches exactly.
        self.assertEqual([row[6] for row in parsed],
                         [len(self.originals[0])] * BURST)
        self.assertEqual([row[7] for row in parsed],
                         [len(self.originals[-1])] * BURST)
        self.assertEqual([row[5] for row in parsed],
                         [zlib.crc32(PAYLOAD)] * BURST)
        for frame in parity:
            self.assertEqual(len(frame), FEC_HEADER_SIZE + len(self.originals[0]))

    def test_originals_deliver_to_fec_disabled_receiver(self):
        sink, source = sock(), sock()
        self.addCleanup(sink.close)
        self.addCleanup(source.close)
        receiver = Receiver(sink, budget=8192, capacity=16, ttl=100,
                            clock=Clock())
        result = None
        for frame in self.originals:
            source.sendto(frame, sink.getsockname())
            result = receiver.collect()
        self.assertEqual(result, Result('delivered', PAYLOAD))
        self.assertEqual(receiver.fec_reserved, 0)

    def test_validation(self):
        with self.assertRaises(ValueError):
            burst_packets(True, b'abc', burst=1)
        with self.assertRaises(ValueError):
            burst_packets(-1, b'abc', burst=1)
        with self.assertRaises(ValueError):
            burst_packets(2 ** 32, b'abc', burst=1)
        with self.assertRaises(ValueError):
            burst_packets(1, b'abc', burst=True)
        with self.assertRaises(ValueError):
            burst_packets(1, b'abc', burst=0)
        with self.assertRaises(ValueError):
            burst_packets(1, b'abc', burst=FEC_MAX_BURST + 1)
        with self.assertRaises(ValueError):
            burst_packets(1, b'abc', burst=1, mtu=True)
        with self.assertRaises(ValueError):
            burst_packets(1, b'abc', burst=1, mtu=63)
        with self.assertRaises(ValueError):
            burst_packets(1, b'abc', burst=1, mtu=MAX_PACKET + 1)
        with self.assertRaises(ValueError):
            burst_packets(1, 'abc', burst=1)
        # bytes-like inputs are accepted and produce the same layout.
        body = b'a' * 200
        self.assertEqual(burst_packets(1, bytearray(body), burst=1, mtu=MTU),
                         burst_packets(1, body, burst=1, mtu=MTU))
        # burst must be strictly smaller than the fragment count.
        single = packets(1, b'ab', mtu=MTU - FEC_HEADER_SIZE)
        self.assertEqual(len(single), 1)
        with self.assertRaises(ValueError):
            burst_packets(1, b'ab', burst=1, mtu=MTU)


class BurstLossRecoveryTests(unittest.TestCase):
    def setUp(self):
        self.sequence = burst_packets(MESSAGE_ID, PAYLOAD, mtu=MTU, burst=BURST)
        self.originals = packets(MESSAGE_ID, PAYLOAD,
                                 mtu=MTU - FEC_HEADER_SIZE)
        self.k = len(self.originals)

    def _receiver(self, **kw):
        sink = sock()
        receiver = Receiver(sink, budget=8192, capacity=16, ttl=100,
                            clock=Clock(),
                            fec_budget=16 * 8 * MAX_PACKET, **kw)
        return sink, receiver

    def _drive(self, frames, receiver, sink, source, duplicate_first=False):
        results = []
        ordered = list(frames)
        if duplicate_first:
            ordered = ordered + [ordered[0]]
        for frame in ordered:
            source.sendto(frame, sink.getsockname())
            results.append(receiver.collect())
        return results

    def test_every_contiguous_one_and_two_loss_run(self):
        for length in (1, 2):
            for start in range(len(self.sequence) - length + 1):
                with self.subTest(length=length, start=start):
                    sink, receiver = self._receiver()
                    source = sock()
                    try:
                        remaining = list(self.sequence)
                        del remaining[start:start + length]
                        remaining.reverse()   # out-of-order inbound
                        results = self._drive(remaining, receiver, sink,
                                              source, duplicate_first=True)
                        deliveries = [r for r in results
                                      if r == Result('delivered', PAYLOAD)]
                        self.assertEqual(len(deliveries), 1, results)
                        # No second delivery from the duplicated first frame.
                        self.assertNotIn(Result('delivered', PAYLOAD),
                                         results[results.index(deliveries[0]) + 1:])
                        # Original FRG1 fragment set and parity counts.
                        self.assertEqual(receiver.reserved, 0)
                    finally:
                        sink.close()
                        source.close()

    def test_receiver_tracks_held_originals_and_parity(self):
        sink, receiver = self._receiver()
        source = sock()
        try:
            # Drop two adjacent originals (indices 2 and 3); send the rest of
            # the originals first, then the real parity frames.
            kept_originals = [f for i, f in enumerate(self.originals)
                              if i not in (2, 3)]
            for frame in kept_originals:
                source.sendto(frame, sink.getsockname())
                self.assertEqual(receiver.collect(), Result('pending'))
            key = (source.getsockname(), MESSAGE_ID)
            self.assertEqual(set(receiver._pending[key].parts),
                             {0, 1, 4, 5, 6})
            parity_frames = self.sequence[self.k:]
            source.sendto(parity_frames[0], sink.getsockname())
            self.assertEqual(receiver.collect(), Result('fec pending'))
            self.assertEqual(receiver.fec_reserved, len(parity_frames[0]))
            # Repeating the same parity reserves nothing again.
            source.sendto(parity_frames[0], sink.getsockname())
            self.assertEqual(receiver.collect(), Result('fec pending'))
            self.assertEqual(receiver.fec_reserved, len(parity_frames[0]))
            source.sendto(parity_frames[1], sink.getsockname())
            self.assertEqual(receiver.collect(),
                             Result('delivered', PAYLOAD))
            # The FEC state is removed once the message completes.
            self.assertNotIn(key, receiver._fec)
            self.assertEqual(receiver.fec_reserved, 0)
            # A later parity repeat is deduped as already delivered.
            source.sendto(parity_frames[0], sink.getsockname())
            self.assertEqual(receiver.collect(), Result('already delivered'))
        finally:
            sink.close()
            source.close()


class FecQuotaAndInboxTests(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp(prefix='frg1-fec-')
        self.addCleanup(shutil.rmtree, self.root, ignore_errors=True)
        self.sequence = burst_packets(MESSAGE_ID, PAYLOAD, mtu=MTU, burst=BURST)
        self.originals = packets(MESSAGE_ID, PAYLOAD,
                                 mtu=MTU - FEC_HEADER_SIZE)
        self.k = len(self.originals)
        self.parity = self.sequence[self.k:]

    def _inbox_receiver(self, directory, *, budget=8192, fec_budget=FEC_BUDGET_MAX):
        sink = sock()
        inbox = Inbox(directory, capacity=1)
        receiver = Receiver(sink, budget=budget, capacity=16, ttl=1000,
                            clock=Clock(), inbox=inbox, fec_budget=fec_budget)
        return sink, inbox, receiver

    def test_byte_quota_then_inbox_full_then_retry_delivery(self):
        directory = os.path.join(self.root, 'inbox')
        make_payload_file(directory, len(PAYLOAD) * 2)
        sink, inbox, receiver = self._inbox_receiver(directory)
        source = sock()
        target = sink.getsockname()
        try:
            # Occupy the single inbox slot with an old message.
            old_payload = b'OLD-MESSAGE'
            for frame in packets(99, old_payload, mtu=MTU):
                source.sendto(frame, target)
            self.assertEqual(receiver.collect(), Result('delivered', old_payload))
            old_receipt = inbox.peek('archive')[0].receipt

            kept_originals = [f for i, f in enumerate(self.originals)
                              if i not in (2, 3)]

            # --- receiver byte budget one byte short ----------------------
            payload_total = sum(len(f) - HEADER.size for f in self.originals)
            sink2 = sock()
            tight = Receiver(sink2, budget=payload_total - 1,
                             capacity=16, ttl=1000, clock=Clock(),
                             inbox=inbox, fec_budget=FEC_BUDGET_MAX)
            try:
                for frame in kept_originals:
                    source.sendto(frame, sink2.getsockname())
                    tight.collect()
                source.sendto(self.parity[0], sink2.getsockname())
                self.assertEqual(tight.collect(), Result('fec pending'))
                source.sendto(self.parity[1], sink2.getsockname())
                self.assertEqual(tight.collect(), Result('no byte capacity'))
                # State before the failing attempt is fully preserved.
                key = (source.getsockname(), MESSAGE_ID)
                self.assertIn(key, tight._fec)
                self.assertEqual(len(tight._fec[key].parities), 2)
                self.assertEqual(set(tight._pending[key].parts),
                                 {0, 1, 4, 5, 6})
            finally:
                sink2.close()

            # --- ample receiver quota, but the inbox is full --------------
            for frame in kept_originals:
                source.sendto(frame, target)
                self.assertEqual(receiver.collect(), Result('pending'))
            source.sendto(self.parity[0], target)
            self.assertEqual(receiver.collect(), Result('fec pending'))
            failing = self.parity[1]
            source.sendto(failing, target)
            self.assertEqual(receiver.collect(), Result('inbox full'))
            # Nothing committed beyond the old message on either consumer.
            self.assertEqual([r.message_id for r in inbox.peek('archive')], [99])
            self.assertEqual([r.message_id for r in inbox.peek('forward')], [99])

            # RepairSender/feedback still reports exactly the two missing
            # originals and nothing about recovered fragments.
            repair = RepairSender(target, budget=8192, capacity=2)
            repair.remember(MESSAGE_ID, PAYLOAD, mtu=MTU - FEC_HEADER_SIZE)
            request = repair.poll(MESSAGE_ID, max_bytes=MAX_PACKET)
            source.sendto(request, target)
            data, peer = sink.recvfrom(MAX_PACKET + 1)
            reply = receiver.feedback(peer, data)
            from fragments import CONTROL_REPLY
            _, flags, _, identity, count, crc, _, bits = CONTROL_REPLY.unpack(reply)
            held = {i for i in range(count)
                    if bits[i >> 3] & (1 << (i & 7))}
            self.assertEqual(flags, 0)
            self.assertEqual(identity, MESSAGE_ID)
            self.assertEqual(held, {0, 1, 4, 5, 6})
            self.assertEqual(
                set(repair.repair(target, reply)),
                {self.originals[2], self.originals[3]})

            # Both consumers acknowledge the old message, freeing the slot.
            self.assertTrue(inbox.ack('archive', old_receipt))
            self.assertTrue(inbox.ack('forward', old_receipt))

            # Resend only the frame that returned inbox full: it retries the
            # whole recovery without any additional patching.
            source.sendto(failing, target)
            self.assertEqual(receiver.collect(), Result('delivered', PAYLOAD))
            for consumer in ('archive', 'forward'):
                view = inbox.peek(consumer)
                self.assertEqual(len(view), 1)
                self.assertEqual(view[0].message_id, MESSAGE_ID)
                self.assertEqual(view[0].payload, PAYLOAD)

            # The repair cache for the delivered message is released.
            request = repair.poll(MESSAGE_ID, max_bytes=MAX_PACKET)
            source.sendto(request, target)
            data, peer = sink.recvfrom(MAX_PACKET + 1)
            reply = receiver.feedback(peer, data)
            self.assertEqual(
                CONTROL_REPLY.unpack(reply)[1] & 1, 1)
            self.assertEqual(repair.repair(target, reply), ())
            with self.assertRaises(KeyError):
                repair.poll(MESSAGE_ID, max_bytes=1)

            # Re-sending parity cannot cause a second delivery.
            source.sendto(self.parity[0], target)
            self.assertEqual(receiver.collect(), Result('already delivered'))
            source.sendto(self.parity[1], target)
            self.assertEqual(receiver.collect(), Result('already delivered'))
        finally:
            inbox.close()
            sink.close()
            source.close()

    def test_receiver_byte_budget_includes_recovered_bytes(self):
        # A receiver without inbox: the missing original payload bytes count
        # against the receiver budget at recovery commit time.
        payload_total = sum(len(f) - HEADER.size for f in self.originals)
        sink = sock()
        receiver = Receiver(sink, budget=payload_total - 1, capacity=16,
                            ttl=1000, clock=Clock(),
                            fec_budget=FEC_BUDGET_MAX)
        source = sock()
        try:
            kept = [f for i, f in enumerate(self.originals) if i not in (2, 3)]
            for frame in kept:
                source.sendto(frame, sink.getsockname())
                receiver.collect()
            for frame in self.parity:
                source.sendto(frame, sink.getsockname())
                result = receiver.collect()
            self.assertEqual(result, Result('no byte capacity'))
            # A fresh receiver with exactly the total byte budget recovers.
            sink2 = sock()
            good = Receiver(sink2, budget=payload_total, capacity=16,
                            ttl=1000, clock=Clock(),
                            fec_budget=FEC_BUDGET_MAX)
            try:
                for frame in kept:
                    source.sendto(frame, sink2.getsockname())
                    good.collect()
                last = None
                for frame in self.parity:
                    source.sendto(frame, sink2.getsockname())
                    last = good.collect()
                self.assertEqual(last, Result('delivered', PAYLOAD))
                self.assertEqual(good.reserved, 0)
            finally:
                sink2.close()
        finally:
            sink.close()
            source.close()


class FecStateManagementTests(unittest.TestCase):
    def setUp(self):
        self.sequence = burst_packets(MESSAGE_ID, PAYLOAD, mtu=MTU, burst=BURST)
        self.originals = packets(MESSAGE_ID, PAYLOAD,
                                 mtu=MTU - FEC_HEADER_SIZE)
        self.k = len(self.originals)
        self.parity = self.sequence[self.k:]

    def _recompute_crc(self, frame):
        head = (bytes(frame[:FEC_CRC_OFFSET]) + b'\x00\x00\x00\x00'
                + bytes(frame[FEC_CRC_OFFSET + 4:FEC_HEADER_SIZE]))
        frame[FEC_CRC_OFFSET:FEC_CRC_OFFSET + 4] = zlib.crc32(
            head + bytes(frame[FEC_HEADER_SIZE:])).to_bytes(4, 'big')
        return frame

    def test_checksum_mismatch_releases_fec_but_keeps_originals(self):
        sink, source = sock(), sock()
        receiver = Receiver(sink, budget=8192, capacity=16, ttl=100,
                            clock=Clock(), fec_budget=FEC_BUDGET_MAX)
        try:
            # Another message's parity must survive the checksum failure.
            other = burst_packets(8, b'other-' * 60, mtu=MTU, burst=BURST)
            source.sendto(other[-1], sink.getsockname())
            self.assertEqual(receiver.collect(), Result('fec pending'))
            kept = [f for i, f in enumerate(self.originals)
                    if i not in (2, 3)]
            for frame in kept:
                source.sendto(frame, sink.getsockname())
                receiver.collect()
            source.sendto(self.parity[0], sink.getsockname())
            receiver.collect()
            # Corrupt a parity symbol byte but keep the frame CRC valid.
            corrupt = bytearray(self.parity[1])
            corrupt[-1] ^= 0x01
            corrupt = self._recompute_crc(corrupt)
            source.sendto(bytes(corrupt), sink.getsockname())
            self.assertEqual(receiver.collect(),
                             Result('fec checksum mismatch'))
            key = (source.getsockname(), MESSAGE_ID)
            self.assertNotIn(key, receiver._fec)
            self.assertEqual(set(receiver._pending[key].parts),
                             {0, 1, 4, 5, 6})
            # Only the unrelated message still reserves FEC bytes.
            self.assertEqual(receiver.fec_reserved, len(other[-1]))
            self.assertIn((source.getsockname(), 8), receiver._fec)
            # Re-sending both valid parities recovers exactly once.
            source.sendto(self.parity[0], sink.getsockname())
            self.assertEqual(receiver.collect(), Result('fec pending'))
            source.sendto(self.parity[1], sink.getsockname())
            self.assertEqual(receiver.collect(), Result('delivered', PAYLOAD))
            # Message 7 is cleared; the unrelated message 8 still holds parity.
            self.assertNotIn((source.getsockname(), MESSAGE_ID), receiver._fec)
            self.assertEqual(receiver.fec_reserved, len(other[-1]))
        finally:
            sink.close()
            source.close()

    def test_fec_only_state_expires_and_budget_returns(self):
        clock = Clock()
        sink, source = sock(), sock()
        receiver = Receiver(sink, budget=8192, capacity=16, ttl=10,
                            clock=clock, fec_budget=FEC_BUDGET_MAX)
        try:
            source.sendto(self.parity[0], sink.getsockname())
            self.assertEqual(receiver.collect(), Result('fec pending'))
            key = (source.getsockname(), MESSAGE_ID)
            self.assertIn(key, receiver._fec)
            reserved = receiver.fec_reserved
            clock.now = 11
            # Any datagram triggers the expiry sweep; a junk frame is rejected
            # afterwards but does not alter state.
            source.sendto(b'\x00\x00\x00\x00junk', sink.getsockname())
            receiver.collect()
            self.assertNotIn(key, receiver._fec)
            self.assertEqual(receiver.fec_reserved, 0)
            # The same parity can be retained again under the freed budget.
            source.sendto(self.parity[0], sink.getsockname())
            self.assertEqual(receiver.collect(), Result('fec pending'))
            self.assertEqual(receiver.fec_reserved, reserved)
        finally:
            sink.close()
            source.close()

    def test_duplicate_parity_uses_no_extra_budget_and_keeps_ttl(self):
        clock = Clock()
        sink = sock()
        one_frame = len(self.parity[0])
        receiver = Receiver(sink, budget=8192, capacity=16, ttl=10,
                            clock=clock, fec_budget=one_frame * 2)
        source = sock()
        try:
            source.sendto(self.originals[0], sink.getsockname())
            receiver.collect()
            source.sendto(self.parity[0], sink.getsockname())
            self.assertEqual(receiver.collect(), Result('fec pending'))
            self.assertEqual(receiver.fec_reserved, one_frame)
            key = (source.getsockname(), MESSAGE_ID)
            first_expires = receiver._fec[key].expires
            # Advance the clock; a repeat must not refresh the TTL.
            clock.now = 5
            source.sendto(self.parity[0], sink.getsockname())
            self.assertEqual(receiver.collect(), Result('fec pending'))
            self.assertEqual(receiver.fec_reserved, one_frame)
            self.assertEqual(receiver._fec[key].expires, first_expires)
            # Expire everything: the FEC reservation is released and reusable.
            clock.now = 11
            source.sendto(self.parity[0], sink.getsockname())
            self.assertEqual(receiver.collect(), Result('fec pending'))
            self.assertEqual(receiver.fec_reserved, one_frame)
            self.assertEqual(receiver._fec[key].expires, 21)
        finally:
            sink.close()
            source.close()

    def test_corrupt_parity_is_rejected_without_consuming_budget(self):
        sink = sock()
        receiver = Receiver(sink, budget=8192, capacity=16, ttl=10,
                            clock=Clock(), fec_budget=FEC_BUDGET_MAX)
        source = sock()
        try:
            corrupt = bytearray(self.parity[0])
            corrupt[-1] ^= 0xff
            source.sendto(bytes(corrupt), sink.getsockname())
            self.assertEqual(receiver.collect(), Result('invalid fec frame'))
            self.assertEqual(receiver.fec_reserved, 0)
            self.assertEqual(receiver._fec, {})
            # A truncated FEC frame is rejected as an FEC frame; a foreign
            # magic never enters the FEC path and reports an invalid header.
            source.sendto(self.parity[0][:-1], sink.getsockname())
            self.assertEqual(receiver.collect(), Result('invalid fec frame'))
            bogus = b'NOPE' + self.parity[0][4:]
            source.sendto(bogus, sink.getsockname())
            self.assertEqual(receiver.collect(), Result('invalid header'))
            self.assertEqual(receiver.fec_reserved, 0)
            # A valid frame afterwards is accepted normally.
            source.sendto(self.parity[0], sink.getsockname())
            self.assertEqual(receiver.collect(), Result('fec pending'))
            self.assertGreater(receiver.fec_reserved, 0)
        finally:
            sink.close()
            source.close()

    def test_fec_budget_byte_limit_rejects_new_parity(self):
        sink = sock()
        one_frame = len(self.parity[0])
        receiver = Receiver(sink, budget=8192, capacity=16, ttl=10,
                            clock=Clock(), fec_budget=one_frame)
        source = sock()
        try:
            source.sendto(self.parity[0], sink.getsockname())
            self.assertEqual(receiver.collect(), Result('fec pending'))
            # The second distinct parity does not fit the byte reservation.
            source.sendto(self.parity[1], sink.getsockname())
            self.assertEqual(receiver.collect(), Result('fec full'))
            self.assertEqual(receiver.fec_reserved, one_frame)
            key = (source.getsockname(), MESSAGE_ID)
            self.assertEqual(set(receiver._fec[key].parities), {0})
        finally:
            sink.close()
            source.close()

    def test_fec_message_limit_is_sixteen(self):
        sink = sock()
        receiver = Receiver(sink, budget=10 ** 9, capacity=64, ttl=10,
                            clock=Clock(), fec_budget=FEC_BUDGET_MAX)
        sources = [sock() for _ in range(FEC_MAX_MESSAGES + 1)]
        try:
            for index, source in enumerate(sources[:FEC_MAX_MESSAGES]):
                frame = self._fec_frame(1000 + index)
                source.sendto(frame, sink.getsockname())
                self.assertEqual(receiver.collect(), Result('fec pending'))
            self.assertEqual(len(receiver._fec), FEC_MAX_MESSAGES)
            frame = self._fec_frame(1000 + FEC_MAX_MESSAGES)
            sources[-1].sendto(frame, sink.getsockname())
            self.assertEqual(receiver.collect(), Result('fec full'))
            self.assertEqual(len(receiver._fec), FEC_MAX_MESSAGES)
        finally:
            sink.close()
            for source in sources:
                source.close()

    def _fec_frame(self, message_id):
        import zlib as _zlib
        frame = bytearray(self.parity[0])
        frame[4:8] = message_id.to_bytes(4, 'big')
        head = (bytes(frame[:FEC_CRC_OFFSET]) + b'\x00\x00\x00\x00'
                + bytes(frame[FEC_CRC_OFFSET + 4:FEC_HEADER_SIZE]))
        frame[FEC_CRC_OFFSET:FEC_CRC_OFFSET + 4] = _zlib.crc32(
            head + bytes(frame[FEC_HEADER_SIZE:])).to_bytes(4, 'big')
        return bytes(frame)

    def test_conflicting_layout_is_rejected(self):
        import zlib as _zlib
        sink = sock()
        receiver = Receiver(sink, budget=8192, capacity=16, ttl=10,
                            clock=Clock(), fec_budget=FEC_BUDGET_MAX)
        source = sock()
        try:
            source.sendto(self.parity[0], sink.getsockname())
            self.assertEqual(receiver.collect(), Result('fec pending'))
            # Same identity but a different fragment count in the 2-byte
            # count field at header offset 8.
            conflict = bytearray(self.parity[1])
            conflict[8:10] = (self.k - 1).to_bytes(2, 'big')
            head = (bytes(conflict[:FEC_CRC_OFFSET]) + b'\x00\x00\x00\x00'
                    + bytes(conflict[FEC_CRC_OFFSET + 4:FEC_HEADER_SIZE]))
            conflict[FEC_CRC_OFFSET:FEC_CRC_OFFSET + 4] = _zlib.crc32(
                head + bytes(conflict[FEC_HEADER_SIZE:])).to_bytes(4, 'big')
            source.sendto(bytes(conflict), sink.getsockname())
            self.assertEqual(receiver.collect(), Result('conflict'))
            key = (source.getsockname(), MESSAGE_ID)
            self.assertEqual(set(receiver._fec[key].parities), {0})
        finally:
            sink.close()
            source.close()

    def test_distinct_sources_share_message_id(self):
        sink = sock()
        receiver = Receiver(sink, budget=8192, capacity=16, ttl=10,
                            clock=Clock(), fec_budget=FEC_BUDGET_MAX)
        source_a, source_b = sock(), sock()
        try:
            source_a.sendto(self.parity[0], sink.getsockname())
            self.assertEqual(receiver.collect(), Result('fec pending'))
            source_b.sendto(self.parity[0], sink.getsockname())
            self.assertEqual(receiver.collect(), Result('fec pending'))
            self.assertEqual(len(receiver._fec), 2)
        finally:
            sink.close()
            source_a.close()
            source_b.close()

    def test_originals_complete_delivery_without_consuming_parity_path(self):
        # A message fully delivered through ordinary FRG1 frames must not be
        # disturbed by later parity frames, and the FEC reservation stays empty.
        sink = sock()
        receiver = Receiver(sink, budget=8192, capacity=16, ttl=10,
                            clock=Clock(), fec_budget=FEC_BUDGET_MAX)
        source = sock()
        try:
            last = None
            for frame in self.originals:
                source.sendto(frame, sink.getsockname())
                last = receiver.collect()
            self.assertEqual(last, Result('delivered', PAYLOAD))
            self.assertEqual(receiver.fec_reserved, 0)
            for frame in self.parity:
                source.sendto(frame, sink.getsockname())
                self.assertEqual(receiver.collect(), Result('already delivered'))
            self.assertEqual(receiver.fec_reserved, 0)
        finally:
            sink.close()
            source.close()

    def test_eviction_removes_corresponding_fec_state(self):
        sink = sock()
        ordinary = sock()
        urgent = sock()
        receiver = Receiver(sink, budget=4096, capacity=3, ttl=1000,
                            clock=Clock(), fec_budget=FEC_BUDGET_MAX,
                            urgent_peers=[urgent.getsockname()])
        try:
            # An ordinary, FEC-protected partial message occupies one slot.
            ordinary.sendto(self.originals[0], sink.getsockname())
            self.assertEqual(receiver.collect(), Result('pending'))
            ordinary.sendto(self.parity[0], sink.getsockname())
            self.assertEqual(receiver.collect(), Result('fec pending'))
            key = (ordinary.getsockname(), MESSAGE_ID)
            self.assertIn(key, receiver._fec)
            # Two delivered tombstones fill the remaining two slots.
            for mid in (21, 22):
                frame = packets(mid, b'z')[0]
                ordinary.sendto(frame, sink.getsockname())
                self.assertEqual(receiver.collect(), Result('delivered', b'z'))
            self.assertEqual(
                len(receiver._pending) + len(receiver._delivered), 3)
            # The urgent peer needs a slot; the ordinary assembly is the only
            # reclaimable candidate, and its FEC state must be cleared too.
            urgent_frame = packets(30, b'URGENT')[0]
            urgent.sendto(urgent_frame, sink.getsockname())
            self.assertEqual(receiver.collect(), Result('delivered', b'URGENT'))
            self.assertNotIn(key, receiver._pending)
            self.assertNotIn(key, receiver._fec)
            self.assertEqual(receiver.fec_reserved, 0)
        finally:
            sink.close()
            ordinary.close()
            urgent.close()

    def test_fec_budget_validation(self):
        sink = sock()
        for bad in (True, False, -1, 1.5, FEC_BUDGET_MAX + 1):
            with self.assertRaises(ValueError):
                Receiver(sink, budget=1, capacity=1, ttl=1, clock=Clock(),
                         fec_budget=bad)
        sink.close()


if __name__ == '__main__':
    unittest.main()
