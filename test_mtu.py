"""Acceptance tests for per-endpoint path-size calibration and whole resend.

The tests use one loopback source socket and two loopback destination sockets.
Each destination has a simulated path receive limit; the sending application
also enforces a local ``EMSGSIZE`` limit for endpoint B.  A single old
``Receiver`` per destination consumes only real FRG1 frames; calibration
probes are answered by the application layer.
"""
import errno
import socket
import struct
import unittest
import zlib

import fragments
from fragments import (HEADER, MAX_PARTS, MAX_PACKET, PROBE_MAGIC, PROBE_HEADER,
                       PROBE_REPLY, PROBE_REPLY_MAGIC, PROBE_TIERS, MtuSender,
                       Receiver, Result, packets, mtu_probe_reply)

A_PAYLOAD = bytes(range(256)) * 7            # 1792 bytes
TOO_LARGE = MAX_PARTS * (192 - HEADER.size) + 1


def sock():
    s = socket.socket(type=socket.SOCK_DGRAM)
    s.bind(('127.0.0.1', 0))
    return s


class _Replay:
    """Listener shim so an already-received datagram can feed the Receiver."""

    def __init__(self, data, peer):
        self.data = data
        self.peer = peer

    def recvfrom(self, size):
        return self.data, self.peer


class Channel:
    """Loopback harness: application peer, path limits and old receivers."""

    def __init__(self):
        self.source = sock()
        self.source.settimeout(0.02)
        self.sinks = {'A': sock(), 'B': sock()}
        self.endpoints = {name: sink.getsockname()
                          for name, sink in self.sinks.items()}
        self.names = {endpoint: name for name, endpoint in self.endpoints.items()}
        self.path_caps = {'A': 768, 'B': 96}
        self.local_caps = {'A': None, 'B': 96}
        self.receivers = {
            'A': Receiver(self.sinks['A'], budget=4000, capacity=8, ttl=1000,
                          clock=lambda: 0),
            'B': Receiver(self.sinks['B'], budget=600, capacity=4, ttl=1000,
                          clock=lambda: 0),
        }
        self.raw = {'A': [], 'B': []}
        self.results = {'A': [], 'B': []}
        self.attempts = {'A': [], 'B': []}
        self.losses = {('A', 768): 1}        # first 768 reply is not returned
        self.last_reply = {}
        self.exchange_log = []
        self.downgrade_pending = False
        self.sender = MtuSender([self.endpoints['A'], self.endpoints['B']])

    def close(self):
        for s in (self.source, *self.sinks.values()):
            s.close()

    def _name(self, endpoint):
        return self.names[tuple(endpoint)]

    def _guard(self, name, frame):
        cap = self.local_caps[name]
        if cap is not None and len(frame) > cap:
            raise OSError(errno.EMSGSIZE, 'message too long')

    # -- application peer -------------------------------------------------
    def pump(self, name):
        sink = self.sinks[name]
        sink.settimeout(0.02)
        while True:
            try:
                data, peer = sink.recvfrom(MAX_PACKET + 1)
            except socket.timeout:
                return
            self._handle(name, data, peer)

    def _handle(self, name, data, peer):
        if (len(data) in PROBE_TIERS and data[:4] == PROBE_MAGIC
                and mtu_probe_reply(data) is not None):
            if len(data) > self.path_caps[name]:
                return                      # delivered locally, never answered
            key = (name, len(data))
            if self.losses.get(key):
                self.losses[key] -= 1
                return                      # simulated lost reply
            reply = mtu_probe_reply(data)
            self.last_reply[name] = reply
            self.sinks[name].sendto(reply, self.source.getsockname())
            return
        receiver = self.receivers[name]
        receiver.listener = _Replay(data, peer)
        result = receiver.collect()
        self.raw[name].append(data)
        self.results[name].append(result)

    def sendto(self, frame, endpoint):
        name = self._name(endpoint)
        self.attempts[name].append(len(frame))
        self._guard(name, frame)
        self.source.sendto(frame, endpoint)
        self.pump(name)
        if self.downgrade_pending and name == 'A':
            self.downgrade_pending = False
            self.path_caps['A'] = 192
            self.local_caps['A'] = 192
        return len(frame)

    # -- calibration exchange --------------------------------------------
    def decoys(self, name, probe):
        credential = PROBE_HEADER.unpack_from(probe)[1]
        tier = len(probe)
        out = []
        stale = self.last_reply.get(name)
        if stale is not None:
            out.append((self.sinks[name], stale))       # right source, old probe
        other = 'B' if name == 'A' else 'A'
        forged = PROBE_REPLY.pack(PROBE_REPLY_MAGIC, credential, tier,
                                  zlib.crc32(credential))
        out.append((self.sinks[other], forged))          # right body, wrong peer
        bad_crc = PROBE_REPLY.pack(PROBE_REPLY_MAGIC, credential, tier,
                                   zlib.crc32(credential) ^ 1)
        out.append((self.sinks[name], bad_crc))          # right peer, corrupt
        return out

    def exchange(self, endpoint, probe):
        name = self._name(endpoint)
        credential = PROBE_HEADER.unpack_from(probe)[1]
        if self.local_caps[name] is not None and len(probe) > self.local_caps[name]:
            self.exchange_log.append(
                {'name': name, 'tier': len(probe), 'sent': False, 'valid': False,
                 'credential': credential})
            raise OSError(errno.EMSGSIZE, 'message too long')
        self.source.sendto(probe, endpoint)
        self.pump(name)
        for decoy_socket, payload in self.decoys(name, probe):
            decoy_socket.sendto(payload, self.source.getsockname())
        replies = []
        try:
            while len(replies) < 4:
                data, peer = self.source.recvfrom(MAX_PACKET + 1)
                replies.append((peer, data))
        except socket.timeout:
            pass
        valid = any(tuple(peer) == tuple(endpoint)
                    and fragments._probe_reply_ok(reply, credential, len(probe))
                    for peer, reply in replies)
        self.exchange_log.append(
            {'name': name, 'tier': len(probe), 'sent': True, 'valid': valid,
             'credential': credential})
        return tuple(replies)


class CalibrationTests(unittest.TestCase):
    def setUp(self):
        self.channel = Channel()
        self.addCleanup(self.channel.close)

    def call(self, endpoint):
        log = self.channel.exchange_log
        start = len(log)
        tier = self.channel.sender.calibrate(endpoint, self.channel.exchange)
        entries = log[start:]
        return tier, entries, sum(entry['tier'] for entry in entries)

    def test_endpoint_a_proves_768_despite_lost_reply_and_decoys(self):
        tier, entries, total = self.call(self.channel.endpoints['A'])
        self.assertEqual(tier, 768)
        self.assertEqual(len(entries), 6)
        self.assertLessEqual(len(entries), 7)
        self.assertEqual(total, 4512)
        self.assertLessEqual(total, 4608)
        self.assertEqual([entry['tier'] for entry in entries],
                         [192, 384, 768, 768, 1200, 1200])
        # The first 768 probe got no valid reply; the retry did, this round.
        self.assertFalse(entries[2]['valid'])
        self.assertTrue(entries[3]['valid'])
        self.assertFalse(entries[4]['valid'])
        self.assertFalse(entries[5]['valid'])
        # Every enabled tier has positive evidence and no probe reached a
        # Receiver.
        self.assertTrue(any(entry['tier'] == 768 and entry['valid']
                            for entry in entries))
        self.assertEqual(self.channel.raw['A'], [])
        self.assertEqual(self.channel.receivers['A']._pending, {})

    def test_endpoint_b_local_emsgsize_limits_to_96_without_touching_a(self):
        tiers = {}
        for name in ('A', 'B'):
            tier, entries, total = self.call(self.channel.endpoints[name])
            tiers[name] = (tier, entries, total)
        self.assertEqual(tiers['A'][0], 768)
        self.assertEqual(tiers['B'][0], 96)
        self.assertEqual([entry['tier'] for entry in tiers['B'][1]]
                         [0:3], [192, 96, 128])
        self.assertEqual([entry['sent'] for entry in tiers['B'][1]],
                         [False, True, False])
        self.assertLessEqual(tiers['B'][2], 4608)
        self.assertTrue(tiers['B'][1][1]['valid'])
        # A's earlier result survives B's calibration.
        self.assertEqual(tiers['A'][0], 768)
        # Every credential the two calibrations used was distinct.
        credentials = [entry['credential'] for entry in
                       tiers['A'][1] + tiers['B'][1]]
        self.assertEqual(len(credentials), len(set(credentials)))

    def test_failed_calibration_does_not_enable_an_old_tier(self):
        self.assertEqual(
            self.channel.sender.calibrate(self.channel.endpoints['A'],
                                          self.channel.exchange), 768)

        class Boom(Exception):
            pass

        def explode(endpoint, probe):
            raise Boom()

        with self.assertRaises(Boom):
            self.channel.sender.calibrate(self.channel.endpoints['A'], explode)
        self.assertEqual(self.channel.sender.send(
            self.channel.endpoints['A'], 1, 2, b'hi',
            self.channel.sendto).status, 'needs calibration')
        self.assertEqual(self.channel.attempts['A'], [])


class ResendTests(unittest.TestCase):
    def setUp(self):
        self.channel = Channel()
        self.addCleanup(self.channel.close)
        self.sender = self.channel.sender
        self.a = self.channel.endpoints['A']
        self.b = self.channel.endpoints['B']
        self.assertEqual(self.sender.calibrate(self.a, self.channel.exchange),
                         768)
        self.assertEqual(self.sender.calibrate(self.b, self.channel.exchange),
                         96)

    def test_interrupted_message_recalibrates_and_retries_under_new_id(self):
        channel, sender, a, b = self.channel, self.sender, self.a, self.b

        # B works at 96 both before and after A's path narrows.
        self.assertEqual(sender.send(b, 31, 32, b'B' * 200, channel.sendto),
                         fragments.SendResult('sent', 31, 3))
        self.assertEqual([HEADER.unpack_from(frame)[1:4]
                          for frame in channel.raw['B']],
                         [(31, 0, 3), (31, 1, 3), (31, 2, 3)])
        self.assertTrue(all(len(frame) <= 96 for frame in channel.raw['B']))
        self.assertEqual(channel.results['B'][-1], Result('delivered', b'B' * 200))

        # A starts at 768 with a 3-part message, then the path narrows after
        # the first fragment actually reached the destination.
        channel.downgrade_pending = True
        result = sender.send(a, 11, 12, A_PAYLOAD, channel.sendto)
        self.assertEqual(result, fragments.SendResult('recalibrate', 11, 1))
        self.assertEqual(channel.attempts['A'], [768, 768])
        self.assertEqual(len(channel.raw['A']), 1)
        header = HEADER.unpack_from(channel.raw['A'][0])
        self.assertEqual((header[1], header[2], header[3]), (11, 0, 3))
        self.assertEqual(channel.results['A'], [Result('pending')])
        source = channel.source.getsockname()
        self.assertIn((source, 11), channel.receivers['A']._pending)

        # Without recalibration retry sends nothing and keeps the message.
        before = len(channel.attempts['A'])
        self.assertEqual(sender.retry(a, channel.sendto),
                         fragments.SendResult('needs calibration'))
        self.assertEqual(len(channel.attempts['A']), before)

        # Recalibrate the narrowed path; 192 is the proven tier this round.
        log = channel.exchange_log
        start = len(log)
        self.assertEqual(sender.calibrate(a, channel.exchange), 192)
        entries = log[start:]
        self.assertEqual([entry['tier'] for entry in entries], [192, 384, 256])
        self.assertEqual([entry['sent'] for entry in entries], [True, False, False])
        self.assertTrue(entries[0]['valid'])
        self.assertEqual(sum(entry['tier'] for entry in entries), 832)
        self.assertLessEqual(sum(entry['tier'] for entry in entries), 4608)

        # Retry resends the whole message from index 0 under the reserved ID.
        before = len(channel.attempts['A'])
        result = sender.retry(a, channel.sendto)
        self.assertEqual(result, fragments.SendResult('sent', 12, 11))
        self.assertEqual(len(channel.attempts['A']) - before, 11)
        retried = channel.raw['A'][1:]
        self.assertEqual([HEADER.unpack_from(frame)[1:4] for frame in retried],
                         [(12, index, 11) for index in range(11)])
        self.assertTrue(all(len(frame) <= 192 for frame in retried))
        self.assertEqual([len(frame) for frame in retried],
                         [192] * 10 + [16 + 1792 - 10 * (192 - HEADER.size)])
        delivered = [entry for entry in channel.results['A']
                     if entry.status == 'delivered']
        self.assertEqual(len(delivered), 1)
        self.assertEqual(delivered[0].message, A_PAYLOAD)
        # The stale partial prefix is still pending, never completed.
        self.assertIn((channel.source.getsockname(), 11),
                      channel.receivers['A']._pending)

        # No second retry once the message left the sender entirely.
        before = len(channel.attempts['A'])
        with self.assertRaises(RuntimeError):
            sender.retry(a, channel.sendto)
        self.assertEqual(len(channel.attempts['A']), before)

        # At 192, one byte more than 256 parts can carry is refused up front.
        before = len(channel.attempts['A'])
        self.assertEqual(sender.send(a, 21, 22, b'X' * TOO_LARGE,
                                     channel.sendto),
                         fragments.SendResult('too large'))
        self.assertEqual(len(channel.attempts['A']), before)

        # B is still independently calibrated at 96 after all of this.
        self.assertEqual(sender.send(b, 41, 42, b'C' * 200, channel.sendto),
                         fragments.SendResult('sent', 41, 3))
        self.assertTrue(all(len(frame) <= 96 for frame in channel.raw['B'][-3:]))
        self.assertEqual(channel.results['B'][-1], Result('delivered', b'C' * 200))

    def test_discard_releases_interrupted_message(self):
        channel, sender, a = self.channel, self.sender, self.a
        channel.local_caps['A'] = 192
        channel.path_caps['A'] = 192
        self.assertEqual(sender.calibrate(a, channel.exchange), 192)
        # The first fragment goes out, then the local socket limit drops.
        def sendto(frame, endpoint):
            if channel.attempts['A']:
                channel.local_caps['A'] = 64
            return channel.sendto(frame, endpoint)

        result = sender.send(a, 51, 52, b'abcdef' * 40, sendto)
        self.assertEqual(result, fragments.SendResult('recalibrate', 51, 1))
        sender.discard(a)
        with self.assertRaises(RuntimeError):
            sender.retry(a, channel.sendto)

    def test_retry_exhaustion_after_second_emsgsize(self):
        channel, sender, a = self.channel, self.sender, self.a
        channel.local_caps['A'] = 768
        channel.path_caps['A'] = 768
        # The 1500-byte message is two 768-tier parts; let only the first out.
        def cut_after_one(frame, endpoint):
            channel._guard('A', frame)
            if channel.attempts['A']:
                raise OSError(errno.EMSGSIZE, 'narrowed again')
            channel.attempts['A'].append(len(frame))
            channel.source.sendto(frame, endpoint)
            channel.pump('A')
            return len(frame)

        result = sender.send(a, 61, 62, b'A' * 1500, cut_after_one)
        self.assertEqual(result, fragments.SendResult('recalibrate', 61, 1))
        channel.local_caps['A'] = 192
        channel.path_caps['A'] = 192
        self.assertEqual(sender.calibrate(a, channel.exchange), 192)

        def fail_first(frame, endpoint):
            raise OSError(errno.EMSGSIZE, 'narrowed again')

        result = sender.retry(a, fail_first)
        self.assertEqual(result, fragments.SendResult('retry exhausted', 62, 0))
        # The tier is invalidated and the interrupted message is gone.
        self.assertEqual(sender.send(a, 63, 64, b'q', channel.sendto).status,
                         'needs calibration')
        with self.assertRaises(RuntimeError):
            sender.retry(a, channel.sendto)


class ValidationTests(unittest.TestCase):
    def setUp(self):
        self.sockets = [sock() for _ in range(5)]
        self.addCleanup(lambda: [s.close() for s in self.sockets])
        self.endpoints = [s.getsockname() for s in self.sockets]

    def test_construction_and_arguments(self):
        with self.assertRaises(ValueError):
            MtuSender(self.endpoints[:1])
        with self.assertRaises(ValueError):
            MtuSender(self.endpoints[:5])
        with self.assertRaises(ValueError):
            MtuSender([self.endpoints[0], self.endpoints[0]])
        with self.assertRaises(ValueError):
            MtuSender([('localhost', 9), self.endpoints[1]])
        with self.assertRaises(ValueError):
            MtuSender([('127.0.0.1', 0), self.endpoints[1]])

        sender = MtuSender(self.endpoints[:2])
        with self.assertRaises(ValueError):
            sender.send(('127.0.0.1', 9), 1, 2, b'hi', lambda f, e: len(f))
        with self.assertRaises(ValueError):
            sender.send(self.endpoints[0], 1, 1, b'hi', lambda f, e: len(f))
        with self.assertRaises(ValueError):
            sender.send(self.endpoints[0], -1, 2, b'hi', lambda f, e: len(f))
        with self.assertRaises(ValueError):
            sender.send(self.endpoints[0], 1, 2, 'hi', lambda f, e: len(f))
        with self.assertRaises(ValueError):
            sender.discard(('127.0.0.1', 9))

    def test_uncalibrated_and_independent_pending(self):
        calls = []
        sender = MtuSender(self.endpoints[:2])
        result = sender.send(self.endpoints[0], 1, 2, b'hi',
                             lambda frame, endpoint: calls.append(frame) or len(frame))
        self.assertEqual((result.status, result.message_id, result.sent),
                         ('needs calibration', None, 0))
        self.assertEqual(calls, [])

        # A pending message on one endpoint blocks only that endpoint.
        sender2 = MtuSender(self.endpoints[:2])
        sender2._state[self.endpoints[0]].mtu = 64
        sender2._state[self.endpoints[1]].mtu = 64

        state = {'fail': True}

        def blow(frame, endpoint):
            if endpoint == self.endpoints[0] and state['fail']:
                raise OSError(errno.EMSGSIZE, 'too big')
            return len(frame)

        self.assertEqual(sender2.send(self.endpoints[0], 1, 2, b'x' * 100, blow).status,
                         'recalibrate')
        with self.assertRaises(RuntimeError):
            sender2.send(self.endpoints[0], 3, 4, b'y', blow)
        self.assertEqual(sender2.send(self.endpoints[1], 5, 6, b'z', blow).status,
                         'sent')
        sender2.discard(self.endpoints[0])
        sender2._state[self.endpoints[0]].mtu = 64
        state['fail'] = False
        self.assertEqual(sender2.send(self.endpoints[0], 7, 8, b'q', blow).status,
                         'sent')
        sender2.discard(self.endpoints[1])       # idle discard is allowed

    def test_short_write_and_foreign_error_end_the_message(self):
        sender = MtuSender(self.endpoints[:2])
        sender._state[self.endpoints[0]].mtu = 64
        with self.assertRaises(RuntimeError):
            sender.send(self.endpoints[0], 1, 2, b'x', lambda f, e: len(f) - 1)
        with self.assertRaises(RuntimeError):
            sender.retry(self.endpoints[0], lambda f, e: len(f))

        class Boom(Exception):
            pass

        sender._state[self.endpoints[0]].mtu = 64

        def explode(frame, endpoint):
            raise Boom()

        with self.assertRaises(Boom):
            sender.send(self.endpoints[0], 3, 4, b'y', explode)
        with self.assertRaises(RuntimeError):
            sender.retry(self.endpoints[0], lambda f, e: len(f))


if __name__ == '__main__':
    unittest.main()
