"""Acceptance tests for tick-paced FRG1 sending over real loopback sockets."""
import socket
import unittest

from fragments import HEADER, MAX_PACKET, PacedSender, Receiver, packets


def sock():
    s = socket.socket(type=socket.SOCK_DGRAM)
    s.bind(('127.0.0.1', 0))
    s.settimeout(1)
    return s


def drain(listener, receiver):
    """Feed datagrams queued on a loopback sink to the matching Receiver."""
    original = receiver.listener
    delivered = []
    listener.settimeout(0.05)
    try:
        while True:
            try:
                data, peer = listener.recvfrom(MAX_PACKET + 1)
            except socket.timeout:
                return delivered
            receiver.listener = _OneShot(data, peer)
            result = receiver.collect()
            if result.message:
                delivered.append(result.message)
    finally:
        receiver.listener = original


class _OneShot:
    """Stand-in listener that replays one already-received datagram."""

    def __init__(self, data, peer):
        self.data = data
        self.peer = peer

    def recvfrom(self, size):
        return self.data, self.peer


class PacedScenario:
    """Shared setup: three sinks, one source socket and one paced sender."""

    def setUp(self):
        self.sinks = {name: sock() for name in 'ABC'}
        self.addCleanup(self._close_sinks)
        self.source = sock()
        self.addCleanup(self.source.close)
        self.routes = {
            'A': (self.sinks['A'].getsockname(), [10, 11, 14]),
            'B': (self.sinks['B'].getsockname(), [11, 12, 13]),
            'C': (self.sinks['C'].getsockname(), [12, 14]),
        }
        self.receivers = {
            name: Receiver(listener, budget=2000, capacity=8, ttl=100,
                           clock=lambda: 0)
            for name, listener in self.sinks.items()
        }

    def _close_sinks(self):
        for listener in self.sinks.values():
            listener.close()

    def sender(self):
        return PacedSender(self.routes, start_tick=10, horizon=5, budget=24 * MAX_PACKET)

    def admit_all(self, sender):
        self.assertTrue(sender.offer('A', 1, b'A' * 6, deadline=15, mtu=20))
        self.assertTrue(sender.offer('B', 2, b'B' * 6, deadline=14, mtu=20))
        self.assertTrue(sender.offer('C', 3, b'CCC', deadline=15, mtu=20))

    def deliver(self, frame, endpoint):
        self.source.sendto(frame, endpoint)
        return len(frame)

    def assert_delivered(self, expected):
        for name, message in expected.items():
            self.assertEqual(drain(self.sinks[name], self.receivers[name]), [message])


class NormalRoundTests(PacedScenario, unittest.TestCase):
    def test_plan_and_real_path_order(self):
        sender = self.sender()
        self.admit_all(sender)
        self.assertEqual(sender.queued_bytes, sum(
            len(frame) for frame in packets(1, b'A' * 6, mtu=20))
            + sum(len(frame) for frame in packets(2, b'B' * 6, mtu=20))
            + len(packets(3, b'CCC', mtu=20)[0]))
        self.assertEqual(sender.plan(), (
            (10, 'A', 1, 0), (11, 'A', 1, 1),
            (12, 'B', 2, 0), (13, 'B', 2, 1),
            (14, 'C', 3, 0)))

        results = [sender.step(tick, self.deliver) for tick in range(10, 15)]
        self.assertEqual([result.sent for result in results], [
            ('A', 1, 0), ('A', 1, 1), ('B', 2, 0), ('B', 2, 1), ('C', 3, 0)])
        self.assertTrue(all(result.blocked == () and result.failed == ()
                            for result in results))
        self.assertEqual(sender.queued_bytes, 0)
        self.assertEqual(sender.plan(), ())
        self.assert_delivered({'A': b'A' * 6, 'B': b'B' * 6, 'C': b'CCC'})


class BackpressureTests(PacedScenario, unittest.TestCase):
    def test_one_block_reroutes_to_b_then_cba(self):
        sender = self.sender()
        self.admit_all(sender)
        blocked_once = []

        def sendto(frame, endpoint):
            if (not blocked_once and endpoint == self.routes['A'][0]
                    and sender._next_tick == 11):
                blocked_once.append(True)
                raise BlockingIOError('would block')
            return self.deliver(frame, endpoint)

        results = []
        for tick in range(10, 15):
            results.append(sender.step(tick, sendto))

        self.assertEqual(results[0].sent, ('A', 1, 0))
        self.assertEqual(results[1].sent, ('B', 2, 0))
        self.assertEqual(results[1].blocked, ('A',))
        self.assertEqual(results[1].failed, ())
        self.assertEqual([result.sent for result in results[2:]], [
            ('C', 3, 0), ('B', 2, 1), ('A', 1, 1)])
        self.assertEqual(sender.queued_bytes, 0)

        # A's first fragment reached its destination exactly once.
        frames = packets(1, b'A' * 6, mtu=20)
        seen = []
        self.sinks['A'].settimeout(0.05)
        while True:
            try:
                data, _ = self.sinks['A'].recvfrom(MAX_PACKET + 1)
            except socket.timeout:
                break
            seen.append(HEADER.unpack_from(data)[2])
        self.assertEqual(seen, [0, 1])
        self.assertEqual(frames[0][:4], b'FRG1')
        self.assert_delivered({'B': b'B' * 6, 'C': b'CCC'})

    def test_both_routes_block_drops_c(self):
        sender = self.sender()
        self.admit_all(sender)

        def sendto(frame, endpoint):
            if sender._next_tick == 11 and endpoint in (
                    self.routes['A'][0], self.routes['B'][0]):
                raise BlockingIOError('would block')
            return self.deliver(frame, endpoint)

        results = []
        queued = []
        for tick in range(10, 15):
            results.append(sender.step(tick, sendto))
            queued.append(sender.queued_bytes)

        self.assertEqual(results[0].sent, ('A', 1, 0))
        self.assertIsNone(results[1].sent)
        self.assertEqual(results[1].blocked, ('A', 'B'))
        self.assertEqual(results[1].failed, (('C', 3),))
        # C's unsent datagram was released at tick 11.
        self.assertEqual(queued[1],
                         sum(len(f) for f in packets(1, b'A' * 6, mtu=20)[1:])
                         + sum(len(f) for f in packets(2, b'B' * 6, mtu=20)))
        self.assertEqual([result.sent for result in results[2:]], [
            ('B', 2, 0), ('B', 2, 1), ('A', 1, 1)])
        self.assertEqual(sender.queued_bytes, 0)
        self.assert_delivered({'A': b'A' * 6, 'B': b'B' * 6})
        self.assertEqual(drain(self.sinks['C'], self.receivers['C']), [])


class AdmissionTests(unittest.TestCase):
    def setUp(self):
        self.a = sock()
        self.b = sock()
        self.c = sock()
        self.addCleanup(lambda: [s.close() for s in (self.a, self.b, self.c)])
        self.routes = {
            'A': (self.a.getsockname(), ()),
            'B': (self.b.getsockname(), [11, 12]),
            'C': (self.c.getsockname(), [12]),
        }

    def test_shared_final_tick_rejects_c_and_keeps_b(self):
        sender = PacedSender(self.routes, start_tick=10, horizon=3, budget=500)
        self.assertTrue(sender.offer('B', 7, b'abcd', deadline=13, mtu=18))
        plan, queued = sender.plan(), sender.queued_bytes
        self.assertEqual(plan, ((11, 'B', 7, 0), (12, 'B', 7, 1)))
        self.assertFalse(sender.offer('C', 8, b'zz', deadline=13, mtu=18))
        self.assertEqual(sender.plan(), plan)
        self.assertEqual(sender.queued_bytes, queued)

    def test_after_round_valid_offer_returns_false(self):
        routes = {'A': (self.a.getsockname(), [10]),
                  'B': (self.b.getsockname(), [10])}
        sender = PacedSender(routes, start_tick=10, horizon=1, budget=500)
        for tick in range(10, 11):
            sender.step(tick, lambda frame, endpoint: len(frame))
        self.assertFalse(sender.offer('B', 9, b'hi', deadline=11, mtu=18))


class ValidationTests(unittest.TestCase):
    def setUp(self):
        self.a = sock()
        self.b = sock()
        self.addCleanup(lambda: [s.close() for s in (self.a, self.b)])
        self.peer_a = self.a.getsockname()
        self.peer_b = self.b.getsockname()
        self.routes = {'A': (self.peer_a, [1, 2]), 'B': (self.peer_b, [1, 2])}

    def make(self, routes=None, **kwargs):
        options = dict(start_tick=1, horizon=2, budget=100)
        options.update(kwargs)
        return PacedSender(self.routes if routes is None else routes, **options)

    def test_constructor_rejects_bad_configuration(self):
        for kwargs in ({'start_tick': True}, {'horizon': 0}, {'horizon': 97},
                       {'horizon': True}, {'budget': 0},
                       {'budget': 24 * MAX_PACKET + 1}, {'budget': False},
                       {'start_tick': -1}):
            with self.assertRaises(ValueError):
                self.make(**kwargs)
        one = {'A': (self.peer_a, [1])}
        with self.assertRaises(ValueError):
            self.make(one)
        five = dict(self.routes)
        for index in range(3):
            port = sock()
            self.addCleanup(port.close)
            five['X%d' % index] = (port.getsockname(), [])
        with self.assertRaises(ValueError):
            self.make(five)
        for name in ('', 'x' * 13, 'bad-name', 'sp ace', 5):
            routes = dict(self.routes)
            routes[name] = (('127.0.0.1', 7), [])
            with self.assertRaises(ValueError):
                self.make(routes)
        # Duplicate destination endpoints.
        with self.assertRaises(ValueError):
            self.make({'A': (self.peer_a, [1]), 'B': (self.peer_a, [2])})
        for endpoint in (('localhost', 9), ('127.1', 9), ('::1', 9),
                         ('127.0.0.1', 0), ('127.0.0.1', 65536),
                         ('127.0.0.1', True), (7, 9), ('127.0.0.1',)):
            with self.assertRaises(ValueError):
                self.make({'A': (endpoint, [1]), 'B': (self.peer_b, [2])})
        for ticks in ([1, 1], [True], ['1'], 3):
            with self.assertRaises(ValueError):
                self.make({'A': (self.peer_a, ticks), 'B': (self.peer_b, [2])})

    def test_offer_rejects_bad_arguments_and_live_identity(self):
        sender = self.make()
        with self.assertRaises(ValueError):
            sender.offer('X', 1, b'hi', deadline=2)
        with self.assertRaises(ValueError):
            sender.offer('A', True, b'hi', deadline=2)
        with self.assertRaises(ValueError):
            sender.offer('A', 2 ** 32, b'hi', deadline=2)
        with self.assertRaises(ValueError):
            sender.offer('A', 1, 'hi', deadline=2)
        with self.assertRaises(ValueError):
            sender.offer('A', 1, b'hi', deadline=1)       # not after start
        with self.assertRaises(ValueError):
            sender.offer('A', 1, b'hi', deadline=4)       # beyond horizon
        with self.assertRaises(ValueError):
            sender.offer('A', 1, b'hi', deadline=2, mtu=HEADER.size)
        self.assertTrue(sender.offer('A', 1, b'hi', deadline=2, mtu=18))
        with self.assertRaises(ValueError):
            sender.offer('A', 1, b'hi', deadline=2, mtu=18)

    def test_budget_and_datagram_caps_reject_without_mutation(self):
        sender = PacedSender(self.routes, start_tick=1, horizon=2, budget=17)
        self.assertFalse(sender.offer('A', 1, b'hi', deadline=2, mtu=18))
        self.assertEqual(sender.queued_bytes, 0)
        self.assertEqual(sender.plan(), ())
        # 24 one-part messages fit, the 25th is rejected.  Each route opens on
        # every tick of the round so the cap, not the schedule, is the limit.
        crowded = {'A': (self.peer_a, list(range(1, 97))),
                   'B': (self.peer_b, list(range(1, 97)))}
        sender = PacedSender(crowded, start_tick=1, horizon=96, budget=24 * MAX_PACKET)
        for identity in range(24):
            route = 'A' if identity % 2 == 0 else 'B'
            self.assertTrue(sender.offer(route, identity, b'x', deadline=96, mtu=18))
        self.assertFalse(sender.offer('A', 99, b'x', deadline=96, mtu=18))

    def test_step_rejects_out_of_order_ticks(self):
        sender = self.make()
        calls = []

        def sendto(frame, endpoint):
            calls.append(endpoint)
            return len(frame)

        with self.assertRaises(ValueError):
            sender.step(0, sendto)
        with self.assertRaises(ValueError):
            sender.step(2, sendto)
        with self.assertRaises(ValueError):
            sender.step(True, sendto)
        self.assertEqual(calls, [])
        sender.step(1, sendto)
        with self.assertRaises(ValueError):
            sender.step(1, sendto)

    def test_short_write_and_foreign_exception(self):
        sender = self.make()
        sender.offer('A', 1, b'hi', deadline=2, mtu=18)
        with self.assertRaises(RuntimeError):
            sender.step(1, lambda frame, endpoint: len(frame) - 1)

        sender = self.make()
        sender.offer('A', 1, b'hi', deadline=2, mtu=18)

        class Boom(Exception):
            pass

        def explode(frame, endpoint):
            raise Boom()

        with self.assertRaises(Boom):
            sender.step(1, explode)


if __name__ == '__main__':
    unittest.main()
