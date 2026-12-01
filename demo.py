import socket

from fragments import PacedSender, Receiver, Result, packets


def exercise():
    now = [0]
    with socket.socket(type=socket.SOCK_DGRAM) as source, socket.socket(type=socket.SOCK_DGRAM) as sink:
        sink.bind(('127.0.0.1', 0))
        sink.settimeout(1)
        receiver = Receiver(sink, budget=6, capacity=4, ttl=5, clock=lambda: now[0])
        target = sink.getsockname()

        def send(frame):
            source.sendto(frame, target)
            return receiver.collect()

        missing, _ = packets(1, b'abcdefghij', mtu=22)
        assert send(missing) == Result('pending')
        tiny = packets(2, b'OK')[0]
        blocked = send(tiny)
        now[0] = 5
        delivered = send(tiny)
        repeat = send(tiny)
        a, b = packets(3, b'abcdef', mtu=19)
        assert send(b) == Result('pending')
        reordered = send(a)
    return blocked, delivered, repeat, reordered


def paced_exercise():
    """Drive one tick-paced round with a single local backpressure event."""

    class Replay:
        """Listener shim that serves one already-received datagram."""

        def __init__(self, data, peer):
            self.data = data
            self.peer = peer

        def recvfrom(self, size):
            return self.data, self.peer

    with socket.socket(type=socket.SOCK_DGRAM) as source:
        sinks = {name: socket.socket(type=socket.SOCK_DGRAM) for name in 'ABC'}
        try:
            for sink in sinks.values():
                sink.bind(('127.0.0.1', 0))
                sink.settimeout(1)
            receivers = {name: Receiver(sink, budget=500, capacity=8, ttl=50,
                                        clock=lambda: 0)
                         for name, sink in sinks.items()}
            routes = {
                'A': (sinks['A'].getsockname(), [10, 11, 14]),
                'B': (sinks['B'].getsockname(), [11, 12, 13]),
                'C': (sinks['C'].getsockname(), [12, 14]),
            }
            sender = PacedSender(routes, start_tick=10, horizon=5, budget=24 * 1200)
            accepted = (sender.offer('A', 1, b'AAAAAA', deadline=15, mtu=20),
                        sender.offer('B', 2, b'BBBBBB', deadline=14, mtu=20),
                        sender.offer('C', 3, b'CCC', deadline=15, mtu=20))
            planned = sender.plan()
            blocked_once = []
            current = [10]

            def sendto(frame, endpoint):
                if (not blocked_once and endpoint == routes['A'][0]
                        and current[0] == 11):
                    blocked_once.append(True)
                    raise BlockingIOError('local send buffer full')
                source.sendto(frame, endpoint)
                return len(frame)

            order, failed = [], []
            for tick in range(10, 15):
                current[0] = tick
                result = sender.step(tick, sendto)
                if result.sent is not None:
                    order.append(result.sent[0])
                failed.extend(result.failed)

            delivered = {}
            for name, sink in sinks.items():
                sink.settimeout(0.05)
                try:
                    while True:
                        data, peer = sink.recvfrom(1201)
                        receivers[name].listener = Replay(data, peer)
                        result = receivers[name].collect()
                        if result.message:
                            delivered[name] = result.message
                except socket.timeout:
                    pass
            return accepted, planned, ''.join(order), failed, delivered
        finally:
            for sink in sinks.values():
                sink.close()


if __name__ == '__main__':
    result = exercise()
    assert result == (Result('no byte capacity'), Result('delivered', b'OK'),
                      Result('already delivered'), Result('delivered', b'abcdef')), result
    print('budget=%s after_expiry=%r duplicate=%s reordered=%r' %
          (result[0].status, result[1].message, result[2].status, result[3].message))
    accepted, planned, order, failed, delivered = paced_exercise()
    print('paced accepted=%s order=%s failed=%s delivered=%s' %
          (accepted, order, failed, delivered))
