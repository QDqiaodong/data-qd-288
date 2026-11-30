import socket

from fragments import Receiver, Result, packets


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


if __name__ == '__main__':
    result = exercise()
    assert result == (Result('no byte capacity'), Result('delivered', b'OK'),
                      Result('already delivered'), Result('delivered', b'abcdef')), result
    print('budget=%s after_expiry=%r duplicate=%s reordered=%r' %
          (result[0].status, result[1].message, result[2].status, result[3].message))
