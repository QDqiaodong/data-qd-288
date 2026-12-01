"""Runnable example: FRG1 receiver with a two-consumer durable inbox.

Demonstrates:
  * preparing the fixed-size ``payload.bin`` quota file,
  * two independent consumers (``archive`` and ``forward``) peeking and
    acknowledging the same committed messages,
  * a partial payload write failing once with OSError,
  * repairing the still-missing last fragment through ``Receiver.feedback``
    and ``RepairSender``, then consuming the delivered reply.

Only IPv4 loopback UDP sockets and a temporary directory are used.
Run with:  python3 -B inbox_example.py
"""
import errno
import os
import socket
import tempfile

from fragments import CONTROL_REPLY, Inbox, Receiver, RepairSender, Result, packets


class OneShotFaultPayload:
    """Seekable payload file wrapper that fails one write after a partial write."""

    def __init__(self, path, state):
        self._raw = open(path, 'r+b')
        self._state = state

    def write(self, data):
        if self._state['armed'] and data:
            cut = max(1, len(data) // 2)
            self._raw.write(data[:cut])          # some bytes do land first
            self._state['armed'] = False
            raise OSError(errno.EIO, 'simulated payload write failure')
        return self._raw.write(data)

    def seek(self, offset, whence=os.SEEK_SET):
        return self._raw.seek(offset, whence)

    def read(self, size=-1):
        return self._raw.read(size)

    def flush(self):
        return self._raw.flush()

    def close(self):
        return self._raw.close()


def held_indices(reply):
    _, _, _, identity, count, crc, expires, bits = CONTROL_REPLY.unpack(reply)
    return identity, count, crc, expires, tuple(
        i for i in range(count) if bits[i >> 3] & (1 << (i & 7)))


def main():
    with tempfile.TemporaryDirectory(prefix='frg1-inbox-example-') as directory:
        # 1) Operations place the fixed-size quota file BEFORE first open.
        #    Its length (1..65536 bytes) is the total payload quota; initial
        #    bytes are meaningless because committed ranges are overwritten
        #    and the file is never extended.
        payload_path = os.path.join(directory, 'payload.bin')
        with open(payload_path, 'wb') as handle:
            handle.write(b'\x00' * 32)

        sink = socket.socket(type=socket.SOCK_DGRAM)
        source = socket.socket(type=socket.SOCK_DGRAM)
        sink.bind(('127.0.0.1', 0))
        sink.settimeout(1)
        target = sink.getsockname()

        fault = {'armed': False}
        inbox = Inbox(directory, capacity=4,
                      open_payload=lambda path: OneShotFaultPayload(path, fault))
        receiver = Receiver(sink, budget=4096, capacity=8, ttl=1000,
                            clock=lambda: 0, inbox=inbox)

        def send_collect(frame):
            source.sendto(frame, target)
            return receiver.collect()

        # 2) Three 4-byte messages, each a single datagram at mtu=20.
        for message_id, body in ((1, b'ID-1'), (2, b'ID-2'), (3, b'ID-3')):
            frames = packets(message_id, body, mtu=20)
            assert len(frames) == 1
            result = send_collect(frames[0])
            print('submit ID%d -> %s %r' % (message_id, result.status, result.message))
            assert result == Result('delivered', body)

        archive_view = inbox.peek('archive')
        forward_view = inbox.peek('forward')
        print('archive sees:', [(r.message_id, r.payload) for r in archive_view])
        print('forward sees:', [(r.message_id, r.payload) for r in forward_view])

        # 3) Archive acknowledges all three.  Forward's view is untouched:
        #    records are returned to the inbox only after BOTH consumers ack.
        for record in archive_view:
            print('archive ack ID%d ->' % record.message_id,
                  inbox.ack('archive', record.receipt))
        print('archive now sees:', [r.message_id for r in inbox.peek('archive')])
        print('forward still sees:', [r.message_id for r in inbox.peek('forward')])

        # 4) ID4 is 8 bytes -> two fragments at mtu=20.  Arm the one-shot
        #    payload fault so the final inbox write fails partway.
        body4 = b'ID4-DATA'
        sender = RepairSender(target, budget=4096, capacity=2)
        frames4 = sender.remember(4, body4, mtu=20)
        assert send_collect(frames4[0]) == Result('pending')
        print('ID4 first fragment retained (pending)')

        def ask_repair():
            request = sender.poll(4, max_bytes=1200)
            source.sendto(request, target)
            data, peer = sink.recvfrom(1201)
            reply = receiver.feedback(peer, data)
            missing = sender.repair(target, reply)
            identity, count, _, expires, held = held_indices(reply)
            print('feedback ID%d count=%d ttl=%d held=%s -> resend %d frame(s)'
                  % (identity, count, expires, held, len(missing)))
            return missing

        missing = ask_repair()
        fault['armed'] = True  # the next inbox payload write is the failing one
        result = send_collect(missing[0])
        print('ID4 last fragment ->', result.status)
        assert result == Result('inbox io error')

        # 5) The assembly prefix survived the failed commit; poll again and
        #    resend ONLY the last fragment.  The fault is spent, so the commit
        #    succeeds and the receiver reports delivered.
        missing_again = ask_repair()
        result = send_collect(missing_again[0])
        print('ID4 last-fragment retry ->', result.status, result.message)
        assert result == Result('delivered', body4)

        print('archive final view:',
              [(r.message_id, r.payload) for r in inbox.peek('archive')])
        print('forward final view:',
              [(r.message_id, r.payload) for r in inbox.peek('forward')])

        # 6) A fresh feedback query now reports delivered; RepairSender consumes
        #    the reply and releases its cached frames for ID4.
        request = sender.poll(4, max_bytes=1200)
        source.sendto(request, target)
        data, peer = sink.recvfrom(1201)
        reply = receiver.feedback(peer, data)
        print('post-delivery repair payloads:', sender.repair(target, reply))
        try:
            sender.poll(4, max_bytes=1)
        except KeyError:
            print('RepairSender cache for ID4 released')

        inbox.close()
        sink.close()
        source.close()
        print('payload.bin size after all writes:',
              os.path.getsize(payload_path), '(never extended)')


if __name__ == '__main__':
    main()
