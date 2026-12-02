"""Runnable loopback example for burst-loss FEC protection.

The sender adds ``burst`` parity datagrams to the ordinary FRG1 fragments.
The receiver recovers the original message from the surviving datagrams with
no repair query and no return path at all.  Everything runs over IPv4
loopback UDP; no files are written.
"""
import socket

from fragments import (FEC_BUDGET_MAX, FEC_MAGIC, Receiver, Result,
                       burst_packets, packets)

MTU = 120
BURST = 2
MESSAGE_ID = 7
PAYLOAD = b'FEC-burst-' + bytes((i * 31 + 7) & 0xff for i in range(450)) + b'!'


def main():
    # Outbound order: all original FRG1 datagrams first, then the burst
    # parity datagrams.  Every datagram is at most MTU bytes long.
    sequence = burst_packets(MESSAGE_ID, PAYLOAD, mtu=MTU, burst=BURST)
    originals = packets(MESSAGE_ID, PAYLOAD, mtu=MTU - 32)
    k = len(originals)
    print('originals: %d  parity: %d  total: %d' % (k, BURST, len(sequence)))
    print('outbound sizes:', [len(frame) for frame in sequence])
    print('first %d frames are FRG1, last %d start with %r'
          % (k, BURST, FEC_MAGIC))

    sink = socket.socket(type=socket.SOCK_DGRAM)
    sink.bind(('127.0.0.1', 0))
    sink.settimeout(2)
    source = socket.socket(type=socket.SOCK_DGRAM)
    target = sink.getsockname()
    receiver = Receiver(sink, budget=8192, capacity=16, ttl=1000,
                        clock=lambda: 0, fec_budget=FEC_BUDGET_MAX)

    # Loss model: one contiguous run of at most BURST datagrams may be lost,
    # anywhere in the sequence (including across the original/parity boundary
    # and including the short final original).  Drop two adjacent originals
    # here, reverse the rest to show out-of-order arrival, and duplicate the
    # first inbound datagram to show repeats are tolerated.
    lost = (2, 3)
    remaining = [frame for index, frame in enumerate(sequence)
                 if index not in lost]
    remaining.reverse()
    remaining.append(remaining[0])

    results = []
    for frame in remaining:
        source.sendto(frame, target)
        results.append(receiver.collect())
    deliveries = [result for result in results
                  if result == Result('delivered', PAYLOAD)]
    print('distinct statuses seen:', sorted({r.status for r in results}))
    print('deliveries:', len(deliveries), '(must be exactly one)')
    assert len(deliveries) == 1
    assert deliveries[0].message == PAYLOAD

    # A parity datagram arriving after delivery is deduped and uses no quota.
    source.sendto(sequence[k], target)
    print('late parity ->', receiver.collect().status)
    print('fec_reserved after completion:', receiver.fec_reserved)

    # The same original FRG1 datagrams still deliver to an FEC-disabled
    # receiver unchanged.
    sink2 = socket.socket(type=socket.SOCK_DGRAM)
    sink2.bind(('127.0.0.1', 0))
    sink2.settimeout(2)
    plain = Receiver(sink2, budget=8192, capacity=16, ttl=1000, clock=lambda: 0)
    last = None
    for frame in originals:
        source.sendto(frame, sink2.getsockname())
        last = plain.collect()
    print('FEC-disabled receiver on originals alone ->', last.status)
    assert last == Result('delivered', PAYLOAD)

    sink.close()
    sink2.close()
    source.close()
    print('payload recovered without any repair query:', len(PAYLOAD), 'bytes')


if __name__ == '__main__':
    main()
