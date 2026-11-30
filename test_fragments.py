import socket
import unittest

from demo import exercise
from fragments import Receiver, Result, packets


class FragmentTests(unittest.TestCase):
    def test_loss_budget_recovery_and_out_of_order(self):
        self.assertEqual(exercise(), (Result('no byte capacity'), Result('delivered', b'OK'),
                         Result('already delivered'), Result('delivered', b'abcdef')))

    def test_bad_checksum_does_not_consume_remaining_budget(self):
        with socket.socket(type=socket.SOCK_DGRAM) as sender, socket.socket(type=socket.SOCK_DGRAM) as sink:
            sink.bind(('127.0.0.1', 0))
            sink.settimeout(1)
            receiver = Receiver(sink, budget=4, capacity=1, ttl=2, clock=lambda: 0)
            a, b = packets(4, b'abcd', mtu=18)
            for frame, result in ((a, Result('pending')), (a, Result('duplicate fragment')),
                                  (b[:-1] + b'X', Result('checksum mismatch')),
                                  (a, Result('pending')), (b, Result('delivered', b'abcd'))):
                sender.sendto(frame, sink.getsockname())
                self.assertEqual(receiver.collect(), result)
            self.assertEqual(receiver.reserved, 0)
