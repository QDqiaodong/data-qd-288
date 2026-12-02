"""Same-port rolling replacement of the FRG1 UDP receiving worker.

Run with::

    python3 -B rolling_example.py

The script drives one maintenance window over real IPv4 loopback sockets and
shows, in order:

1. the old worker accumulating state while the sender keeps the same address
   and port;
2. two quota configurations that are rejected *before* the trial callback;
3. a trial that rehearses the front queued datagram against imported state,
   the callback inspecting the result and rejecting the takeover;
4. the old worker then processing the preserved queue itself, delivering the
   reassembled message once and answering the real repair query;
5. a second window whose trial feedback (held index, remaining TTL) the
   callback approves; the replacement worker keeps the exact same endpoint,
   the old process exits, and the next query is answered by the new worker.

Only the standard library and ``fragments`` are used.
"""
import os
import socket
import time
import zlib

from fragments import (CONTROL_REPLY, CONTROL_REQUEST, DELIVERED_FLAG,
                       REQUEST_KIND, REQUEST_MAGIC, Result, RollingReceiver,
                       packets)


def sender_socket():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(('127.0.0.1', 0))
    sock.settimeout(3)
    return sock


def make_query(message_id, payload, count, nonce):
    return CONTROL_REQUEST.pack(REQUEST_MAGIC, REQUEST_KIND, nonce,
                                message_id, count, zlib.crc32(payload))


def describe_reply(reply):
    magic, flags, nonce, identity, count, crc, ttl, bits = CONTROL_REPLY.unpack(reply)
    held = tuple(i for i in range(count) if bits[i >> 3] & (1 << (i & 7)))
    return ('magic=%s flags=%s id=%d count=%d ttl=%d held=%s nonce=%d'
            % (magic.decode(), 'delivered' if flags & DELIVERED_FLAG else 'pending',
               identity, count, ttl, held, nonce))


def wait_udp(sock):
    try:
        data, source = sock.recvfrom(2048)
        return data, source
    except socket.timeout:
        return None, None


def main():
    source_a = sender_socket()
    source_b = sender_socket()
    rolling = RollingReceiver(budget=8, capacity=3, ttl=10)
    endpoint = rolling.endpoint
    old_pid = rolling.worker_pid
    print('RollingReceiver endpoint=%s old_worker_pid=%d' % (endpoint, old_pid))

    # --- seed the old worker's state at moments 0, 1 and 2 ---------------
    id11_frames = packets(11, b'abcdef', mtu=19)   # 2 fragments, 3 payload bytes each
    source_a.sendto(id11_frames[0], endpoint)
    print('t=0 A ID11 part0 ->', rolling.step(0).result)

    id11_b = packets(11, b'YZ')                     # B reuses ID 11, other peer
    source_b.sendto(id11_b[0], endpoint)
    print('t=1 B ID11 (own peer) ->', rolling.step(1).result)

    id12_frames = packets(12, b'xy', mtu=17)       # 2 fragments, 1 payload byte each
    source_a.sendto(id12_frames[0], endpoint)
    print('t=2 A ID12 part0 ->', rolling.step(2).result)

    # --- first maintenance window at t=4 ----------------------------------
    rolling.begin_handoff(4)
    source_a.sendto(id11_frames[1], endpoint)      # completing last fragment
    query_11 = make_query(11, b'abcdef', 2, nonce=0x1111)
    source_a.sendto(query_11, endpoint)             # and the control query
    time.sleep(0.1)  # let loopback delivery settle into the socket queue

    # Lowering either quota alone makes the admission check fail before the
    # replacement is started and before approve is invoked.
    approvals = []

    def record(item):
        approvals.append(item)
        return False

    print('finish budget=2/capacity=3 ->',
          rolling.finish_handoff(4, budget=2, capacity=3, approve=record),
          '(callback calls so far: %d)' % len(approvals))

    rolling.begin_handoff(4)
    print('finish budget=8/capacity=2 ->',
          rolling.finish_handoff(4, budget=8, capacity=2, approve=record),
          '(callback calls so far: %d)' % len(approvals))

    # Fitting quotas: the replacement rehearses the first queued packet.  The
    # callback receives a RollingStep whose result is the real reassembly
    # outcome computed from the imported old state; rejecting discards the
    # rehearsal process and hands the queue back to the old worker.
    rolling.begin_handoff(4)

    def inspect_and_reject(trial):
        print('  trial callback: kind=%s worker_pid=%d result=%s reply=%r'
              % (trial.kind, trial.worker_pid, trial.result, trial.reply))
        return False

    accepted = rolling.finish_handoff(
        4, budget=8, capacity=3, approve=inspect_and_reject)
    print('finish fitting quotas, callback rejects ->', accepted,
          'formal worker pid still', rolling.worker_pid)
    assert accepted is False and rolling.worker_pid == old_pid

    # The queue was preserved: the old worker now processes the front packet
    # exactly once, then answers the query over the real UDP socket.
    first = rolling.step(4)
    print('post-reject step 1 ->', first.kind, first.result)
    assert first.result == Result('delivered', b'abcdef')
    second = rolling.step(4)
    print('post-reject step 2 ->', second.kind, describe_reply(second.reply))
    reply, source = wait_udp(source_a)
    print('A received real reply from %s, bytes match step reply: %s'
          % (source, reply == second.reply))
    assert source == endpoint and reply == second.reply

    # B's same message ID stays deduped under its own peer identity.
    source_b.sendto(id11_b[0], endpoint)
    print('B ID11 repeat ->', rolling.step(4).result)

    # --- second window at t=5: the ID-12 query is the front packet --------
    rolling.begin_handoff(5)
    query_12 = make_query(12, b'xy', 2, nonce=0x2222)
    source_a.sendto(query_12, endpoint)
    time.sleep(0.1)

    def inspect_and_approve(trial):
        view = describe_reply(trial.reply)
        print('  trial callback: kind=%s worker_pid=%d %s'
              % (trial.kind, trial.worker_pid, view))
        # Old state holds fragment index 0 of ID 12 (expires at t=12):
        # at now=5 the reported remaining TTL is 7.
        return 'ttl=7' in view and 'held=(0,)' in view

    accepted = rolling.finish_handoff(
        5, budget=2, capacity=3, approve=inspect_and_approve)
    new_pid = rolling.worker_pid
    print('finish budget=2/capacity=3, callback approves ->', accepted,
          'new_worker_pid=%d (old %d exited: %s)'
          % (new_pid, old_pid, not pid_alive(old_pid)))
    assert accepted is True and new_pid != old_pid and not pid_alive(old_pid)

    # No reply was sent during the trial.
    source_a.setblocking(False)
    try:
        premature = source_a.recvfrom(2048)
        print('UNEXPECTED early reply:', premature)
        raise AssertionError('trial sent a UDP reply')
    except BlockingIOError:
        print('trial sent no UDP reply before approval: OK')
    source_a.settimeout(3)

    # Moment 6: the queued query is handled by the NEW formal worker, which
    # replies from the very same endpoint the senders never changed.
    item = rolling.step(6)
    print('t=6 step -> worker_pid=%d %s' % (item.worker_pid, describe_reply(item.reply)))
    reply, source = wait_udp(source_a)
    print('A received t=6 reply from %s (endpoint unchanged: %s)'
          % (source, source == endpoint))
    assert item.worker_pid == new_pid and source == endpoint and reply == item.reply

    # --- later quota/TTL behavior under the new worker -------------------
    source_b.sendto(packets(21, b'QQ')[0], endpoint)
    print('t=11 new ID 21 (2 bytes) ->', rolling.step(11).result)

    source_a.sendto(id12_frames[1], endpoint)
    print('t=12 ID12 last fragment after old prefix expired ->', rolling.step(12).result)
    source_a.sendto(id12_frames[0], endpoint)
    print('t=12 ID12 first fragment ->', rolling.step(12).result)
    source_a.sendto(id12_frames[0], endpoint)
    print('t=12 ID12 first repeat ->', rolling.step(12).result)

    rolling.close()
    source_a.close()
    source_b.close()
    print('RollingReceiver closed; endpoint released; example complete.')


def pid_alive(pid):
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


if __name__ == '__main__':
    main()
