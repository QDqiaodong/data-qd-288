# Bounded UDP message reassembly

`packets` fragments a byte message for a chosen datagram size (17 to 1200 bytes). `Receiver.collect` reads one real UDP packet and assembles pieces by sender address and message ID. Up to 256 parts may arrive in any order. Identical repeats do not consume additional payload budget. A completed message is delivered only after its checksum matches, and its ID is remembered for a limited time to suppress repeated delivery. Partial messages age out as packets arrive, restoring capacity for later messages.

Use one sequential receiver with a nondecreasing application clock. The configured byte limit counts retained fragment payload, and a separate slot limit includes in-progress messages and recent deliveries. Joining a complete message briefly allocates its output bytes. UDP may lose or duplicate packets, and callers manage retransmission and fresh message IDs. This compact wire protocol is intended for trusted peers. Its checksum detects accidental corruption. Demo packets contain synthetic bytes and use loopback only.

## Urgent peers and repair queries

Pass `urgent_peers=()` to `Receiver` with up to 64 complete IPv4 `(host, port)` tuples. A fragment from those exact endpoints may reclaim ordinary in-progress messages when the byte budget or the slot budget is full. Ordinary messages are reclaimed whole, oldest first, and only as many as the current fragment needs. Reclaimed messages stay absent until their sender retransmits them under the same ID.

`Receiver.feedback(peer, request)` answers a control query from the receiver's current state. Queries never reserve slots, extend expiries, or refresh records, and they apply the TTL rule as of the current clock. The reply is a `bytes` datagram; it reports which fragment indices the receiver still holds, so a sender learns which pieces it must resend. Invalid, conflicting or mismatched requests return `None`.

`RepairSender(receiver_peer, *, budget, capacity)` caches the original datagrams for one receiver: `capacity` messages (1 to 64) and a cumulative `budget` of complete datagram bytes. `remember(message_id, payload, *, mtu=MAX_PACKET)` returns first-transmission datagrams and keeps them for repair. `poll(message_id, *, max_bytes)` returns a control request datagram and remembers the latest query for that message; `max_bytes` caps the complete datagrams resent in one round. `repair(peer, reply)` consumes the reply and returns the original datagrams to resend, smallest missing index first, skipping any fragment that does not fit the allowance. A reply is accepted only once per query and only for the exact (sender, ID, count, checksum) identity. A repeated `poll` starts a new round and invalidates older replies. When the receiver reports the message delivered, the sender drops its cache for that ID.

### Minimal example

```python
import socket
from fragments import Receiver, RepairSender, Result, packets

now = [0]
clock = lambda: now[0]
recv, send = socket.socket(type=socket.SOCK_DGRAM), socket.socket(type=socket.SOCK_DGRAM)
recv.bind(('127.0.0.1', 0))
recv.settimeout(1)
receiver = Receiver(recv, budget=64, capacity=4, ttl=10, clock=clock)
target = recv.getsockname()

sender = RepairSender(target, budget=128, capacity=2)
frames = sender.remember(7, b'abcdefgh', mtu=20)
for frame in frames:                    # first transmission
    send.sendto(frame, target)
    print(receiver.collect().status)

request = sender.poll(7, max_bytes=1200)      # ask what is still missing
send.sendto(request, target)
data, peer = recv.recvfrom(1200)
for frame in sender.repair(peer, data):       # resend only missing pieces
    send.sendto(frame, target)
    print(receiver.collect())
```

If a query or a repair datagram is lost, call `poll` again and send a fresh request; replies from the previous query are ignored. If a resent fragment is lost, poll again and resend what the new reply reports missing. The receiver may report more missing pieces than before (for example after an ordinary message was reclaimed), and the sender should resend whatever is currently missing.

When `remember` raises `ValueError` because either cache limit is reached, send nothing new for that ID and `discard` a delivered or abandoned message first; failed `remember` calls leave the cache unchanged. `discard(message_id)` may be called freely, including for unknown IDs.

## Durable two-consumer inbox

Pass `inbox=Inbox(directory, *, capacity)` to `Receiver` to hand every CRC-valid completed message to a local on-disk inbox shared by two fixed consumers, `archive` and `forward`. Without `inbox` the receiver behaves exactly as before.

Operations prepare `directory/payload.bin` before the first open: a regular file of exactly 1–65536 bytes whose length is the total payload quota. Its initial bytes have no meaning; inbox records are written into ranges of that file (a record may use several disjoint extents, so scattered free bytes are usable) and the file is never extended and never receives anything except record payload bytes. Receipt numbers, `(peer, message_id)` identity, fragment count, CRC, layout, per-consumer acknowledgements and TTL commit time live in `inbox-meta.json` in the same directory. `capacity` is a non-boolean integer from 1 to 64 and bounds records not yet acknowledged by **both** consumers; a zero-byte message still occupies one slot.

```python
inbox = Inbox('/var/lib/frg1/inbox', capacity=8)
receiver = Receiver(sink, budget=4096, capacity=8, ttl=3600,
                    clock=clock, inbox=inbox)
```

`peek(consumer)` returns a tuple of `InboxMessage` records (`receipt`, `peer`, `message_id`, `payload`) in submission order for the records that consumer has not acknowledged; `peek` never acknowledges. `ack(consumer, receipt)` records one consumer's acknowledgement and returns `True` for a new acknowledgement, or `False` for an unknown receipt or one already acknowledged by that consumer. A receipt is a non-empty opaque string that keeps its value after close/reopen; receipts are unique per record, so a stale receipt can never confirm a newer record that reused an ID. A record's payload bytes and inbox slot are returned only after both consumers acknowledge it. Unknown consumer names raise `ValueError`; a missing `payload.bin` or invalid `capacity`/file length raises `ValueError`. `close()` closes the inbox; stop using the associated `Receiver` first, and open at most one `Inbox` per directory at a time from one sequential process.

The receiver keeps its original memory byte budget and slot rules as a **separate** quota checked first: a receiver quota shortage still returns the original `'no byte capacity'`/`'no message slots'` error and performs its usual urgent reclamation planning. Only after the last fragment's CRC passes does the receiver try the inbox. If the inbox has no free slot or no enough total bytes (free space may be split into holes), `collect()` returns `Result('inbox full')`; if the payload write raises `OSError` (for example the optional `open_payload(path)` file object fails after a partial write), it returns `Result('inbox io error')`. In both cases the last fragment is not consumed, the message TTL is not refreshed, no other assembly is reclaimed and no committed inbox record changes; the existing prefix stays available to `feedback`, and resending the missing last fragment before TTL retries the commit in the same process. The receiver completes its assembly and realizes urgent-peer reclamation only after the inbox commit succeeds.

TTL starts at the successful inbox commit. Dedup records inside the original TTL window are restored into the receiver after a normal close/reopen with the same receiver `capacity` and `ttl` on the same integer clock, so repeats return `'already delivered'` and they still occupy receiver slots; unfinished fragments are not restored. A record that is not double-acknowledged still suppresses duplicate submission by its full `(peer, message_id)` after TTL expiry (it then uses only inbox quota), and `feedback` still answers delivered with remaining TTL `0`. Once the record is both acknowledged and past TTL it is pruned, so the same `(peer, message_id)` can carry new content; an old receipt then acknowledges nothing.

`open_payload` is an optional callable receiving the `payload.bin` path and returning a binary seekable file object (default `open(path, 'r+b')`). All payload reads and writes go through that object, and writes use its `write`, so a test or a wrapping layer can observe the bytes and raise `OSError` after writing part of them. A failed new commit is immediately invisible and stays invisible after close/reopen; other records' contents and acknowledgement state survive. Only normal close/reopen and recovery from a single partial-write error are required; multiple processes, power loss and persistent disk corruption are out of scope.

The complete runnable example below (also in `inbox_example.py`) uses only loopback UDP and a temporary directory; it shows both consumers acknowledging, an injected one-shot partial write, and the `RepairSender` last-fragment patch that succeeds:

```python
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
        # Prepare the fixed-size quota file before first open; its length is
        # the total payload quota and the inbox never extends this file.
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

        for message_id, body in ((1, b'ID-1'), (2, b'ID-2'), (3, b'ID-3')):
            frames = packets(message_id, body, mtu=20)
            result = send_collect(frames[0])
            print('submit ID%d -> %s %r' % (message_id, result.status, result.message))
            assert result == Result('delivered', body)

        archive_view = inbox.peek('archive')
        forward_view = inbox.peek('forward')
        print('archive sees:', [(r.message_id, r.payload) for r in archive_view])
        print('forward sees:', [(r.message_id, r.payload) for r in forward_view])

        # Archive acks all three; forward keeps its own unacknowledged view.
        for record in archive_view:
            print('archive ack ID%d ->' % record.message_id,
                  inbox.ack('archive', record.receipt))
        print('archive now sees:', [r.message_id for r in inbox.peek('archive')])
        print('forward still sees:', [r.message_id for r in inbox.peek('forward')])

        # ID4 is 8 bytes -> two fragments at mtu=20.  Arm the one-shot fault
        # so the final inbox write fails after writing part of the payload.
        body4 = b'ID4-DATA'
        sender = RepairSender(target, budget=4096, capacity=2)
        frames4 = sender.remember(4, body4, mtu=20)
        assert send_collect(frames4[0]) == Result('pending')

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
        fault['armed'] = True
        result = send_collect(missing[0])
        print('ID4 last fragment ->', result.status)
        assert result == Result('inbox io error')

        # Prefix survived: poll again and resend ONLY the last fragment.
        missing_again = ask_repair()
        result = send_collect(missing_again[0])
        print('ID4 last-fragment retry ->', result.status, result.message)
        assert result == Result('delivered', body4)

        print('archive final view:',
              [(r.message_id, r.payload) for r in inbox.peek('archive')])
        print('forward final view:',
              [(r.message_id, r.payload) for r in inbox.peek('forward')])

        # The delivered feedback reply makes RepairSender drop its cache.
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
```

For the 12-byte acceptance layout (three 4-byte messages filling the file with `capacity=3`), archive acknowledging IDs 1–3 leaves all three records un-double-confirmed because `forward` has not acked them: the inbox is full on both slots and bytes, so the two-fragment ID 4 gets its first fragment retained and its last fragment answered with `Result('inbox full')`, while `feedback` still reports only the last fragment missing. Acks from `archive` alone never remove records from `forward`'s `peek`. Copying the closed directory and letting `forward` acknowledge two of the three old records frees exactly that record's slot and 4 bytes; the new 8-byte message is then stored (as two extents when the freed holes are non-adjacent) and both consumers read the expected bytes. `test_inbox.py` drives this whole scenario, including the injected partial-write recovery and the controllable-clock restart/ID-reuse checks.

## Burst-loss forward error correction

For a one-way UDP link where the sender cannot receive repair queries, `burst_packets(message_id, payload, *, mtu=MAX_PACKET, burst)` adds a small number of parity datagrams so the receiver can rebuild a message after a short, contiguous loss run without any return traffic.

`burst` is a non-boolean integer from 1 to 8 and must be strictly smaller than the fragment count `k` (so `k` is at least 2 and at most 128). The returned tuple contains, in send order, the `k` original FRG1 datagrams first — exactly `packets(message_id, payload, mtu=mtu-32)`, each appearing once — followed by `burst` parity datagrams. Every datagram, originals included, is at most `mtu` bytes; `mtu` is a non-boolean integer from 64 to `MAX_PACKET`. Invalid integer arguments, including booleans, raise `ValueError`.

The code is a systematic Reed–Solomon code over GF(256) with Cauchy coefficients. Each parity datagram is one GF(256) linear combination of all `k` original datagrams (their complete bytes, header included), zero-padded to the longest original datagram. Because every square submatrix of a Cauchy matrix is invertible, any `burst` rows lost among the `k + burst` datagrams remain recoverable — so the supported loss model is **one contiguous run of at most `burst` lost datagrams per message**, at any position, including a run that spans the original/parity boundary or contains the short final original. Surviving datagrams may arrive out of order and may be repeated. Multiple separate loss runs in one message are not covered; each message is independent.

### FEC wire format

Parity datagrams start with the magic `FFC1`, which distinguishes them from FRG1 data frames (`FRG1`) and from every control frame; the existing FRG1 and control formats are unchanged. The fixed 32-byte header is:

| Offset | Size | Field |
| --- | --- | --- |
| 0 | 4 | magic `FFC1` |
| 4 | 4 | message ID |
| 8 | 2 | original fragment count `k` |
| 10 | 1 | burst |
| 11 | 1 | parity index (0..burst-1) |
| 12 | 4 | original message CRC |
| 16 | 4 | coding symbol length (longest original datagram) |
| 20 | 2 | last original datagram length (the short fragment) |
| 22 | 4 | frame CRC over the whole datagram with this field zeroed |
| 26 | 6 | reserved (zero) |

The symbol bytes (one coding symbol per parity datagram) follow the header and are exactly the symbol length. The header binds the parity to the full source endpoint, message ID, fragment count, CRC and fragment-length layout, so two sources may reuse the same ID and a parity frame for a different layout is rejected as a conflict.

### Receiver configuration and quotas

`Receiver(..., fec_budget=0)` keeps the original behavior: FEC frames are not recognized and no FEC state is kept, while `fec_reserved` reads `0`. A positive, non-boolean `fec_budget` (at most `16 * 8 * MAX_PACKET` bytes) enables FEC; booleans and out-of-range values raise `ValueError`. FEC parity uses a quota entirely separate from the ordinary fragment `budget`, `reserved` and slot `capacity`. At most 16 messages retain parity at once and at most 8 parity datagrams per message; a repeated copy of an already-held parity datagram is counted once, reserves nothing extra and never refreshes the TTL. TTL for a message's parity runs from the first retained parity datagram only. When a message's originals expire, are reclaimed, or complete delivery, its parity state is removed too; reopening a receiver restores neither fragments nor parity.

- A well-formed parity datagram that cannot yet complete the message returns `Result('fec pending')`.
- A frame that fails the magic, dimension, length or frame-CRC checks returns `Result('invalid fec frame')` and changes no state (so a corrupted parity never consumes budget).
- Exceeding the byte budget or the 16-message limit returns `Result('fec full')` and keeps all existing state.
- A parity frame whose identity or layout conflicts with retained data or parity returns `Result('conflict')`.

When the originals held plus the parity held are sufficient, the receiver reconstructs every missing original datagram, verifies the full-length layout, the message CRC and that every genuinely received original fragment matches the candidate, and only then runs the normal delivery path. A failed verification returns `Result('fec checksum mismatch')` and releases that message's parity; its received originals and every other message are untouched. Recovered-but-not-committed fragment bytes never enter `reserved`: the receiver byte and slot quotas are charged for all still-missing original payload bytes together at recovery time, and the ordinary receiver quota is checked before the inbox. An inbox `Result('inbox full')` or `Result('inbox io error')`, like a receiver `no byte capacity`/`no message slots` result, leaves the previously confirmed originals and parity in place, accepts neither the triggering frame nor any priority reclamation, and refreshes no TTL; resending that same frame retries the whole recovery. `feedback` only ever reports the fragments actually received as originals — recovered fragments are never written back piece by piece. After delivery, matching parity repeats return `Result('already delivered')` and use no quota, and both inbox consumers see the same payload and receipt number.

### Local example

`fec_example.py` runs entirely over IPv4 loopback with no files. It builds a 7-fragment message (six full fragments plus one short final fragment) with `burst=2`, drops two adjacent originals, feeds the rest in reverse order with the first inbound frame repeated, and shows the exact-once delivery plus an FEC-disabled receiver accepting the originals alone.

```python
import socket
from fragments import FEC_BUDGET_MAX, Receiver, Result, burst_packets, packets

sequence = burst_packets(7, payload, mtu=120, burst=2)
originals = packets(7, payload, mtu=120 - 32)      # the first len(originals) frames

receiver = Receiver(sink, budget=8192, capacity=16, ttl=1000,
                    clock=lambda: 0, fec_budget=FEC_BUDGET_MAX)
for frame in remaining_after_loss:                # out of order, with repeats
    source.sendto(frame, target)
    result = receiver.collect()                   # 'fec pending' ... 'delivered'
```

Observing and continuing after capacity or persistence failures: a `fec full` answer means the separate parity quota is exhausted — wait for an older message's parity to expire or complete, then resend the rejected frame. A `no byte capacity`/`no message slots` answer means the *receiver's* ordinary quota cannot hold the recovered bytes; free or expire other assemblies (or use an urgent peer), then resend the same triggering frame. With an `Inbox`, `inbox full` means no record slot or payload byte is free and `inbox io error` means the payload file write raised `OSError`; in both cases nothing was committed, the held prefix and parity survive, and resending the triggering frame retries the commit without any retransmission of the other fragments.

## Tick-paced sending

`PacedSender(routes, *, start_tick, horizon, budget)` schedules whole messages over the absolute ticks `[start_tick, start_tick + horizon)`. `routes` maps each of 2 to 4 names (1 to 12 ASCII letters, digits or underscores) to `(endpoint, open_ticks)`: distinct complete IPv4 `(address, port)` pairs and the absolute ticks at which that route may send. At most one datagram is handed off per tick, and `horizon` is 1 to 96 ticks.

`offer(path, message_id, payload, *, deadline, mtu=MAX_PACKET)` fragments the payload with `packets` and schedules every part. A deadline must satisfy `start_tick < deadline <= start_tick + horizon`, and only ticks before it count for the message. Identity is `(path, message_id)`, so the same ID on another path is independent, but re-offering a live identity raises `ValueError`. Admission returns `True` when every admitted message, old and new, can still meet its deadline given open ticks; otherwise it returns `False` and leaves existing promises and the plan untouched. `False` is also returned when the round has ended or the byte or 24-datagram budget would be exceeded. `plan()` returns the current schedule as tick-ordered `(tick, path, message_id, fragment_index)` tuples, skipping empty ticks; it is the lexicographically smallest feasible route sequence from the current tick, with an empty tick sorting after every route name. `queued_bytes` reports complete datagrams not yet handed off.

Call `step(tick, sendto)` exactly once per tick in order, from `start_tick`. `sendto(frame, endpoint)` follows non-blocking UDP conventions; only a return equal to the full datagram length counts as a hand-off. A `BlockingIOError` marks that path unavailable for the rest of the tick, the remaining messages are rescheduled immediately, and another route may send in the same tick. `PacingResult.sent` is the successful `(path, message_id, fragment_index)` or `None`; `blocked` lists paths in the order they returned `BlockingIOError`. When the observed blocks make the current promises impossible, a message that can no longer finish is abandoned in admission order and reported in `failed` as `(path, message_id)` with its unsent suffix released; fragments already handed off stay sent. Other exceptions propagate, and a short write raises `RuntimeError`.

```python
import socket
from fragments import PacedSender

sinks = {name: socket.socket(type=socket.SOCK_DGRAM) for name in 'ABC'}
for sink in sinks.values():
    sink.bind(('127.0.0.1', 0))
open_ticks = {'A': [10, 11, 14], 'B': [11, 12, 13], 'C': [12, 14]}
routes = {name: (sinks[name].getsockname(), open_ticks[name]) for name in 'ABC'}

sender = PacedSender(routes, start_tick=10, horizon=5, budget=24 * 1200)
sender.offer('A', 1, b'AAAAAA', deadline=15, mtu=20)   # admitted: two parts
sender.offer('B', 2, b'BBBBBB', deadline=14, mtu=20)   # admitted: two parts
sender.offer('C', 3, b'CCC', deadline=15, mtu=20)      # admitted: one part
print(sender.plan())   # ((10,'A',1,0), (11,'A',1,1), (12,'B',2,0), ...)

source = socket.socket(type=socket.SOCK_DGRAM)
blocked_once = []
current = [10]

def sendto(frame, endpoint):
    if not blocked_once and endpoint == routes['A'][0] and current[0] == 11:
        blocked_once.append(True)
        raise BlockingIOError('local buffer full')
    source.sendto(frame, endpoint)
    return len(frame)

for tick in range(10, 15):
    current[0] = tick
    result = sender.step(tick, sendto)
    print(tick, result.sent, result.blocked, result.failed)
```

The sample prints `A,A,B,B,C` in a clean round. With the simulated block at tick 11 it prints `blocked=('A',)` on that tick, sends `B` instead, then finishes `C,B,A`; `failed` stays empty because every admitted message still meets its deadline. If both `A` and `B` block at tick 11, no datagram goes out that tick and `C` is reported in `failed` and released, so `A` and `B` still finish on time. `demo.py` runs this round and feeds the loopback datagrams back through the original `Receiver`.

The deadline only measures whether a complete datagram was handed to the local socket in time; UDP can still drop it afterwards.

## Path-size calibration and whole-message resend

A sender may serve several UDP destinations from one socket, and each path can have a different real datagram limit. `MtuSender(endpoints)` takes 2 to 4 distinct complete IPv4 `(address, port)` pairs and keeps a calibrated size plus at most one interrupted message per endpoint. Data messages still use `packets` and the original `Receiver`; calibration probes are a separate datagram format answered by the application.

`mtu_probe_reply(frame)` checks a probe and returns a reply of at most 32 bytes, or `None` for an invalid or incomplete probe. A probe carries the protocol header, a credential unique to this call/size, and deterministic padding, so its complete UDP payload is exactly one of the tiers `64, 96, 128, 192, 256, 384, 768, 1200`.

`calibrate(endpoint, exchange)` returns the largest tier with positive evidence this round and enables it, or `None` when no tier is proven. `exchange(endpoint, probe)` must send that probe on the same source socket and return up to four `(peer, reply_bytes)` pairs received for it; an empty sequence means no reply arrived. Only a reply whose source equals this endpoint and whose credential, tier, checksum and length match this probe counts. A stale reply, a reply from another endpoint and a corrupt reply do not. If the local socket raises `OSError(errno.EMSGSIZE)`, that size and every larger tier are unavailable. Without a valid reply a single retry distinguishes a lost reply from an unreachable size; a second miss is treated as unreachable. The search therefore calls `exchange` at most 7 times and sends at most 4608 probe-payload bytes, including `EMSGSIZE` attempts. Passable tiers are assumed to form a prefix from the smallest tier for one calibration run. If the premise is violated the sender still never enables a tier without its own positive reply this round, and the call count and byte budget hold. Each call re-derives the result from this round's evidence and updates only the given endpoint; a failed or interrupted calibration leaves that endpoint uncalibrated. Non-`EMSGSIZE` send errors propagate.

`send(endpoint, message_id, retry_id, payload, sendto)` takes a `bytes` payload of at most `MAX_PARTS * (MAX_PACKET - HEADER.size)` bytes and two distinct reserved 32-bit IDs. Unknown endpoints and invalid arguments raise `ValueError`. While an endpoint has an interrupted message, another `send` to it raises `RuntimeError`; other endpoints keep working. `sendto(frame, endpoint)` is the UDP send function and only a return equal to the complete frame length counts as a hand-off. `send` and `retry(endpoint, sendto)` return an object with `status`, `message_id` and `sent`, where `sent` is the number of fragments actually handed off this time.

- Without a usable tier, `send` returns `'needs calibration'` with `message_id=None` and sends nothing; the message is not accepted. `retry` keeps its interrupted message and sends nothing.
- With a tier, the whole layout is checked first; if it would need more than `MAX_PARTS` fragments the result is `'too large'` with `message_id=None` and nothing is sent, and `retry` drops its message.
- Every fragment handed off yields `'sent'` with the ID used and the fragment count.
- `EMSGSIZE` on a fragment invalidates the endpoint tier immediately, keeps the unfinished message and returns `'recalibrate'` with the ID used and the fragments that succeeded. Since the failed frame never left, `sent` never exceeds the fragments before it. A `retry` after re-calibrating resends the whole message from index 0 under the new layout. It uses `message_id` when no fragment had gone out and `retry_id` once at least one had, so a receiver never sees two different layouts or fragment counts under one on-wire ID. A fully sent message cannot be resent under a new ID.
- `retry` performs at most one real round. Another `EMSGSIZE` returns `'retry exhausted'` with the ID used and this round's count, ends the message and invalidates the tier.

`discard(endpoint)` releases an interrupted message and is safe on an idle endpoint. A short write raises `RuntimeError`; other exceptions propagate. Both end the message, so a later `retry` raises `RuntimeError`. Calling `retry` with nothing pending raises `RuntimeError`. All calls are single-threaded and sequential, and a successful hand-off only means the datagram entered the local socket.

### Calibration and resend example

This loopback example runs both destination sockets from one source. Each destination answers valid probes with `mtu_probe_reply` (and simply never answers oversized probes, to simulate a narrower path); the source collects replies from a short non-blocking read window.

```python
import errno, socket
from fragments import HEADER, MAX_PARTS, MAX_PACKET, MtuSender, Receiver, mtu_probe_reply

def sock():
    s = socket.socket(type=socket.SOCK_DGRAM)
    s.bind(('127.0.0.1', 0))
    s.settimeout(0.02)
    return s

source, sink_a, sink_b = sock(), sock(), sock()
a, b = sink_a.getsockname(), sink_b.getsockname()
caps = {a: 768, b: 96}                     # simulated path limits
local = {a: None, b: 96}                   # local socket limits
receivers = {a: Receiver(sink_a, budget=4000, capacity=8, ttl=1000, clock=lambda: 0),
             b: Receiver(sink_b, budget=600, capacity=4, ttl=1000, clock=lambda: 0)}
sinks = {a: sink_a, b: sink_b}
sender = MtuSender([a, b])

class Replay:                              # feed a received datagram to Receiver
    def __init__(self, data, peer): self.data, self.peer = data, peer
    def recvfrom(self, size): return self.data, self.peer

def pump(endpoint):                        # application peer: probes and old Receiver
    sink = sinks[endpoint]
    while True:
        try:
            data, peer = sink.recvfrom(MAX_PACKET + 1)
        except socket.timeout:
            return
        if data[:4] == b'FMP1':
            if len(data) <= caps[endpoint]:
                sink.sendto(mtu_probe_reply(data), source.getsockname())
            continue                       # oversized probes reach the socket unanswered
        receivers[endpoint].listener = Replay(data, peer)
        result = receivers[endpoint].collect()
        if result.message:
            print(endpoint, 'delivered', len(result.message), 'bytes')

def exchange(endpoint, probe):
    if local[endpoint] is not None and len(probe) > local[endpoint]:
        raise OSError(errno.EMSGSIZE, 'message too long')
    source.sendto(probe, endpoint)
    pump(endpoint)
    replies = []
    while len(replies) < 4:
        try:
            data, peer = source.recvfrom(MAX_PACKET + 1)
        except socket.timeout:
            break
        replies.append((peer, data))       # exchange yields (peer, reply_bytes)
    return tuple(replies)

print('A tier', sender.calibrate(a, exchange))   # 768
print('B tier', sender.calibrate(b, exchange))   # 96; larger probes raise EMSGSIZE

def sendto(frame, endpoint):
    if local[endpoint] is not None and len(frame) > local[endpoint]:
        raise OSError(errno.EMSGSIZE, 'message too long')
    source.sendto(frame, endpoint)
    pump(endpoint)
    return len(frame)

result = sender.send(a, 11, 12, bytes(range(256)) * 7, sendto)
print(result.status, result.message_id, result.sent)   # sent 11 3
```

When the path narrows mid-message, `send` (or `retry`) returns `'recalibrate'`. Lower the simulated path or local cap, call `calibrate` again for that endpoint, then call `retry`: the whole message is resent from fragment 0 under the reserved ID. If the retry also hits `EMSGSIZE` it returns `'retry exhausted'` and the message is abandoned. `discard(endpoint)` drops an interrupted message without sending.

The caller must reserve both IDs in that endpoint's receive window. After one or more fragments have actually left the socket, the remainder continues under `retry_id`, so the old prefix and the new layout never share an on-wire ID. A successful hand-off only proves the datagrams entered the local socket; UDP may still drop them. Python 3.9+ and the standard library.

```sh
python3 -m venv .venv
.venv/bin/python -m pip check
.venv/bin/python -B -m unittest -v
.venv/bin/python -B demo.py
.venv/bin/python -B inbox_example.py
.venv/bin/python -B fec_example.py
```

The inbox example prints, among other lines:

```text
archive ack ID1 -> True
archive ack ID2 -> True
archive ack ID3 -> True
archive now sees: []
forward still sees: [1, 2, 3]
feedback ID4 count=2 ttl=1000 held=(0,) -> resend 1 frame(s)
ID4 last fragment -> inbox io error
feedback ID4 count=2 ttl=1000 held=(0,) -> resend 1 frame(s)
ID4 last-fragment retry -> delivered b'ID4-DATA'
archive final view: [(4, b'ID4-DATA')]
forward final view: [(1, b'ID-1'), (2, b'ID-2'), (3, b'ID-3'), (4, b'ID4-DATA')]
RepairSender cache for ID4 released
payload.bin size after all writes: 32 (never extended)
```

```text
budget=no byte capacity after_expiry=b'OK' duplicate=already delivered reordered=b'abcdef'
paced accepted=(True, True, True) order=ABCBA failed=[] delivered={'A': b'AAAAAA', 'B': b'BBBBBB', 'C': b'CCC'}
```
