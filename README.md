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
```

```text
budget=no byte capacity after_expiry=b'OK' duplicate=already delivered reordered=b'abcdef'
paced accepted=(True, True, True) order=ABCBA failed=[] delivered={'A': b'AAAAAA', 'B': b'BBBBBB', 'C': b'CCC'}
```
