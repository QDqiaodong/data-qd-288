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

Python 3.9+ and the standard library.

```sh
python3 -m venv .venv
.venv/bin/python -m pip check
.venv/bin/python -B -m unittest -v
.venv/bin/python -B demo.py
```

```text
budget=no byte capacity after_expiry=b'OK' duplicate=already delivered reordered=b'abcdef'
```
