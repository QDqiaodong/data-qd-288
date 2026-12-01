"""Bounded message reassembly over local UDP datagrams."""
import ipaddress
import secrets
import struct
import zlib
from dataclasses import dataclass, field

HEADER = struct.Struct('!4sIHHI')
MAGIC = b'FRG1'
MAX_PARTS = 256
MAX_PACKET = 1200

# At most this many complete datagrams for one sender may be held at once.
MAX_QUEUED = 24
PATH_ALPHABET = frozenset('abcdefghijklmnopqrstuvwxyz'
                          'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_')

# Control datagrams share the data socket.  A request carries a query nonce
# along with the message identity (sender, ID, part count and checksum); the
# reply echoes that nonce and reports which parts the receiver still holds.
# The part bitmap covers the full 256-part maximum; both frames stay under
# the 96-byte control limit.
CONTROL_REQUEST = struct.Struct('!4sBIIHI')
CONTROL_REPLY = struct.Struct('!4sBIIHII32s')
REQUEST_MAGIC = b'FBQ1'
REPLY_MAGIC = b'FBR1'
DELIVERED_FLAG = 0x01
REQUEST_KIND = 0x00


def packets(message_id, payload, *, mtu=MAX_PACKET):
    if not HEADER.size < mtu <= MAX_PACKET or not 0 <= message_id < 2**32:
        raise ValueError('unsupported MTU or message ID')
    capacity = mtu - HEADER.size
    count = max(1, (len(payload) + capacity - 1) // capacity)
    if count > MAX_PARTS:
        raise ValueError('message exceeds fragment limit')
    crc = zlib.crc32(payload)
    return tuple(HEADER.pack(MAGIC, message_id, index, count, crc)
                 + payload[index * capacity:(index + 1) * capacity] for index in range(count))


def _bitmap(indices):
    bits = bytearray(32)
    for index in indices:
        bits[index >> 3] |= 1 << (index & 7)
    return bytes(bits)


@dataclass
class Assembly:
    count: int
    crc: int
    expires: int
    parts: dict = field(default_factory=dict)
    size: int = 0


@dataclass(frozen=True)
class Delivery:
    count: int
    crc: int
    expires: int


@dataclass(frozen=True)
class Result:
    status: str
    message: bytes = b''


class Receiver:
    def __init__(self, listener, *, budget, capacity, ttl, clock, urgent_peers=()):
        if min(budget, capacity, ttl) <= 0:
            raise ValueError('positive receiver limits required')
        peers = tuple(tuple(peer) for peer in urgent_peers)
        if len(peers) > 64:
            raise ValueError('at most 64 urgent peers')
        self.listener = listener
        self.budget = budget
        self.capacity = capacity
        self.ttl = ttl
        self.clock = clock
        self.urgent_peers = peers
        self._pending = {}
        self._delivered = {}
        self.reserved = 0

    def _drop(self, key):
        self.reserved -= self._pending.pop(key).size

    def _expire(self, now):
        for key, entry in tuple(self._pending.items()):
            if entry.expires <= now:
                self._drop(key)
        for key, end in tuple(self._delivered.items()):
            if end.expires <= now:
                del self._delivered[key]

    def _plan_eviction(self, need_bytes, need_slots, keep):
        candidates = [key for key in self._pending
                      if key[0] not in self.urgent_peers and key not in keep]
        slots_ok = len(candidates) >= need_slots
        bytes_ok = sum(self._pending[key].size for key in candidates) >= need_bytes
        if not slots_ok or not bytes_ok:
            return None, 'both' if not slots_ok and not bytes_ok else 'slots' if not slots_ok else 'bytes'
        victims = []
        freed = 0
        for key in candidates:
            if need_slots <= 0 and freed >= need_bytes:
                break
            victims.append(key)
            freed += self._pending[key].size
            need_slots -= 1
        return victims, None

    def _evict(self, victims):
        for key in victims:
            self._drop(key)

    def collect(self):
        data, peer = self.listener.recvfrom(MAX_PACKET + 1)
        now = self.clock()
        self._expire(now)
        if not HEADER.size <= len(data) <= MAX_PACKET:
            return Result('invalid frame size')
        magic, identity, part, count, crc = HEADER.unpack_from(data)
        if magic != MAGIC or not 0 <= part < count <= MAX_PARTS:
            return Result('invalid header')
        key = (tuple(peer), identity)
        if key in self._delivered:
            return Result('already delivered')
        chunk = data[HEADER.size:]
        entry = self._pending.get(key)
        if entry is not None:
            if (count, crc) != (entry.count, entry.crc) or (part in entry.parts and entry.parts[part] != chunk):
                return Result('conflict')
            if part in entry.parts:
                return Result('duplicate fragment')
        need_slots = 1 if entry is None and len(self._pending) + len(self._delivered) >= self.capacity else 0
        need_bytes = max(0, self.reserved + len(chunk) - self.budget)
        urgent = peer in self.urgent_peers
        if need_slots or need_bytes:
            if not urgent:
                return Result('no message slots' if need_slots else 'no byte capacity')
            victims, failure = self._plan_eviction(need_bytes, need_slots, keep=(key,))
            if victims is None:
                return Result('no message slots' if failure in ('slots', 'both')
                              else 'no byte capacity')
        else:
            victims = []
        complete = (len(entry.parts) + 1 if entry is not None else 1) == count
        if urgent and complete:
            # A corrupt urgent fragment must not reclaim ordinary messages.
            payload = b''.join(chunk if i == part else (entry.parts[i] if entry is not None else b'')
                               for i in range(count))
            if zlib.crc32(payload) != crc:
                if entry is not None:
                    self._drop(key)
                return Result('checksum mismatch')
        self._evict(victims)
        if entry is None:
            entry = self._pending[key] = Assembly(count, crc, now + self.ttl)
        entry.parts[part] = chunk
        entry.size += len(chunk)
        self.reserved += len(chunk)
        if len(entry.parts) != count:
            return Result('pending')
        payload = b''.join(entry.parts[i] for i in range(count))
        self._drop(key)
        if zlib.crc32(payload) != crc:
            return Result('checksum mismatch')
        self._delivered[key] = Delivery(count, crc, now + self.ttl)
        return Result('delivered', payload)

    def feedback(self, peer, request):
        if not isinstance(request, (bytes, bytearray)):
            return None
        request = bytes(request)
        if len(request) != CONTROL_REQUEST.size:
            return None
        magic, kind, nonce, identity, count, crc = CONTROL_REQUEST.unpack(request)
        if magic != REQUEST_MAGIC or kind != REQUEST_KIND or not 1 <= count <= MAX_PARTS:
            return None
        now = self.clock()
        self._expire(now)
        sender = tuple(peer)
        pending = self._pending.get((sender, identity))
        delivered = self._delivered.get((sender, identity))
        if delivered is not None:
            if delivered.count != count or delivered.crc != crc:
                return None
            flags = DELIVERED_FLAG
            held = ()
            expires = delivered.expires
        elif pending is not None:
            if pending.count != count or pending.crc != crc:
                return None
            flags = 0
            held = tuple(pending.parts)
            expires = pending.expires
        else:
            flags = 0
            held = ()
            expires = 0
        return CONTROL_REPLY.pack(REPLY_MAGIC, flags, nonce, identity, count, crc,
                                 max(0, expires - now), _bitmap(held))


def _live_parts(frames):
    parts = {}
    for frame in frames:
        try:
            magic, identity, index, count, crc = HEADER.unpack_from(frame)
        except struct.error:
            continue
        if magic != MAGIC or not 0 <= index < count <= MAX_PARTS:
            continue
        parts.setdefault(index, (len(frame), count, crc, frame))
    return parts


class RepairSender:
    def __init__(self, receiver_peer, *, budget, capacity):
        if not isinstance(budget, int) or isinstance(budget, bool) or budget <= 0:
            raise ValueError('positive budget required')
        if not isinstance(capacity, int) or isinstance(capacity, bool) or not 1 <= capacity <= 64:
            raise ValueError('capacity must be 1..64')
        peer = tuple(receiver_peer)
        if len(peer) != 2:
            raise ValueError('receiver peer must be (host, port)')
        self.receiver_peer = peer
        self.budget = budget
        self.capacity = capacity
        self._entries = {}
        self._used = 0
        self._queries = {}
        self._query_base = secrets.randbits(32)
        self._query_seq = 0

    def remember(self, message_id, payload, *, mtu=MAX_PACKET):
        if not isinstance(message_id, int) or isinstance(message_id, bool) or message_id in self._entries:
            raise ValueError('message ID already remembered')
        try:
            frames = packets(message_id, payload, mtu=mtu)
        except (TypeError, ValueError):
            raise ValueError('unsupported fragment input') from None
        parts = _live_parts(frames)
        if len(parts) != len(frames) or any(key != i for i, key in enumerate(parts)):
            raise ValueError('unsupported fragment input')
        total = sum(len(frame) for frame in frames)
        if self._used + total > self.budget or len(self._entries) >= self.capacity:
            raise ValueError('repair cache full')
        self._entries[message_id] = {'parts': parts, 'size': total}
        self._used += total
        return frames

    def discard(self, message_id):
        entry = self._entries.pop(message_id, None)
        if entry is not None:
            self._used -= entry['size']
        self._queries.pop(message_id, None)

    def poll(self, message_id, *, max_bytes):
        if not isinstance(max_bytes, int) or isinstance(max_bytes, bool) or not 0 <= max_bytes <= MAX_PARTS * MAX_PACKET:
            raise ValueError('invalid byte allowance')
        entry = self._entries.get(message_id)
        if entry is None:
            raise KeyError(message_id)
        index = next(iter(entry['parts']))
        own_count, own_crc = HEADER.unpack_from(entry['parts'][index][3])[3:5]
        self._query_seq += 1
        nonce = (self._query_base + self._query_seq) & 0xffffffff or 1
        request = CONTROL_REQUEST.pack(REQUEST_MAGIC, REQUEST_KIND, nonce,
                                       message_id, own_count, own_crc)
        self._queries[message_id] = {
            'nonce': nonce,
            'max_bytes': max_bytes,
            'consumed': False,
        }
        return request

    def repair(self, peer, reply):
        if tuple(peer) != self.receiver_peer:
            return ()
        if not isinstance(reply, (bytes, bytearray)):
            return ()
        reply = bytes(reply)
        if len(reply) != CONTROL_REPLY.size:
            return ()
        magic, flags, nonce, identity, count, crc, expires, bits = CONTROL_REPLY.unpack(reply)
        if magic != REPLY_MAGIC or flags & ~DELIVERED_FLAG:
            return ()
        entry = self._entries.get(identity)
        query = self._queries.get(identity)
        if entry is None or query is None or nonce != query['nonce']:
            return ()
        index = next(iter(entry['parts']))
        own_count, own_crc = HEADER.unpack_from(entry['parts'][index][3])[3:5]
        if count != own_count or crc != own_crc:
            return ()
        if query['consumed']:
            return ()
        if flags & DELIVERED_FLAG:
            self.discard(identity)
            return ()
        held = {i for i in range(count) if bits[i >> 3] & (1 << (i & 7))}
        remaining = query['max_bytes']
        chosen = []
        for i in range(count):
            if i in held:
                continue
            size = entry['parts'][i][0]
            if remaining < size:
                continue
            chosen.append(i)
            remaining -= size
        query['consumed'] = True
        return tuple(entry['parts'][i][3] for i in chosen)


@dataclass(frozen=True)
class PacingResult:
    """Outcome of one :meth:`PacedSender.step` call."""

    sent: tuple = None
    blocked: tuple = ()
    failed: tuple = ()


@dataclass
class _PacedMessage:
    path: str
    message_id: int
    deadline: int
    frames: tuple
    next_index: int
    seq: int

    @property
    def remaining(self):
        return len(self.frames) - self.next_index

    @property
    def live(self):
        return self.next_index < len(self.frames)


def _checked_int(value, low, high, label):
    if (not isinstance(value, int) or isinstance(value, bool)
            or value < low or (high is not None and value > high)):
        raise ValueError('invalid %s' % label)
    return value


class PacedSender:
    """Admit whole FRG1 messages and hand off at most one datagram per tick.

    ``routes`` maps a route name to ``(endpoint, open_ticks)``.  A round covers
    the absolute ticks ``[start_tick, start_tick + horizon)``; a caller drives
    it with one :meth:`step` per tick and a non-blocking ``sendto`` adapter.
    """

    def __init__(self, routes, *, start_tick, horizon, budget):
        self.start_tick = _checked_int(start_tick, 0, None, 'start tick')
        self.horizon = _checked_int(horizon, 1, 96, 'horizon')
        self.budget = _checked_int(budget, 1, MAX_QUEUED * MAX_PACKET, 'budget')
        self.end_tick = self.start_tick + self.horizon
        try:
            items = list(routes.items())
        except AttributeError:
            raise ValueError('routes must be a mapping') from None
        if not 2 <= len(items) <= 4:
            raise ValueError('2..4 routes required')
        self.routes = {}
        self._open_set = {}
        endpoints = set()
        for name, value in items:
            if (not isinstance(name, str) or not 1 <= len(name) <= 12
                    or any(char not in PATH_ALPHABET for char in name)):
                raise ValueError('invalid route name')
            try:
                endpoint, open_ticks = value
            except (TypeError, ValueError):
                raise ValueError('route must be (endpoint, open ticks)') from None
            peer = self._endpoint(endpoint)
            if peer in endpoints:
                raise ValueError('duplicate endpoint')
            endpoints.add(peer)
            self.routes[name] = peer
            self._open_set[name] = frozenset(self._validated_ticks(open_ticks))
        self._next_tick = self.start_tick
        self._seq = 0
        self._messages = []          # active messages, admission order
        self._queued = {}            # (path, message_id) -> active message
        self._used = 0

    # -- configuration helpers --------------------------------------------
    @staticmethod
    def _endpoint(endpoint):
        try:
            host, port = endpoint
        except (TypeError, ValueError):
            raise ValueError('endpoint must be (address, port)') from None
        if not isinstance(host, str):
            raise ValueError('endpoint address must be a string')
        try:
            normalized = str(ipaddress.IPv4Address(host))
        except (ipaddress.AddressValueError, ValueError):
            raise ValueError('endpoint must be a complete IPv4 address') from None
        _checked_int(port, 1, 65535, 'UDP port')
        return (normalized, port)

    def _validated_ticks(self, open_ticks):
        try:
            ticks = tuple(open_ticks)
        except TypeError:
            raise ValueError('open ticks must be a sequence') from None
        seen = set()
        for tick in ticks:
            _checked_int(tick, self.start_tick, self.end_tick - 1, 'tick')
            if tick in seen:
                raise ValueError('duplicate open tick')
            seen.add(tick)
        return ticks

    # -- public state ------------------------------------------------------
    @property
    def queued_bytes(self):
        """Bytes of complete but unsent datagrams still held."""
        return self._used

    def plan(self):
        """Return the current future plan as tick-ordered tuples."""
        schedule = self._build(self._next_tick, frozenset(), False)
        if not schedule:
            return ()
        return tuple((tick, message.path, message.message_id, index)
                     for tick, message, index in schedule)

    # -- admission ---------------------------------------------------------
    def offer(self, path, message_id, payload, *, deadline, mtu=MAX_PACKET):
        if path not in self.routes:
            raise ValueError('unknown path')
        _checked_int(message_id, 0, 2 ** 32 - 1, 'message ID')
        if isinstance(payload, (bytearray, memoryview)):
            payload = bytes(payload)
        if not isinstance(payload, bytes):
            raise ValueError('payload must be bytes')
        _checked_int(deadline, 0, None, 'deadline')
        if not self.start_tick < deadline <= self.end_tick:
            raise ValueError('deadline outside this round')
        try:
            frames = packets(message_id, payload, mtu=mtu)
        except (TypeError, ValueError):
            raise ValueError('unsupported fragment input') from None
        key = (path, message_id)
        if key in self._queued:
            raise ValueError('message identity still active')
        if self._next_tick >= self.end_tick:
            return False

        total = sum(len(frame) for frame in frames)
        held = sum(message.remaining for message in self._messages)
        if held + len(frames) > MAX_QUEUED or self._used + total > self.budget:
            return False

        self._seq += 1
        message = _PacedMessage(path, message_id, deadline, frames, 0, self._seq)
        self._messages.append(message)
        self._queued[key] = message
        self._used += total
        if self._build(self._next_tick, frozenset(), False) is None:
            self._messages.pop()
            del self._queued[key]
            self._used -= total
            self._seq -= 1
            return False
        return True

    # -- actual sending ----------------------------------------------------
    def step(self, tick, sendto):
        if (not isinstance(tick, int) or isinstance(tick, bool)
                or tick != self._next_tick or not self.start_tick <= tick < self.end_tick):
            raise ValueError('tick out of order')
        blocked = []
        failed = []
        sent = None
        consumed = False
        while True:
            schedule = self._build(self._next_tick, frozenset(blocked), consumed)
            if schedule is None:
                # An observed block made current commitments impossible; drop
                # the lowest-priority messages that no longer fit.
                failed.extend(self._retain(frozenset(blocked), consumed))
                if not failed:
                    break
                continue
            current = next((entry for entry in schedule if entry[0] == tick), None)
            if current is None:
                break
            _, message, index = current
            frame = message.frames[index]
            try:
                written = sendto(frame, self.routes[message.path])
            except BlockingIOError:
                blocked.append(message.path)
                failed.extend(self._retain(frozenset(blocked), consumed))
                continue
            if not isinstance(written, int) or isinstance(written, bool) or written != len(frame):
                raise RuntimeError('sendto did not hand off the whole datagram')
            sent = (message.path, message.message_id, index)
            message.next_index = index + 1
            self._used -= len(frame)
            consumed = True
            if not message.live:
                self._retire(message)
            break
        self._next_tick += 1
        failed.sort()
        return PacingResult(sent, tuple(blocked),
                            tuple((path, identity) for _, path, identity in failed))

    # -- schedule construction --------------------------------------------
    def _retire(self, message):
        self._messages.remove(message)
        self._queued.pop((message.path, message.message_id), None)

    def _discard_suffix(self, message):
        self._used -= sum(len(frame) for frame in message.frames[message.next_index:])
        message.next_index = len(message.frames)
        self._retire(message)

    def _retain(self, blocked, consumed):
        """Drop just enough low-priority messages to restore feasibility."""
        start = self._next_tick + (1 if consumed else 0)
        kept = []
        failed = []
        for message in list(self._messages):
            if not message.live:
                continue
            if self._feasible(kept + [message], start, blocked):
                kept.append(message)
            else:
                failed.append((message.seq, message.path, message.message_id))
                self._discard_suffix(message)
        return failed

    def _feasible(self, messages, start, blocked=frozenset()):
        counts = [message.remaining for message in messages]
        return self._match(messages, counts, start, blocked, self._next_tick)

    def _match(self, messages, counts, start, blocked=frozenset(), block_tick=None):
        total = sum(counts)
        if not total:
            return True
        if start >= self.end_tick or total > self.end_tick - start:
            return False
        jobs = []
        for position, count in enumerate(counts):
            jobs.extend([position] * count)
        adjacency = []
        for position in jobs:
            message = messages[position]
            allowed = [tick for tick in range(start, self.end_tick)
                       if tick in self._open_set[message.path] and tick < message.deadline
                       and not (tick == block_tick and message.path in blocked)]
            if not allowed:
                return False
            adjacency.append(allowed)
        order = sorted(range(len(jobs)), key=lambda job: len(adjacency[job]))
        taken = {}

        def augment(job, seen):
            for tick in adjacency[job]:
                if tick in seen:
                    continue
                seen.add(tick)
                other = taken.get(tick)
                if other is None or augment(other, seen):
                    taken[tick] = job
                    return True
            return False

        for job in order:
            if not augment(job, set()):
                return False
        return True

    def _build(self, start, blocked, consumed):
        """Lexicographically smallest feasible plan from ``start`` onward.

        At each tick the candidate route names are tried in sorted order and
        an empty tick is considered last; a candidate is kept only when the
        rest of the messages still match the remaining open ticks.
        """
        first = start + 1 if consumed else start
        if first >= self.end_tick:
            return () if not any(m.live for m in self._messages) else None
        messages = [message for message in self._messages if message.live]
        if not messages:
            return ()
        counts = [message.remaining for message in messages]

        def path_order(tick):
            return sorted(name for name in self.routes if tick in self._open_set[name])

        def best_on(path, tick):
            best = None
            for position, message in enumerate(messages):
                if not counts[position] or message.path != path or tick >= message.deadline:
                    continue
                if best is None or ((message.deadline, message.seq)
                                    < (messages[best].deadline, messages[best].seq)):
                    best = position
            return best

        assignments = []
        for tick in range(first, self.end_tick):
            if not any(counts):
                break
            paths = path_order(tick)
            if tick == start and blocked:
                paths = [name for name in paths if name not in blocked]
            chosen = None
            for path in paths:
                position = best_on(path, tick)
                if position is None:
                    continue
                message = messages[position]
                index = len(message.frames) - counts[position]
                counts[position] -= 1
                if not any(counts):
                    feasible = True
                else:
                    feasible = self._match(messages, counts, tick + 1)
                if feasible:
                    assignments.append((tick, message, index))
                    chosen = position
                    break
                counts[position] += 1
            if chosen is None:
                continue
        if any(counts):
            return None
        return tuple(assignments)
