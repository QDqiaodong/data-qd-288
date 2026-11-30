"""Bounded message reassembly over local UDP datagrams."""
import struct
import zlib
from dataclasses import dataclass, field


HEADER = struct.Struct('!4sIHHI')
MAGIC = b'FRG1'
MAX_PARTS = 256
MAX_PACKET = 1200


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


@dataclass
class Assembly:
    count: int
    crc: int
    expires: int
    parts: dict = field(default_factory=dict)
    size: int = 0


@dataclass(frozen=True)
class Result:
    status: str
    message: bytes = b''


class Receiver:
    def __init__(self, listener, *, budget, capacity, ttl, clock):
        if min(budget, capacity, ttl) <= 0:
            raise ValueError('positive receiver limits required')
        self.listener = listener
        self.budget = budget
        self.capacity = capacity
        self.ttl = ttl
        self.clock = clock
        self._pending = {}
        self._delivered = {}
        self.reserved = 0

    def _drop(self, key):
        self.reserved -= self._pending.pop(key).size

    def collect(self):
        data, peer = self.listener.recvfrom(MAX_PACKET + 1)
        now = self.clock()
        for key, entry in tuple(self._pending.items()):
            if entry.expires <= now:
                self._drop(key)
        self._delivered = {key: end for key, end in self._delivered.items() if end > now}
        if not HEADER.size <= len(data) <= MAX_PACKET:
            return Result('invalid frame size')
        magic, identity, part, count, crc = HEADER.unpack_from(data)
        if magic != MAGIC or not 0 <= part < count <= MAX_PARTS:
            return Result('invalid header')
        key = peer, identity
        if key in self._delivered:
            return Result('already delivered')
        chunk = data[HEADER.size:]
        entry = self._pending.get(key)
        if entry is not None:
            if (count, crc) != (entry.count, entry.crc) or (part in entry.parts and entry.parts[part] != chunk):
                return Result('conflict')
            if part in entry.parts:
                return Result('duplicate fragment')
        elif len(self._pending) + len(self._delivered) >= self.capacity:
            return Result('no message slots')
        if self.reserved + len(chunk) > self.budget:
            return Result('no byte capacity')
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
        self._delivered[key] = now + self.ttl
        return Result('delivered', payload)
