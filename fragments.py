"""Bounded message reassembly over local UDP datagrams."""
import errno
import ipaddress
import json
import multiprocessing
import os
import secrets
import select
import socket
import struct
import traceback
import zlib
from dataclasses import dataclass, field

HEADER = struct.Struct('!4sIHHI')
MAGIC = b'FRG1'
MAX_PARTS = 256
MAX_PACKET = 1200

# -- burst-loss forward error correction ----------------------------------
#
# A burst sender keeps the original FRG1 datagrams and adds a small number of
# parity datagrams.  The code is a systematic Reed-Solomon code over GF(256)
# using Cauchy coefficients: parity row j is
#
#     P_j = XOR_i  inv(x_i XOR y_j) * D_i
#
# with x_i = i and y_j = k + j (disjoint field elements while k + burst <=
# 136).  Every square submatrix of a Cauchy matrix is itself Cauchy and hence
# invertible, so any ``burst`` rows lost among the ``k + burst`` datagrams
# remain recoverable.  Coding units are the complete original FRG1 datagrams
# (header included), zero-padded to the longest one.
#
# An FEC datagram starts with a fixed 32-byte header; its magic distinguishes
# it from FRG1 data frames and from every control frame.  The trailing frame
# CRC covers the whole datagram with the CRC field omitted.
FEC_MAGIC = b'FFC1'
FEC_HEADER_SIZE = 32
FEC_HEADER = struct.Struct('!4sIHBBIIHI6x')
FEC_CRC_OFFSET = 22          # offset of the trailing frame CRC field
FEC_MAX_COUNT = 128
FEC_MAX_BURST = 8
FEC_MAX_MESSAGES = 16
FEC_BUDGET_MAX = FEC_MAX_MESSAGES * FEC_MAX_BURST * MAX_PACKET
FEC_MIN_MTU = 64


def _gf_tables():
    exp_table = [0] * 512
    log_table = [0] * 256
    value = 1
    for index in range(255):
        exp_table[index] = value
        log_table[value] = index
        value <<= 1
        if value & 0x100:
            value ^= 0x11d
    for index in range(255, 512):
        exp_table[index] = exp_table[index - 255]
    inv_table = [0] * 256
    for value in range(1, 256):
        inv_table[value] = exp_table[255 - log_table[value]]
    return exp_table, log_table, inv_table


GF_EXP, GF_LOG, GF_INV = _gf_tables()


def _gf_mul(left, right):
    if left == 0 or right == 0:
        return 0
    return GF_EXP[GF_LOG[left] + GF_LOG[right]]


def _gf_invert_matrix(matrix):
    """Invert a square GF(256) matrix via Gauss-Jordan elimination."""
    size = len(matrix)
    work = []
    for row_index in range(size):
        identity = [1 if col == row_index else 0 for col in range(size)]
        work.append(list(matrix[row_index]) + identity)
    for col in range(size):
        pivot = next((row for row in range(col, size) if work[row][col]), None)
        if pivot is None:
            raise ValueError('singular matrix')
        work[col], work[pivot] = work[pivot], work[col]
        factor = GF_INV[work[col][col]]
        work[col] = [_gf_mul(value, factor) for value in work[col]]
        for row in range(size):
            if row == col or work[row][col] == 0:
                continue
            factor = work[row][col]
            work[row] = [work[row][index]
                         ^ _gf_mul(factor, work[col][index])
                         for index in range(2 * size)]
    return [row[size:] for row in work]


class _FecIntegrityError(Exception):
    pass


def burst_packets(message_id, payload, *, mtu=MAX_PACKET, burst):
    """Return original FRG1 datagrams plus ``burst`` FEC parity datagrams.

    The originals are exactly ``packets(message_id, payload, mtu=mtu-32)``
    and appear first, each once; the parity datagrams follow.  Every returned
    datagram is at most ``mtu`` bytes long.
    """
    if (isinstance(message_id, bool) or not isinstance(message_id, int)
            or not 0 <= message_id < 2 ** 32):
        raise ValueError('unsupported message ID')
    if isinstance(payload, (bytearray, memoryview)):
        payload = bytes(payload)
    if not isinstance(payload, bytes):
        raise ValueError('payload must be bytes')
    if (isinstance(mtu, bool) or not isinstance(mtu, int)
            or not FEC_MIN_MTU <= mtu <= MAX_PACKET):
        raise ValueError('unsupported MTU')
    if (isinstance(burst, bool) or not isinstance(burst, int)
            or not 1 <= burst <= FEC_MAX_BURST):
        raise ValueError('burst must be a non-boolean integer in 1..8')
    originals = packets(message_id, payload, mtu=mtu - FEC_HEADER_SIZE)
    count = len(originals)
    if not burst < count <= FEC_MAX_COUNT:
        raise ValueError('burst must be smaller than the fragment count (<=128)')
    symbol_length = max(len(frame) for frame in originals)
    last_length = len(originals[-1])
    crc = HEADER.unpack_from(originals[0])[4]
    padded = tuple(frame + b'\x00' * (symbol_length - len(frame))
                   for frame in originals)
    frames = list(originals)
    for parity_index in range(burst):
        y = count + parity_index
        symbol = bytearray(symbol_length)
        for data_index, frame in enumerate(padded):
            coefficient = GF_INV[data_index ^ y]
            for position in range(symbol_length):
                symbol[position] ^= _gf_mul(coefficient, frame[position])
        head = FEC_HEADER.pack(FEC_MAGIC, message_id, count, burst,
                               parity_index, crc, symbol_length, last_length, 0)
        checksum = zlib.crc32(head + bytes(symbol))
        head = FEC_HEADER.pack(FEC_MAGIC, message_id, count, burst,
                               parity_index, crc, symbol_length, last_length,
                               checksum)
        frames.append(head + bytes(symbol))
    return tuple(frames)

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


@dataclass
class FecState:
    """Retained parity datagrams for one ``(peer, message_id)`` message."""

    count: int
    crc: int
    burst: int
    symbol_length: int
    last_length: int
    expires: int
    frame_length: int
    parities: dict = field(default_factory=dict)   # parity index -> full frame


@dataclass(frozen=True)
class Delivery:
    count: int
    crc: int
    expires: int


@dataclass(frozen=True)
class Result:
    status: str
    message: bytes = b''


# -- durable two-consumer payload inbox ----------------------------------
#
# The inbox keeps the fixed-size ``payload.bin`` that operations place before
# first open: its length is the total payload quota and the file is never
# extended.  Every committed message is stored as one or more extents inside
# that range (so scattered free bytes are usable) and all bookkeeping --
# receipt numbers, identity, fragment count/CRC, layout and per-consumer ack
# state -- lives in ``inbox-meta.json`` in the same directory.  Payload bytes
# are never written to metadata or any other file.
INBOX_CONSUMERS = ('archive', 'forward')
INBOX_PAYLOAD_MIN = 1
INBOX_PAYLOAD_MAX = 65536
INBOX_CAPACITY_MAX = 64
INBOX_META_NAME = 'inbox-meta.json'
INBOX_META_TMP = 'inbox-meta.tmp'


class InboxFull(Exception):
    """Raised internally when no unconfirmed slot or payload byte remains."""


@dataclass(frozen=True)
class InboxMessage:
    """One record handed to a consumer by :meth:`Inbox.peek`."""

    receipt: str
    peer: tuple
    message_id: int
    payload: bytes


@dataclass
class _InboxRecord:
    receipt: str
    seq: int
    peer: tuple
    message_id: int
    count: int
    crc: int
    committed_at: int
    extents: tuple = ()          # ((offset, length), ...) inside payload.bin
    archive: bool = False
    forward: bool = False

    @property
    def both_acked(self):
        return self.archive and self.forward

    def active(self):
        return not self.both_acked


def _merge_intervals(intervals):
    ordered = sorted((int(a), int(b)) for a, b in intervals if b > a)
    merged = []
    for start, end in ordered:
        if merged and start <= merged[-1][1]:
            if end > merged[-1][1]:
                merged[-1] = (merged[-1][0], end)
        else:
            merged.append((start, end))
    return merged


def _free_intervals(used, size):
    cursor = 0
    free = []
    for start, end in _merge_intervals(used):
        start = max(0, start)
        end = min(size, end)
        if start > cursor:
            free.append((cursor, start))
        if end > cursor:
            cursor = end
    if cursor < size:
        free.append((cursor, size))
    return free


class Inbox:
    """Fixed-size on-disk payload inbox shared by the ``archive`` and
    ``forward`` consumers.

    ``directory`` must contain a pre-placed regular ``payload.bin`` whose
    length (1..65536) is the total payload quota.  ``capacity`` (a non-boolean
    integer in 1..64) bounds the number of records not yet acknowledged by
    both consumers.  ``open_payload(path)`` may override how
    ``payload.bin`` is opened; it must return a binary seekable file object.
    """

    def __init__(self, directory, *, capacity, open_payload=None):
        if (isinstance(capacity, bool) or not isinstance(capacity, int)
                or not 1 <= capacity <= INBOX_CAPACITY_MAX):
            raise ValueError('capacity must be a non-boolean integer in 1..64')
        if open_payload is not None and not callable(open_payload):
            raise ValueError('open_payload must be callable or None')
        directory = os.fspath(directory)
        try:
            os.makedirs(directory, exist_ok=True)
        except OSError as exc:
            raise ValueError('cannot open inbox directory') from exc
        self.directory = directory
        self.capacity = capacity
        self.payload_path = os.path.join(directory, 'payload.bin')
        try:
            payload_stat = os.stat(self.payload_path)
        except OSError as exc:
            raise ValueError('payload.bin is required in the inbox directory') from exc
        if not os.path.isfile(self.payload_path):
            raise ValueError('payload.bin must be a regular file')
        self.payload_size = payload_stat.st_size
        if not INBOX_PAYLOAD_MIN <= self.payload_size <= INBOX_PAYLOAD_MAX:
            raise ValueError('payload.bin length must be 1..65536 bytes')
        opener = open_payload if open_payload is not None else (
            lambda path: open(path, 'r+b'))
        try:
            self._payload = opener(self.payload_path)
        except OSError as exc:
            raise ValueError('cannot open payload.bin') from exc
        self._closed = False
        self._records = []
        self._next_seq = 1
        self._free = [(0, self.payload_size)]
        self._load_meta()

    # -- persistence -------------------------------------------------------
    def _meta_path(self):
        return os.path.join(self.directory, INBOX_META_NAME)

    def _load_meta(self):
        path = self._meta_path()
        if not os.path.exists(path):
            return
        try:
            with open(path, 'r', encoding='utf-8') as handle:
                meta = json.load(handle)
        except (OSError, ValueError) as exc:
            raise ValueError('unreadable inbox metadata') from exc
        if not isinstance(meta, dict) or meta.get('version') != 1:
            raise ValueError('unsupported inbox metadata format')
        if meta.get('payload_size') != self.payload_size:
            raise ValueError('inbox metadata does not match payload.bin size')
        records = meta.get('records', [])
        if not isinstance(records, list):
            raise ValueError('invalid inbox metadata records')
        used = []
        max_seq = 0
        for item in records:
            try:
                extents = tuple((int(off), int(length))
                                for off, length in item.get('extents', ()))
                rec = _InboxRecord(
                    receipt=str(item['receipt']),
                    seq=int(item['seq']),
                    peer=tuple(item['peer']),
                    message_id=int(item['message_id']),
                    count=int(item['count']),
                    crc=int(item['crc']),
                    committed_at=int(item['committed_at']),
                    extents=extents,
                    archive=bool(item.get('archive', False)),
                    forward=bool(item.get('forward', False)),
                )
            except (KeyError, TypeError, ValueError) as exc:
                raise ValueError('invalid inbox metadata record') from exc
            for off, length in rec.extents:
                if off < 0 or length < 0 or off + length > self.payload_size:
                    raise ValueError('inbox payload layout exceeds payload.bin')
                if length:
                    used.append((off, off + length))
            self._records.append(rec)
            max_seq = max(max_seq, rec.seq)
        try:
            self._next_seq = max(int(meta.get('next_seq', 1)), max_seq + 1)
        except (TypeError, ValueError):
            self._next_seq = max_seq + 1
        self._free = _free_intervals(used, self.payload_size)

    def _record_json(self, rec):
        return {
            'receipt': rec.receipt,
            'seq': rec.seq,
            'peer': list(rec.peer),
            'message_id': rec.message_id,
            'count': rec.count,
            'crc': rec.crc,
            'committed_at': rec.committed_at,
            'extents': [[off, length] for off, length in rec.extents],
            'archive': rec.archive,
            'forward': rec.forward,
        }

    def _persist_meta(self):
        meta = {
            'version': 1,
            'payload_size': self.payload_size,
            'next_seq': self._next_seq,
            'records': [self._record_json(rec) for rec in self._records],
        }
        tmp_path = os.path.join(self.directory, INBOX_META_TMP)
        final_path = self._meta_path()
        with open(tmp_path, 'w', encoding='utf-8') as handle:
            json.dump(meta, handle)
            handle.flush()
            try:
                os.fsync(handle.fileno())
            except OSError:
                pass
        os.replace(tmp_path, final_path)

    # -- space management --------------------------------------------------
    def _allocate(self, length):
        """Allocate ``length`` bytes across free intervals.

        Returns an extent tuple of ``(offset, length)`` pairs (possibly several
        disjoint extents) or ``None`` when the total free space is
        insufficient.  The free list is updated only on success.
        """
        if length == 0:
            return ()
        if sum(end - start for start, end in self._free) < length:
            return None
        extents = []
        remaining = length
        free = []
        for start, end in self._free:
            if remaining <= 0:
                free.append((start, end))
                continue
            span = end - start
            if span <= remaining:
                extents.append((start, span))
                remaining -= span
            else:
                extents.append((start, remaining))
                free.append((start + remaining, end))
                remaining = 0
        if remaining != 0:
            return None
        self._free = free
        return tuple(extents)

    def _give_back(self, extents):
        self._free = _merge_intervals(
            self._free + [(off, off + length) for off, length in extents if length])

    def _read_payload(self, rec):
        if not rec.extents:
            return b''
        chunks = []
        for off, length in rec.extents:
            self._payload.seek(off)
            chunk = self._payload.read(length)
            if chunk is None:
                chunk = b''
            chunk = bytes(chunk)
            if len(chunk) != length:
                raise OSError('short read from payload.bin')
            chunks.append(chunk)
        return b''.join(chunks)

    def _message(self, rec):
        return InboxMessage(rec.receipt, tuple(rec.peer), rec.message_id,
                            self._read_payload(rec))

    @staticmethod
    def _check_consumer(consumer):
        if consumer not in INBOX_CONSUMERS:
            raise ValueError('unknown inbox consumer: %r' % (consumer,))

    # -- Receiver-facing commit / dedup support ----------------------------
    def commit(self, peer, message_id, count, crc, payload, committed_at):
        """Persist one fully validated message.

        Raises :class:`InboxFull` when a slot or payload byte is missing and
        lets OSError from the payload object's ``write`` propagate after
        rolling the tentative allocation back.
        """
        if self._closed:
            raise ValueError('inbox is closed')
        if isinstance(payload, (bytearray, memoryview)):
            payload = bytes(payload)
        if not isinstance(payload, bytes):
            raise ValueError('payload must be bytes')
        peer = tuple(peer)
        if sum(1 for rec in self._records if rec.active()) >= self.capacity:
            raise InboxFull('inbox slot limit reached')
        extents = self._allocate(len(payload))
        if extents is None:
            raise InboxFull('inbox payload byte limit reached')
        seq = self._next_seq
        receipt = 'FRG1-INBOX-%012d' % seq
        rec = _InboxRecord(receipt, seq, peer, int(message_id), int(count),
                           int(crc), int(committed_at), extents)
        try:
            pos = 0
            for off, length in extents:
                chunk = payload[pos:pos + length]
                pos += length
                self._payload.seek(off)
                written = self._payload.write(chunk)
                if (isinstance(written, int) and not isinstance(written, bool)
                        and written != len(chunk)):
                    raise OSError('short write to payload.bin')
            flush = getattr(self._payload, 'flush', None)
            if callable(flush):
                flush()
        except OSError:
            # The new record is not committed: drop its allocation.  Partial
            # bytes may remain inside those now-free ranges and are overwritten
            # by a later attempt; metadata never mentions this record.
            self._give_back(extents)
            raise
        self._records.append(rec)
        self._next_seq = seq + 1
        try:
            self._persist_meta()
        except OSError:
            self._records.pop()
            self._next_seq = seq
            self._give_back(extents)
            raise
        return InboxMessage(rec.receipt, tuple(rec.peer), rec.message_id, payload)

    def lookup(self, peer, message_id):
        """Return the retained record for a full ``(peer, message_id)`` key."""
        peer = tuple(peer)
        for rec in self._records:
            if rec.peer == peer and rec.message_id == message_id:
                return rec
        return None

    def dedup_entries(self):
        """All retained records as ``(peer, message_id, count, crc, at)``."""
        return tuple((tuple(rec.peer), rec.message_id, rec.count, rec.crc,
                      rec.committed_at) for rec in self._records)

    def sweep(self, now, ttl):
        """Drop tombstones that are both acknowledged and past the TTL."""
        dead = [rec for rec in self._records
                if rec.both_acked and rec.committed_at + ttl <= now]
        if not dead:
            return
        dead_ids = {id(rec) for rec in dead}
        self._records = [rec for rec in self._records if id(rec) not in dead_ids]
        self._persist_meta()

    # -- consumer API ------------------------------------------------------
    def peek(self, consumer):
        """Return this consumer's unacknowledged records in commit order."""
        self._check_consumer(consumer)
        return tuple(self._message(rec) for rec in self._records
                      if not getattr(rec, consumer))

    def ack(self, consumer, receipt):
        """Acknowledge one pending receipt for ``consumer``.

        Returns ``True`` when this call records a new acknowledgement,
        ``False`` for an unknown receipt or one already acknowledged by that
        consumer.  The payload bytes and slot are returned only once both
        consumers have acknowledged.
        """
        self._check_consumer(consumer)
        if not isinstance(receipt, str) or not receipt:
            return False
        for rec in self._records:
            if rec.receipt != receipt:
                continue
            if getattr(rec, consumer):
                return False
            setattr(rec, consumer, True)
            if rec.both_acked and rec.extents:
                self._give_back(rec.extents)
                rec.extents = ()
            self._persist_meta()
            return True
        return False

    def close(self):
        """Close the inbox and its payload file object."""
        if self._closed:
            return
        self._closed = True
        close = getattr(self._payload, 'close', None)
        if callable(close):
            close()


class Receiver:
    def __init__(self, listener, *, budget, capacity, ttl, clock, urgent_peers=(),
                 inbox=None, fec_budget=0):
        if min(budget, capacity, ttl) <= 0:
            raise ValueError('positive receiver limits required')
        if (isinstance(fec_budget, bool) or not isinstance(fec_budget, int)
                or not 0 <= fec_budget <= FEC_BUDGET_MAX):
            raise ValueError('fec_budget must be a non-boolean integer in 0..%d'
                             % FEC_BUDGET_MAX)
        peers = tuple(tuple(peer) for peer in urgent_peers)
        if len(peers) > 64:
            raise ValueError('at most 64 urgent peers')
        self.listener = listener
        self.budget = budget
        self.capacity = capacity
        self.ttl = ttl
        self.clock = clock
        self.urgent_peers = peers
        self.inbox = inbox
        self.fec_budget = fec_budget
        self._pending = {}
        self._delivered = {}
        self._fec = {}
        self.reserved = 0
        if inbox is not None:
            # Restore the TTL dedup window from durable inbox records on the
            # same integer clock.  Unfinished fragments are never restored.
            self._restore_inbox(self.clock())

    @property
    def fec_reserved(self):
        """Bytes of complete, currently retained FEC parity datagrams."""
        if self.fec_budget == 0:
            return 0
        return sum(len(frame) for state in self._fec.values()
                   for frame in state.parities.values())

    def _restore_inbox(self, now):
        self.inbox.sweep(now, self.ttl)
        for peer, identity, count, crc, committed_at in self.inbox.dedup_entries():
            expires = committed_at + self.ttl
            if expires > now:
                self._delivered[(tuple(peer), identity)] = Delivery(count, crc, expires)

    def _drop(self, key):
        self.reserved -= self._pending.pop(key).size
        self._fec.pop(key, None)

    def _expire(self, now):
        for key, entry in tuple(self._pending.items()):
            if entry.expires <= now:
                self._drop(key)
        for key, state in tuple(self._fec.items()):
            if state.expires <= now:
                del self._fec[key]
        for key, end in tuple(self._delivered.items()):
            if end.expires <= now:
                del self._delivered[key]
        if self.inbox is not None:
            self.inbox.sweep(now, self.ttl)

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
        if len(data) >= 4 and bytes(data[:4]) == FEC_MAGIC:
            # FEC frames carry their own 32-byte header; with FEC disabled
            # they are an unsupported frame type and never alter state.
            if self.fec_budget == 0:
                return Result('invalid fec frame')
            return self._collect_fec(now, tuple(peer), data)
        if not HEADER.size <= len(data) <= MAX_PACKET:
            return Result('invalid frame size')
        magic, identity, part, count, crc = HEADER.unpack_from(data)
        if magic != MAGIC or not 0 <= part < count <= MAX_PARTS:
            return Result('invalid header')
        key = (tuple(peer), identity)
        if key in self._delivered:
            return Result('already delivered')
        if self.inbox is not None and self.inbox.lookup(tuple(peer), identity) is not None:
            return Result('already delivered')
        chunk = data[HEADER.size:]
        entry = self._pending.get(key)
        fec_state = self._fec.get(key)
        if fec_state is not None and (fec_state.count != count
                                      or fec_state.crc != crc):
            return Result('conflict')
        if entry is not None and (count, crc) != (entry.count, entry.crc):
            return Result('conflict')
        if entry is not None and part in entry.parts:
            if entry.parts[part] != chunk:
                return Result('conflict')
            # A repeat may still complete a recovery once enough parity is held.
            if fec_state is not None:
                recovery = self._recover_fec(key, entry, fec_state)
                if recovery is not None:
                    return self._data_fec_commit(
                        now, key, entry, fec_state, recovery)
            return Result('duplicate fragment')
        if fec_state is not None:
            expected = self._fec_expected_lengths(fec_state)
            if expected is not None and len(data) != expected[part]:
                return Result('conflict')
            recovery = self._recover_fec(
                key, entry, fec_state,
                tentative_part=part, tentative_chunk=chunk)
            if recovery is not None:
                # The triggering original stays tentative: on quota or inbox
                # failure it is not retained, no eviction happens and no TTL
                # is refreshed, so resending this same frame retries cleanly.
                return self._data_fec_commit(
                    now, key, entry, fec_state, recovery,
                    tentative_part=part, tentative_chunk=chunk)
        if self.inbox is None:
            return self._collect_legacy(now, key, peer, count, crc, part, chunk, entry)
        return self._collect_with_inbox(now, key, peer, identity, count, crc,
                                         part, chunk, entry)

    # -- FEC reception -----------------------------------------------------
    def _parse_fec(self, data):
        if len(data) < FEC_HEADER_SIZE:
            raise _FecIntegrityError
        try:
            (magic, identity, count, burst, parity_index, crc, symbol_length,
             last_length, checksum) = FEC_HEADER.unpack_from(data)
        except struct.error:
            raise _FecIntegrityError from None
        if magic != FEC_MAGIC:
            raise _FecIntegrityError
        if not 1 <= count <= FEC_MAX_COUNT or not 1 <= burst <= FEC_MAX_BURST:
            raise _FecIntegrityError
        if not burst < count or parity_index >= burst:
            raise _FecIntegrityError
        if not HEADER.size <= last_length <= symbol_length <= MAX_PACKET:
            raise _FecIntegrityError
        if len(data) != FEC_HEADER_SIZE + symbol_length:
            raise _FecIntegrityError
        head = (data[:FEC_CRC_OFFSET] + b'\x00\x00\x00\x00'
                + data[FEC_CRC_OFFSET + 4:FEC_HEADER_SIZE])
        if zlib.crc32(head + data[FEC_HEADER_SIZE:]) != checksum:
            raise _FecIntegrityError
        return (identity, count, burst, parity_index, crc,
                symbol_length, last_length)

    @staticmethod
    def _fec_expected_lengths(state):
        """Full original-datagram length for every fragment index."""
        if not HEADER.size <= state.last_length <= state.symbol_length:
            return None
        return tuple(state.symbol_length if index < state.count - 1
                     else state.last_length for index in range(state.count))

    def _collect_fec(self, now, peer, data):
        try:
            (identity, count, burst, parity_index, crc, symbol_length,
             last_length) = self._parse_fec(data)
        except _FecIntegrityError:
            return Result('invalid fec frame')
        key = (peer, identity)
        if key in self._delivered:
            return Result('already delivered')
        if self.inbox is not None and self.inbox.lookup(peer, identity) is not None:
            return Result('already delivered')
        entry = self._pending.get(key)
        if entry is not None and (entry.count != count or entry.crc != crc):
            return Result('conflict')
        state = self._fec.get(key)
        frame_length = len(data)
        if state is not None:
            if (state.count, state.crc, state.burst, state.symbol_length,
                    state.last_length, state.frame_length) != (
                    count, crc, burst, symbol_length, last_length, frame_length):
                return Result('conflict')
            if parity_index in state.parities:
                # A repeated parity reserves nothing again and never refreshes.
                recovery = self._recover_fec(key, entry, state)
                if recovery is None:
                    return Result('fec pending')
                result = self._fec_commit(now, key, entry, state, recovery,
                                          tentative_part=None,
                                          tentative_chunk=None)
                if result.status == 'fec checksum mismatch':
                    self._fec.pop(key, None)
                return result
        else:
            if len(self._fec) >= FEC_MAX_MESSAGES:
                return Result('fec full')
        held = len(state.parities) if state is not None else 0
        if held >= burst:
            return Result('conflict')
        if self.fec_reserved + frame_length > self.fec_budget:
            return Result('fec full')
        if state is None:
            candidate = FecState(
                count, crc, burst, symbol_length, last_length,
                now + self.ttl, frame_length)
        else:
            candidate = FecState(
                state.count, state.crc, state.burst, state.symbol_length,
                state.last_length, state.expires, state.frame_length,
                dict(state.parities))
        candidate.parities[parity_index] = data
        recovery = self._recover_fec(key, entry, candidate)
        if recovery is None:
            # Insufficient to recover: retain the candidate (and its new
            # parity) under the already-checked FEC quota.
            self._fec[key] = candidate
            return Result('fec pending')
        # Recovery is feasible.  The candidate parity is installed up front so
        # a receiver-quota or inbox failure still leaves every confirmed
        # parity in place; a checksum failure releases the whole entry.
        self._fec[key] = candidate
        result = self._fec_commit(now, key, entry, candidate, recovery,
                                  tentative_part=None, tentative_chunk=None)
        if result.status == 'fec checksum mismatch':
            self._fec.pop(key, None)
        return result

    def _fec_commit(self, now, key, entry, state, recovery, *,
                    tentative_part, tentative_chunk):
        """Run the quota/inbox commit; success clears the FEC state via _drop."""
        return self._commit_fec(now, key, entry, state, recovery,
                                tentative_part=tentative_part,
                                tentative_chunk=tentative_chunk)

    def _data_fec_commit(self, now, key, entry, state, recovery, *,
                         tentative_part=None, tentative_chunk=None):
        """FEC commit reached through an original FRG1 datagram."""
        result = self._fec_commit(now, key, entry, state, recovery,
                                  tentative_part=tentative_part,
                                  tentative_chunk=tentative_chunk)
        if result.status == 'fec checksum mismatch':
            self._fec.pop(key, None)
        return result

    def _recover_fec(self, key, entry, state, *, tentative_part=None,
                     tentative_chunk=None):
        """Pure recovery attempt: validated frames, or None / checksum error."""
        held = dict(entry.parts) if entry is not None else {}
        if tentative_part is not None:
            held.setdefault(tentative_part, tentative_chunk)
        present = set(entry.parts) if entry is not None else set()
        missing = [index for index in range(state.count) if index not in present]
        unknown = [index for index in missing if index != tentative_part]
        if len(state.parities) < len(unknown):
            return None
        parity_indices = sorted(state.parities)[:len(unknown)]
        try:
            frames = self._fec_recover(state, key[1], held, unknown,
                                       parity_indices)
        except _FecIntegrityError:
            return 'checksum'
        payload = b''.join(frame[HEADER.size:] for frame in frames)
        if zlib.crc32(payload) != state.crc:
            return 'checksum'
        if entry is not None:
            for index, chunk in entry.parts.items():
                if frames[index][HEADER.size:] != chunk:
                    return 'checksum'
        return {'frames': frames, 'payload': payload, 'missing': missing}

    def _commit_fec(self, now, key, entry, state, recovery, *,
                    tentative_part, tentative_chunk):
        """Validate quotas, commit the inbox and finalize recovery."""
        if recovery == 'checksum':
            return Result('fec checksum mismatch')
        missing = recovery['missing']
        lengths = self._fec_expected_lengths(state)
        # Receiver quotas count every still-missing original payload byte,
        # including the triggering fragment; recovered-only bytes never enter
        # reserved ahead of a successful commit.
        missing_bytes = sum(lengths[index] - HEADER.size for index in missing)
        need_slots = 1 if entry is None and (
            len(self._pending) + len(self._delivered) >= self.capacity) else 0
        need_bytes = max(0, self.reserved + missing_bytes - self.budget)
        urgent = key[0] in self.urgent_peers
        if need_slots or need_bytes:
            if not urgent:
                return Result('no message slots' if need_slots
                              else 'no byte capacity')
            victims, failure = self._plan_eviction(
                need_bytes, need_slots, keep=(key,))
            if victims is None:
                return Result('no message slots' if failure in ('slots', 'both')
                              else 'no byte capacity')
        else:
            victims = []
        payload = recovery['payload']
        # The durable inbox commit happens before any receiver state change,
        # exactly as on the ordinary completion path.
        if self.inbox is not None:
            try:
                self.inbox.commit(key[0], key[1], state.count, state.crc,
                                  payload, now)
            except InboxFull:
                return Result('inbox full')
            except OSError:
                return Result('inbox io error')
        self._evict(victims)
        if entry is None:
            entry = self._pending[key] = Assembly(
                state.count, state.crc, now + self.ttl)
        frames = recovery['frames']
        for index in missing:
            chunk = (tentative_chunk if index == tentative_part
                     else frames[index][HEADER.size:])
            entry.parts[index] = chunk
            entry.size += len(chunk)
            self.reserved += len(chunk)
        if len(entry.parts) != state.count:
            raise AssertionError('FEC recovery produced an incomplete assembly')
        self._drop(key)
        self._delivered[key] = Delivery(state.count, state.crc, now + self.ttl)
        return Result('delivered', payload)

    def _fec_recover(self, state, identity, available, missing, parity_indices):
        """Rebuild the complete original datagrams from data and parity."""
        lengths = self._fec_expected_lengths(state)
        if lengths is None:
            raise _FecIntegrityError
        known = {}
        for index, chunk in available.items():
            frame = HEADER.pack(MAGIC, identity, index, state.count, state.crc) + chunk
            if len(frame) != lengths[index]:
                raise _FecIntegrityError
            known[index] = frame + b'\x00' * (state.symbol_length - len(frame))
        unknown = list(missing)
        matrix = [[GF_INV[index ^ (state.count + parity)] for index in unknown]
                  for parity in parity_indices]
        inverse = _gf_invert_matrix(matrix)
        width = len(unknown)
        rebuilt = {index: bytearray(state.symbol_length) for index in unknown}
        for position in range(state.symbol_length):
            rhs = []
            for parity in parity_indices:
                value = state.parities[parity][FEC_HEADER_SIZE + position]
                y = state.count + parity
                for index, frame in known.items():
                    value ^= _gf_mul(GF_INV[index ^ y], frame[position])
                rhs.append(value)
            for row in range(width):
                acc = 0
                for col in range(width):
                    acc ^= _gf_mul(inverse[row][col], rhs[col])
                rebuilt[unknown[row]][position] = acc
        frames = []
        for index in range(state.count):
            if index in known:
                full = bytes(known[index])
            else:
                full = bytes(rebuilt[index])
            expected = lengths[index]
            if any(full[expected:]):
                raise _FecIntegrityError
            frame = full[:expected]
            try:
                magic, fid, part, fcount, fcrc = HEADER.unpack_from(frame)
            except struct.error:
                raise _FecIntegrityError from None
            if (magic != MAGIC or fid != identity or part != index
                    or fcount != state.count or fcrc != state.crc
                    or len(frame) != expected):
                raise _FecIntegrityError
            frames.append(frame)
        return tuple(frames)

    def _quota_plan(self, key, entry, chunk):
        need_slots = 1 if entry is None and len(self._pending) + len(self._delivered) >= self.capacity else 0
        need_bytes = max(0, self.reserved + len(chunk) - self.budget)
        urgent = key[0] in self.urgent_peers
        if need_slots or need_bytes:
            if not urgent:
                return [], ('no message slots' if need_slots else 'no byte capacity')
            victims, failure = self._plan_eviction(need_bytes, need_slots, keep=(key,))
            if victims is None:
                return [], ('no message slots' if failure in ('slots', 'both')
                            else 'no byte capacity')
            return victims, None
        return [], None

    def _collect_legacy(self, now, key, peer, count, crc, part, chunk, entry):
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

    def _collect_with_inbox(self, now, key, peer, identity, count, crc, part, chunk, entry):
        # A committed inbox record suppresses resubmission for the full
        # (peer, message_id) identity even after the receiver TTL has lapsed,
        # as long as the record is still retained (e.g. one consumer pending).
        if self.inbox.lookup(peer, identity) is not None:
            return Result('already delivered')

        victims, shortage = self._quota_plan(key, entry, chunk)
        if shortage is not None:
            return Result(shortage)

        complete = (len(entry.parts) + 1 if entry is not None else 1) == count
        if complete:
            payload = b''.join(
                chunk if i == part else (entry.parts[i] if entry is not None else b'')
                for i in range(count))
            if zlib.crc32(payload) != crc:
                # Checksum failure keeps the original failure semantics: the
                # completing assembly is discarded and a corrupt urgent
                # fragment never reclaims other assemblies.
                if key[0] in self.urgent_peers:
                    if entry is not None:
                        self._drop(key)
                    return Result('checksum mismatch')
                self._evict(victims)
                if entry is not None:
                    self._drop(key)
                return Result('checksum mismatch')

            # Commit to the inbox before any receiver assembly completion or
            # priority reclamation.  A full inbox or a payload I/O error must
            # leave the existing prefix, its TTL and every other assembly
            # untouched so the last fragment can be retried.
            try:
                self.inbox.commit(peer, identity, count, crc, payload, now)
            except InboxFull:
                return Result('inbox full')
            except OSError:
                return Result('inbox io error')

            self._evict(victims)
            if entry is None:
                entry = self._pending[key] = Assembly(count, crc, now + self.ttl)
            entry.parts[part] = chunk
            entry.size += len(chunk)
            self.reserved += len(chunk)
            self._drop(key)
            self._delivered[key] = Delivery(count, crc, now + self.ttl)
            return Result('delivered', payload)

        # A non-final fragment is retained exactly as in the inbox-less path.
        self._evict(victims)
        if entry is None:
            entry = self._pending[key] = Assembly(count, crc, now + self.ttl)
        entry.parts[part] = chunk
        entry.size += len(chunk)
        self.reserved += len(chunk)
        return Result('pending')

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
        elif self.inbox is not None:
            record = self.inbox.lookup(sender, identity)
            if record is not None:
                if record.count != count or record.crc != crc:
                    return None
                # Committed to the inbox: the sender may stop patching even if
                # the receiver's TTL dedup window has elapsed (remaining TTL 0
                # in that case); the record still blocks duplicate submission.
                flags = DELIVERED_FLAG
                held = ()
                expires = record.committed_at + self.ttl
            else:
                flags = 0
                held = ()
                expires = 0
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


# -- path size calibration and whole-message resend -----------------------
#
# Calibration probes travel on the same data socket but are not FRG1 data
# frames.  A probe carries the 28-byte fixed part below plus deterministic
# padding, so its complete UDP payload is exactly one of the eight tiers.
# The peer answers a well-formed probe with a 32-byte reply that echoes the
# probe credential and total length.  Anything else is not positive evidence.
PROBE_TIERS = (64, 96, 128, 192, 256, 384, 768, 1200)
PROBE_MAGIC = b'FMP1'
PROBE_REPLY_MAGIC = b'FMR1'
PROBE_CREDENTIAL = 16
PROBE_HEADER = struct.Struct('!4s16sI')      # magic, credential, total length
PROBE_FIXED = PROBE_HEADER.size + 4          # 4-byte CRC over the body
PROBE_REPLY = struct.Struct('!4s16sH6xI')    # magic, credential, tier, CRC
PROBE_BUDGET = 4608                          # complete probe payload bytes
PROBE_CALLS = 7                               # exchange() calls per calibration

if PROBE_FIXED > PROBE_TIERS[0] or PROBE_REPLY.size > 32:
    raise AssertionError('probe layout does not fit its limits')


def _probe_padding(credential, length):
    count = (length + PROBE_CREDENTIAL - 1) // PROBE_CREDENTIAL + 1
    return (credential * count)[:length]


def _probe_frame(credential, tier):
    pad = _probe_padding(credential, tier - PROBE_FIXED)
    body = PROBE_HEADER.pack(PROBE_MAGIC, credential, tier) + pad
    return body + struct.pack('!I', zlib.crc32(body))


def mtu_probe_reply(frame):
    """Answer a calibration probe, or return ``None`` for anything invalid."""
    if not isinstance(frame, (bytes, bytearray, memoryview)):
        return None
    frame = bytes(frame)
    if len(frame) not in PROBE_TIERS or len(frame) < PROBE_FIXED:
        return None
    try:
        magic, credential, length = PROBE_HEADER.unpack_from(frame)
    except struct.error:
        return None
    if magic != PROBE_MAGIC or length != len(frame):
        return None
    body = frame[:-4]
    if zlib.crc32(body) != struct.unpack('!I', frame[-4:])[0]:
        return None
    return PROBE_REPLY.pack(PROBE_REPLY_MAGIC, credential,
                            len(frame), zlib.crc32(credential))


def _probe_reply_ok(reply, credential, tier):
    if not isinstance(reply, (bytes, bytearray, memoryview)):
        return False
    reply = bytes(reply)
    if len(reply) != PROBE_REPLY.size:
        return False
    magic, echoed, echoed_tier, crc = PROBE_REPLY.unpack(reply)
    return (magic == PROBE_REPLY_MAGIC and echoed == credential
            and echoed_tier == tier and crc == zlib.crc32(credential))


def _normalized_endpoint(value):
    try:
        host, port = value
    except (TypeError, ValueError):
        raise ValueError('endpoint must be (address, port)') from None
    if not isinstance(host, str):
        raise ValueError('endpoint address must be a string')
    try:
        host = str(ipaddress.IPv4Address(host))
    except (ipaddress.AddressValueError, ValueError):
        raise ValueError('endpoint must be a complete IPv4 address') from None
    _checked_int(port, 1, 65535, 'UDP port')
    return (host, port)


@dataclass(frozen=True)
class SendResult:
    """Outcome of one :meth:`MtuSender.send` or :meth:`MtuSender.retry` call."""

    status: str
    message_id: int = None
    sent: int = 0


@dataclass
class _Pending:
    message_id: int
    retry_id: int
    payload: bytes
    completed: int          # fragments handed off before the interruption


class _EndpointState:
    __slots__ = ('mtu', 'pending')

    def __init__(self):
        self.mtu = None
        self.pending = None


class MtuSender:
    """Calibrate each destination's passable datagram size, then send.

    ``endpoints`` holds 2 to 4 distinct complete IPv4 ``(address, port)``
    pairs.  Every endpoint keeps its own calibrated tier and at most one
    interrupted message.  A caller supplies both IDs and must reserve them
    inside that endpoint's receive window; a partially sent logical message
    may switch from ``message_id`` to ``retry_id`` after outermost fragments
    already reached the receiver, so the two IDs must never name another
    logical message there.
    """

    def __init__(self, endpoints):
        try:
            items = list(endpoints)
        except TypeError:
            raise ValueError('endpoints must be a sequence') from None
        if not 2 <= len(items) <= 4:
            raise ValueError('2..4 endpoints required')
        peers = []
        seen = set()
        for value in items:
            peer = _normalized_endpoint(value)
            if peer in seen:
                raise ValueError('duplicate endpoint')
            seen.add(peer)
            peers.append(peer)
        self._peers = peers
        self._state = {peer: _EndpointState() for peer in peers}
        self._base = secrets.randbits(96)
        self._seq = 0

    def _known(self, endpoint):
        peer = _normalized_endpoint(endpoint)
        if peer not in self._state:
            raise ValueError('unknown endpoint')
        return peer

    def _credential(self):
        self._seq += 1
        if self._seq >= 2 ** 32:
            self._base = secrets.randbits(96)
            self._seq = 1
        return ((self._base << 32) | self._seq).to_bytes(PROBE_CREDENTIAL, 'big')

    # -- calibration -------------------------------------------------------
    def calibrate(self, endpoint, exchange):
        """Find and enable the largest passable probe tier for one endpoint.

        ``exchange(endpoint, probe)`` sends one probe and returns up to four
        received ``(peer, reply_bytes)`` pairs.  Only a reply from that exact
        endpoint for this probe's credential and total length counts.  A
        local ``EMSGSIZE`` rules out that tier and every larger one.  One
        missing reply per round is retried; a second miss is treated as
        unreachable.  The search uses at most ``PROBE_CALLS`` calls and
        ``PROBE_BUDGET`` payload bytes.  Returns the enabled tier or ``None``
        when no tier is proven.
        """
        peer = self._known(endpoint)
        if not callable(exchange):
            raise ValueError('exchange must be callable')
        state = self._state[peer]
        state.mtu = None
        calls = 0
        budget = PROBE_BUDGET
        low, high = -1, len(PROBE_TIERS)
        verified = []

        def probe(index):
            nonlocal calls, budget
            tier = PROBE_TIERS[index]
            if calls >= PROBE_CALLS or budget < tier:
                return None
            budget -= tier
            calls += 1
            credential = self._credential()
            frame = _probe_frame(credential, tier)
            try:
                replies = exchange(peer, frame)
            except OSError as error:
                if error.errno == errno.EMSGSIZE:
                    return 'emsgsize'
                raise
            if not replies:
                return False
            try:
                items = tuple(replies)
            except TypeError:
                return False
            for item in items[:4]:
                try:
                    source, reply = item
                    source = tuple(source)
                except (TypeError, ValueError):
                    continue
                if source != peer:
                    continue
                if _probe_reply_ok(reply, credential, tier):
                    return True
            return False

        while high - low > 1:
            middle = (low + high) // 2
            if budget < PROBE_TIERS[middle]:
                break
            outcome = probe(middle)
            if outcome is None:
                break
            if outcome is True:
                low = middle
                verified.append(middle)
                continue
            if outcome == 'emsgsize':
                # The local socket rejects this size deterministically, so
                # every larger tier is unavailable too; no reply can change it.
                high = middle
                continue
            # No valid reply.  A single retry separates a lost reply from an
            # unreachable size; anything still unanswered is not evidence.
            outcome = probe(middle)
            if outcome is None:
                break
            if outcome is True:
                low = middle
                verified.append(middle)
            else:
                high = middle

        enabled = PROBE_TIERS[low] if low >= 0 and low in verified else None
        state.mtu = enabled
        return enabled

    # -- sending -----------------------------------------------------------
    @staticmethod
    def _layout(identity, payload, mtu):
        try:
            return packets(identity, payload, mtu=mtu)
        except ValueError:
            return None

    def send(self, endpoint, message_id, retry_id, payload, sendto):
        peer = self._known(endpoint)
        _checked_int(message_id, 0, 2 ** 32 - 1, 'message ID')
        _checked_int(retry_id, 0, 2 ** 32 - 1, 'retry ID')
        if message_id == retry_id:
            raise ValueError('message and retry IDs must differ')
        if isinstance(payload, (bytearray, memoryview)):
            payload = bytes(payload)
        if not isinstance(payload, bytes):
            raise ValueError('payload must be bytes')
        if len(payload) > MAX_PARTS * (MAX_PACKET - HEADER.size):
            raise ValueError('payload exceeds the fragment limit')
        state = self._state[peer]
        if state.pending is not None:
            raise RuntimeError('an interrupted message is still pending')
        if state.mtu is None:
            return SendResult('needs calibration')
        frames = self._layout(message_id, payload, state.mtu)
        if frames is None:
            return SendResult('too large')
        sent = 0
        while sent < len(frames):
            try:
                written = sendto(frames[sent], peer)
            except OSError as error:
                if error.errno == errno.EMSGSIZE:
                    state.mtu = None
                    state.pending = _Pending(message_id, retry_id, payload, sent)
                    return SendResult('recalibrate', message_id, sent)
                raise
            if not _handed_off(written, frames[sent]):
                raise RuntimeError('sendto did not hand off the whole datagram')
            sent += 1
        return SendResult('sent', message_id, sent)

    def retry(self, endpoint, sendto):
        peer = self._known(endpoint)
        state = self._state[peer]
        pending = state.pending
        if pending is None:
            raise RuntimeError('no interrupted message to retry')
        if state.mtu is None:
            return SendResult('needs calibration')
        identity = pending.message_id if pending.completed == 0 else pending.retry_id
        frames = self._layout(identity, pending.payload, state.mtu)
        if frames is None:
            state.pending = None
            return SendResult('too large')
        sent = 0
        while sent < len(frames):
            try:
                written = sendto(frames[sent], peer)
            except OSError as error:
                if error.errno == errno.EMSGSIZE:
                    state.mtu = None
                    state.pending = None
                    return SendResult('retry exhausted', identity, sent)
                state.pending = None
                raise
            if not _handed_off(written, frames[sent]):
                state.pending = None
                raise RuntimeError('sendto did not hand off the whole datagram')
            sent += 1
        state.pending = None
        return SendResult('sent', identity, sent)

    def discard(self, endpoint):
        """Release this endpoint's interrupted message, if any."""
        self._state[self._known(endpoint)].pending = None


def _handed_off(written, frame):
    return (isinstance(written, int) and not isinstance(written, bool)
            and written == len(frame))


# -- same-port rolling replacement of the receiving worker ----------------
#
# RollingReceiver owns one fixed ``127.0.0.1`` UDP endpoint and drives a
# real Receiver inside an independent forked worker process.  The UDP socket
# is created by the RollingReceiver and inherited by every worker generation
# (fork duplicates the descriptor, so all generations serve the very same
# local port and the single socket receive queue keeps datagram order).
#
# A handoff window is opened with begin_handoff: the parent stops issuing
# step commands, so the current worker stops reading while the socket keeps
# receiving into its queue.  finish_handoff first makes the old worker apply
# its TTL rules at the supplied ``now`` and drain the window datagrams into an
# ordered list returned to the parent.  The migrated state is checked against
# the new byte and slot quotas; on shortage the queue is reloaded into the
# old worker and False is returned without starting a replacement or calling
# approve.  Otherwise a replacement worker is started with the new quotas
# and the migrated snapshot; it rehearses the first queued datagram against a
# private copy of the state with reply sending suppressed.  The resulting
# RollingStep is handed to the synchronous approve callback (its ``reply`` is
# only the bytes that would have been sent).  Approval promotes the
# replacement (the old process is retired); rejection or a callback
# exception discards the rehearsal process and reloads the queue into the
# old worker.  The rehearsed first datagram is never consumed by the formal
# state and stays the next step to process exactly once.

ROLLING_HOST = '127.0.0.1'
ROLLING_NOW_MAX = 2 ** 31 - 1
ROLLING_BUDGET_MAX = 65536
ROLLING_CAPACITY_MAX = 64
ROLLING_TTL_MAX = 86400


@dataclass(frozen=True)
class RollingStep:
    """Outcome of one :meth:`RollingReceiver.step` (or a handoff rehearsal).

    ``kind`` is ``'data'`` for an FRG1 data datagram (``result`` is the
    original :class:`Result` and ``reply`` is ``None``) or ``'feedback'`` for
    an FBQ1 control query (``result`` is ``None`` and ``reply`` is the
    FBR1 datagram actually sent, or ``None`` when the original feedback
    rules produce no answer).  ``worker_pid`` is the process that performed
    the reception.
    """

    kind: str
    peer: tuple
    worker_pid: int
    result: object
    reply: bytes = None


class _RollingClock:
    """Integer clock shared by one worker's Receiver."""

    __slots__ = ('now',)

    def __init__(self, now=0):
        self.now = now

    def __call__(self):
        return self.now


class _OneShotListener:
    """Listener adapter serving one already received datagram to Receiver."""

    __slots__ = ('data', 'peer')

    def __init__(self, data, peer):
        self.data = data
        self.peer = peer

    def recvfrom(self, size):
        return self.data, self.peer


def _rolling_snapshot(receiver):
    """Serializable, post-expiry view of a Receiver's migratable state."""
    return {
        'reserved': receiver.reserved,
        'pending': {
            key: (assembly.count, assembly.crc, assembly.expires,
                  dict(assembly.parts), assembly.size)
            for key, assembly in receiver._pending.items()
        },
        'delivered': {
            key: (delivery.count, delivery.crc, delivery.expires)
            for key, delivery in receiver._delivered.items()
        },
    }


def _rolling_restore(receiver, snapshot):
    """Populate a fresh Receiver from a :func:`_rolling_snapshot`."""
    receiver.reserved = snapshot['reserved']
    receiver._pending = {}
    for key, (count, crc, expires, parts, size) in snapshot['pending'].items():
        receiver._pending[key] = Assembly(
            count, crc, expires, parts=dict(parts), size=size)
    receiver._delivered = {}
    for key, (count, crc, expires) in snapshot['delivered'].items():
        receiver._delivered[key] = Delivery(count, crc, expires)


def _rolling_drain_socket(sock, grace=0.01):
    """Drain every datagram currently queued on the non-blocking socket.

    After the socket goes quiet for one short grace interval the drain ends;
    the grace covers loopback delivery whose softirq may run just after the
    sender's ``sendto`` returns on a loaded host.  Order is socket delivery
    order.
    """
    queue = []
    while True:
        while True:
            try:
                data, peer = sock.recvfrom(MAX_PACKET + 1)
            except BlockingIOError:
                break
            queue.append((data, tuple(peer)))
        readable, _, _ = select.select([sock], (), (), grace)
        if not readable:
            return queue


def _rolling_process(receiver, sock, data, peer, clock, *, send_reply):
    """Run the ordinary FRG1/FBQ1 rules on one real or replayed datagram.

    When ``send_reply`` is false (the handoff rehearsal) an FBQ1 answer is
    computed and returned on the item but never transmitted, and the
    receiver state belongs to a private trial copy.
    """
    peer = tuple(peer)
    clock_now = clock()
    clock.now = clock_now
    if len(data) >= 4 and data[:4] == REQUEST_MAGIC:
        reply = receiver.feedback(peer, data)
        if reply is not None and send_reply:
            sock.sendto(reply, peer)
        return RollingStep('feedback', peer, os.getpid(), None, reply)
    listener = _OneShotListener(data, peer)
    previous_listener = receiver.listener
    receiver.listener = listener
    try:
        result = receiver.collect()
    finally:
        receiver.listener = previous_listener
    return RollingStep('data', peer, os.getpid(), result, None)


def _rolling_worker_main(conn, sock, budget, capacity, ttl, snapshot):
    """Worker process entry point: command loop over one inherited socket."""
    clock = _RollingClock(0)
    receiver = Receiver(sock, budget=budget, capacity=capacity, ttl=ttl,
                        clock=clock)
    if snapshot is not None:
        _rolling_restore(receiver, snapshot)
    replay = []
    conn.send({'type': 'ready', 'pid': os.getpid()})
    while True:
        message = conn.recv()
        try:
            command = message['cmd']
            if command == 'shutdown':
                conn.send({'ok': True})
                break
            if command == 'step':
                clock.now = message['now']
                if replay:
                    data, peer = replay.pop(0)
                    item = _rolling_process(receiver, sock, data, peer, clock,
                                            send_reply=True)
                    conn.send({'item': item})
                    continue
                try:
                    data, peer = sock.recvfrom(MAX_PACKET + 1)
                except BlockingIOError:
                    conn.send({'empty': True})
                    continue
                item = _rolling_process(receiver, sock, data, peer, clock,
                                        send_reply=True)
                conn.send({'item': item})
            elif command == 'prepare':
                clock.now = message['now']
                receiver._expire(message['now'])
                # Replayed window packets (from an earlier abandoned attempt)
                # precede everything still sitting in the socket queue.
                queue = list(replay)
                replay.clear()
                queue.extend(_rolling_drain_socket(sock))
                conn.send({'snapshot': _rolling_snapshot(receiver),
                           'queue': queue})
            elif command == 'load_queue':
                replay = [(bytes(entry[0]), tuple(entry[1]))
                          for entry in message['queue']]
                conn.send({'ok': True})
            elif command == 'trial':
                trial_clock = _RollingClock(message['now'])
                trial = Receiver(sock, budget=budget, capacity=capacity,
                                  ttl=ttl, clock=trial_clock)
                _rolling_restore(trial, snapshot)
                item = _rolling_process(trial, sock, message['data'],
                                         message['peer'], trial_clock,
                                         send_reply=False)
                conn.send({'item': item})
            elif command == 'activate':
                replay = [(bytes(entry[0]), tuple(entry[1]))
                          for entry in message['queue']]
                conn.send({'ok': True, 'pid': os.getpid()})
            else:
                conn.send({'error': 'unknown command %r' % (command,)})
        except Exception:
            conn.send({'error': traceback.format_exc()})


class RollingReceiver:
    """A rolling-replaced FRG1 receiver on one fixed loopback endpoint.

    The worker is a real independent subprocess running the stock
    :class:`Receiver` rules (ordinary FRG1 collection plus FBQ1/FBR1
    feedback; no FEC, inbox or urgent peers).  Use :meth:`step` in normal
    operation, :meth:`begin_handoff`/:meth:`finish_handoff` for a controlled
    same-port worker replacement, and :meth:`close` to release everything.
    """

    def __init__(self, *, budget, capacity, ttl):
        budget = _checked_int(budget, 1, ROLLING_BUDGET_MAX, 'budget')
        capacity = _checked_int(capacity, 1, ROLLING_CAPACITY_MAX, 'capacity')
        ttl = _checked_int(ttl, 1, ROLLING_TTL_MAX, 'ttl')
        self._budget = budget
        self._capacity = capacity
        self._ttl = ttl
        # Fork keeps the implementation portable across Linux and macOS and
        # lets every worker generation share this one bound socket.
        self._ctx = multiprocessing.get_context('fork')
        self._socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            self._socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self._socket.bind((ROLLING_HOST, 0))
            self._socket.setblocking(False)
        except OSError:
            self._socket.close()
            raise
        self._endpoint = self._socket.getsockname()
        self._phase = 'running'       # 'running' | 'paused' | 'closed'
        self._closed = False
        self._proc = None
        self._conn = None
        self._proc, self._conn = self._spawn_worker(
            budget, capacity, ttl, None)

    # -- public attributes --------------------------------------------------
    @property
    def endpoint(self):
        """The shared ``(address, port)`` UDP endpoint (always 127.0.0.1)."""
        return self._endpoint

    @property
    def worker_pid(self):
        """PID of the current formal worker process."""
        if self._closed or self._proc is None:
            raise RuntimeError('RollingReceiver is closed')
        return self._proc.pid

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        self.close()
        return False

    def __del__(self):
        try:
            self.close()
        except Exception:
            pass

    # -- process / IPC helpers ---------------------------------------------
    def _spawn_worker(self, budget, capacity, ttl, snapshot):
        parent_conn, worker_conn = self._ctx.Pipe(duplex=True)
        proc = self._ctx.Process(
            target=_rolling_worker_main,
            args=(worker_conn, self._socket, budget, capacity, ttl, snapshot),
            daemon=True)
        proc.start()
        worker_conn.close()
        try:
            ready = parent_conn.recv()
        except (EOFError, OSError):
            parent_conn.close()
            if proc.is_alive():
                proc.terminate()
                proc.join(2)
            raise RuntimeError('rolling worker failed to become ready') from None
        if not isinstance(ready, dict) or ready.get('type') != 'ready':
            parent_conn.close()
            if proc.is_alive():
                proc.terminate()
                proc.join(2)
            raise RuntimeError('rolling worker startup failed: %r' % (ready,))
        return proc, parent_conn

    @staticmethod
    def _call(conn, message):
        try:
            conn.send(message)
            response = conn.recv()
        except (EOFError, OSError) as exc:
            raise RuntimeError('rolling worker communication failed') from exc
        if isinstance(response, dict) and 'error' in response:
            raise RuntimeError('rolling worker error:\n' + response['error'])
        return response

    @staticmethod
    def _discard_worker(proc, conn):
        """Terminate and reap a trial/replacement worker."""
        try:
            conn.send({'cmd': 'shutdown'})
        except Exception:
            pass
        try:
            proc.join(timeout=2)
        except Exception:
            pass
        if proc.is_alive():
            proc.terminate()
            proc.join(timeout=2)
        if proc.is_alive():
            try:
                proc.kill()
            except AttributeError:
                pass
            proc.join(timeout=2)
        try:
            conn.close()
        except Exception:
            pass
        try:
            proc.close()
        except Exception:
            pass

    @staticmethod
    def _retire_worker(proc, conn):
        """Gracefully stop and reap the previous formal worker."""
        RollingReceiver._discard_worker(proc, conn)

    def _load_queue(self, conn, queue):
        self._call(conn, {'cmd': 'load_queue', 'queue': queue})

    # -- normal operation ---------------------------------------------------
    def step(self, now):
        """Process one arrived datagram; return ``None`` when none is ready."""
        _checked_int(now, 0, ROLLING_NOW_MAX, 'now')
        if self._closed:
            raise RuntimeError('RollingReceiver is closed')
        if self._phase == 'paused':
            raise RuntimeError('handoff window is open; call finish_handoff')
        response = self._call(self._conn, {'cmd': 'step', 'now': now})
        if response.get('empty'):
            return None
        return response['item']

    # -- handoff ------------------------------------------------------------
    def begin_handoff(self, now):
        """Pause worker processing; the socket keeps receiving datagrams."""
        _checked_int(now, 0, ROLLING_NOW_MAX, 'now')
        if self._closed:
            raise RuntimeError('RollingReceiver is closed')
        if self._phase == 'paused':
            raise RuntimeError('handoff already in progress')
        self._phase = 'paused'

    def finish_handoff(self, now, *, budget, capacity, approve):
        """Try to take over with a replacement worker.

        Returns ``True`` when ``approve`` accepted the rehearsal and the
        replacement is now formal; ``False`` when quota admission failed
        (``approve`` is not called) or the callback rejected the trial.
        A raising callback is treated as rejection and re-raised after the
        old worker is restored.
        """
        _checked_int(now, 0, ROLLING_NOW_MAX, 'now')
        budget = _checked_int(budget, 1, ROLLING_BUDGET_MAX, 'budget')
        capacity = _checked_int(capacity, 1, ROLLING_CAPACITY_MAX, 'capacity')
        if self._closed:
            raise RuntimeError('RollingReceiver is closed')
        if self._phase != 'paused':
            raise RuntimeError('begin_handoff was not called')

        # Apply the old worker's expiry rules at ``now`` and gather every
        # window datagram in socket delivery order.
        prepared = self._call(self._conn, {'cmd': 'prepare', 'now': now})
        snapshot = prepared['snapshot']
        queue = prepared['queue']

        # Migrated state must fit the NEW quotas.  The byte quota covers the
        # retained fragment payload of in-progress assemblies; the slot quota
        # covers pending identities plus delivered identities still inside
        # their dedup window (expired ones were just swept).
        if (snapshot['reserved'] > budget
                or len(snapshot['pending']) + len(snapshot['delivered']) > capacity):
            self._load_queue(self._conn, queue)
            self._phase = 'running'
            return False

        new_proc, new_conn = self._spawn_worker(
            budget, capacity, self._ttl, snapshot)
        trial_item = None
        if queue:
            trial_response = self._call(new_conn, {
                'cmd': 'trial', 'now': now,
                'data': queue[0][0], 'peer': queue[0][1]})
            trial_item = trial_response['item']

        try:
            approved = approve(trial_item)
        except BaseException:
            # Callback failure is a rejection: drop the rehearsal process,
            # hand the intact queue back to the old formal worker and let the
            # original exception propagate unchanged.
            self._discard_worker(new_proc, new_conn)
            self._load_queue(self._conn, queue)
            self._phase = 'running'
            raise

        if approved:
            # The replacement's formal state is still the imported snapshot;
            # load the whole window queue so the first packet is processed
            # exactly once by the new formal worker on the next step.
            self._call(new_conn, {'cmd': 'activate', 'queue': queue})
            old_proc, old_conn = self._proc, self._conn
            self._retire_worker(old_proc, old_conn)
            self._proc = new_proc
            self._conn = new_conn
            self._phase = 'running'
            return True

        self._discard_worker(new_proc, new_conn)
        self._load_queue(self._conn, queue)
        self._phase = 'running'
        return False

    # -- shutdown ------------------------------------------------------------
    def close(self):
        """Stop the formal worker and release the UDP endpoint; repeatable."""
        if self._closed:
            return
        self._closed = True
        proc, conn = self._proc, self._conn
        self._proc = None
        self._conn = None
        if conn is not None:
            try:
                conn.send({'cmd': 'shutdown'})
            except Exception:
                pass
        if proc is not None:
            try:
                proc.join(timeout=3)
            except Exception:
                pass
            if proc.is_alive():
                proc.terminate()
                proc.join(timeout=3)
            if proc.is_alive():
                try:
                    proc.kill()
                except AttributeError:
                    pass
                proc.join(timeout=2)
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass
        try:
            self._socket.close()
        except OSError:
            pass
        self._phase = 'closed'
