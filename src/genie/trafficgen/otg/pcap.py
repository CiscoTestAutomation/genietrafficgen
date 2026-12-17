"""Read capture metadata without decoding or retaining packets."""

import struct

from genie.harness.exceptions import GenieTgnError


# Classic PCAP magics encode byte order and timestamp resolution.
_PCAP_MAGICS = {
    b'\xd4\xc3\xb2\xa1': ('<', 1000), b'\x4d\x3c\xb2\xa1': ('<', 1),
    b'\xa1\xb2\xc3\xd4': ('>', 1000), b'\xa1\xb2\x3c\x4d': ('>', 1),
}
_SECTION = b'\x0a\x0d\x0d\x0a'
_BYTE_ORDER = {b'\x4d\x3c\x2b\x1a': '<', b'\x1a\x2b\x3c\x4d': '>'}
_SECOND = 10 ** 9


def summarize_capture(stream):
    """Summarize an empty, PCAP, or PCAPNG capture from a seekable byte stream."""
    file_bytes = stream.seek(0, 2)
    stream.seek(0)
    magic = stream.read(4)
    first = last = None
    packets = captured_bytes = 0
    if magic in _PCAP_MAGICS:
        file_format = 'pcap'
        records = _pcap_records(stream, file_bytes, *_PCAP_MAGICS[magic])
    elif magic == _SECTION:
        file_format = 'pcapng'
        records = _pcapng_records(stream, file_bytes)
    elif not magic:
        file_format, records = None, ()
    else:
        raise GenieTgnError('Capture is neither pcap nor pcapng (first bytes {!r})'.format(magic))

    for length, timestamp in records:
        packets += 1
        captured_bytes += length
        if timestamp is not None:
            first = timestamp if first is None else min(first, timestamp)
            last = timestamp if last is None else max(last, timestamp)

    return {
        'format': file_format,
        'packets': packets,
        'file_bytes': file_bytes,
        'captured_bytes': captured_bytes,
        'first_packet_timestamp': None if first is None else first / _SECOND,
        'last_packet_timestamp': None if last is None else last / _SECOND,
        'packet_span_seconds': None if first is None else (last - first) / _SECOND,
    }


def _require(condition, file_format):
    if not condition:
        raise GenieTgnError('Truncated or invalid {} capture'.format(file_format))


def _pcap_records(stream, file_bytes, endian, fraction_ns):
    offset = 24
    _require(offset <= file_bytes, 'pcap')
    header = struct.Struct(endian + 'IIII')
    while offset < file_bytes:
        stream.seek(offset)
        record = stream.read(header.size)
        _require(len(record) == header.size, 'pcap')
        seconds, fraction, length, _ = header.unpack(record)
        offset += header.size + length
        _require(offset <= file_bytes, 'pcap')
        yield length, seconds * _SECOND + fraction * fraction_ns


def _pcapng_records(stream, file_bytes):
    endian, offset = '<', 0
    interfaces = []
    while offset < file_bytes:
        stream.seek(offset)
        block = stream.read(12)
        _require(len(block) == 12, 'pcapng')
        if block[:4] == _SECTION:
            endian = _BYTE_ORDER.get(block[8:12])
            _require(endian is not None, 'pcapng')
            interfaces = []
        block_type, length = struct.unpack_from(endian + 'II', block)
        end = offset + length
        _require(length >= 12 and length % 4 == 0 and end <= file_bytes,
                 'pcapng')

        if block_type == 1:  # Interface Description Block
            _require(length >= 20, 'pcapng')
            snaplen, = struct.unpack(endian + 'I', stream.read(4))
            resolution, seconds_offset = _pcapng_clock(stream, end - 4, endian)
            interfaces.append((snaplen, resolution, seconds_offset))
        elif block_type in (2, 6):  # Packet Block and Enhanced Packet Block
            _require(length >= 32, 'pcapng')
            interface_format = 'H' if block_type == 2 else 'I'
            interface, = struct.unpack_from(endian + interface_format, block, 8)
            high, low, captured = struct.unpack(endian + 'III', stream.read(12))
            _require(captured <= length - 32, 'pcapng')
            # Fall back to microseconds if a capture omits its interface block.
            _, resolution, seconds_offset = (interfaces[interface] if interface < len(interfaces)
                                             else (0, 10 ** 6, 0))
            timestamp = seconds_offset * _SECOND + ((high << 32) + low) * _SECOND // resolution
            yield captured, timestamp
        elif block_type == 3:  # Simple Packet Block, without a timestamp
            _require(length >= 16, 'pcapng')
            original, = struct.unpack_from(endian + 'I', block, 8)
            snaplen = interfaces[0][0] if interfaces else 0
            captured = min(original, snaplen or original)
            _require(captured <= length - 16, 'pcapng')
            yield captured, None

        offset = end


def _pcapng_clock(stream, end, endian):
    resolution, seconds_offset = 10 ** 6, 0
    while stream.tell() + 4 <= end:
        kind, length = struct.unpack(endian + 'HH', stream.read(4))
        if kind == 0:
            break
        next_option = stream.tell() + (length + 3) // 4 * 4
        _require(next_option <= end, 'pcapng')
        if kind == 9 and length == 1:  # if_tsresol
            bits = stream.read(1)[0]
            resolution = 2 ** (bits & 0x7f) if bits & 0x80 else 10 ** bits
        elif kind == 14 and length == 8:  # if_tsoffset
            seconds_offset, = struct.unpack(endian + 'q', stream.read(8))
        stream.seek(next_option)
    return resolution, seconds_offset
