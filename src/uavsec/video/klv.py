"""İHA telemetri üst verisi: MISB ST 0601 (UAS Datalink Local Set) alt kümesi, KLV kodlama.

Gerçek askeri/kamu İHA videolarında konum, zaman ve yönelim bilgisi KLV olarak videoya gömülür
(MISB ST 0601, STANAG 4609). Bu bilgiler görüntünün delil değerini taşır ("bu görüntü şu konumda, şu
anda çekildi"). Projede üst veri Sender.send_metadata() ile şifrelenir ve video kareleriyle AYNI GOP
imzasına girer; konum/zaman sahteciliği imza ile yakalanır.

Uygulanan etiketler (ST 0601 numaralarıyla):
   1  Checksum                (uint16)
   2  Precision Time Stamp    (uint64, UNIX epoch'tan beri mikrosaniye)
   5  Platform Heading Angle  (uint16, 0..360°)
  13  Sensor Latitude         (int32, ±90°)
  14  Sensor Longitude        (int32, ±180°)
  15  Sensor True Altitude    (uint16, −900..19000 m)
  65  UAS Datalink LS Version (uint8)
UYARI: Ders amaçlı bir alt kümedir; ST 0601'in tamamı ve resmi uyumluluk testi kapsam dışıdır.
"""
from __future__ import annotations

import struct

UAS_LS_KEY = bytes.fromhex("060E2B34020B01010E01030101000000")
LS_VERSION = 17


def _ber_len(n: int) -> bytes:
    if n < 128:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def _read_ber_len(data: bytes, pos: int) -> tuple[int, int]:
    first = data[pos]
    if first < 128:
        return first, pos + 1
    n = first & 0x7F
    if n == 0 or n > 4 or pos + 1 + n > len(data):
        raise ValueError("BER uzunluğu hatalı")
    return int.from_bytes(data[pos + 1:pos + 1 + n], "big"), pos + 1 + n


def checksum(buf: bytes) -> int:
    """ST 0601 sağlama toplamı: 16 bitlik dönüşümlü kaydırmalı toplam."""
    bcc = 0
    for i, b in enumerate(buf):
        bcc += b << (8 * ((i + 1) % 2))
    return bcc & 0xFFFF


def _scale(v: float, lo: float, hi: float, bits_max: int) -> int:
    return round((v - lo) / (hi - lo) * bits_max)


def _unscale(v: int, lo: float, hi: float, bits_max: int) -> float:
    return lo + v / bits_max * (hi - lo)


def encode(t_us: int, lat: float, lon: float, alt_m: float, heading: float) -> bytes:
    if not (-90 <= lat <= 90 and -180 <= lon <= 180 and -900 <= alt_m <= 19000):
        raise ValueError("telemetri değeri aralık dışında")
    items = [
        (2, struct.pack("!Q", t_us)),
        (5, struct.pack("!H", _scale(heading % 360, 0, 360, 0xFFFF))),
        (13, struct.pack("!i", round(lat / 90 * 0x7FFFFFFF))),
        (14, struct.pack("!i", round(lon / 180 * 0x7FFFFFFF))),
        (15, struct.pack("!H", _scale(alt_m, -900, 19000, 0xFFFF))),
        (65, bytes([LS_VERSION])),
    ]
    body = b"".join(bytes([t]) + _ber_len(len(v)) + v for t, v in items)
    body += bytes([1, 2])                                    # checksum etiketi + uzunluğu
    head = UAS_LS_KEY + _ber_len(len(body) + 2)
    return head + body + struct.pack("!H", checksum(head + body))


def decode(packet: bytes) -> dict:
    if not packet.startswith(UAS_LS_KEY):
        raise ValueError("UAS Local Set anahtarı yok")
    n, pos = _read_ber_len(packet, len(UAS_LS_KEY))
    if pos + n != len(packet):
        raise ValueError("KLV uzunluğu hatalı")
    if checksum(packet[:-2]) != struct.unpack("!H", packet[-2:])[0]:
        raise ValueError("KLV sağlama toplamı hatalı")
    out = {}
    while pos < len(packet):
        tag = packet[pos]
        ln, pos = _read_ber_len(packet, pos + 1)
        v = packet[pos:pos + ln]
        pos += ln
        if tag == 2:
            out["t_us"] = struct.unpack("!Q", v)[0]
        elif tag == 5:
            out["heading"] = _unscale(struct.unpack("!H", v)[0], 0, 360, 0xFFFF)
        elif tag == 13:
            out["lat"] = struct.unpack("!i", v)[0] / 0x7FFFFFFF * 90
        elif tag == 14:
            out["lon"] = struct.unpack("!i", v)[0] / 0x7FFFFFFF * 180
        elif tag == 15:
            out["alt_m"] = _unscale(struct.unpack("!H", v)[0], -900, 19000, 0xFFFF)
        elif tag == 65:
            out["version"] = v[0]
    return out


def synthetic_track(i: int, fps: float = 30.0, t0_us: int = 0) -> bytes:
    """SENTETİK uçuş izi (VisDrone'da GPS yok): bir merkez etrafında 150 m yarıçaplı çember, 120 m irtifa."""
    import math
    t = i / fps
    ang = t * 2 * math.pi / 60                        # 60 sn'de bir tur
    lat = 39.9 + (150 * math.cos(ang)) / 111_320
    lon = 32.8 + (150 * math.sin(ang)) / (111_320 * math.cos(math.radians(39.9)))
    return encode(t0_us + int(t * 1e6), lat, lon, 120.0, math.degrees(ang) + 90)
