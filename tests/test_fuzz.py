"""Bulanıklaştırma (fuzzing): saldırgan kontrolündeki girdileri işleyen ayrıştırıcılara rastgele ve
mutasyona uğratılmış veri verilir. Beklenen: yalnızca tanımlı hatalar (ValueError / InvalidTag /
HandshakeError / CertificateError), asla çökme, asılma veya sahte kabul.
(İnceleme sırasında bulunan parça enjeksiyonu açığı, tam olarak bu tür bir girdiden kaynaklanıyordu.)"""
import os
import random

import pytest
from cryptography.exceptions import InvalidTag

from uavsec.crypto.aead import FrameCipher, parse_partial
from uavsec.crypto.handshake import DroneHandshake, GcsHandshake, HandshakeError, local_handshake
from uavsec.crypto.keys import new_identity
from uavsec.crypto.pki import ROLE_DRONE, CaTrust, CertificateError, PinnedTrust, issue_certificate
from uavsec.pipeline import Receiver, Sender
from uavsec.transport.packet import FLAG_PARTIAL, FLAG_VIDEO, HDR, Header
from uavsec.transport.udp import Reassembler, fragment, parity_datagrams
from uavsec.video import klv

N = 400
OK_ERRORS = (ValueError, InvalidTag, HandshakeError, CertificateError)


def _mutate(rng: random.Random, data: bytes) -> bytes:
    b = bytearray(data)
    op = rng.randrange(5)
    if op == 0 and b:
        for _ in range(rng.randint(1, 8)):
            b[rng.randrange(len(b))] ^= 1 << rng.randrange(8)
    elif op == 1:
        b = b[:rng.randrange(len(b) + 1)]
    elif op == 2:
        b += os.urandom(rng.randint(1, 64))
    elif op == 3 and b:
        i = rng.randrange(len(b))
        b[i:i] = os.urandom(rng.randint(1, 16))
    else:
        b = bytearray(os.urandom(rng.randint(0, 200)))
    return bytes(b)


@pytest.fixture(scope="module")
def world():
    d, g = new_identity(), new_identity()
    rd, rg = local_handshake(d, g)
    tx = Sender(rd.keys, d, gop_size=5)
    pk = [p for i in range(15) for p in tx.send_frame(bytes([i]) * 300, keyframe=i % 5 == 0)]
    partial = FrameCipher(rd.keys).seal(999, 0, FLAG_VIDEO, os.urandom(500), [(10, 40), (200, 30)])
    return d, g, rd, rg, pk, partial


def test_fuzz_receiver_never_accepts_mutated(world):
    d, _, _, rg, pk, partial = world
    rng = random.Random(1)
    rx = Receiver(rg.keys, d.public_key())
    originals = set(pk) | {partial}
    for _ in range(N):
        m = _mutate(rng, rng.choice(pk + [partial]))
        if m in originals:
            continue
        before = rx.stats.frames_ok + rx.stats.meta_ok
        rx.receive(m)                                    # istisna fırlatmamalı (alıcı hepsini yakalar)
        assert rx.stats.frames_ok + rx.stats.meta_ok == before, "değiştirilmiş paket kabul edildi"


def test_fuzz_parsers(world):
    _, _, rd, _, pk, partial = world
    rng = random.Random(2)
    c = FrameCipher(rd.keys)
    for _ in range(N):
        m = _mutate(rng, rng.choice(pk + [partial]))
        for fn in (lambda x: Header.unpack(x), lambda x: parse_partial(x), lambda x: c.open(x)):
            try:
                fn(m)
            except OK_ERRORS:
                pass


def test_fuzz_reassembler_with_mac(world):
    rng = random.Random(3)
    key = os.urandom(32)
    pkt = os.urandom(6000)
    good = fragment(7, pkt, key) + parity_datagrams(7, pkt, 4, key)
    r = Reassembler(mac_key=key)
    for _ in range(N):
        assert r.feed(_mutate(rng, rng.choice(good))) is None or False
    assert r.bad_mac > N * 0.9
    out = [r.feed(dg) for dg in good]
    assert pkt in out                                    # sel sonrası meşru paket hâlâ birleşir


def test_fuzz_reassembler_without_mac():
    rng = random.Random(4)
    r = Reassembler(magic=b"HF")
    msg = os.urandom(3000)
    good = fragment(1, msg, magic=b"HF")
    for _ in range(N):
        try:
            r.feed(_mutate(rng, rng.choice(good)))
        except OK_ERRORS:
            pass
    assert msg in [r.feed(dg) for dg in fragment(2, msg, magic=b"HF")]


def test_fuzz_handshake_messages(world):
    d, g, *_ = world
    rng = random.Random(5)
    dh = DroneHandshake(d, PinnedTrust(g.public_key()))
    m1 = dh.message1()
    m2 = GcsHandshake(g, PinnedTrust(d.public_key())).process_message1(m1)
    for _ in range(N // 2):
        mm1, mm2 = _mutate(rng, m1), _mutate(rng, m2)
        if mm1 != m1:
            with pytest.raises(OK_ERRORS):
                GcsHandshake(g, PinnedTrust(d.public_key())).process_message1(mm1)
        if mm2 != m2:
            with pytest.raises(OK_ERRORS):
                DroneHandshake(d, PinnedTrust(g.public_key())).process_message2(mm2)
        with pytest.raises(OK_ERRORS):
            GcsHandshake(g, PinnedTrust(d.public_key())).process_message3(_mutate(rng, b"H2\x03" + bytes(96)))


def test_fuzz_certificates_and_klv():
    rng = random.Random(6)
    ca, d = new_identity(), new_identity()
    cert = issue_certificate(ca, ROLE_DRONE, "IHA", d.public_key(), 1)
    tr = CaTrust(ca.public_key())
    k = klv.encode(1, 1.0, 2.0, 3.0, 4.0)
    for _ in range(N):
        mc = _mutate(rng, cert)
        if mc != cert:
            with pytest.raises(OK_ERRORS):
                tr.check(mc, ROLE_DRONE)
        try:
            klv.decode(_mutate(rng, k))
        except (ValueError, IndexError):
            pass
