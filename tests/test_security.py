import pytest
from cryptography.exceptions import InvalidSignature, InvalidTag

from uavsec.auth.replay import ReplayWindow
from uavsec.crypto.aead import FrameCipher
from uavsec.crypto.keys import derive_session, make_hello, new_identity
from uavsec.experiments import attacks
from uavsec.pipeline import Receiver, Sender
from uavsec.transport.packet import FLAG_VIDEO


@pytest.fixture
def session():
    d, g = new_identity(), new_identity()
    hd, hg = make_hello(d), make_hello(g)
    kd = derive_session(hd, hg.eph_public, hg.signature, g.public_key(), "drone")
    kg = derive_session(hg, hd.eph_public, hd.signature, d.public_key(), "gcs")
    return d, g, kd, kg


def test_handshake_agrees(session):
    _, _, kd, kg = session
    assert kd == kg


def test_mitm_handshake_rejected():
    d, g, mallory = new_identity(), new_identity(), new_identity()
    hd, hm = make_hello(d), make_hello(mallory)
    with pytest.raises(InvalidSignature):
        derive_session(hd, hm.eph_public, hm.signature, g.public_key(), "drone")


@pytest.mark.parametrize("alg", ["aes-gcm", "aes-128-gcm", "aes-256-gcm", "chacha20"])
def test_roundtrip(session, alg):
    _, _, kd, kg = session
    pkt = FrameCipher(kd, alg).seal(0, 123, FLAG_VIDEO, b"frame")
    assert FrameCipher(kg, alg).open(pkt)[1] == b"frame"


def test_algorithms_not_interchangeable(session):
    """AES-128 ile mühürlenen paket AES-256 veya ChaCha20 ile açılamaz (farklı anahtar/algoritma)."""
    _, _, kd, kg = session
    pkt = FrameCipher(kd, "aes-128-gcm").seal(0, 1, FLAG_VIDEO, b"frame")
    for other in ("aes-256-gcm", "chacha20"):
        with pytest.raises(InvalidTag):
            FrameCipher(kg, other).open(pkt)


def test_bitflip_detected(session):
    _, _, kd, kg = session
    pkt = attacks.bit_flip([FrameCipher(kd).seal(0, 1, FLAG_VIDEO, b"x" * 100)], 0)[0]
    with pytest.raises(InvalidTag):
        FrameCipher(kg).open(pkt)


def test_header_tamper_detected(session):
    _, _, kd, kg = session
    pkt = attacks.header_tamper([FrameCipher(kd).seal(0, 1, FLAG_VIDEO, b"x" * 100)], 0)[0]
    with pytest.raises(InvalidTag):
        FrameCipher(kg).open(pkt)


def test_replay_window():
    w = ReplayWindow(8)
    assert w.accept(5) and w.accept(3) and not w.accept(5)
    assert w.accept(20) and not w.accept(3)


def test_pipeline_gop_signature_with_reorder(session):
    d, _, kd, kg = session
    tx, rx = Sender(kd, d, gop_size=10), Receiver(kg, d.public_key())
    pkts = [p for i in range(30) for p in tx.send_frame(bytes([i]) * 50)]
    for p in attacks.reorder(pkts, window=3):
        rx.receive(p)
    rx.flush()
    assert rx.stats.frames_ok == 30
    assert rx.stats.gop_ok == 3 and rx.stats.gop_fail == 0


def test_forged_frame_detected_by_signature(session):
    """Oturum anahtarını bilen (ör. ele geçirilmiş YKİ) sahte kare üretse bile imza yakalar."""
    d, _, kd, kg = session
    tx, rx = Sender(kd, d, gop_size=5), Receiver(kg, d.public_key())
    pkts = [p for i in range(5) for p in tx.send_frame(bytes([i]) * 50)]
    pkts[2] = FrameCipher(kd).seal(2, 0, FLAG_VIDEO, b"SAHTE KARE")   # geçerli AEAD, sahte içerik
    for p in pkts:
        rx.receive(p)
    assert rx.stats.rejected_tag == 0 and rx.stats.gop_fail == 1
