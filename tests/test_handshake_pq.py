"""El sıkışmada hibrit (Ed25519 + ML-DSA-65) kimlik imzası ve durumsuz çerez testleri."""
import socket
import threading

import pytest
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey

from uavsec.crypto.handshake import (FLAG_PQSIG, DroneHandshake, GcsHandshake, HandshakeError,
                                     check_cookie, local_handshake, make_cookie)
from uavsec.crypto.keys import new_identity
from uavsec.crypto.pki import PinnedTrust
from uavsec.transport.udp import UdpReceiver, UdpSender, fragment
from uavsec.video.codec import encode_jpeg
from uavsec.video.source import frames


@pytest.fixture(scope="module")
def ids():
    return new_identity(), new_identity(), MLDSA65PrivateKey.generate(), MLDSA65PrivateKey.generate()


def test_hybrid_identity_both_sides(ids):
    d, g, dpq, gpq = ids
    rd, rg = local_handshake(d, g, drone_pq_id=dpq, gcs_pq_id=gpq)
    assert rd.keys == rg.keys
    assert rd.peer_pq_identity.public_bytes_raw() == gpq.public_key().public_bytes_raw()
    assert rg.peer_pq_identity.public_bytes_raw() == dpq.public_key().public_bytes_raw()


def test_stripped_mldsa_signature_rejected(ids):
    """Saldırgan PQSIG bayrağını ve ML-DSA imzasını silerse Ed25519 imzası bozulur."""
    d, g, dpq, _ = ids
    m1 = bytearray(DroneHandshake(d, PinnedTrust(g.public_key()), pq_identity=dpq).message1())
    m1[3] &= ~FLAG_PQSIG                                    # bayrak baytı
    gcs = GcsHandshake(g, PinnedTrust(d.public_key(), dpq.public_key()))
    with pytest.raises(HandshakeError):
        gcs.process_message1(bytes(m1))


def test_missing_mldsa_signature_rejected_when_key_known(ids):
    d, g, dpq, _ = ids
    m1 = DroneHandshake(d, PinnedTrust(g.public_key())).message1()          # ML-DSA'sız İHA
    with pytest.raises(HandshakeError, match="ML-DSA-65 imzası eksik"):
        GcsHandshake(g, PinnedTrust(d.public_key(), dpq.public_key())).process_message1(m1)


def test_wrong_mldsa_key_rejected(ids):
    d, g, dpq, gpq = ids
    m1 = DroneHandshake(d, PinnedTrust(g.public_key()), pq_identity=gpq).message1()  # yanlış ML-DSA anahtarı
    with pytest.raises(HandshakeError, match="ML-DSA-65 imzası geçersiz"):
        GcsHandshake(g, PinnedTrust(d.public_key(), dpq.public_key())).process_message1(m1)


def test_cookie_binds_address_message_and_time():
    secret, m1 = b"k" * 32, b"M1"
    c = make_cookie(secret, ("10.0.0.1", 5000), m1, now=1000)
    assert check_cookie(secret, ("10.0.0.1", 5000), m1, c, now=1010)
    assert check_cookie(secret, ("10.0.0.1", 5000), m1, c, now=1030)        # bir önceki dilim
    assert not check_cookie(secret, ("10.0.0.1", 5000), m1, c, now=1100)    # süresi doldu
    assert not check_cookie(secret, ("10.0.0.2", 5000), m1, c, now=1010)    # başka adres
    assert not check_cookie(secret, ("10.0.0.1", 5000), b"X", c, now=1010)  # başka M1
    assert not check_cookie(b"x" * 32, ("10.0.0.1", 5000), m1, c, now=1010)


def test_udp_spoofed_hello_flood_costs_no_signature_work():
    """Çerezi geri getirmeyen M1'ler için imza/ML-KEM işi yapılmaz, durum tutulmaz."""
    drone, gcs, mallory = new_identity(), new_identity(), new_identity()
    r = UdpReceiver(gcs, drone.public_key(), port=0, host="127.0.0.1")
    t = threading.Thread(target=lambda: _swallow(r.handshake, 2), daemon=True)
    t.start()
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    for i in range(30):
        m1 = DroneHandshake(mallory, PinnedTrust(gcs.public_key())).message1()
        for d in fragment(i, m1, magic=b"HF"):
            sock.sendto(d, ("127.0.0.1", r.port))
    t.join(5)
    sock.close()
    assert r.cookies_sent == 30 and r.rejected_handshakes == 0 and r.rate_limited == 0


def test_udp_session_with_cookie_and_hybrid_identity():
    drone, gcs = new_identity(), new_identity()
    dpq, gpq = MLDSA65PrivateKey.generate(), MLDSA65PrivateKey.generate()
    r = UdpReceiver(gcs, PinnedTrust(drone.public_key(), dpq.public_key()), port=0, host="127.0.0.1",
                    pq_identity=gpq)
    got = []

    def rx():
        r.handshake(timeout=10)
        got.extend(r.frames(idle_timeout=2))

    t = threading.Thread(target=rx)
    t.start()
    s = UdpSender(("127.0.0.1", r.port), drone, PinnedTrust(gcs.public_key(), gpq.public_key()),
                  gop_size=10, pq_identity=dpq)
    res = s.handshake()
    assert res.peer_pq_identity is not None
    for img in frames(None, 160, 90, limit=25):
        s.send_frame(encode_jpeg(img))
    s.close()
    t.join(15)
    assert r.cookies_sent >= 1
    assert len(got) == 25 and r.rx.stats.gop_fail == 0 and r.rx.stats.sig_alarms == 0


def test_sender_close_without_handshake_is_safe():
    drone, gcs = new_identity(), new_identity()
    UdpSender(("127.0.0.1", 9), drone, gcs.public_key()).close()


def _swallow(fn, *a):
    try:
        fn(*a)
    except Exception:
        pass
