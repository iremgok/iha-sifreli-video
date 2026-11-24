"""Güvenlik sertleştirmeleri: el sıkışma v2, PKI/iptal, parolalı anahtar, anahtar yenileme, dolgu,
düz metin bağlamalı + hibrit ML-DSA GOP imzası, KLV üst verisi, tazelik, seq sıçraması,
parça MAC'i (DoS düzeltmesi), UDP FEC, öbek kayıp kanalı, el sıkışma hız sınırı."""
import os
import threading
import time

import pytest
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey

from uavsec.auth.signer import INVALID, OK, GopSigner, GopVerifier
from uavsec.crypto.aead import FrameCipher
from uavsec.crypto.handshake import DroneHandshake, GcsHandshake, HandshakeError, local_handshake
from uavsec.crypto.keys import load_private, new_identity, save_identity, subkey
from uavsec.crypto.pki import (ROLE_DRONE, ROLE_GCS, CaTrust, CertificateError, PinnedTrust,
                               issue_certificate, issue_crl, parse_crl)
from uavsec.pipeline import Receiver, Sender
from uavsec.transport.packet import FLAG_META, FLAG_VIDEO, Header
from uavsec.transport.udp import (CHUNK, FRAG, FRAG_MAGIC, LossChannel, Reassembler, UdpReceiver,
                                  UdpSender, fragment, parity_datagrams)
from uavsec.video import klv
from uavsec.video.source import encode_jpeg, frames


@pytest.fixture(scope="module")
def ids():
    return new_identity(), new_identity()


@pytest.fixture
def sess(ids):
    rd, rg = local_handshake(*ids)
    return rd, rg


# ---------------------------------------------------------------- el sıkışma v2
@pytest.mark.parametrize("pq", [True, False])
def test_handshake_v2_agrees(ids, pq):
    rd, rg = local_handshake(*ids, pq=pq)
    assert rd.keys == rg.keys and rd.pq == rg.pq == pq
    assert rd.transcript_hash == rg.transcript_hash
    assert 0 <= rg.clock_offset_us < 5_000_000


def test_handshake_pq_downgrade_rejected(ids):
    d, g = ids
    classic = DroneHandshake(d, PinnedTrust(g.public_key()), pq=False)
    with pytest.raises(HandshakeError, match="kuantum"):
        GcsHandshake(g, PinnedTrust(d.public_key()), require_pq=True).process_message1(classic.message1())


def test_handshake_m2_tamper_breaks_signature_or_mac(ids):
    d, g = ids
    dh = DroneHandshake(d, PinnedTrust(g.public_key()))
    m2 = bytearray(GcsHandshake(g, PinnedTrust(d.public_key())).process_message1(dh.message1()))
    m2[10] ^= 1                                    # YKİ efemeral anahtarında bir bit
    with pytest.raises(HandshakeError):
        dh.process_message2(bytes(m2))


def test_handshake_mitm_wrong_identity(ids):
    d, g = ids
    mallory = new_identity()
    dh = DroneHandshake(d, PinnedTrust(g.public_key()))
    with pytest.raises(HandshakeError, match="imzası"):
        dh.process_message2(GcsHandshake(mallory, PinnedTrust(d.public_key())).process_message1(dh.message1()))


def test_replayed_m1_cannot_complete(ids):
    """Kaydedilmiş eski M1'i yeniden oynatan saldırgan M3 üretemez: YKİ oturumu açmaz (anahtar onayı)."""
    d, g = ids
    old_m1 = DroneHandshake(d, PinnedTrust(g.public_key())).message1()
    gcs = GcsHandshake(g, PinnedTrust(d.public_key()))
    gcs.process_message1(old_m1)
    with pytest.raises(HandshakeError):
        gcs.process_message3(b"H2\x03" + os.urandom(96))


def test_m3_mac_tamper_rejected(ids):
    d, g = ids
    dh, gh = DroneHandshake(d, PinnedTrust(g.public_key())), GcsHandshake(g, PinnedTrust(d.public_key()))
    _, m3 = dh.process_message2(gh.process_message1(dh.message1()))
    bad = bytearray(m3)
    bad[-1] ^= 1
    with pytest.raises(HandshakeError, match="MAC"):
        gh.process_message3(bytes(bad))


# ---------------------------------------------------------------- PKI / iptal / parolalı anahtar
@pytest.fixture
def pki(ids):
    d, g = ids
    ca = new_identity()
    dpq = MLDSA65PrivateKey.generate()
    dc = issue_certificate(ca, ROLE_DRONE, "IHA-01", d.public_key(), 1, 1, dpq.public_key())
    gc = issue_certificate(ca, ROLE_GCS, "YKI-01", g.public_key(), 2, 1)
    return ca, dc, gc, dpq


def test_ca_handshake_carries_mldsa_key(ids, pki):
    ca, dc, gc, dpq = pki
    rd, rg = local_handshake(*ids, drone_cert=dc, gcs_cert=gc, drone_pq_id=dpq,
                             drone_trust=CaTrust(ca.public_key()), gcs_trust=CaTrust(ca.public_key()))
    assert rd.keys == rg.keys
    assert rg.peer_pq_identity.public_bytes_raw() == dpq.public_key().public_bytes_raw()
    # Sertifika ML-DSA anahtarı taşıyorsa İHA'nın ML-DSA kimlik imzası zorunludur (düşürme engeli)
    with pytest.raises(HandshakeError, match="ML-DSA-65 imzası eksik"):
        local_handshake(*ids, drone_cert=dc, gcs_cert=gc,
                        drone_trust=CaTrust(ca.public_key()), gcs_trust=CaTrust(ca.public_key()))


def test_revoked_drone_rejected(ids, pki):
    ca, dc, gc, _ = pki
    crl = parse_crl(issue_crl(ca, [1]), ca.public_key())
    with pytest.raises(HandshakeError, match="iptal"):
        local_handshake(*ids, drone_cert=dc, gcs_cert=gc, drone_trust=CaTrust(ca.public_key()),
                        gcs_trust=CaTrust(ca.public_key(), crl))


def test_cert_checks(ids, pki):
    ca, dc, gc, _ = pki
    other_ca = new_identity()
    with pytest.raises(CertificateError, match="CA"):
        CaTrust(other_ca.public_key()).check(dc, ROLE_DRONE)
    with pytest.raises(CertificateError, match="rol"):
        CaTrust(ca.public_key()).check(gc, ROLE_DRONE)
    with pytest.raises(CertificateError, match="süre"):
        CaTrust(ca.public_key(), clock=lambda: time.time() + 3 * 86400).check(dc, ROLE_DRONE)
    bad = bytearray(issue_crl(ca, [1]))
    bad[-1] ^= 1
    with pytest.raises(CertificateError):
        parse_crl(bytes(bad), ca.public_key())


@pytest.mark.parametrize("kind", ["ed25519", "mldsa65"])
def test_encrypted_private_key(tmp_path, kind):
    key = new_identity() if kind == "ed25519" else MLDSA65PrivateKey.generate()
    save_identity(key, tmp_path / "k", b"parola-123")
    assert b"ENCRYPTED" in (tmp_path / "k.key").read_bytes()
    back = load_private(tmp_path / "k.key", b"parola-123", kind)
    assert back.public_key().public_bytes_raw() == key.public_key().public_bytes_raw()
    with pytest.raises(ValueError):
        load_private(tmp_path / "k.key", None, kind)
    with pytest.raises(ValueError):
        load_private(tmp_path / "k.key", b"yanlis", kind)


# ---------------------------------------------------------------- AEAD: anahtar yenileme, dolgu
def test_rekey_forward_secrecy_and_reorder(sess):
    rd, rg = sess
    tx, rx = FrameCipher(rd.keys, rekey_bits=4), FrameCipher(rg.keys, rekey_bits=4)
    pk = [tx.seal(i, 0, FLAG_VIDEO, bytes([i % 256]) * 30) for i in range(80)]
    assert tx.epoch == 4 and min(tx._keys) == 3                 # eski dönem anahtarları silindi
    order = pk[:30] + pk[32:34] + pk[30:32] + pk[34:]           # dönem sınırında sıra bozma
    assert all(rx.open(p)[1] for p in order)
    with pytest.raises(ValueError, match="dönemi"):
        rx.open(pk[0])                                          # silinen anahtarla açılamaz


def test_rekey_far_future_forgery_does_not_advance(sess):
    rd, rg = sess
    rx = FrameCipher(rg.keys, rekey_bits=4)
    fake = FrameCipher(rd.keys, rekey_bits=4).seal(40, 0, FLAG_VIDEO, b"x")
    fake = fake[:-1] + bytes([fake[-1] ^ 1])
    with pytest.raises(InvalidTag):
        rx.open(fake)
    assert rx.epoch == 0 and max(rx._keys) == 0                 # doğrulanmadan ilerlemedi


def test_padding_hides_length_and_is_authenticated(sess):
    rd, rg = sess
    tx, rx = FrameCipher(rd.keys), FrameCipher(rg.keys)
    a = tx.seal(0, 0, FLAG_VIDEO, b"a" * 10, pad_to=1024)
    b = tx.seal(1, 0, FLAG_VIDEO, b"b" * 900, pad_to=1024)
    assert len(a) == len(b)
    assert rx.open(a)[1] == b"a" * 10 and rx.open(b)[1] == b"b" * 900
    stripped = bytearray(a)
    stripped[3] &= ~0x20                                        # dolgu bayrağını sil
    with pytest.raises(InvalidTag):
        rx.open(bytes(stripped))


# ---------------------------------------------------------------- imza: düz metin + ML-DSA
def test_signature_binds_plaintext(ids):
    d, _ = ids
    s, v = GopSigner(d, 2), GopVerifier(d.public_key())
    s.add(0, b"PKT0", b"kare0")
    sig = s.add(1, b"PKT1", b"kare1")
    v.add(0, b"PKT0", b"kare0")
    v.add(1, b"PKT1", b"BASKA-ICERIK")                          # aynı şifreli paket, farklı düz metin
    status, _, matched, bad = v.verify(sig)
    assert status == INVALID and bad == [1] and matched == [0]


def test_hybrid_mldsa_signature_and_downgrade(ids):
    d, _ = ids
    pq = MLDSA65PrivateKey.generate()
    hybrid, classic = GopSigner(d, 1, pq), GopSigner(d, 1)
    v = GopVerifier(d.public_key(), pq.public_key())
    sig = hybrid.add(0, b"P", b"x")
    v.add(0, b"P", b"x")
    assert v.verify(sig)[0] == OK
    v.add(0, b"P", b"x")
    assert v.verify(classic.add(0, b"P", b"x"))[0] == INVALID     # yalnız Ed25519: düşürme reddi
    bad = bytearray(sig)
    bad[-5] ^= 1                                                  # ML-DSA kısmı bozuk
    v.add(0, b"P", b"x")
    assert v.verify(bytes(bad))[0] == INVALID


# ---------------------------------------------------------------- KLV, tazelik, sıçrama
def test_klv_roundtrip_and_checksum():
    p = klv.encode(1_700_000_000_000_000, 39.92, 32.85, 1200.0, 271.0)
    d = klv.decode(p)
    assert abs(d["lat"] - 39.92) < 1e-6 and abs(d["lon"] - 32.85) < 1e-6
    assert abs(d["alt_m"] - 1200) < 0.5 and abs(d["heading"] - 271) < 0.01 and d["version"] == 17
    bad = bytearray(p)
    bad[20] ^= 1
    with pytest.raises(ValueError, match="sağlama"):
        klv.decode(bytes(bad))


@pytest.mark.parametrize("delivery", ["immediate", "verified"])
def test_metadata_signed_and_forgery_detected(ids, sess, delivery):
    d, _ = ids
    rd, rg = sess
    tx = Sender(rd.keys, d, gop_size=4)
    pk = []
    for i in range(4):
        pk += tx.send_frame(bytes([i]) * 50)
        pk += tx.send_metadata(klv.synthetic_track(i))
    meta_i = [i for i, p in enumerate(pk) if p[3] & FLAG_META][1]
    h = Header.unpack(pk[meta_i])
    pk[meta_i] = FrameCipher(rd.keys).seal(h.seq, h.ts_us, h.flags, klv.encode(h.ts_us, 41, 29, 500, 0))
    rx = Receiver(rg.keys, d.public_key(), delivery=delivery)
    for p in pk:
        rx.receive(p)
        rx.pop_ready()
    rx.flush()
    rx.pop_ready()
    metas = rx.pop_meta()
    assert rx.stats.frames_forged == 1
    fake_shown = any(abs(klv.decode(m)["lat"] - 41) < 1e-3 for _, m in metas)
    assert fake_shown == (delivery == "immediate")              # adli modda sahte konum teslim edilmez


def test_freshness_rejects_delayed(ids, sess):
    d, _ = ids
    rd, rg = sess
    tx = Sender(rd.keys, d)
    old = tx.send_frame(b"eski")[0]
    time.sleep(0.25)
    new = tx.send_frame(b"yeni")[0]
    rx = Receiver(rg.keys, d.public_key(), max_age_ms=100)
    assert rx.receive(new) == b"yeni"
    assert rx.receive(old) is None and rx.stats.frames_stale == 1


def test_seq_jump_rejected_then_resync(ids, sess):
    d, _ = ids
    rd, rg = sess
    c = FrameCipher(rd.keys, rekey_bits=None)
    rx = Receiver(rg.keys, d.public_key(), max_seq_jump=100, rekey_bits=None)
    assert rx.receive(c.seal(0, time.time_ns() // 1000, FLAG_VIDEO, b"a"))
    assert rx.receive(c.seal(5000, time.time_ns() // 1000, FLAG_VIDEO, b"b")) is None
    assert rx.stats.rejected_jump == 1
    got = [rx.receive(c.seal(6000 + i, time.time_ns() // 1000, FLAG_VIDEO, b"c")) for i in range(8)]
    # 5000 ve ardından 6000..6006: aynı yönde 8 ardışık sıçramalı paket -> 8.'si yeniden senkron sağlar
    assert got[:6] == [None] * 6 and got[6] == b"c" and got[7] == b"c"
    assert rx.stats.rejected_jump == 7


# ---------------------------------------------------------------- UDP: parça MAC, FEC, kanal
def test_fragment_injection_dos_fixed():
    """Önceki açık: tek parçalık sahte datagram (n=1) gerçek kareyi düşürüyordu. Artık MAC reddeder."""
    key = os.urandom(32)
    pkt = os.urandom(5000)
    r = Reassembler(mac_key=key)
    r.feed(FRAG.pack(FRAG_MAGIC, 5, 0, 1) + b"cop" + os.urandom(16))
    r.feed(FRAG.pack(FRAG_MAGIC, 5, 0, 9) + b"cop" + os.urandom(16))
    out = [r.feed(d) for d in fragment(5, pkt, key)]
    assert out[-1] == pkt and r.bad_mac == 2


def test_fec_recovers_one_loss_per_block():
    key = os.urandom(32)
    pkt = os.urandom(11 * CHUNK + 123)                          # 12 parça = 3 blok × 4
    data, par = fragment(3, pkt, key), parity_datagrams(3, pkt, 4, key)
    assert len(data) == 12 and len(par) == 3
    lost = {1, 6, 11}                                           # her blokta 1 kayıp (sonuncusu kısa parça)
    r = Reassembler(mac_key=key)
    out = [r.feed(d) for i, d in enumerate(data) if i not in lost] + [r.feed(p) for p in par]
    assert pkt in out and r.fec_recovered == 3


def test_gilbert_channel_is_bursty():
    b = LossChannel(0.05, "bernoulli", seed=1)
    g = LossChannel(0.05, "gilbert", burst=6, seed=1)
    seq_b = [b.drop() for _ in range(40000)]
    seq_g = [g.drop() for _ in range(40000)]

    def mean_run(s):
        runs, cur = [], 0
        for x in s:
            if x:
                cur += 1
            elif cur:
                runs.append(cur)
                cur = 0
        return sum(runs) / len(runs)
    assert abs(sum(seq_g) / len(seq_g) - 0.05) < 0.015
    assert mean_run(seq_g) > 3 * mean_run(seq_b)


def _udp_run(protect, loss, n=60, **kw):
    drone, gcs = new_identity(), new_identity()
    r = UdpReceiver(gcs, drone.public_key(), port=0, host="127.0.0.1")
    got = []
    t = threading.Thread(target=lambda: (r.handshake(timeout=10), got.extend(r.frames(idle_timeout=2))))
    t.start()
    s = UdpSender(("127.0.0.1", r.port), drone, gcs.public_key(), gop_size=20, loss=loss, seed=2,
                  protect=protect, **kw)
    s.handshake()
    for img in frames(None, 320, 180, limit=n):
        s.send_frame(encode_jpeg(img))
        time.sleep(0.002)
    s.close()
    t.join(15)
    return r, got


def test_udp_fec_reduces_loss():
    r0, got0 = _udp_run("none", 0.03)
    r1, got1 = _udp_run("fec", 0.03)
    assert len(got1) > len(got0) and r1.reasm.fec_recovered > 0
    assert r1.rx.stats.rejected_tag == 0


def test_udp_interleave_and_metadata():
    drone, gcs = new_identity(), new_identity()
    r = UdpReceiver(gcs, drone.public_key(), port=0, host="127.0.0.1")
    got = []
    t = threading.Thread(target=lambda: (r.handshake(timeout=10), got.extend(r.frames(idle_timeout=2))))
    t.start()
    s = UdpSender(("127.0.0.1", r.port), drone, gcs.public_key(), gop_size=10, protect="all", interleave=True)
    s.handshake()
    for i, img in enumerate(frames(None, 320, 180, limit=30)):
        s.send_frame(encode_jpeg(img))
        s.send_metadata(klv.synthetic_track(i))
    s.close()
    t.join(15)
    assert len(got) == 30 and len(r.metadata) == 30 and r.rx.stats.gop_fail == 0


def test_udp_handshake_rate_limit():
    """Sahte M1 seli: hız sınırı imza doğrulama / ML-KEM işini sınırlar."""
    drone, gcs, mallory = new_identity(), new_identity(), new_identity()
    r = UdpReceiver(gcs, drone.public_key(), port=0, host="127.0.0.1", hs_rate=1, hs_burst=3,
                    cookie=False)
    t = threading.Thread(target=lambda: _swallow(r.handshake, 2), daemon=True)
    t.start()
    import socket as _s
    sock = _s.socket(_s.AF_INET, _s.SOCK_DGRAM)
    for i in range(30):                                        # farklı kaynaklardan gelmiş gibi: yeni hello'lar
        m1 = DroneHandshake(mallory, PinnedTrust(gcs.public_key())).message1()
        for d in fragment(i, m1, magic=b"HF"):
            sock.sendto(d, ("127.0.0.1", r.port))
    t.join(5)
    assert r.rate_limited > 20 and r.rejected_handshakes <= 4


def _swallow(fn, *a):
    try:
        fn(*a)
    except Exception:
        pass


def test_subkeys_are_separated(sess):
    rd, _ = sess
    assert subkey(rd.keys, b"frag") != subkey(rd.keys, b"other") != rd.keys.enc_key
