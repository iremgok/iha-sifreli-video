import pytest
from cryptography.exceptions import InvalidTag

from uavsec.crypto.aead import FrameCipher, parse_partial
from uavsec.crypto.keys import derive_session, make_hello, new_identity
from uavsec.crypto.selective import POLICIES, nal_units, regions_for
from uavsec.pipeline import Receiver, Sender
from uavsec.transport.packet import FLAG_VIDEO
from uavsec.video.codec import make_encoder
from uavsec.video.source import encode_jpeg, frames


@pytest.fixture
def keys():
    d, g = new_identity(), new_identity()
    hd, hg = make_hello(d), make_hello(g)
    kd = derive_session(hd, hg.eph_public, hg.signature, g.public_key(), "drone")
    kg = derive_session(hg, hd.eph_public, hd.signature, d.public_key(), "gcs")
    return d, kd, kg


def _h264(n=12):
    pytest.importorskip("av")
    enc = make_encoder("h264", width=320, height=180, gop=6)
    out = []
    for img in frames(None, 320, 180, limit=n):
        out += enc.encode(img)
    return out + enc.flush()


@pytest.mark.parametrize("policy", POLICIES)
def test_policy_roundtrip_and_signature(keys, policy):
    d, kd, kg = keys
    tx, rx = Sender(kd, d, gop_size=6, encrypt=policy), Receiver(kg, d.public_key())
    stream = _h264()
    got = []
    for data, key in stream:
        for p in tx.send_frame(data, key):
            pt = rx.receive(p)
            if pt is not None:
                got.append(pt)
    assert got == [d for d, _ in stream]
    assert rx.stats.gop_ok == 2 and rx.stats.rejected_tag == 0


def test_partial_hides_regions_keeps_rest(keys):
    _, kd, _ = keys
    data, key = _h264()[1]                       # bir P-kare
    regs = regions_for("slicehdr", data, key)
    assert regs and all(n <= 32 for _, n in regs)
    pkt = FrameCipher(kd).seal(0, 0, FLAG_VIDEO, data, regs)
    _, _, body, _ = parse_partial(pkt)
    assert len(body) == len(data)
    assert all(body[o:o + n] != data[o:o + n] for o, n in regs)       # bölgeler gizli
    mask = bytearray(len(data))
    for o, n in regs:
        mask[o:o + n] = b"\x01" * n
    assert all(body[i] == data[i] for i in range(len(data)) if not mask[i])  # gerisi açık


@pytest.mark.parametrize("where", ["clear", "index"])
def test_partial_tamper_detected(keys, where):
    _, kd, kg = keys
    data = bytes(range(200))
    pkt = bytearray(FrameCipher(kd).seal(0, 0, FLAG_VIDEO, data, [(10, 20)]))
    pos = -50 if where == "clear" else 32 + 2 + 3   # açık bayt veya indeksteki ofset
    pkt[pos] ^= 0x01
    with pytest.raises((InvalidTag, ValueError)):
        FrameCipher(kg).open(bytes(pkt))


def test_auth_only_still_detects_tamper(keys):
    _, kd, kg = keys
    pkt = bytearray(FrameCipher(kd).seal(0, 0, FLAG_VIDEO, b"acik P-kare", []))
    assert b"acik P-kare" in pkt                    # gizlilik yok...
    pkt[-20] ^= 0x01
    with pytest.raises(InvalidTag):                 # ...ama bütünlük var
        FrameCipher(kg).open(bytes(pkt))


def test_roi_slice_regions_select_rows(keys):
    pytest.importorskip("av")
    from uavsec.crypto.selective import SLICE_TYPES, roi_slice_regions
    from uavsec.experiments.leakage import _strip_encrypted
    from uavsec.video.codec import AutoDecoder, H264Encoder
    enc = H264Encoder(width=320, height=176, gop=6, slice_mbs=20)   # 11 MB satırı => 11 slice
    data, key = enc.encode(next(frames(None, 320, 176, limit=1)))[0]
    slices = [(s, e) for s, e in nal_units(data) if data[s] & 0x1F in SLICE_TYPES]
    assert len(slices) == 11
    regs = roi_slice_regions(data, {3, 4}, 20, 11)
    assert len(regs) == 2 and regs[0] == (slices[3][0] + 1, slices[3][1] - slices[3][0] - 1)
    # şifreli + doğrulanmış gidip birebir geri gelir
    _, kd, kg = keys
    pkt = FrameCipher(kd).seal(0, 0, FLAG_VIDEO, data, regs)
    assert FrameCipher(kg).open(pkt)[1] == data
    # saldırgan şifreli 2 slice'ı atar, kalan 9 slice çözülebilir
    _, _, body, _ = parse_partial(pkt)
    stripped, has_slice = _strip_encrypted(body, regs)
    assert has_slice and AutoDecoder().decode(stripped) is not None


def test_slicehdr_falls_back_to_full_for_non_h264():
    # JPEG içinde rastlantısal 00 00 01 dizileri olabilir (bu test ilk sürümdeki açığı yakaladı)
    jpg = encode_jpeg(next(frames(None, 64, 64, limit=1)))
    assert nal_units(jpg)                           # sahte "NAL"lar bulunuyor...
    assert regions_for("slicehdr", jpg, True) is None   # ...ama yine de tamamı şifrelenir
    assert regions_for("slicehdr", jpg, False) is None
