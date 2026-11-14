import pytest

from uavsec.crypto.keys import derive_session, make_hello, new_identity
from uavsec.pipeline import Receiver, Sender
from uavsec.transport.packet import FLAG_KEYFRAME
from uavsec.video.codec import AutoDecoder, clean_frames, make_encoder
from uavsec.video.source import frames

pytest.importorskip("av")


def _encode(codec, n=40, gop=10):
    enc = make_encoder(codec, width=320, height=180, gop=gop)
    out = []
    for img in frames(None, 320, 180, limit=n):
        out += enc.encode(img)
    return out + enc.flush()


def test_h264_keyframes_align_with_gop():
    pk = _encode("h264")
    assert len(pk) == 40
    assert [i for i, (_, k) in enumerate(pk) if k] == [0, 10, 20, 30]


def test_h264_smaller_than_jpeg_and_decodes():
    h264, jpeg = _encode("h264"), _encode("jpeg")
    assert sum(len(d) for d, _ in h264) < sum(len(d) for d, _ in jpeg)
    dec = AutoDecoder()
    imgs = [dec.decode(d) for d, _ in h264] + [dec.decode(d) for d, _ in jpeg]
    assert all(i is not None and i.shape == (180, 320, 3) for i in imgs)


def test_keyframe_flag_is_authenticated():
    d, g = new_identity(), new_identity()
    hd, hg = make_hello(d), make_hello(g)
    kd = derive_session(hd, hg.eph_public, hg.signature, g.public_key(), "drone")
    kg = derive_session(hg, hd.eph_public, hd.signature, d.public_key(), "gcs")
    tx, rx = Sender(kd, d), Receiver(kg, d.public_key())
    pkt = bytearray(tx.send_frame(b"P-kare", keyframe=False)[0])
    pkt[3] |= FLAG_KEYFRAME                 # saldırgan P-kareyi I-kare gibi göstermeye çalışır
    assert rx.receive(bytes(pkt)) is None and rx.stats.rejected_tag == 1


def test_clean_frames_error_propagation():
    keys = [True, False, False, True, False]
    got = [True, False, True, True, True]
    assert clean_frames(keys, got) == [True, False, False, True, True]
