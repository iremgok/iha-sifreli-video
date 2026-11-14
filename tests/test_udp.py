import threading
import time

import pytest
from cryptography.exceptions import InvalidSignature

from uavsec.crypto.keys import new_identity
from uavsec.transport.udp import Reassembler, UdpReceiver, UdpSender, fragment
from uavsec.video.source import encode_jpeg, frames


def test_fragment_roundtrip_out_of_order():
    data = bytes(range(256)) * 40          # ~10 KB -> 8 parça
    parts = fragment(7, data)
    assert len(parts) > 1
    r = Reassembler()
    out = [r.feed(p) for p in reversed(parts)]
    assert out[-1] == data and all(o is None for o in out[:-1])


def test_duplicate_copies_complete_packet_once():
    data = bytes(range(256)) * 40
    parts = fragment(9, data)
    r = Reassembler()
    # kopya 1'de 0. parça, kopya 2'de son parça kayıp: birlikte tamamlanmalı
    stream = parts[1:] + parts[:-1]
    out = [r.feed(p) for p in stream]
    assert [o for o in out if o is not None] == [data]
    assert r.duplicates > 0


def _run(loss: float, n: int = 60, protect: str = "none"):
    drone, gcs = new_identity(), new_identity()
    r = UdpReceiver(gcs, drone.public_key(), port=0, host="127.0.0.1")
    got = []

    def rx():
        r.handshake(timeout=10)
        got.extend(r.frames(idle_timeout=2))

    t = threading.Thread(target=rx)
    t.start()
    s = UdpSender(("127.0.0.1", r.port), drone, gcs.public_key(), gop_size=20, loss=loss, seed=1,
                  protect=protect)
    s.handshake()
    for img in frames(None, 320, 180, limit=n):
        s.send_frame(encode_jpeg(img))
        time.sleep(0.002)
    s.close()
    t.join(15)
    return r, got


def test_udp_lossless():
    r, got = _run(0.0)
    st = r.rx.stats
    assert len(got) == 60 and st.gop_ok == 3 and st.gop_fail == 0
    assert st.rejected_tag == 0 and r.rx.closed


def test_udp_lossy():
    r, got = _run(0.05)
    st = r.rx.stats
    assert 0 < len(got) < 60
    assert st.rejected_tag == 0            # eksik kare reddedilir, bozuk kare asla kabul edilmez
    assert st.gop_partial >= 1 and st.gop_fail == 0 and r.rx.closed
    assert st.frames_signed == len(got)    # gelen her kare yine de imzayla doğrulandı


def test_udp_protect_all_reduces_loss():
    r0, got0 = _run(0.05)
    r2, got2 = _run(0.05, protect="all")
    assert len(got2) > len(got0)
    assert len(got2) >= 57                 # parça kaybı %5 -> %0,25
    assert r2.rx.stats.rejected_replay == 0 and r2.rx.stats.rejected_tag == 0


def test_udp_fake_gcs_rejected():
    drone, gcs, mallory = new_identity(), new_identity(), new_identity()
    fake = UdpReceiver(mallory, drone.public_key(), port=0, host="127.0.0.1")
    t = threading.Thread(target=lambda: fake.handshake(timeout=5), daemon=True)
    t.start()
    s = UdpSender(("127.0.0.1", fake.port), drone, gcs.public_key())
    with pytest.raises(InvalidSignature):
        s.handshake()
