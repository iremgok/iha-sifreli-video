"""İçeriden sahte kare ve imza silme açıklarının kapatıldığını doğrular."""
import pytest

from uavsec.crypto.keys import derive_session, make_hello, new_identity
from uavsec.experiments import attacks
from uavsec.pipeline import Receiver, Sender


@pytest.fixture
def stream():
    d, g = new_identity(), new_identity()
    hd, hg = make_hello(d), make_hello(g)
    kd = derive_session(hd, hg.eph_public, hg.signature, g.public_key(), "drone")
    kg = derive_session(hg, hd.eph_public, hd.signature, d.public_key(), "gcs")
    tx = Sender(kd, d, gop_size=10)
    frames = [bytes([i]) * 500 for i in range(60)]
    pkts = [p for i, f in enumerate(frames) for p in tx.send_frame(f, keyframe=i % 10 == 0)]
    return d, kd, kg, frames, pkts


def _run(kg, d, pkts, delivery):
    rx = Receiver(kg, d.public_key(), delivery=delivery)
    shown = []
    for p in pkts:
        pt = rx.receive(p)
        if pt is not None:
            shown.append(pt)
        shown += [f for _, f in rx.pop_ready()]
    rx.flush()
    shown += [f for _, f in rx.pop_ready()]
    return rx, shown


@pytest.mark.parametrize("delivery", ["immediate", "verified"])
def test_clean_stream_identical_in_both_modes(stream, delivery):
    d, _, kg, frames, pkts = stream
    rx, shown = _run(kg, d, pkts, delivery)
    assert shown == frames
    assert rx.stats.sig_alarms == 0 and rx.stats.frames_forged == 0


@pytest.mark.parametrize("count", [0, 30, 31])
def test_clean_shutdown_delivers_every_frame_in_verified_mode(stream, count):
    d, kd, kg, frames, _ = stream
    tx = Sender(kd, d, gop_size=30)
    frames = frames[:count]
    packets = [pkt for frame in frames for pkt in tx.send_frame(frame)]
    final_sig = tx.flush()
    assert (final_sig is not None) == (count == 31)
    if final_sig is not None:
        packets.append(final_sig)
    assert tx.flush() is None
    packets.append(tx.bye())

    rx, shown = _run(kg, d, packets, "verified")
    assert rx.closed
    assert shown == frames
    assert rx.stats.frames_withheld == rx.stats.sig_alarms == 0


def test_insider_forgery_shown_in_immediate_mode(stream):
    d, kd, kg, frames, pkts = stream
    rx, shown = _run(kg, d, attacks.forge_insider(pkts, kd, index=7), "immediate")
    assert any(f.startswith(b"SAHTE") for f in shown)          # gösterildi...
    assert rx.stats.frames_forged == 1 and rx.stats.gop_fail == 1  # ...ama tespit edildi


def test_insider_forgery_never_shown_in_verified_mode(stream):
    d, kd, kg, frames, pkts = stream
    rx, shown = _run(kg, d, attacks.forge_insider(pkts, kd, index=7), "verified")
    assert not any(f.startswith(b"SAHTE") for f in shown)      # hiç gösterilmedi
    assert shown == frames[:7] + frames[8:]                     # meşru kareler eksiksiz, sırayla
    assert rx.stats.frames_forged == 1 and rx.stats.frames_withheld == 1


@pytest.mark.parametrize("delivery", ["immediate", "verified"])
def test_signature_drop_raises_alarm(stream, delivery):
    d, _, kg, frames, pkts = stream
    rx, shown = _run(kg, d, attacks.drop_signatures(pkts), delivery)
    assert rx.stats.sig_alarms == 1 and rx.stats.frames_unsigned == 60   # tek olay, alarm yağmuru yok
    assert sum(e.startswith("ALARM") for e in rx.stats.events) == 2      # başladı + kapandı
    assert len(shown) == (60 if delivery == "immediate" else 0)  # verified: imzasız kare gösterilmez


def test_alarm_clears_when_signatures_resume():
    """İlk 2 GOP'un imzası silinirse: TEK alarm olayı (20 kare), imzalar sürünce kapanır."""
    d, g = new_identity(), new_identity()
    hd, hg = make_hello(d), make_hello(g)
    kd = derive_session(hd, hg.eph_public, hg.signature, g.public_key(), "drone")
    kg = derive_session(hg, hd.eph_public, hd.signature, d.public_key(), "gcs")
    tx = Sender(kd, d, gop_size=10)
    frames = [bytes([i]) * 500 for i in range(150)]
    pkts = [p for i, f in enumerate(frames) for p in tx.send_frame(f, keyframe=i % 10 == 0)]
    sig_idx = [i for i, p in enumerate(pkts) if p[3] & 0x02]
    cut = [p for i, p in enumerate(pkts) if i not in sig_idx[:2]]
    rx, shown = _run(kg, d, cut, "verified")
    assert rx.stats.sig_alarms == 1 and rx.stats.frames_unsigned == 20
    assert rx.stats.frames_released == 130 and shown == frames[20:]
    assert sum(e.startswith("ALARM") for e in rx.stats.events) == 2
    assert any("ALARM kapandı (geçerli imza" in e for e in rx.stats.events)


def test_no_false_alarm_with_reorder(stream):
    """Kare kendi imzasından SONRA gelse bile (sıra bozma) alarm verilmemeli (ilk sürümdeki hata)."""
    d, _, kg, frames, pkts = stream
    rx, shown = _run(kg, d, attacks.reorder(pkts, window=4), "verified")
    assert rx.stats.sig_alarms == 0 and rx.stats.frames_released == 60
    assert sorted(shown) == sorted(frames)


def test_no_false_alarm_with_frame_loss(stream):
    """Kare kaybı imza kaybı değildir: imzalar geldiyse alarm olmamalı, gelen kareler teslim edilmeli."""
    d, _, kg, frames, pkts = stream
    video_only_drop = [p for i, p in enumerate(pkts) if not (i % 7 == 3 and not p[3] & 0x02)]
    rx, shown = _run(kg, d, video_only_drop, "verified")
    assert rx.stats.sig_alarms == 0
    assert rx.stats.frames_released == rx.stats.frames_ok == len(shown) < 60


def test_alarm_classifies_selective_signature_drop(stream):
    """Yalnız imza paketleri silinmişse alarm 'seçici düşürme' olarak sınıflanır."""
    d, _, kg, _, pkts = stream
    rx, _ = _run(kg, d, attacks.drop_signatures(pkts), "immediate")
    assert rx.stats.sig_alarms == 1 and rx.stats.sig_alarms_selective == 1
    assert any("seçici" in e for e in rx.stats.events)


def test_alarm_with_channel_loss_not_called_selective(stream):
    """İmzalarla birlikte veri paketleri de kaybolmuşsa alarm kanal kaybı olarak işaretlenir."""
    d, _, kg, _, pkts = stream
    rx, _ = _run(kg, d, attacks.drop(attacks.drop_signatures(pkts), rate=0.2, seed=3), "immediate")
    assert rx.stats.sig_alarms >= 1 and rx.stats.sig_alarms_selective == 0
    assert any("kanal kaybı" in e for e in rx.stats.events)
