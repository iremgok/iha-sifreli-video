import os

import numpy as np
import pytest

from uavsec.experiments import crypto_metrics as cm
from uavsec.video.source import encode_jpeg, frames


@pytest.fixture(scope="module")
def img():
    return next(frames(None, 160, 90, limit=1))


def test_bit_change_basics():
    assert cm.bit_change_pct(b"\x00\x00", b"\x00\x00") == 0
    assert cm.bit_change_pct(b"\x00\x00", b"\xff\xff") == 100
    assert cm.bit_change_pct(b"\x00", b"\x01") == 12.5
    with pytest.raises(ValueError):
        cm.bit_change_pct(b"\x00", b"\x00\x00")


def test_flip_bit():
    assert cm.flip_bit(b"\x00\x00", 0) == b"\x80\x00"
    assert cm.flip_bit(b"\x00\x00", 15) == b"\x00\x01"


@pytest.mark.parametrize("fn,klen", [(cm.aes_gcm_bytes, 16), (cm.aes_gcm_bytes, 32), (cm.chacha20_bytes, 32)])
def test_key_avalanche_near_50(img, fn, klen):
    r = cm.key_avalanche(fn, encode_jpeg(img), os.urandom(klen), trials=16)
    assert 49.0 < r["mean_pct"] < 51.0 and r["invalid_keys"] == 0


def test_aes_ctr_image_key_avalanche(img):
    r = cm.key_avalanche(cm.aes_ctr_image, img, os.urandom(32), trials=8)
    assert 49.0 < r["mean_pct"] < 51.0


def test_stream_cipher_plaintext_avalanche_is_one_bit(img):
    """Akış şifresinde düz metnin 1 biti şifreli metnin yalnız 1 bitini değiştirir."""
    r = cm.plaintext_avalanche(cm.aes_ctr_image, img, os.urandom(32), trials=4)
    assert r["max_pct"] == pytest.approx(100 / (img.size * 8))


def test_chaotic_exponent_bits_give_invalid_keys(img):
    r = cm.key_avalanche(cm.chaotic_image, img, cm.CHAOTIC_KEY, bits=[1, 2, 60, 63])
    assert r["invalid_keys"] >= 1 and r["trials"] >= 1


def test_directional_correlation(img):
    res = cm.directional_correlation(img, cm.aes_ctr_image(os.urandom(32), img))
    assert set(res) == {"yatay", "dikey", "capraz"}
    for d in res.values():
        assert d["orijinal"] > 0.5 and abs(d["sifreli"]) < 0.05
    assert "yatay" in cm.correlation_report(res)


def test_plot_histograms_writes_png(img, tmp_path):
    out = tmp_path / "histogram.png"
    stats = cm.plot_histograms(img, cm.aes_ctr_image(os.urandom(32), img), out)
    assert out.exists() and out.stat().st_size > 10_000
    assert all(v["entropy"] > 7.9 for v in stats["sifreli"].values())
    assert not all(v["uniform_at_0_05"] for v in stats["orijinal"].values())


def test_histogram_stats_uniform_detects_flat():
    flat = np.tile(np.arange(256, dtype=np.uint8), 100).reshape(100, 256)
    s = cm.histogram_stats(flat)["gri"]
    assert s["chi2"] == 0 and s["uniform_at_0_05"] and s["entropy"] == pytest.approx(8.0)
