"""Kayıtlı video için segment bazlı şifreleme (scripts/iha_segment.py) testleri.

FFmpeg gerektirmemesi için segmentler rastgele baytlı dosyalarla taklit edilir; şifreleme katmanı
dosya içeriğinden bağımsızdır.
"""
import os
import shutil
import sys
from pathlib import Path

import pytest
from cryptography.exceptions import InvalidTag

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

import iha_segment as S  # noqa: E402
import iha_video_sifrele as V  # noqa: E402

PASSWORD = "deneme-parolasi"


@pytest.fixture(autouse=True)
def fast_kdf(monkeypatch):
    """Testlerde scrypt'i hafiflet (biçim ve bütünlük mantığı aynı kalır)."""
    from hashlib import scrypt
    monkeypatch.setattr(S, "derive_key", lambda pw, salt: scrypt(pw.encode(), salt=salt, n=1 << 10,
                                                                 r=8, p=1, dklen=32))


def _segments(work: Path, n=3):
    out = []
    for i in range(n):
        p = work / f"src-{i}.mp4"
        p.write_bytes(os.urandom(5000 + 777 * i))
        out.append(p)
    return out


def _encrypt(tmp_path, n=3):
    work, staging = tmp_path / "work", tmp_path / "enc"
    work.mkdir()
    staging.mkdir()
    segs = _segments(work, n)
    originals = [p.read_bytes() for p in segs]
    assert S.encrypt_segments(segs, staging, work, PASSWORD) == n
    return staging, originals


def _decrypt(tmp_path, staging, password=PASSWORD, index=None, name="dec"):
    work, out = tmp_path / f"w-{name}", tmp_path / name
    work.mkdir()
    out.mkdir()
    S.decrypt(staging, out, work, password, index)
    return out


def test_roundtrip_bit_exact(tmp_path):
    staging, originals = _encrypt(tmp_path)
    out = _decrypt(tmp_path, staging)
    assert [(out / f"segment-{i:06d}.mp4").read_bytes() for i in range(3)] == originals


def test_single_segment(tmp_path):
    staging, originals = _encrypt(tmp_path)
    out = _decrypt(tmp_path, staging, index=1)
    assert (out / "segment-000001.mp4").read_bytes() == originals[1]
    assert not (out / "segment-000000.mp4").exists()


def test_wrong_password_rejected(tmp_path):
    staging, _ = _encrypt(tmp_path)
    with pytest.raises(InvalidTag):
        _decrypt(tmp_path, staging, password="yanlis")


def test_swapped_segments_rejected(tmp_path):
    """Segment dosyalarının yeri değiştirilirse (manifest atlatılsa bile) etiket hatası."""
    staging, _ = _encrypt(tmp_path)
    a, b = staging / "segment-000000.enc", staging / "segment-000001.enc"
    master = S.master_key(PASSWORD, (staging / S.SALT_FILE).read_bytes())
    with pytest.raises(InvalidTag):
        V.transform(b, tmp_path / "x.mp4", None, decrypt=True, master=master, context=S.segment_context(0))
    tmp = staging / "t"
    a.rename(tmp)
    b.rename(a)
    tmp.rename(b)
    with pytest.raises(ValueError, match="yanlış sırada"):
        _decrypt(tmp_path, staging)


def test_tampered_byte_and_truncation_rejected(tmp_path):
    staging, _ = _encrypt(tmp_path)
    master = S.master_key(PASSWORD, (staging / S.SALT_FILE).read_bytes())
    seg = staging / "segment-000002.enc"
    data = bytearray(seg.read_bytes())
    data[V.HEADER_SIZE + 10] ^= 1
    bad = tmp_path / "bad.enc"
    bad.write_bytes(bytes(data))
    with pytest.raises(InvalidTag):
        V.transform(bad, tmp_path / "y.mp4", None, decrypt=True, master=master, context=S.segment_context(2))
    assert not (tmp_path / "y.mp4").exists()                    # doğrulanmamış açık metin bırakılmaz
    seg.write_bytes(seg.read_bytes()[:-1])
    with pytest.raises(ValueError, match="değiştirilmiş"):
        _decrypt(tmp_path, staging)


def test_missing_and_extra_segments_detected(tmp_path):
    staging, _ = _encrypt(tmp_path)
    extra = staging / "segment-000003.enc"
    shutil.copy(staging / "segment-000000.enc", extra)
    with pytest.raises(ValueError, match="Manifestte olmayan"):
        _decrypt(tmp_path, staging, name="d1")
    extra.unlink()
    (staging / "segment-000002.enc").unlink()
    with pytest.raises(ValueError, match="eksik"):
        _decrypt(tmp_path, staging, name="d2")


def test_measurement_checks(tmp_path, monkeypatch):
    import iha_olcum as O
    monkeypatch.setattr(O, "master_key", S.derive_key)
    work = tmp_path / "m"
    work.mkdir()
    res = O.measure_segments(_segments(work, 2), work)
    assert res["segment_count"] == 2 and all(res["checks"].values())
    assert res["first_segment_sample"]["ciphertext"]["entropy_bits_per_byte"] > 7.9


def test_single_file_mode_still_works(tmp_path):
    src = tmp_path / "a.mp4"
    src.write_bytes(os.urandom(3000))
    from hashlib import scrypt
    V_derive = V.derive_key
    V.derive_key = lambda pw, salt: scrypt(pw.encode(), salt=salt, n=1 << 10, r=8, p=1, dklen=32)
    try:
        V.transform(src, tmp_path / "a.enc", PASSWORD, decrypt=False)
        V.transform(tmp_path / "a.enc", tmp_path / "b.mp4", PASSWORD, decrypt=True)
    finally:
        V.derive_key = V_derive
    assert (tmp_path / "b.mp4").read_bytes() == src.read_bytes()
