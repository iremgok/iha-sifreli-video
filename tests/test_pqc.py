"""
Kuantum Sonrasi Kriptografi (PQC / Kyber-768) Birim Testleri.

Bu testler:
1. NIST FIPS 203 standart boyutlarini (1184 B PK, 1088 B CT, 32 B SS),
2. Kyber-768 KEM kapsulleme ve cozme dogrulugunu,
3. Bozulan sifreli metnin (ciphertext) reddedildigini,
4. IHA ve YKI arasinda Hibrit (X25519 + Kyber-768) oturum anahtarinin
   kusursuz sekilde ayni uretildigini,
5. Araya giren sahte bir saldirganin (MITM) imza kontrolune takildigini,
6. Uretilen kuantum dayanikli anahtarin AEAD (AES-256-GCM) ile video
   karelerini basariyla sifreleyip cozebildigini dogrular.
"""
import pytest
from cryptography.exceptions import InvalidSignature

from uavsec.crypto.aead import FrameCipher
from uavsec.crypto.keys import (
    derive_hybrid_session,
    make_hybrid_drone_hello,
    make_hybrid_gcs_hello,
    new_identity,
)
from uavsec.crypto.pqc import (
    KYBER768_CIPHERTEXT_SIZE,
    KYBER768_PUBLIC_KEY_SIZE,
    KYBER768_SEED_SIZE,
    KYBER768_SHARED_SECRET_SIZE,
    Kyber768,
)
from uavsec.transport.packet import FLAG_VIDEO


def test_kyber768_standard_key_sizes():
    """NIST standart anahtar ve kapsul boyutlarinin kontrolu."""
    kp = Kyber768.keygen()
    assert len(kp.public_key) == KYBER768_PUBLIC_KEY_SIZE   # 1184 bayt
    assert len(kp.secret_key) == KYBER768_SEED_SIZE         # 64 bayt FIPS 203 tohumu (d || z)

    enc = Kyber768.encaps(kp.public_key)
    assert len(enc.ciphertext) == KYBER768_CIPHERTEXT_SIZE  # 1088 bayt
    assert len(enc.shared_secret) == KYBER768_SHARED_SECRET_SIZE  # 32 bayt


def test_kyber768_encaps_decaps_matches():
    """Kapsullenen sir ile cozulmus sirrin birebir eslesme testi."""
    kp = Kyber768.keygen()
    enc = Kyber768.encaps(kp.public_key)
    decrypted_secret = Kyber768.decaps(kp.secret_key, enc.ciphertext)
    assert decrypted_secret == enc.shared_secret


def test_kyber768_tampered_ciphertext_rejected():
    """Bozulmus kapsulun dogru sirri vermediginin testi (yan kanal korumasi)."""
    kp = Kyber768.keygen()
    enc = Kyber768.encaps(kp.public_key)

    # Kapsulun 1 baytini degistir
    tampered_ct = bytearray(enc.ciphertext)
    tampered_ct[10] ^= 0xFF

    decrypted = Kyber768.decaps(kp.secret_key, bytes(tampered_ct))
    assert decrypted != enc.shared_secret


def test_hybrid_handshake_session_keys_agree():
    """IHA ve YKI hibrit el sikismasi sonucunda AYNI oturum anahtarinda bulusmali."""
    # 1. Taraf kimliklerini olustur (Ed25519)
    drone_id = new_identity()
    gcs_id = new_identity()

    # 2. IHA: Hello paketi gonderir (X25519 + Kyber-768 PK)
    drone_hello = make_hybrid_drone_hello(drone_id)

    # 3. YKI: IHA'nin Kyber acik anahtariyla kapsul olusturur
    gcs_hello = make_hybrid_gcs_hello(gcs_id, drone_hello.kyber_payload)

    # 4. Her iki taraf kendi oturum anahtarlarini turetir
    kd = derive_hybrid_session(
        mine=drone_hello,
        peer_x_pub=gcs_hello.eph_public,
        peer_sig=gcs_hello.signature,
        peer_kyber_payload=gcs_hello.kyber_payload,
        peer_identity=gcs_id.public_key(),
        role="drone",
    )
    kg = derive_hybrid_session(
        mine=gcs_hello,
        peer_x_pub=drone_hello.eph_public,
        peer_sig=drone_hello.signature,
        peer_kyber_payload=drone_hello.kyber_payload,
        peer_identity=drone_id.public_key(),
        role="gcs",
    )

    # 5. Her iki taraf ayni anahtarlarda anlasmis olmali
    assert kd.enc_key == kg.enc_key
    assert kd.nonce_salt == kg.nonce_salt
    assert kd.session_id == kg.session_id


def test_hybrid_handshake_mitm_rejected():
    """Araya giren sahte bir saldirgan (Mallory) imzayi taklit edememeli."""
    drone_id = new_identity()
    gcs_id = new_identity()
    mallory_id = new_identity()

    drone_hello = make_hybrid_drone_hello(drone_id)
    # Mallory sahte GCS gibi araya giriyor
    fake_gcs_hello = make_hybrid_gcs_hello(mallory_id, drone_hello.kyber_payload)

    # IHA, sahte paketi gercek GCS kimligiyle dogrulamaya calisinca reddetmeli
    with pytest.raises(InvalidSignature):
        derive_hybrid_session(
            mine=drone_hello,
            peer_x_pub=fake_gcs_hello.eph_public,
            peer_sig=fake_gcs_hello.signature,
            peer_kyber_payload=fake_gcs_hello.kyber_payload,
            peer_identity=gcs_id.public_key(),
            role="drone",
        )


def test_hybrid_session_encrypts_and_decrypts_frame():
    """Hibrit oturum anahtari gercek bir video karesini sifreleyip cozebilmeli."""
    drone_id, gcs_id = new_identity(), new_identity()
    d_hello = make_hybrid_drone_hello(drone_id)
    g_hello = make_hybrid_gcs_hello(gcs_id, d_hello.kyber_payload)

    kd = derive_hybrid_session(d_hello, g_hello.eph_public, g_hello.signature,
                               g_hello.kyber_payload, gcs_id.public_key(), "drone")
    kg = derive_hybrid_session(g_hello, d_hello.eph_public, d_hello.signature,
                               d_hello.kyber_payload, drone_id.public_key(), "gcs")

    frame_payload = b"ORNEK_IHA_VIDEO_KARESI_12345"
    sealed_pkt = FrameCipher(kd, "aes-256-gcm").seal(0, 1000, FLAG_VIDEO, frame_payload)

    hdr, decrypted_payload = FrameCipher(kg, "aes-256-gcm").open(sealed_pkt)
    assert decrypted_payload == frame_payload

def test_is_real_mlkem_interoperable_with_reference():
    """Gerçek ML-KEM mi? Bizim kapsülümüz cryptography/OpenSSL'in FIPS 203 gerçeklemesiyle açılabilmeli.
    (İlk sürüm X448 tabanlı bir taklitti ve bu testi geçemezdi.)"""
    from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey

    ref_sk = MLKEM768PrivateKey.generate()
    enc = Kyber768.encaps(ref_sk.public_key().public_bytes_raw())
    assert ref_sk.decapsulate(enc.ciphertext) == enc.shared_secret

    kp = Kyber768.keygen()
    ss, ct = MLKEM768PrivateKey.from_seed_bytes(kp.secret_key).public_key().encapsulate()
    assert Kyber768.decaps(kp.secret_key, ct) == ss


def test_hybrid_tampered_capsule_breaks_agreement():
    """Kapsül yolda değiştirilirse (imza kontrolünden önce) ML-KEM örtük ret uygular, anahtarlar eşleşmez."""
    drone_id, gcs_id = new_identity(), new_identity()
    d_hello = make_hybrid_drone_hello(drone_id)
    g_hello = make_hybrid_gcs_hello(gcs_id, d_hello.kyber_payload)
    bad_ct = bytearray(g_hello.kyber_payload)
    bad_ct[100] ^= 1
    with pytest.raises(InvalidSignature):           # önce imza yakalar
        derive_hybrid_session(d_hello, g_hello.eph_public, g_hello.signature, bytes(bad_ct),
                              gcs_id.public_key(), "drone")
