"""İHA video dosyalarını AES-256-GCM ile şifreler ve çözer."""

import argparse
from getpass import getpass
from hashlib import scrypt
import os
from pathlib import Path
import tempfile

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


MAGIC = b"IHAVID\x01"
SALT_SIZE = 16
NONCE_SIZE = 12
TAG_SIZE = 16
HEADER_SIZE = len(MAGIC) + SALT_SIZE + NONCE_SIZE
CHUNK_SIZE = 1024 * 1024
MAX_VIDEO_SIZE = (1 << 36) - 32


def derive_key(password, salt):
    """Paroladan anahtar (scrypt, ≈128 MiB bellek): parola tahminini pahalılaştırır."""
    return scrypt(password.encode("utf-8"), salt=salt, n=1 << 17, r=8,
                  p=1, dklen=32, maxmem=256 * 1024 * 1024)


def file_key(master, salt, context):
    """Ana anahtardan dosyaya özgü anahtar (HKDF). Parola işi (scrypt) bir kez yapılır."""
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=salt,
                info=b"IHAVID dosya anahtari|" + context).derive(master)


def transform(source, destination, password, decrypt, *, master=None, context=b""):
    """Tek dosyayı şifreler/çözer.

    master verilmezse anahtar paroladan (scrypt) türetilir: tek dosya modu.
    master verilirse (segment modu) anahtar HKDF(master, salt, context) olur ve context ayrıca
    AAD'ye eklenir. context segmentin sıra numarasını taşır: segmentlerin yerini değiştirmek
    veya bir segmenti başka bir numarayla çözmeye çalışmak etiket hatası verir.
    """
    with source.open("rb") as video:
        size = os.fstat(video.fileno()).st_size
        if decrypt:
            header = video.read(HEADER_SIZE)
            if not header.startswith(MAGIC) or size < HEADER_SIZE + TAG_SIZE:
                raise ValueError("Şifreli dosya biçimi geçersiz.")
            video.seek(-TAG_SIZE, os.SEEK_END)
            tag = video.read(TAG_SIZE)
            video.seek(HEADER_SIZE)
            remaining = size - HEADER_SIZE - TAG_SIZE
        else:
            header = MAGIC + os.urandom(SALT_SIZE + NONCE_SIZE)
            tag = None
            remaining = size

        if remaining > MAX_VIDEO_SIZE:
            raise ValueError("Dosya AES-GCM boyut sınırını aşıyor.")

        salt = header[len(MAGIC):len(MAGIC) + SALT_SIZE]
        nonce = header[-NONCE_SIZE:]
        key = derive_key(password, salt) if master is None else file_key(master, salt, context)
        cipher = Cipher(algorithms.AES(key), modes.GCM(nonce, tag))
        engine = cipher.decryptor() if decrypt else cipher.encryptor()
        engine.authenticate_additional_data(header + context)

        # Çözülen baytlar etiket doğrulanana dek yalnız geçici dosyada durur; etiket hatalıysa
        # geçici klasör silinir ve hedefe hiçbir şey yazılmaz.
        with tempfile.TemporaryDirectory(dir=destination.parent) as directory:
            temporary = Path(directory) / "video.tmp"
            with temporary.open("wb") as output:
                if not decrypt:
                    output.write(header)
                while remaining:
                    chunk = video.read(min(CHUNK_SIZE, remaining))
                    if not chunk:
                        raise ValueError("Kaynak dosya işlem sırasında kısaldı.")
                    output.write(engine.update(chunk))
                    remaining -= len(chunk)
                if os.fstat(video.fileno()).st_size != size:
                    raise ValueError("Kaynak dosyanın boyutu işlem sırasında değişti.")
                output.write(engine.finalize())
                if not decrypt:
                    output.write(engine.tag)

            # Başka bir işlem hedefi oluşturmuşsa mevcut dosyayı koru.
            if os.name == "nt":
                temporary.rename(destination)
            else:
                os.link(temporary, destination)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("islem", choices=["sifrele", "coz"])
    parser.add_argument("kaynak", type=Path)
    parser.add_argument("hedef", type=Path)
    args = parser.parse_args()
    decrypt = args.islem == "coz"

    try:
        destination = args.hedef.absolute()
        if not args.kaynak.is_file():
            raise ValueError(f"Kaynak dosya bulunamadı: {args.kaynak}")
        if os.path.lexists(destination):
            raise ValueError(f"Hedef zaten var: {destination}")
        if not destination.parent.is_dir():
            raise ValueError(f"Hedef klasörü bulunamadı: {destination.parent}")
        password = getpass("Parola: ")
        if not password:
            raise ValueError("Parola boş olamaz.")
        if not decrypt and password != getpass("Parolayı tekrar girin: "):
            raise ValueError("Parolalar eşleşmiyor.")
        transform(args.kaynak, destination, password, decrypt)
    except InvalidTag:
        parser.exit(1, "Hata: Parola yanlış veya şifreli dosya değiştirilmiş.\n")
    except (OSError, ValueError, EOFError) as error:
        parser.exit(1, f"Hata: {error}\n")
    except KeyboardInterrupt:
        parser.exit(130, "\nİşlem iptal edildi.\n")

    print(f"Dosya kaydedildi: {destination}")


if __name__ == "__main__":
    main()
