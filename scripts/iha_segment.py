"""İHA videosunu MP4 olarak hazırlar veya segmentlere ayırıp şifreler."""

import argparse
from getpass import getpass
from hashlib import file_digest
import json
import math
import os
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory

from cryptography.exceptions import InvalidTag

from iha_video_sifrele import transform


MP4_ENCODING = (
    "-map", "0:v:0", "-map", "0:a:0?",
    "-c:v", "libx264", "-preset", "fast", "-crf", 18,
    "-pix_fmt", "yuv420p", "-vf", "pad=ceil(iw/2)*2:ceil(ih/2)*2",
    "-c:a", "aac",
)


def digest(path):
    with path.open("rb") as stream:
        return file_digest(stream, "sha256").hexdigest()


def ffmpeg(*arguments):
    executable = shutil.which("ffmpeg")
    if executable is None:
        from imageio_ffmpeg import get_ffmpeg_exe

        executable = get_ffmpeg_exe()
    subprocess.run(
        [executable, "-hide_banner", "-loglevel", "error", "-nostdin",
         *map(str, arguments)],
        check=True,
    )


def prepare_video(source, target):
    if target.suffix.lower() != ".mp4":
        raise ValueError("Hazırlanan dosyanın uzantısı .mp4 olmalı.")
    with TemporaryDirectory(dir=target.parent) as folder:
        temporary = Path(folder) / "video.mp4"
        ffmpeg("-i", source.absolute(), *MP4_ENCODING, "-movflags", "+faststart", temporary)
        if os.name == "nt":
            temporary.rename(target)
        else:
            os.link(temporary, target)


def split_video(source, work, seconds):
    ffmpeg(
        "-i", source.absolute(), *MP4_ENCODING,
        "-flags", "+cgop", "-sc_threshold", 0,
        "-force_key_frames", f"expr:gte(t,n_forced*{seconds})",
        "-f", "segment", "-segment_time", seconds,
        "-reset_timestamps", 1, work / "segment-%06d.mp4",
    )
    segments = sorted(work.glob("segment-*.mp4"))
    if not segments:
        raise ValueError("Videodan segment oluşturulamadı.")
    return segments


def encrypt(source, staging, work, password, seconds):
    checksums = []
    for segment in split_video(source, work, seconds):
        encrypted = staging / segment.with_suffix(".enc").name
        transform(segment, encrypted, password, decrypt=False)
        checksums.append(digest(encrypted))
        segment.unlink()
    manifest = work / "manifest-source.json"
    manifest.write_text(json.dumps(checksums), encoding="utf-8")
    transform(manifest, staging / "manifest.enc", password, decrypt=False)
    return len(checksums)


def decrypt(source, staging, work, password, index):
    manifest = work / "manifest.json"
    transform(source / "manifest.enc", manifest, password, decrypt=True)
    checksums = json.loads(manifest.read_text(encoding="utf-8"))
    manifest.unlink()
    if index is not None and not 0 <= index < len(checksums):
        raise ValueError(f"Segment numarası 0–{len(checksums) - 1} aralığında olmalı.")
    indices = range(len(checksums)) if index is None else [index]
    for number in indices:
        name = f"segment-{number:06d}"
        encrypted = source / f"{name}.enc"
        if digest(encrypted) != checksums[number]:
            raise ValueError(f"Segment değiştirilmiş veya yanlış sırada: {name}")
        output = staging / f"{name}.mp4"
        transform(encrypted, output, password, decrypt=True)
        if digest(encrypted) != checksums[number]:
            raise ValueError(f"Segment işlem sırasında değişti: {name}")
    return len(indices)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="operation", required=True)
    prepare = commands.add_parser("hazirla", help="Bir video kaydını H.264 MP4'e dönüştür")
    prepare.add_argument("kaynak", type=Path)
    prepare.add_argument("hedef", type=Path, help="Yeni MP4 dosyası")
    for operation in ("sifrele", "coz"):
        command = commands.add_parser(operation)
        command.add_argument("kaynak", type=Path)
        command.add_argument("hedef", type=Path, help="Yeni çıktı klasörü")
        if operation == "sifrele":
            command.add_argument("--saniye", type=float, default=5)
        else:
            command.add_argument("--segment", type=int, help="Tek segmenti çöz (ilk segment 0)")
    args = parser.parse_args()
    encrypting = args.operation == "sifrele"
    target = args.hedef.absolute()
    try:
        if target.exists() or target.is_symlink():
            raise ValueError(f"Hedef zaten var: {target}")
        if args.operation == "hazirla":
            if not args.kaynak.is_file():
                raise ValueError(f"Video bulunamadı: {args.kaynak}")
            prepare_video(args.kaynak, target)
            print(f"MP4 kaydedildi: {target}")
            return
        if encrypting:
            if not args.kaynak.is_file():
                raise ValueError(f"Video bulunamadı: {args.kaynak}")
            if not math.isfinite(args.saniye) or args.saniye < 1:
                raise ValueError("Segment süresi en az 1 saniye olmalı.")
        elif not args.kaynak.is_dir():
            raise ValueError(f"Şifreli segment klasörü bulunamadı: {args.kaynak}")
        password = getpass("Parola: ")
        if not password:
            raise ValueError("Parola boş olamaz.")
        if encrypting and password != getpass("Parolayı tekrar girin: "):
            raise ValueError("Parolalar eşleşmiyor.")

        with TemporaryDirectory(dir=target.parent) as folder:
            work = Path(folder)
            staging = work / "sonuc"
            staging.mkdir()
            if encrypting:
                count = encrypt(args.kaynak, staging, work, password, args.saniye)
            else:
                count = decrypt(args.kaynak, staging, work, password, args.segment)
            if target.exists() or target.is_symlink():
                raise ValueError(f"Hedef klasör zaten var: {target}")
            staging.rename(target)
    except InvalidTag:
        parser.exit(1, "Hata: Parola yanlış veya şifreli veri değiştirilmiş.\n")
    except (OSError, ValueError, subprocess.CalledProcessError, ImportError, EOFError) as error:
        parser.exit(1, f"Hata: {error}\n")
    except KeyboardInterrupt:
        parser.exit(130, "\nİşlem iptal edildi.\n")
    print(f"{count} segment kaydedildi: {target}")


if __name__ == "__main__":
    main()
