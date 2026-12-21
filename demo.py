"""Run reproducible file and integrity checks in a temporary directory."""

import argparse
import base64
import hashlib
import io
import json
from pathlib import Path
import secrets
from tempfile import TemporaryDirectory
from time import perf_counter
from zipfile import ZipFile, ZipInfo

from file_crypto import decrypt_file, encrypt_file


def samples() -> dict[str, bytes]:
    note = "Проверка целостности файла.\n".encode("utf-8")
    archive = io.BytesIO()
    with ZipFile(archive, "w") as bundle:
        bundle.writestr(ZipInfo("note.txt", (2026, 1, 1, 0, 0, 0)), note)
    return {
        "empty.bin": b"",
        "block.bin": bytes(range(8)),
        "note.txt": note,
        "pixel.png": base64.b64decode(
            "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk"
            "+A8AAQUBAScY42YAAAAASUVORK5CYII="
        ),
        "docs.zip": archive.getvalue(),
    }


def round_trip(source: Path, key: bytes) -> dict:
    encrypted = source.with_suffix(".bf")
    restored = source.with_suffix(".out")
    start = perf_counter()
    encrypt_file(source, encrypted, key)
    middle = perf_counter()
    decrypt_file(encrypted, restored, key)
    end = perf_counter()

    before = source.read_bytes()
    after = restored.read_bytes()
    digest = hashlib.sha256(before).hexdigest()
    restored_digest = hashlib.sha256(after).hexdigest()
    if before != after or digest != restored_digest:
        raise RuntimeError(f"{source.name}: данные после расшифрования отличаются")
    return {
        "name": source.name,
        "original": len(before),
        "encrypted": encrypted.stat().st_size,
        "restored": len(after),
        "sha256": digest,
        "restored_sha256": restored_digest,
        "equal": before == after,
        "encrypt_ms": round((middle - start) * 1000, 2),
        "decrypt_ms": round((end - middle) * 1000, 2),
    }


def check_integrity(folder: Path, key: bytes) -> dict:
    original = (folder / "note.bf").read_bytes()
    offset = 12  # BF02 marker and IV precede the ciphertext.
    modified = bytearray(original)
    modified[offset] ^= 1
    damaged = folder / "damaged.bf"
    damaged.write_bytes(modified)
    changed = sum(a != b for a, b in zip(original, damaged.read_bytes()))
    output = folder / "damaged.out"
    try:
        decrypt_file(damaged, output, key)
    except ValueError as exc:
        error = str(exc)
        if error != "integrity check failed":
            raise
    else:
        raise RuntimeError("Изменение шифртекста не обнаружено")
    if changed != 1 or output.exists():
        raise RuntimeError("Нарушены условия проверки целостности")
    return {
        "file": "note.txt",
        "offset": offset,
        "changed_bytes": changed,
        "error": error,
        "output_created": output.exists(),
    }


def show_files(rows: list[dict]) -> None:
    print("Размеры файлов в байтах")
    print("Файл          Вход    BF02   Выход    Байты    SHA-256")
    for row in rows:
        print(
            f"{row['name']:<11} {row['original']:>6} {row['encrypted']:>7}"
            f" {row['restored']:>7}    равны    совпал"
        )


def show_integrity(result: dict) -> None:
    print(f"Исходный файл {result['file']} восстановлен без изменений.")
    print(f"Изменено байтов в шифртексте — {result['changed_bytes']}.")
    print(f"Смещение от начала контейнера — {result['offset']} байт.")
    print(f"Ошибка при чтении копии — {result['error']}")
    print("Расшифрование остановлено. Выходной файл не создан.")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--files", action="store_true", help="показать сравнение файлов")
    mode.add_argument(
        "--integrity", action="store_true", help="проверить изменение байта"
    )
    mode.add_argument(
        "--json", action="store_true", help="вывести все измерения в JSON"
    )
    args = parser.parse_args()
    key = secrets.token_bytes(32)
    rows = []
    with TemporaryDirectory() as tmp:
        folder = Path(tmp)
        for name, data in samples().items():
            if args.integrity and name != "note.txt":
                continue
            source = folder / name
            source.write_bytes(data)
            rows.append(round_trip(source, key))
        if not args.files:
            tamper = check_integrity(folder, key)

    if args.json:
        print(json.dumps({"files": rows, "tamper": tamper}, indent=2))
    else:
        if not args.integrity:
            show_files(rows)
        if not args.files:
            show_integrity(tamper)


if __name__ == "__main__":
    main()
