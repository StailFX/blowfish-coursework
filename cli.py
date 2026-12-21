"""Командная строка для учебного файлового формата BF02."""

import argparse
import os
from pathlib import Path
import secrets
from tempfile import TemporaryDirectory

from file_crypto import decrypt_file, encrypt_file


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    keygen = commands.add_parser("keygen", help="создать ключ длиной 32 байта")
    keygen.add_argument("target", type=Path, help="новый файл ключа")
    for action, help_text in (("encrypt", "зашифровать"), ("decrypt", "расшифровать")):
        command = commands.add_parser(action, help=help_text)
        command.add_argument("source", type=Path, help="исходный файл")
        command.add_argument("target", type=Path, help="новый файл результата")
        command.add_argument("--key", type=Path, required=True, help="файл ключа")

    args = parser.parse_args()
    try:
        # Публикуем готовый файл одной операцией без замены существующего пути.
        with TemporaryDirectory(dir=args.target.parent) as directory:
            result = Path(directory) / "result"
            if args.action == "keygen":
                result.write_bytes(secrets.token_bytes(32))
            else:
                key = args.key.read_bytes()
                if len(key) != 32:
                    parser.error("файл ключа должен содержать ровно 32 байта")
                process = encrypt_file if args.action == "encrypt" else decrypt_file
                process(args.source, result, key)
            result.chmod(0o600)
            os.link(result, args.target)
    except FileExistsError:
        parser.error(f"файл уже существует — {args.target}")
    except (OSError, ValueError) as error:
        parser.error(str(error))
    print(f"Создан файл {args.target}")


if __name__ == "__main__":
    main()
