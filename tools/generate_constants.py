"""Generate Python Blowfish constants from Bruce Schneier's published C table."""

from pathlib import Path
import re
from urllib.request import urlopen


SOURCE_URL = "https://www.schneier.com/wp-content/uploads/2015/12/constants-2.txt"
OUTPUT = Path(__file__).resolve().parents[1] / "blowfish_constants.py"


def main() -> None:
    source = urlopen(SOURCE_URL, timeout=30).read().decode("ascii")
    arrays = {}
    for name in ("sbox0", "sbox1", "sbox2", "sbox3", "parray"):
        match = re.search(rf"unsigned long {name}\[\]\s*=\s*\{{(.*?)\}};", source, re.S)
        if not match:
            raise RuntimeError(f"Array {name} was not found in {SOURCE_URL}")
        arrays[name] = [
            int(value, 16)
            for value in re.findall(r"0x([0-9a-fA-F]+)L?", match.group(1))
        ]

    if len(arrays["parray"]) != 18:
        raise RuntimeError("Expected 18 P-array words")
    if any(len(arrays[name]) != 256 for name in ("sbox0", "sbox1", "sbox2", "sbox3")):
        raise RuntimeError("Expected 256 words in every S-box")

    lines = [
        '"""Initial Blowfish P-array and S-boxes derived from hexadecimal digits of pi.',
        "",
        f"Generated from {SOURCE_URL}",
        '"""',
        "",
    ]
    for output_name, source_name in (
        ("P_INIT", "parray"),
        ("S0_INIT", "sbox0"),
        ("S1_INIT", "sbox1"),
        ("S2_INIT", "sbox2"),
        ("S3_INIT", "sbox3"),
    ):
        lines.append(f"{output_name} = (")
        values = arrays[source_name]
        for start in range(0, len(values), 6):
            chunk = ", ".join(f"0x{value:08X}" for value in values[start : start + 6])
            lines.append(f"    {chunk},")
        lines.extend((")", ""))

    OUTPUT.write_text("\n".join(lines), encoding="utf-8")
    print(f"Wrote {OUTPUT}")


if __name__ == "__main__":
    main()
