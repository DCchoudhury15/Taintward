"""Run the Python SDK detector on the shared fixture file.

Usage (from the repository root, with the Python SDK installed):

    .venv/bin/python packages/taintward-js/scripts/python-detect.py \
        packages/taintward-js/test/fixtures/detect-cases.json \
        packages/taintward-js/test/fixtures/python-expected.json

For each case it writes the spans the Python detector finds, with offsets
converted to UTF-16 units (what JavaScript string indexes use). Case texts are
stored XOR 0x5A then hex (``text_x``; plain base64 is not enough, GitHub
decodes it when scanning) and the output holds fingerprints, not
values, so fake secrets in the fixtures do not trip secret scanners. Entity
types the TypeScript SDK does not detect (names and places from NER) are
listed separately under "out_of_scope".
"""

import json
import sys

from taintward.sdk import detect

JS_TYPES = {
    "US_SSN", "EMAIL_ADDRESS", "PHONE_NUMBER", "CREDIT_CARD", "IBAN_CODE", "IP_ADDRESS",
    "MAC_ADDRESS", "UK_NHS", "US_ITIN", "US_DRIVER_LICENSE", "CRYPTO",
    "AWS_ACCESS_KEY", "GITHUB_TOKEN", "GENERIC_API_KEY", "JWT", "PRIVATE_KEY",
    "STREET_ADDRESS",
    # national ids and ids after an id word (recognizers_intl.py)
    "IN_AADHAAR", "IN_PAN", "IT_FISCAL_CODE", "ES_NIF", "ES_NIE", "FR_NIR", "CH_AHV",
    "UK_NINO", "ID_NUMBER",
}


def u16(text: str, i: int) -> int:
    return len(text[:i].encode("utf-16-le")) // 2


def main() -> None:
    src, dst = sys.argv[1], sys.argv[2]
    with open(src, encoding="utf-8") as f:
        cases = json.load(f)
    health = detect.health()
    out = {"python_detector_mode": health["mode"], "cases": {}}
    for case in cases:
        text, key = bytes(b ^ 0x5A for b in bytes.fromhex(case["text_x"])).decode("utf-8"), case.get("key", "")
        dets = detect._analyze([(text, key)], 0.5)[0] if text else []
        spans, other = [], []
        for d in dets:
            item = {
                "type": d.entity_type,
                "start": u16(text, d.start),
                "end": u16(text, d.end),
                "fingerprint": d.fingerprint,
            }
            (spans if d.entity_type in JS_TYPES else other).append(item)
        out["cases"][case["id"]] = {"spans": spans, "out_of_scope": other}
    with open(dst, "w", encoding="utf-8") as f:
        json.dump(out, f, indent=1, ensure_ascii=False)
        f.write("\n")
    print(f"python detector mode: {health['mode']}; wrote {len(cases)} cases to {dst}")


if __name__ == "__main__":
    main()
