"""Names under JSON keys, on outside labeled data.

spaCy finds a name by the words around it, and a value on its own in a JSON
payload has none. taintward/sdk/_names.py uses the key instead. This script
measures both sides of that:

* names found: real labeled names (ai4privacy full names, given names and
  surnames in 8 languages, gretel "name" spans) put under person keys
  (``first_name``, ``customer``, ``assignee``, a plain ``name`` with an
  ``email`` or ``date_of_birth`` next to it, ...),
* values flagged that are not names: labeled company names (gretel),
  city names (ai4privacy), and hand-written product names and well-known
  companies and cities, under the same keys and under other keys.

Each case is a table of rows such as ``{"id": 1001, "customer": <value>,
"status": "active", "created": "2024-03-12"}``, detected with
``detect_leaves`` with the key rule on and off (``set_key_names``). A value
counts as found / flagged when any sensitive detection overlaps it.

The pools are split in two halves: the rule was tuned on ``--split dev``
and is reported on ``--split test``. Result files hold only rates, never
dataset text.

Usage:

    python bench/external/download.py
    python bench/external/run_key_names.py [--split test] [--out-dir bench/results]
"""

from __future__ import annotations

import argparse
import json
import random
import sys
import time
import unicodedata
import zlib
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(HERE))

import download  # noqa: E402
from run_external import load_ai4privacy, load_gretel  # noqa: E402

from taintward.sdk import detect  # noqa: E402

# Hand-written values that are not people. Not from a dataset.
PRODUCTS = [
    "Premium Plan", "Basic Plan", "Pro Plan", "Enterprise Plan", "Free Trial", "Gold Tier",
    "Silver Tier", "Blue Widget", "Red Widget", "Wireless Mouse", "Mechanical Keyboard",
    "Standing Desk", "Coffee Maker", "Running Shoes", "Leather Wallet", "Travel Backpack",
    "Noise Cancelling Headphones", "Smart Watch", "Desk Lamp", "Water Bottle", "Yoga Mat",
    "Office Chair", "Phone Case", "Gift Card", "Annual Subscription", "Monthly Subscription",
    "Express Shipping", "Standard Shipping", "Extended Warranty", "Starter Kit", "Project Phoenix",
    "Project Atlas", "Operation Sunrise", "Data Platform", "Search Infrastructure",
    "Mobile App Redesign", "Holiday Campaign", "Spring Sale", "Black Friday", "Cyber Monday",
    "Customer Success", "Platform Team", "Sales Team", "Support Queue", "Billing Team",
    "Security Team", "Growth Team", "Marketing", "Engineering", "Finance", "Legal", "Unassigned",
    "Nobody", "Unknown", "Not Set", "Default", "Test User", "Guest", "Anonymous", "Administrator",
    "System", "Bot", "North Region", "West Coast", "Main Warehouse", "Berlin Office",
    "London Office", "Head Office", "Downtown Branch", "Quarterly Report", "Annual Review",
    "Weekly Sync", "Board Meeting", "Onboarding Checklist", "Release Notes", "Invoice Template",
    "Golden Gate Bridge", "Central Park", "Mount Everest", "Pacific Ocean", "Amazon River",
    "Sahara Desert",
]
# Well-known companies (many named after their founders) and cities: the
# hardest values for a rule that looks at the value's shape.
FAMOUS = [
    "Goldman Sachs", "Deutsche Telekom", "Morgan Stanley", "Wells Fargo", "Credit Suisse",
    "Air France", "Lufthansa Cargo", "Procter Gamble", "Johnson Controls", "Siemens Healthineers",
    "Volkswagen Financial", "Renault Nissan", "Toyota Tsusho", "Mitsubishi Electric", "Tata Motors",
    "Infosys Limited", "Reliance Jio", "Bharti Airtel", "Hewlett Packard", "Bristol Myers",
    "Merck Sharp", "Rolls Royce", "Mercedes Benz", "Harley Davidson", "Ernst Young",
    "Deloitte Touche", "Hong Kong", "Kuala Lumpur", "Tel Aviv", "Abu Dhabi", "Sri Lanka",
    "Costa Rica", "Puerto Rico", "Buenos Aires", "New Delhi", "Rio Branco", "Addis Ababa",
    "Dar es Salaam", "Kuwait City", "Mexico City", "Quebec City", "Sao Paulo", "Porto Alegre",
    "Belo Horizonte", "Cape Town", "Las Vegas", "Salt Lake", "Baton Rouge", "Santa Clara",
    "Palo Alto", "Mountain View", "Redwood City", "Menlo Park", "Cupertino", "Sunnyvale",
    "Bad Homburg", "Frankfurt Main", "Kraków Old Town", "Zurich Oerlikon",
]

# key under which pool values go into a table: "+x" adds a field x to each
# row, "list[].name" puts the rows in a list under "list".
NAMES_CASES = [
    ("first_name", "given"), ("last_name", "surname"), ("full_name", "full"),
    ("customer_name", "full"), ("contact_name", "full"), ("cardholder_name", "full"),
    ("patient_name", "full"), ("employee_name", "full"), ("name+email", "full"),
    ("name+dob", "full"), ("customers[].name", "full"), ("name+email", "gretel_name"),
    ("name+own_email", "full"), ("name+own_email", "gretel_name"),
    ("name", "full"), ("customer", "full"), ("owner", "full"), ("assignee", "full"),
    ("contact", "full"), ("author", "full"), ("user", "full"), ("agent", "full"),
    ("client", "full"), ("nombre", "full"), ("nom", "surname"), ("prenom", "given"),
    ("vorname", "given"), ("nachname", "surname"), ("cognome", "surname"),
    ("achternaam", "surname"),
]
OTHER_CASES = [
    ("name+website", "company"), ("name+email", "company"), ("name+population", "city"),
    ("name+price", "product"), ("name+email", "famous"), ("name", "famous"), ("customer", "famous"),
    ("name+own_email", "company"), ("name+own_email", "famous"),
    ("name", "product"), ("name", "company"), ("name", "city"), ("customer", "company"),
    ("client", "company"), ("owner", "product"), ("assignee", "product"), ("user", "product"),
    ("author", "company"), ("full_name", "company"), ("customer_name", "company"),
    ("contact", "company"), ("agent", "product"),
]
# not person keys: the rule must not change these
CONTROL_CASES = [
    ("product", "product"), ("company", "company"), ("city", "city"), ("plan", "product"),
    ("title", "product"),
]
# keys whose values are drawn from one language
LANG = {"nombre": "es", "nom": "fr", "prenom": "fr", "vorname": "de", "nachname": "de",
        "cognome": "it", "achternaam": "nl"}


def build_pools() -> dict[str, list[tuple[str, str]]]:
    ai = load_ai4privacy(download.path_for("ai4privacy"))
    gr = load_gretel(download.path_for("gretel"))
    rng = random.Random(11)
    rng.shuffle(ai)
    rng.shuffle(gr)
    full, given, sur, cities = [], [], [], []
    for row in ai:
        ents = sorted(row["entities"], key=lambda e: e["start"])
        text = row["text"]
        for a, b in zip(ents, ents[1:]):
            if (a["label"] == "GIVENNAME" and b["label"] == "SURNAME"
                    and text[a["end"]:b["start"]].strip() == ""):
                full.append((row["lang"], text[a["start"]:b["end"]]))
        for e in ents:
            value = text[e["start"]:e["end"]]
            {"GIVENNAME": given, "SURNAME": sur, "CITY": cities}.get(e["label"], []).append(
                (row["lang"], value))
    companies, gnames = [], []
    for row in gr:
        for e in row["entities"]:
            value = row["text"][e["start"]:e["end"]]
            if e["label"] == "company":
                companies.append((row["lang"], value))
            elif e["label"] == "name":
                gnames.append((row["lang"], value))

    def uniq(xs):
        return list(dict.fromkeys(xs))

    return {"full": uniq(full), "given": uniq(given), "surname": uniq(sur),
            "gretel_name": uniq(gnames), "company": uniq(companies), "city": uniq(cities),
            "product": [("en", p) for p in PRODUCTS]}


def own_email(value: str, rng: random.Random) -> str:
    """An email address made from the words of ``value``."""
    folded = unicodedata.normalize("NFKD", value.lower())
    words = ["".join(c for c in w if "a" <= c <= "z") for w in folded.split()]
    words = [w for w in words if w] or ["x"]
    first, last = words[0], words[-1]
    local = rng.choice([f"{first}.{last}", f"{first[0]}{last}", first, f"{first}_{last}"])
    return f"{local}@example.org"


def run_case(pools, split, key, pool, tables) -> tuple[int, int]:
    rng = random.Random(zlib.crc32(f"{key}|{pool}|{split}".encode()))
    if pool == "famous":
        values = FAMOUS
    else:
        half = len(pools[pool]) // 2
        xs = pools[pool][:half] if split == "dev" else pools[pool][half:]
        lang = LANG.get(key)
        xs = [x for x in xs if x[0] == lang] or xs if lang else xs
        values = [v for _, v in xs]
    base, _, extra = key.partition("+")
    parent = None
    if base.endswith("[].name"):
        parent, base = base.split("[]")[0], "name"
    fields = {
        "email": lambda i, v: {"email": f"contact{i}@example.org"},
        # An address made from the value's own words, as for a person at a
        # company (sofia.khan@, skhan@, sofia@). For company names this is
        # the worst case: a company usually writes from info@ or sales@.
        "own_email": lambda i, v: {"email": own_email(v, rng)},
        "dob": lambda i, v: {"date_of_birth": f"19{rng.randint(50, 99)}-0{rng.randint(1, 9)}-1{rng.randint(0, 9)}"},
        "website": lambda i, v: {"website": f"https://example{i}.com"},
        "population": lambda i, v: {"population": rng.randint(1000, 900000)},
        "price": lambda i, v: {"price": round(rng.uniform(5, 500), 2)},
    }
    found = total = 0
    for _ in range(tables):
        picked = rng.sample(values, min(30, len(values)))
        rows = [{"id": 1000 + i, base: v, **(fields[extra](i, v) if extra else {}),
                 "status": rng.choice(["active", "pending", "closed"]),
                 "created": f"2024-0{rng.randint(1, 9)}-1{rng.randint(0, 9)}"}
                for i, v in enumerate(picked)]
        detect.clear_cache()
        res = dict(detect.detect_leaves({parent: rows} if parent else rows))
        for v in picked:
            total += 1
            found += any(d.is_sensitive for d in res.get(v, ()))
    return found, total


def run_all(pools, split) -> dict:
    out = {}
    for group, cases in (("names", NAMES_CASES), ("other", OTHER_CASES), ("control", CONTROL_CASES)):
        for key, pool in cases:
            tables = 3 if pool in ("product", "famous") else 8
            out[f"{group}|{key}|{pool}"] = run_case(pools, split, key, pool, tables)
    return out


def rate(results: dict, group: str) -> float:
    xs = [v for k, v in results.items() if k.startswith(group + "|")]
    return sum(f for f, _ in xs) / max(1, sum(n for _, n in xs))


def to_markdown(res: dict) -> str:
    on, off = res["on"], res["off"]
    lines = [
        f"# Names under JSON keys ({res['split']} half)",
        "",
        "Made by `bench/external/run_key_names.py`. A value counts when any sensitive",
        "detection overlaps it. \"off\" is `TAINTWARD_KEY_NAMES=0` (spaCy alone, as in 0.3).",
        "",
        "| | off | on |",
        "|---|---:|---:|",
        f"| names found under person keys | {rate(off, 'names'):.1%} | {rate(on, 'names'):.1%} |",
        f"| other values flagged under person keys | {rate(off, 'other'):.1%} | {rate(on, 'other'):.1%} |",
        f"| values flagged under other keys | {rate(off, 'control'):.1%} | {rate(on, 'control'):.1%} |",
        "",
        "| group | key | values | count | off | on |",
        "|---|---|---|---:|---:|---:|",
    ]
    for k in on:
        group, key, pool = k.split("|")
        (f1, n), (f2, _) = off[k], on[k]
        lines.append(f"| {group} | `{key}` | {pool} | {n} | {f1 / n:.1%} | {f2 / n:.1%} |")
    lines += ["", f"Run time {res['seconds']:.0f} s.", ""]
    return "\n".join(lines)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--split", choices=["test", "dev"], default="test")
    ap.add_argument("--out-dir", default=str(ROOT / "bench" / "results"))
    args = ap.parse_args()
    for name in ("ai4privacy", "gretel"):
        if not download.path_for(name).exists():
            print(f"{name}: run bench/external/download.py first", file=sys.stderr)
            return 2
    t0 = time.perf_counter()
    pools = build_pools()
    detect.detect_text("warm up")
    res = {"split": args.split}
    for mode in ("off", "on"):
        detect.set_key_names(mode == "on")
        res[mode] = run_all(pools, args.split)
    detect.set_key_names(True)
    res["seconds"] = time.perf_counter() - t0
    out = Path(args.out_dir)
    out.mkdir(parents=True, exist_ok=True)
    (out / "key_names.json").write_text(json.dumps(res, indent=2) + "\n")
    md = to_markdown(res)
    (out / "key_names.md").write_text(md)
    print(md)
    return 0


if __name__ == "__main__":
    sys.exit(main())
