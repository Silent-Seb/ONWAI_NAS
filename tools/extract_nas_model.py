#!/usr/bin/env python3
"""Extract the structure of the NAS messages from TS 24.501 and TS 24.301 (stdlib only).

    python3 -I tools/extract_nas_model.py [--specs=DIR] [--toml=codegen/spec-source.toml]

Writes specs/model/{messages,message_types}.json: for every message its type value, direction and IE rows (IEI, name, type
reference, presence, format, length). Only these structure facts are written, never the explanatory text. The tool fails on anything
it does not understand rather than guessing. With --toml it also rewrites the pinned hashes of documents and model.
"""
import hashlib
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from docx_text import blocks  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
MODEL = ROOT / "specs" / "model"
DEFAULT_SPECS = Path("/home/sebastian/workspace/specs/TS_spec")

SPECS = {
    "24501": {
        "files": [f"24501-k10/24501-k10_{n}.docx" for n in (
            "1_Main-Body_s00_s04", "2_Main-Body_s05_s0504", "3_Main-Body_s0505_s0506", "4_Main-Body_s06_s08",
            "5_Main-Body_s09_s10", "6_Annexes_sA_sHistory")],
        "version": "20.1.0",
        # message type table -> protocol
        "types": {"9.7.1": "5gmm", "9.7.2": "5gsm", "D.6.1.1": "upds"},
    },
    "24301": {
        "files": ["24301-k20.docx"],
        "version": "20.2.0",
        "types": {"9.8.1": "emm", "9.8.2": "esm"},
    },
}

# Messages without a message type octet: their whole content is the table (clause 8.2.25 / 24.301 8.2.25, 8.2.26).
SPECIAL = {
    ("24501", "SECURITY PROTECTED 5GS NAS MESSAGE"): "5gmm",
    ("24301", "SERVICE REQUEST"): "emm",
    ("24301", "SECURITY PROTECTED NAS MESSAGE"): "emm",
    ("24301", "EMM TRANSPORT"): "emm",
}

# Rows where a table contradicts its own length range and the figure of the IE; (spec, message, IE) -> corrected format.
ERRATA = {
    # 22-65537 octets and a two-octet length in figure 9.11.3.89.1, but "LV" in Table 8.2.34.1
    ("24501", "RELAY KEY REQUEST", "Relay key request parameters"): "LV-E",
}

# Names in a message type table that differ from the message table caption (both after normalising).
ALIASES = {}


def clean(s):
    return re.sub(r"\s+", " ", s.replace("\xa0", " ").replace("\u2011", "-")).strip()


def norm(name):
    """Comparison key of a message name: upper case, no parenthesis suffix, no punctuation."""
    name = re.sub(r"\(.*$", "", clean(name))
    name = re.sub(r"\bas specified in\b.*$", "", name, flags=re.I)
    name = re.sub(r"\bmessage\b", "", name, flags=re.I)
    return re.sub(r"[^A-Z0-9]", "", name.upper())


def cells(row):
    return [clean(c["text"]) for c in row]


def read(spec, specs_dir):
    """All captioned tables of a specification: (caption, rows, direction, clause)."""
    out = []
    for f in SPECS[spec]["files"]:
        caption, direction = None, None
        for b in blocks(specs_dir / f):
            if b[0] == "p":
                text = clean(b[2])
                if text.startswith("Direction:"):
                    direction = text.split(":", 1)[1].strip()
                caption = text if re.match(r"Table\s*[A-Z]?\.?\d", text) else None
            elif caption:
                out.append((caption, [cells(r) for r in b[1]], direction))
                caption = None
    return out


def message_types(spec, tables):
    """{(protocol, key): [(value, variant)]} from the message type tables."""
    out = {}
    wanted = SPECS[spec]["types"]
    seen = set()
    for caption, rows, _ in tables:
        m = re.match(r"Table\s*([A-Z]?\.?[\d.]+\d)\s*:", caption)
        if not m or m.group(1) not in wanted:
            continue
        proto = wanted[m.group(1)]
        seen.add(m.group(1))
        for row in rows:
            bits = []
            for c in row:
                if c in ("0", "1"):
                    bits.append(c)
                elif len(bits) == 8:
                    break
                else:
                    bits = []
            names = [c for c in row if len(c) > 3]
            if len(bits) != 8 or not names:
                continue
            name = names[-1]
            if name.lower().startswith("reserved"):
                continue
            variant = re.search(r"\((UE originating|UE terminated)\)", name)
            out.setdefault((proto, norm(name)), []).append(
                (int("".join(bits), 2), variant.group(1) if variant else None))
    missing = set(wanted) - seen
    if missing:
        sys.exit(f"{spec}: message type tables not found: {sorted(missing)}")
    return out


def length(text):
    """(min, max or None, half octet) of a Length cell."""
    if text == "1/2":
        return 1, 1, True
    if m := re.fullmatch(r"(\d+)", text):
        return int(m[1]), int(m[1]), False
    if m := re.fullmatch(r"(\d+)\s*[-/]\s*(\d+)", text):
        return int(m[1]), int(m[2]), False
    if m := re.fullmatch(r"(\d+)\s*-\s*n", text):
        return int(m[1]), None, False
    sys.exit(f"unknown length {text!r}")


def type_ref(spec, text):
    """'5GS mobile identity 9.11.3.4' -> ('5GS mobile identity', '9.11.3.4')."""
    m = re.fullmatch(r"(.*?)\s*\b((?:\d+|D)(?:\.\d+[A-Za-z]{0,2})+)\.?", text)
    if not m:
        sys.exit(f"{spec}: no clause in type reference {text!r}")
    return m[1].strip(), m[2]


def messages(spec, tables, types):
    out = []
    for caption, rows, direction in tables:
        if not caption.endswith("message content"):
            continue
        m = re.match(r"Table\s*([A-Z]?\.?\d[\w.]*)\s*:\s*(.*?)\s+message content$", caption)
        if not m:
            sys.exit(f"{spec}: unreadable caption {caption!r}")
        table, name = m[1], m[2].strip()
        clause = re.sub(r"\.1(\.1)?$", "", table)
        if [c.lower() for c in rows[0][:2]] != ["iei", "information element"]:
            sys.exit(f"{spec} {name}: unexpected header {rows[0]}")
        body = [r for r in rows[1:] if len(r) == 6]
        for r in rows[1:]:
            if len(r) != 6 and not r[0].startswith("NOTE"):
                sys.exit(f"{spec} {name}: unexpected row {r}")
        is_type = [i for i, r in enumerate(body) if re.search(r"[Mm]essage type", r[2])]
        special = (spec, name) in SPECIAL
        if special:
            protocol, value, header, ies = SPECIAL[(spec, name)], None, [], body
        else:
            if not is_type:
                sys.exit(f"{spec} {name}: no message type row")
            header, ies = body[: is_type[0] + 1], body[is_type[0] + 1:]
            found = [(p, v) for (p, k), v in types.items() if k == ALIASES.get(norm(name), norm(name))]
            if len(found) != 1:
                sys.exit(f"{spec} {name}: message type not found ({found})")
            protocol, values = found[0]
            if len(values) > 1:
                # 5GS de-registration: UE originating / UE terminated have separate values; the direction picks one
                uplink = direction.startswith("UE to")
                request = name.endswith("REQUEST")
                want = "UE originating" if uplink == request else "UE terminated"
                values = [v for v in values if v[1] == want]
            if len(values) != 1:
                sys.exit(f"{spec} {name}: ambiguous message type {values}")
            value = values[0][0]
        d = direction.lower()
        if d.startswith("both"):
            dirs = "both"
        elif re.match(r"ue to|relay|remote", d):
            dirs = "uplink"
        elif d.endswith("to ue"):
            dirs = "downlink"
        else:
            sys.exit(f"{spec} {name}: unknown direction {direction!r}")
        out_ies = []
        for iei, ie_name, ref, presence, fmt, ln in ies:
            # Spec quirk: the EMM TRANSPORT data container row carries an IEI although its format is V (table NOTE: it is all
            # remaining octets of the message).
            if (spec, name) == ("24301", "EMM TRANSPORT") and iei == "79" and fmt == "V":
                iei = ""
            type_name, type_clause = type_ref(spec, ref)
            lo, hi, half = length(ln)
            if presence not in ("M", "O", "C") or fmt not in ("V", "LV", "LV-E", "TV", "TLV", "TLV-E"):
                sys.exit(f"{spec} {name} {ie_name}: presence/format {presence}/{fmt}")
            if iei and not re.fullmatch(r"[0-9A-F]{2}|[89A-F]-", iei):
                sys.exit(f"{spec} {name} {ie_name}: IEI {iei!r}")
            if bool(iei) != fmt.startswith("T"):
                sys.exit(f"{spec} {name} {ie_name}: IEI {iei!r} does not fit format {fmt}")
            fmt = ERRATA.get((spec, name, ie_name), fmt)
            out_ies.append({"iei": iei or None, "name": ie_name, "type": type_name, "clause": type_clause,
                            "presence": presence, "format": fmt, "min": lo, "max": hi, "half": half})
        ieis = [i["iei"] for i in out_ies if i["iei"]]
        if len(ieis) != len(set(ieis)):
            sys.exit(f"{spec} {name}: repeated IEI {sorted(x for x in ieis if ieis.count(x) > 1)}")
        if sum(i["half"] and not i["iei"] for i in out_ies) % 2:
            sys.exit(f"{spec} {name}: odd number of half octets")
        out.append({"spec": spec, "protocol": protocol, "name": name, "type": value, "direction": dirs,
                    "clause": clause, "header": [r[1] for r in header], "ies": out_ies})
    return out


def dump(path, value):
    path.write_text(json.dumps(value, indent=1, sort_keys=False, ensure_ascii=False) + "\n")


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    specs_dir, toml = DEFAULT_SPECS, None
    for a in sys.argv[1:]:
        if a.startswith("--specs="):
            specs_dir = Path(a.split("=", 1)[1])
        elif a.startswith("--toml="):
            toml = Path(a.split("=", 1)[1])
        else:
            sys.exit(__doc__)
    all_messages, all_types = [], []
    for spec in SPECS:
        tables = read(spec, specs_dir)
        types = message_types(spec, tables)
        msgs = messages(spec, tables, types)
        all_messages += msgs
        if count := sum(c.endswith("message content") for c, _, _ in tables) - len(msgs):
            sys.exit(f"{spec}: {count} message tables not extracted")
        used = {(m["protocol"], m["type"]) for m in msgs}
        for (proto, key), values in types.items():
            for value, _ in values:
                all_types.append({"spec": spec, "protocol": proto, "key": key, "type": value,
                                  "has_table": (proto, value) in used})
    MODEL.mkdir(parents=True, exist_ok=True)
    dump(MODEL / "messages.json", all_messages)
    dump(MODEL / "message_types.json", sorted(all_types, key=lambda t: (t["spec"], t["protocol"], t["type"])))
    if toml:
        lines = ["# Pinned inputs and outputs of tools/extract_nas_model.py (rewritten by it with --toml=<this file>).",
                 "# The documents are not vendored: download them, check the hashes, and run the tool to regenerate specs/model/.", ""]
        for spec, s in SPECS.items():
            lines += [f"[spec.{spec}]", f'version = "{s["version"]}"']
            lines += [f'"{f}" = "{sha256(specs_dir / f)}"' for f in s["files"]] + [""]
        lines.append("[model]  # SHA-256 of the committed files in specs/model/")
        lines += [f'"{n}" = "{sha256(MODEL / n)}"' for n in ("messages.json", "message_types.json")]
        toml.write_text("\n".join(lines) + "\n")
    print(f"{len(all_messages)} messages, {len(all_types)} message types")
    for t in all_types:
        if not t["has_table"]:
            print(f"  no table here: {t['spec']} {t['protocol']} {t['key']} 0x{t['type']:02x}")


if __name__ == "__main__":
    main()
