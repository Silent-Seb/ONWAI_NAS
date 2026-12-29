#!/usr/bin/env python3
"""Has tshark dissect one encoding of every message and lists what it objects to.

usage: wireshark_check.py <samples.tsv> <work directory>

The samples come from `cargo run -p onwai-nas --example dump_samples`. The work directory must be one tshark may read.
Wireshark is a second reading of the specifications: a complaint is a question to answer from the specification, not proof
of a defect, because the sample values are arbitrary.
"""
import collections
import pathlib
import struct
import subprocess
import sys


def pcap(path, frames):
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, 147))  # link type USER0
        for i, frame in enumerate(frames):
            f.write(struct.pack("<IIII", i, 0, len(frame), len(frame)) + frame)


def main():
    samples, work = sys.argv[1], pathlib.Path(sys.argv[2])
    groups = collections.defaultdict(list)
    for line in open(samples, encoding="utf-8"):
        dissector, name, octets = line.rstrip("\n").split("\t")
        groups[dissector].append((name, bytes.fromhex(octets)))
    problems = 0
    for dissector, items in groups.items():
        capture = work / f"{dissector}.pcap"
        pcap(capture, [b for _, b in items])
        table = f'uat:user_dlts:"User 0 (DLT=147)","{dissector}","0","","0",""'
        out = subprocess.run(
            ["tshark", "-o", table, "-r", str(capture), "-T", "fields",
             "-e", "frame.number", "-e", "_ws.expert.message", "-e", "_ws.malformed"],
            capture_output=True, text=True, check=True,
        ).stdout
        rows = out.splitlines()
        assert len(rows) == len(items), f"{dissector}: {len(rows)} frames for {len(items)} messages"
        for (name, octets), row in zip(items, rows):
            _, expert, malformed = (row.split("\t") + ["", ""])[:3]
            if expert or malformed:
                problems += 1
                print(f"{dissector} {name}: {expert} {malformed}\n    {octets.hex()}")
        print(f"{dissector}: {len(items)} messages dissected")
    print(f"{problems} messages with remarks")


if __name__ == "__main__":
    main()
