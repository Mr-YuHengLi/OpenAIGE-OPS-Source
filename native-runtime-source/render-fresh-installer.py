#!/usr/bin/env python3
"""Produce the fresh-install 1.1.6 guard from the audited native template."""
import argparse
from pathlib import Path

VERSION = "1.1.6"
SOURCE_COMMIT = "7e4926a03c8827936c4f79889b38958f185f9574"
SCOPE = "native-linux-amd64-loopback"
STATE_FORMAT = 1


def render_installer(template):
    text = template.decode("utf-8")
    substitutions = {
        "VERSION='1.1.0'": f"VERSION='{VERSION}'",
        "ORIGIN='033f47026186ab41769d6a1682d3cbea75637be2'": f"ORIGIN='{SOURCE_COMMIT}'",
        "Private OpenAIGE OPS 1.1.0 native loopback SYSTEM installer candidate.":
            f"OpenAIGE OPS {VERSION} native loopback SYSTEM installer.",
    }
    for old, new in substitutions.items():
        if text.count(old) != 1:
            raise ValueError(f"unexpected installer template marker: {old}")
        text = text.replace(old, new, 1)
    return text.encode("utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    template = Path(__file__).with_name("install-native-system.py").read_bytes()
    with args.output.open("xb") as out:
        out.write(render_installer(template))


if __name__ == "__main__":
    main()
