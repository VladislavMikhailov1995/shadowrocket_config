"""Export the custom Shadowrocket list into Podkop's two remote-list formats."""

import argparse
import json
from pathlib import Path

from build_routing_data import (
    DOMAIN_FULL,
    DOMAIN_PLAIN,
    DOMAIN_ROOT,
    network_sort_key,
    shadowrocket_rules,
    write_atomically,
)


def build(source: Path) -> None:
    domains, networks = shadowrocket_rules(source.resolve().as_uri())
    domain_rule = {}
    for kind, field in (
        (DOMAIN_FULL, "domain"),
        (DOMAIN_ROOT, "domain_suffix"),
        (DOMAIN_PLAIN, "domain_keyword"),
    ):
        values = sorted(value for rule_type, value in domains if rule_type == kind)
        if values:
            domain_rule[field] = values

    ruleset = {"version": 3, "rules": [domain_rule] if domain_rule else []}
    domain_json = json.dumps(ruleset, indent=2, ensure_ascii=False) + "\n"
    # Podkop rejects a zero-byte download and skips blank lines.
    subnets = "\n".join(str(net) for net in sorted(networks, key=network_sort_key)) + "\n"
    write_atomically(source.with_name("custom-domains.json"), domain_json.encode("utf-8"))
    write_atomically(source.with_name("custom-subnets.txt"), subnets.encode("ascii"))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path, help="path to domain_custom.list")
    build(parser.parse_args().source)
