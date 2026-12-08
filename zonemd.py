#!/usr/bin/env python3
"""Generate or verify a ZONEMD record (RFC 8976) for a DNS zone.

Reads a zone in AXFR / master-file presentation format from a file argument
or from standard input, and either computes the ZONEMD digest and prints the
resulting ZONEMD resource record, or (with --verify) checks the ZONEMD
record(s) already present in the zone against its contents.

Examples:
    dig AXFR example.com @ns1.example.com | ./zonemd.py
    ./zonemd.py zone.txt
    ./zonemd.py --algorithm sha512 zone.txt
    ./zonemd.py --insert zone.txt > zone.signed.txt
    ./zonemd.py --verify signed-zone.txt

Requires: dnspython >= 2.1 (ZONEMD support).
"""

import argparse
import re
import sys

try:
    import dns.exception
    import dns.name
    import dns.rdataclass
    import dns.rdatatype
    import dns.zone
    from dns.zonetypes import DigestHashAlgorithm, DigestScheme
except ImportError:
    sys.exit(
        "error: dnspython is required (pip install dnspython).",
    )

ALGORITHMS = {
    "sha384": DigestHashAlgorithm.SHA384,
    "sha512": DigestHashAlgorithm.SHA512,
}

# A presentation-format line whose record type is SOA. The owner name is the
# first whitespace-delimited token; class (IN/CH/...) and TTL may appear in
# either order before the type, so we just look for the SOA type token.
_SOA_LINE = re.compile(
    r"^(?P<owner>\S+)\s+.*?\bSOA\b",
    re.IGNORECASE,
)


def find_origin(text):
    """Infer the zone origin from an explicit $ORIGIN or the first SOA owner.

    AXFR output has no $ORIGIN directive, so dnspython cannot determine the
    origin on its own; the apex is the owner name of the (first) SOA record.
    """
    for raw in text.splitlines():
        line = raw.strip()
        if line.lower().startswith("$origin"):
            return line.split()[1]
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith(";") or line.startswith("$"):
            continue
        match = _SOA_LINE.match(line)
        if match:
            owner = match.group("owner")
            if owner not in (".", "@") and not owner.startswith("$"):
                return owner
    return None


def build_record(zonemd, origin, ttl, rdclass):
    """Render a full presentation-format ZONEMD RR line."""
    return f"{origin.to_text()} {ttl} {dns.rdataclass.to_text(rdclass)} ZONEMD {zonemd.to_text()}"


def verify(zone):
    """Verify the apex ZONEMD RRset against the zone; exit 0 ok, 1 on failure.

    RFC 8976 section 4: verification succeeds if at least one apex ZONEMD RR
    with a supported scheme and hash algorithm matches the computed digest.
    """
    rdataset = zone.get_rdataset(zone.origin, dns.rdatatype.ZONEMD)
    if rdataset is None:
        print(f"FAIL: {zone.origin} has no ZONEMD record at its apex.")
        sys.exit(1)

    for rdata in rdataset:
        print(f"found: {build_record(rdata, zone.origin, rdataset.ttl, zone.rdclass)}")

    try:
        zone.verify_digest()
    except dns.zone.DigestVerificationFailure:
        print(f"FAIL: ZONEMD digest did not verify for {zone.origin}.")
        sys.exit(1)
    except dns.zone.NoDigest:
        # No supported scheme/algorithm among the ZONEMD RRs present.
        print(f"FAIL: no supported ZONEMD scheme/algorithm for {zone.origin}.")
        sys.exit(1)

    print(f"OK: ZONEMD digest verified for {zone.origin}.")


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Compute the ZONEMD record (RFC 8976) for a zone.",
    )
    parser.add_argument(
        "zonefile",
        nargs="?",
        help="Zone file in AXFR/master format. Reads stdin if omitted or '-'.",
    )
    parser.add_argument(
        "-a",
        "--algorithm",
        choices=sorted(ALGORITHMS),
        default="sha384",
        help="Digest hash algorithm (default: sha384).",
    )
    parser.add_argument(
        "-o",
        "--origin",
        help="Zone origin. Inferred from $ORIGIN or the SOA owner if omitted.",
    )
    parser.add_argument(
        "-t",
        "--ttl",
        type=int,
        help="TTL for the ZONEMD record (default: the SOA's TTL).",
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--insert",
        action="store_true",
        help="Print the whole zone with the ZONEMD record added/replaced, "
        "instead of just the ZONEMD record.",
    )
    mode.add_argument(
        "--verify",
        action="store_true",
        help="Verify the ZONEMD record(s) already in the zone against its "
        "contents. Exits 0 if a digest verifies, 1 otherwise.",
    )
    args = parser.parse_args(argv)

    if args.zonefile and args.zonefile != "-":
        with open(args.zonefile, "r", encoding="utf-8") as handle:
            text = handle.read()
    else:
        if sys.stdin.isatty():
            parser.error("no zone file given and stdin is a terminal")
        text = sys.stdin.read()

    origin = args.origin or find_origin(text)
    if origin is None:
        sys.exit(
            "error: could not determine the zone origin; pass --origin.",
        )

    try:
        zone = dns.zone.from_text(
            text,
            origin=origin,
            relativize=False,
            check_origin=False,
        )
    except dns.exception.DNSException as exc:
        sys.exit(f"error: failed to parse zone: {exc}")

    try:
        zone.get_soa()
    except dns.zone.NoSOA:
        sys.exit(f"error: zone has no SOA record at the apex ({origin}).")

    if args.verify:
        verify(zone)
        return

    algorithm = ALGORITHMS[args.algorithm]
    zonemd = zone.compute_digest(algorithm, DigestScheme.SIMPLE)

    if args.ttl is not None:
        ttl = args.ttl
    else:
        ttl = zone.get_rdataset(zone.origin, dns.rdatatype.SOA).ttl

    if args.insert:
        # Replace any existing apex ZONEMD RRset with the freshly computed one.
        zone.delete_rdataset(zone.origin, dns.rdatatype.ZONEMD)
        rdataset = zone.find_rdataset(
            zone.origin, dns.rdatatype.ZONEMD, create=True
        )
        rdataset.add(zonemd, ttl)
        sys.stdout.write(zone.to_text(relativize=False))
    else:
        print(build_record(zonemd, zone.origin, ttl, zone.rdclass))


if __name__ == "__main__":
    main()

