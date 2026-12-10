#!/usr/bin/env python3
"""Check that a domain is correctly delegated, served and signed.

This is not a resolver. A resolver stops at the first answer that works; this
tool asks every server on every address, over UDP and TCP, and reports every
disagreement and every broken path, even where a resolver would succeed by
another route.

Data flows one way through four layers, so that everything except the real
network transport can be tested offline:

    Transport  -> sends one DNS message to one address
    Collector  -> walks from the root and gathers answers (makes no judgements)
    Analysers  -> pure functions turning those answers into findings
    Renderer   -> prints the findings and works out the exit code
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import dataclasses
import ipaddress
import os
import re
import shutil
import socket
import sys
import time
from collections import defaultdict
from dataclasses import dataclass, field
from enum import IntEnum
from typing import Callable, Iterable, Iterator, Protocol

try:
    import dns._features
    import dns.asyncquery
    import dns.dnssec
    import dns.exception
    import dns.flags
    import dns.inet
    import dns.message
    import dns.name
    import dns.rcode
    import dns.rdata
    import dns.rdataclass
    import dns.rdataset
    import dns.rdatatype
    import dns.rrset

    if not dns._features.have("dnssec"):
        raise ImportError("the cryptography package is missing")
    from dns.dnssecalgs import get_algorithm_cls
except ImportError as exc:
    print(
        f"check_domain.py needs dnspython with DNSSEC support ({exc}).\n"
        "Install it in a virtual environment:\n"
        "  python3 -m venv .venv && .venv/bin/pip install -r requirements.txt\n"
        "then run: .venv/bin/python check_domain.py <domain>",
        file=sys.stderr,
    )
    sys.exit(3)

Name = dns.name.Name
RRset = dns.rrset.RRset
IN = dns.rdataclass.IN

A = dns.rdatatype.A
AAAA = dns.rdatatype.AAAA
CAA = dns.rdatatype.CAA
CDNSKEY = dns.rdatatype.CDNSKEY
CDS = dns.rdatatype.CDS
CNAME = dns.rdatatype.CNAME
DNSKEY = dns.rdatatype.DNSKEY
DS = dns.rdatatype.DS
HTTPS = dns.rdatatype.HTTPS
MX = dns.rdatatype.MX
NS = dns.rdatatype.NS
NSEC = dns.rdatatype.NSEC
NSEC3 = dns.rdatatype.NSEC3
NSEC3PARAM = dns.rdatatype.NSEC3PARAM
RRSIG = dns.rdatatype.RRSIG
SOA = dns.rdatatype.SOA
TXT = dns.rdatatype.TXT

EDNS_PAYLOAD = 1232
#: Warn when less than this share of a signature's lifetime remains. A fixed
#: number of days would misfire on online signers, whose signatures are short.
EXPIRY_WARNING_FRACTION = 0.1
PATH_COUNT_LIMIT = 1_000_000

APEX_TYPES = (SOA, NS, DNSKEY, CDS, CDNSKEY, NSEC3PARAM, A, AAAA, MX, TXT, CAA, HTTPS)
#: Disagreement on these is a fault. Elsewhere (such as a CDN's apex A record)
#: it can be deliberate, so it is only a warning.
STRICT_CONSISTENCY_TYPES = {NS, DNSKEY, CDS, CDNSKEY, NSEC3PARAM}

ROOT_HINTS = {
    "a.root-servers.net.": ("198.41.0.4", "2001:503:ba3e::2:30"),
    "b.root-servers.net.": ("170.247.170.2", "2801:1b8:10::b"),
    "c.root-servers.net.": ("192.33.4.12", "2001:500:2::c"),
    "d.root-servers.net.": ("199.7.91.13", "2001:500:2d::d"),
    "e.root-servers.net.": ("192.203.230.10", "2001:500:a8::e"),
    "f.root-servers.net.": ("192.5.5.241", "2001:500:2f::f"),
    "g.root-servers.net.": ("192.112.36.4", "2001:500:12::d0d"),
    "h.root-servers.net.": ("198.97.190.53", "2001:500:1::53"),
    "i.root-servers.net.": ("192.36.148.17", "2001:7fe::53"),
    "j.root-servers.net.": ("192.58.128.30", "2001:503:c27::2:30"),
    "k.root-servers.net.": ("193.0.14.129", "2001:7fd::1"),
    "l.root-servers.net.": ("199.7.83.42", "2001:500:9f::42"),
    "m.root-servers.net.": ("202.12.27.33", "2001:dc3::35"),
}

#: Published by IANA at https://data.iana.org/root-anchors/root-anchors.xml
ROOT_ANCHORS = """
. IN DS 20326 8 2 E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D
. IN DS 38696 8 2 683D2D0ACB8C9B712A1948B27F741219298D0A450D612C483AF444A4C0FB2B16
"""

DIGEST_NAMES = {1: "SHA-1", 2: "SHA-256", 3: "GOST", 4: "SHA-384"}
DEPRECATED_DIGESTS = {1, 3}
DEPRECATED_ALGORITHMS = {1, 3, 5, 6, 7, 12}


class Severity(IntEnum):
    OK = 0
    INFO = 1
    NOTE = 2
    WARN = 3
    FAIL = 4


@dataclass
class Line:
    """One line of the report. A severity of None is a plain, untagged line."""

    severity: Severity | None
    text: str
    zone: Name | None = None
    section: str = ""
    detail: bool = False  # only shown with -v
    in_summary: bool = True  # False when another line already reports the fault


class CheckError(Exception):
    """A usage or input error, reported to the user with exit code 3."""


# ---------------------------------------------------------------------------
# Transport
# ---------------------------------------------------------------------------


class Transport(Protocol):
    async def exchange(
        self, ip: str, proto: str, request: dns.message.Message
    ) -> dns.message.Message: ...


class RealTransport:
    """Sends real queries. Neither path falls back to TCP on truncation."""

    def __init__(self, timeout: float) -> None:
        self.timeout = timeout

    async def exchange(
        self, ip: str, proto: str, request: dns.message.Message
    ) -> dns.message.Message:
        if proto == "udp":
            return await dns.asyncquery.udp(
                request, ip, timeout=self.timeout, ignore_unexpected=True
            )
        return await dns.asyncquery.tcp(request, ip, timeout=self.timeout)


def build_query(
    name: Name, rdtype: dns.rdatatype.RdataType, recursive: bool = False
) -> dns.message.Message:
    """Every query the tool sends. RD is only ever set for the root lookup.

    CD is never set: authoritative servers don't validate, so bogus data comes
    back as it stands and the tool validates it.
    """
    request = dns.message.make_query(
        name, rdtype, use_edns=0, want_dnssec=True, payload=EDNS_PAYLOAD
    )
    request.flags = dns.flags.RD if recursive else 0
    return request


@dataclass
class Probe:
    """The outcome of asking one address one question over one transport."""

    ip: str
    proto: str
    qname: Name
    qtype: dns.rdatatype.RdataType
    status: str  # ok, timeout, network, malformed, error or skipped
    error: str = ""
    msg: dns.message.Message | None = None
    rtt: float | None = None

    @property
    def answered(self) -> bool:
        return self.status == "ok" and self.msg is not None

    @property
    def rcode(self) -> dns.rcode.Rcode | None:
        return self.msg.rcode() if self.msg is not None else None

    def _flag(self, flag: dns.flags.Flag) -> bool:
        return bool(self.msg is not None and self.msg.flags & flag)

    @property
    def aa(self) -> bool:
        return self._flag(dns.flags.AA)

    @property
    def tc(self) -> bool:
        return self._flag(dns.flags.TC)

    @property
    def ra(self) -> bool:
        return self._flag(dns.flags.RA)

    def outcome(self) -> str:
        if self.status == "skipped":
            return f"SKIPPED ({self.error})"
        if not self.answered:
            return self.error or self.status
        text = dns.rcode.to_text(self.rcode)
        if self.rtt is not None:
            text += f" {self.rtt * 1000:.0f}ms"
        if not self.aa and self.rcode == dns.rcode.NOERROR:
            text += " not-aa"
        if self.tc:
            text += " TC"
        return text

    def rrset(
        self, name: Name, rdtype: dns.rdatatype.RdataType, covers=dns.rdatatype.NONE
    ) -> RRset | None:
        if self.msg is None:
            return None
        return self.msg.get_rrset(self.msg.answer, name, IN, rdtype, covers=covers)


class Prober:
    """Wraps a Transport with caching, retries and per-server serialisation.

    Identical questions are asked only once per run. Queries to any one address
    run in sequence, so a dead server doesn't stall the run and rate limiting
    is less likely to trigger.
    """

    def __init__(
        self,
        transport: Transport,
        retries: int = 2,
        jobs: int = 16,
        disabled_families: dict[int, str] | None = None,
        policy: AddressPolicy | None = None,
    ) -> None:
        self.transport = transport
        self.retries = max(1, retries)
        self.disabled: dict[int, str] = dict(disabled_families or {})
        self.policy = policy if policy is not None else AddressPolicy()
        self.queries_sent = 0
        self._semaphore = asyncio.Semaphore(max(1, jobs))
        self._locks: dict[str, asyncio.Lock] = defaultdict(asyncio.Lock)
        self._cache: dict[tuple, asyncio.Future] = {}

    def disable_family(self, family: int, reason: str) -> None:
        self.disabled[family] = reason
        for key in [k for k in self._cache if ip_family(k[0]) == family]:
            del self._cache[key]

    async def query(
        self, ip: str, proto: str, qname: Name, qtype: dns.rdatatype.RdataType
    ) -> Probe:
        reason = self.disabled.get(ip_family(ip)) or self.policy.skip_reason(ip)
        if reason is not None:
            return Probe(ip, proto, qname, qtype, "skipped", reason)
        key = (ip, proto, qname, qtype)
        future = self._cache.get(key)
        if future is None:
            future = asyncio.ensure_future(self._send(ip, proto, qname, qtype))
            self._cache[key] = future
        return await future

    async def _send(
        self, ip: str, proto: str, qname: Name, qtype: dns.rdatatype.RdataType
    ) -> Probe:
        attempts = self.retries if proto == "udp" else 1
        async with self._locks[ip]:
            async with self._semaphore:
                probe = Probe(ip, proto, qname, qtype, "timeout", "timeout")
                for _ in range(attempts):
                    probe = await self._attempt(ip, proto, qname, qtype)
                    if probe.status != "timeout":
                        break
                return probe

    async def _attempt(
        self, ip: str, proto: str, qname: Name, qtype: dns.rdatatype.RdataType
    ) -> Probe:
        self.queries_sent += 1
        started = time.monotonic()
        try:
            msg = await self.transport.exchange(ip, proto, build_query(qname, qtype))
        except dns.exception.Timeout:
            return Probe(ip, proto, qname, qtype, "timeout", "timeout")
        except (OSError, EOFError) as exc:
            text = f"network error: {exc}" if str(exc) else "connection closed"
            return Probe(ip, proto, qname, qtype, "network", text)
        except dns.exception.DNSException as exc:
            return Probe(ip, proto, qname, qtype, "malformed", f"bad response: {exc}")
        except Exception as exc:  # one bad server must not end the run
            return Probe(ip, proto, qname, qtype, "error", f"error: {exc}")
        return Probe(
            ip, proto, qname, qtype, "ok", msg=msg, rtt=time.monotonic() - started
        )

    async def recursive(
        self, ip: str, qname: Name, qtype: dns.rdatatype.RdataType
    ) -> dns.message.Message | None:
        """Ask a recursive resolver. Only ever used to locate the root."""
        for proto in ("udp", "tcp"):
            self.queries_sent += 1
            try:
                msg = await self.transport.exchange(
                    ip, proto, build_query(qname, qtype, recursive=True)
                )
            except Exception:
                continue
            if not msg.flags & dns.flags.TC:
                return msg
        return None


def ip_family(ip: str) -> int:
    return 6 if ":" in ip else 4


#: Named special-purpose ranges, for readable reasons. Anything else Python's
#: ipaddress doesn't consider globally reachable (it follows the IANA
#: special-purpose registries) gets a generic reason.
SPECIAL_RANGES = [
    (ipaddress.ip_network(net), reason)
    for net, reason in (
        ("0.0.0.0/8", "'this network' (RFC 791)"),
        ("10.0.0.0/8", "private (RFC 1918)"),
        ("100.64.0.0/10", "shared address space (RFC 6598)"),
        ("127.0.0.0/8", "loopback"),
        ("169.254.0.0/16", "link-local"),
        ("172.16.0.0/12", "private (RFC 1918)"),
        ("192.0.2.0/24", "documentation (RFC 5737)"),
        ("192.168.0.0/16", "private (RFC 1918)"),
        ("198.18.0.0/15", "benchmarking (RFC 2544)"),
        ("198.51.100.0/24", "documentation (RFC 5737)"),
        ("203.0.113.0/24", "documentation (RFC 5737)"),
        ("224.0.0.0/4", "multicast"),
        ("240.0.0.0/4", "reserved (RFC 1112)"),
        ("::/128", "unspecified"),
        ("::1/128", "loopback"),
        ("100::/64", "discard-only (RFC 6666)"),
        ("2001:db8::/32", "documentation (RFC 3849)"),
        ("3fff::/20", "documentation (RFC 9637)"),
        ("fc00::/7", "unique local (RFC 4193)"),
        ("fe80::/10", "link-local"),
        ("ff00::/8", "multicast"),
    )
]


class AddressPolicy:
    """Which addresses may be queried.

    Addresses that aren't globally routable (loopback, RFC 1918, documentation
    and the like) are skipped by default: querying them tests the local network,
    not the zone. Ranges in `allowed` are queried anyway.
    """

    def __init__(self, allowed: Iterable[str] = ()) -> None:
        self.allowed = [ipaddress.ip_network(text, strict=False) for text in allowed]

    @staticmethod
    def special(ip: str) -> str | None:
        """Why an address isn't publicly routable, or None if it is."""
        address = ipaddress.ip_address(ip)
        if address.is_global:
            return None
        for network, reason in SPECIAL_RANGES:
            if address.version == network.version and address in network:
                return reason
        return "special-purpose"

    def is_allowed(self, ip: str) -> bool:
        address = ipaddress.ip_address(ip)
        return any(
            address.version == network.version and address in network
            for network in self.allowed
        )

    def skip_reason(self, ip: str) -> str | None:
        reason = self.special(ip)
        if reason is None or self.is_allowed(ip):
            return None
        return f"not public: {reason}"


def parse_allowed_ranges(items: Iterable[str]) -> list[str]:
    ranges = []
    for item in items:
        if item.lower() == "all":
            ranges += ["0.0.0.0/0", "::/0"]
            continue
        try:
            ipaddress.ip_network(item, strict=False)
        except ValueError as exc:
            raise CheckError(f"--allow-range {item!r}: {exc}") from exc
        ranges.append(item)
    return ranges


def has_ipv6_route() -> bool:
    """Whether the host could send IPv6 at all. Connecting UDP sends no packet."""
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as sock:
            sock.connect(("2001:500:2::c", 53))
        return True
    except OSError:
        return False


# ---------------------------------------------------------------------------
# Collected data
# ---------------------------------------------------------------------------


@dataclass
class AddressInfo:
    ip: str
    names: set[Name] = field(default_factory=set)
    sources: set[str] = field(default_factory=set)


@dataclass
class ParentAnswer:
    """What one parent server said when asked for a child's NS records."""

    ip: str
    kind: str  # referral, auth, nodata, nxdomain, error or skipped
    detail: str = ""
    ns: set[Name] = field(default_factory=set)
    ns_ttl: int | None = None
    glue: dict[Name, set[str]] = field(default_factory=dict)


@dataclass
class HostLookup:
    name: Name
    status: str  # ok, nxdomain, nodata, unreachable or cycle
    zone: Name | None = None
    addresses: set[str] = field(default_factory=set)
    cname: Name | None = None


ProbeKey = tuple[str, str, Name, dns.rdatatype.RdataType]


@dataclass
class ZoneData:
    name: Name
    parent: Name | None = None
    parent_answers: dict[str, ParentAnswer] = field(default_factory=dict)
    child_ns: set[Name] = field(default_factory=set)
    child_ns_ttl: int | None = None
    addresses: dict[str, AddressInfo] = field(default_factory=dict)
    unresolved: dict[Name, str] = field(default_factory=dict)
    hosts: dict[Name, HostLookup] = field(default_factory=dict)
    probes: dict[ProbeKey, Probe] = field(default_factory=dict)
    ds_probes: dict[ProbeKey, Probe] = field(default_factory=dict)
    extra_checks: list[tuple[Name, dns.rdatatype.RdataType]] = field(
        default_factory=list
    )
    full: bool = False
    resolving: bool = False

    @property
    def parent_ns(self) -> set[Name]:
        names: set[Name] = set()
        for answer in self.parent_answers.values():
            names |= answer.ns
        return names

    @property
    def ns_names(self) -> set[Name]:
        return self.parent_ns | self.child_ns

    def names_with_addresses(self) -> set[Name]:
        names: set[Name] = set()
        for info in self.addresses.values():
            names |= info.names
        return names

    def add_address(self, ip: str, name: Name, source: str) -> bool:
        ip = dns.inet.canonicalize(ip)
        info = self.addresses.get(ip)
        added = info is None or name not in info.names
        if info is None:
            info = self.addresses[ip] = AddressInfo(ip)
        info.names.add(name)
        info.sources.add(source)
        return added

    def in_domain_hosts(self) -> list[Name]:
        return sorted(
            name
            for name, lookup in self.hosts.items()
            if lookup.zone == self.name
        )


@dataclass
class Walk:
    zones: list[ZoneData]
    end: str  # apex, nodata, nxdomain or unreachable
    at: Name | None = None


@dataclass
class Cut:
    kind: str  # cut, nodata, nxdomain or unreachable
    zone: ZoneData | None = None


@dataclass
class Observations:
    target: Name
    zones: dict[Name, ZoneData] = field(default_factory=dict)
    walk: Walk | None = None
    full_zones: list[Name] = field(default_factory=list)
    chain_zones: list[Name] = field(default_factory=list)
    notes: list[Line] = field(default_factory=list)
    root_source: str = "built-in hints"
    now: float = 0.0
    queries_sent: int = 0
    ns_domains: bool = False
    full_path: bool = False
    policy: AddressPolicy = field(default_factory=AddressPolicy)
    #: Filled in by analyse(): each fully checked zone's distinct NS sets.
    ns_views: dict[Name, list[NsView]] = field(default_factory=dict)


# ---------------------------------------------------------------------------
# Collector
# ---------------------------------------------------------------------------


def best_probe(
    probes: dict[ProbeKey, Probe],
    ip: str,
    name: Name,
    rdtype: dns.rdatatype.RdataType,
) -> Probe | None:
    """The answer a resolver would end up with from this address."""
    udp = probes.get((ip, "udp", name, rdtype))
    tcp = probes.get((ip, "tcp", name, rdtype))
    if udp is not None and udp.answered and not udp.tc:
        return udp
    if tcp is not None and tcp.answered:
        return tcp
    return udp or tcp


def classify_parent_answer(probe: Probe, prefix: Name) -> ParentAnswer:
    answer = ParentAnswer(probe.ip, "error")
    if probe.status == "skipped":
        answer.kind = "skipped"
        return answer
    if not probe.answered or probe.msg is None:
        answer.detail = probe.outcome()
        return answer
    msg = probe.msg
    if probe.rcode == dns.rcode.NXDOMAIN:
        answer.kind = "nxdomain"
        return answer
    if probe.rcode != dns.rcode.NOERROR:
        answer.detail = dns.rcode.to_text(probe.rcode)
        return answer

    rrset = probe.rrset(prefix, NS)
    if rrset is not None:
        answer.kind = "auth" if probe.aa else "referral"
    else:
        for candidate in msg.authority:
            if candidate.rdtype != NS:
                continue
            if candidate.name == prefix:
                rrset = candidate
                answer.kind = "referral"
                break
            if prefix.is_subdomain(candidate.name):
                answer.detail = f"upward referral to {candidate.name}"
                return answer
    if rrset is None:
        has_soa = any(r.rdtype == SOA for r in msg.authority)
        if probe.aa or has_soa or probe.rrset(prefix, CNAME) is not None:
            answer.kind = "nodata"
        else:
            answer.detail = "empty non-authoritative answer (lame)"
        return answer

    answer.ns = {rd.target for rd in rrset}
    answer.ns_ttl = rrset.ttl
    for extra in msg.additional:
        if extra.rdtype in (A, AAAA):
            answer.glue.setdefault(extra.name, set()).update(
                dns.inet.canonicalize(rd.address) for rd in extra
            )
    return answer


def prefixes_of(name: Name) -> Iterator[Name]:
    """Every name from just below the root down to name, top first."""
    labels = name.labels
    for start in range(len(labels) - 2, -1, -1):
        yield Name(labels[start:])


def no_progress(stage: str) -> None:
    """The default progress callback, for when nobody is watching."""


class Progress:
    """One self-updating status line on stderr, only if stderr is a terminal.

    The report goes to stdout, and this line is cleared before it is printed,
    so piped or redirected output is never affected.
    """

    FRAMES = "|/-\\"
    INTERVAL = 0.1

    def __init__(self, prober: Prober, stream=None) -> None:
        self.prober = prober
        self.stream = sys.stderr if stream is None else stream
        self.enabled = self.stream.isatty()
        self.stage = "Starting"
        self._started = time.monotonic()
        self._frame = 0
        self._task: asyncio.Task | None = None

    def set(self, stage: str) -> None:
        self.stage = stage

    def line(self, width: int) -> str:
        frame = self.FRAMES[self._frame % len(self.FRAMES)]
        elapsed = time.monotonic() - self._started
        text = f"{frame} {self.stage} ({self.prober.queries_sent:,} queries, {elapsed:.0f}s)"
        return text[: max(width - 1, 1)]  # a wrapped line couldn't be redrawn in place

    def _draw(self) -> None:
        width = shutil.get_terminal_size().columns
        self.stream.write("\r\x1b[K" + self.line(width))
        self.stream.flush()
        self._frame += 1

    async def _tick(self) -> None:
        while True:
            self._draw()
            await asyncio.sleep(self.INTERVAL)

    def start(self) -> None:
        if self.enabled:
            self._task = asyncio.create_task(self._tick())

    def stop(self) -> None:
        if self._task is not None:
            self._task.cancel()
            self._task = None
            self.stream.write("\r\x1b[K")
            self.stream.flush()


class Collector:
    def __init__(
        self,
        prober: Prober,
        root_resolver: str | None = None,
        now: float | None = None,
        progress: Callable[[str], None] = no_progress,
    ) -> None:
        self.prober = prober
        self.progress = progress
        self.root_resolver = root_resolver
        self.now = time.time() if now is None else now
        self.zones: dict[Name, ZoneData] = {}
        self.cuts: dict[Name, Cut] = {}
        self.hosts: dict[Name, HostLookup] = {}
        self.notes: list[Line] = []
        self.root_source = "built-in hints"
        self._resolving: set[Name] = set()

    @property
    def root(self) -> ZoneData:
        return self.zones[dns.name.root]

    # -- locating the root ---------------------------------------------------

    async def bootstrap(self) -> None:
        self.progress("Locating the root servers")
        root = ZoneData(dns.name.root)
        self.zones[root.name] = root
        hints = self._hint_addresses()
        located = None
        if self.root_resolver:
            located = await self._ask_root_resolver(self.root_resolver)
            if located:
                self.root_source = f"recursive resolver {self.root_resolver}"
            else:
                self.notes.append(
                    Line(
                        Severity.WARN,
                        f"Root resolver {self.root_resolver} gave no usable answer, "
                        "so the built-in root hints were used instead.",
                        section="Root",
                    )
                )
        source = "resolver" if located else "hints"
        for name, addresses in (located or hints).items():
            for ip in addresses:
                root.add_address(ip, name, source)

        primed = await self._fetch_all(root, root.name, NS)
        await self._check_local_ipv6(primed)
        await self._note_hint_differences(hints, primed)
        await self.ensure_addresses(root)

    @staticmethod
    def _hint_addresses() -> dict[Name, set[str]]:
        return {
            dns.name.from_text(name): set(addresses)
            for name, addresses in ROOT_HINTS.items()
        }

    async def _ask_root_resolver(self, resolver: str) -> dict[Name, set[str]] | None:
        response = await self.prober.recursive(resolver, dns.name.root, NS)
        if response is None:
            return None
        rrset = response.get_rrset(response.answer, dns.name.root, IN, NS)
        if rrset is None:
            return None
        located: dict[Name, set[str]] = {}
        for rd in rrset:
            for rdtype in (A, AAAA):
                reply = await self.prober.recursive(resolver, rd.target, rdtype)
                found = (
                    reply.get_rrset(reply.answer, rd.target, IN, rdtype)
                    if reply is not None
                    else None
                )
                if found is not None:
                    located.setdefault(rd.target, set()).update(
                        item.address for item in found
                    )
        return located or None

    async def _check_local_ipv6(self, primed: dict[str, Probe]) -> None:
        """If no root answers over v6 while v4 works, the fault is local."""
        v4_ok = any(p.answered for ip, p in primed.items() if ip_family(ip) == 4)
        v6 = [p for ip, p in primed.items() if ip_family(ip) == 6]
        if v4_ok and v6 and not any(p.answered or p.status == "skipped" for p in v6):
            self.prober.disable_family(6, "no working local IPv6")
            for key in [k for k in self.root.probes if ip_family(k[0]) == 6]:
                del self.root.probes[key]
            self.notes.append(
                Line(
                    Severity.WARN,
                    "No root server answered over IPv6 while IPv4 works, so local "
                    "IPv6 appears broken. IPv6 addresses are skipped, so coverage "
                    "is incomplete.",
                    section="Root",
                )
            )

    async def _note_hint_differences(
        self, hints: dict[Name, set[str]], primed: dict[str, Probe]
    ) -> None:
        for probe in primed.values():
            rrset = probe.rrset(dns.name.root, NS) if probe.answered else None
            if rrset is None or probe.msg is None:
                continue
            live = {rd.target for rd in rrset}
            if live != set(hints):
                self.notes.append(
                    Line(
                        Severity.NOTE,
                        "The root's NS set differs from the built-in hints: "
                        + join_names(live ^ set(hints)),
                        section="Root",
                    )
                )
            for extra in probe.msg.additional:
                if extra.rdtype in (A, AAAA) and extra.name in hints:
                    for rd in extra:
                        address = dns.inet.canonicalize(rd.address)
                        if address not in {dns.inet.canonicalize(ip) for ip in hints[extra.name]}:
                            self.notes.append(
                                Line(
                                    Severity.NOTE,
                                    f"{extra.name} has address {address}, which isn't "
                                    "in the built-in hints.",
                                    section="Root",
                                )
                            )
            return

    # -- walking --------------------------------------------------------------

    async def _fetch(
        self,
        store: dict[ProbeKey, Probe],
        ip: str,
        name: Name,
        rdtype: dns.rdatatype.RdataType,
    ) -> Probe:
        """UDP, then TCP if UDP was truncated or got no answer."""
        udp = await self.prober.query(ip, "udp", name, rdtype)
        store[(ip, "udp", name, rdtype)] = udp
        if udp.status == "skipped" or (udp.answered and not udp.tc):
            return udp
        tcp = await self.prober.query(ip, "tcp", name, rdtype)
        store[(ip, "tcp", name, rdtype)] = tcp
        return tcp if tcp.answered else udp

    async def _fetch_all(
        self, zone: ZoneData, name: Name, rdtype: dns.rdatatype.RdataType
    ) -> dict[str, Probe]:
        ips = sorted(zone.addresses)
        results = await asyncio.gather(
            *(self._fetch(zone.probes, ip, name, rdtype) for ip in ips)
        )
        return dict(zip(ips, results))

    async def walk(self, name: Name) -> Walk:
        zone = self.root
        zones = [zone]
        for prefix in prefixes_of(name):
            cut = await self.find_cut(zone, prefix)
            if cut.kind == "cut" and cut.zone is not None:
                zone = cut.zone
                zones.append(zone)
            elif cut.kind in ("nxdomain", "unreachable"):
                return Walk(zones, cut.kind, prefix)
        return Walk(zones, "apex" if zone.name == name else "nodata", name)

    async def find_cut(self, zone: ZoneData, prefix: Name) -> Cut:
        known = self.cuts.get(prefix)
        if known is not None:
            return known
        if not zone.addresses:
            return Cut("unreachable")
        self.progress(f"Walking the delegation: asking {zone.name} about {prefix}")
        answers = await self._parent_answers(zone, prefix)
        kinds = {answer.kind for answer in answers.values()}
        if kinds & {"referral", "auth"}:
            child = ZoneData(prefix, parent=zone.name, parent_answers=answers)
            self.zones[prefix] = child
            cut = Cut("cut", child)
            self.cuts[prefix] = cut
            self._absorb_parent_answers(child)
            await self.ensure_addresses(child)
            return cut
        if "nodata" in kinds:
            kind = "nodata"
        elif "nxdomain" in kinds:
            kind = "nxdomain"
        else:
            return Cut("unreachable")
        cut = Cut(kind)
        self.cuts[prefix] = cut
        return cut

    async def _parent_answers(
        self, zone: ZoneData, prefix: Name
    ) -> dict[str, ParentAnswer]:
        ips = sorted(zone.addresses)
        store: dict[ProbeKey, Probe] = {}
        probes = await asyncio.gather(
            *(self._fetch(store, ip, prefix, NS) for ip in ips)
        )
        return {
            ip: classify_parent_answer(probe, prefix) for ip, probe in zip(ips, probes)
        }

    @staticmethod
    def _absorb_parent_answers(child: ZoneData) -> None:
        for answer in child.parent_answers.values():
            for name in answer.ns:
                for ip in answer.glue.get(name, ()):
                    child.add_address(ip, name, "glue")

    async def _resolve_missing(self, zone: ZoneData) -> bool:
        changed = False
        for name in sorted(zone.ns_names - zone.names_with_addresses()):
            lookup = await self.resolve_host(name)
            if lookup.addresses:
                zone.unresolved.pop(name, None)
                for ip in lookup.addresses:
                    changed |= zone.add_address(ip, name, "lookup")
            else:
                zone.unresolved[name] = lookup.status
        return changed

    async def ensure_addresses(self, zone: ZoneData) -> None:
        """Find every address of every nameserver the parent or zone lists."""
        zone.resolving = True
        try:
            await self._resolve_missing(zone)
            while True:
                changed = False
                for probe in (await self._fetch_all(zone, zone.name, NS)).values():
                    changed |= self._absorb_apex_ns(zone, probe)
                changed |= await self._resolve_missing(zone)
                if not changed:
                    return
        finally:
            zone.resolving = False

    @staticmethod
    def _absorb_apex_ns(zone: ZoneData, probe: Probe) -> bool:
        if not probe.answered or not probe.aa or probe.msg is None:
            return False
        rrset = probe.rrset(zone.name, NS)
        if rrset is None:
            return False
        names = {rd.target for rd in rrset}
        changed = bool(names - zone.child_ns)
        zone.child_ns |= names
        zone.child_ns_ttl = rrset.ttl
        for extra in probe.msg.additional:
            if extra.rdtype in (A, AAAA) and extra.name in names:
                for rd in extra:
                    changed |= zone.add_address(rd.address, extra.name, "auth")
        return changed

    async def resolve_host(self, name: Name) -> HostLookup:
        known = self.hosts.get(name)
        if known is not None:
            return known
        if name in self._resolving:
            return HostLookup(name, "cycle")
        self.progress(f"Finding the addresses of {name}")
        self._resolving.add(name)
        try:
            lookup = await self._lookup_host(name)
        finally:
            self._resolving.discard(name)
        if lookup.status in ("ok", "nxdomain", "nodata"):
            self.hosts[name] = lookup
        return lookup

    async def _lookup_host(self, name: Name) -> HostLookup:
        """Find a nameserver's addresses by walking from the root."""
        walk = await self.walk(name)
        zone = walk.zones[-1]
        lookup = HostLookup(name, "unreachable", zone=zone.name)
        if walk.end == "nxdomain":
            lookup.status = "nxdomain"
            return lookup
        if not zone.addresses or walk.end == "unreachable":
            cyclic = zone.resolving or "cycle" in zone.unresolved.values()
            lookup.status = "cycle" if cyclic else "unreachable"
            return lookup

        any_answer = False
        for rdtype in (A, AAAA):
            for probe in (await self._fetch_all(zone, name, rdtype)).values():
                if not probe.answered or probe.rcode != dns.rcode.NOERROR:
                    continue
                any_answer = any_answer or probe.aa
                rrset = probe.rrset(name, rdtype)
                if rrset is not None:
                    lookup.addresses.update(
                        dns.inet.canonicalize(rd.address) for rd in rrset
                    )
                alias = probe.rrset(name, CNAME)
                if alias is not None:
                    lookup.cname = alias[0].target
        if lookup.cname is not None and not lookup.addresses:
            target = await self.resolve_host(lookup.cname)
            lookup.addresses |= target.addresses
            any_answer = any_answer or target.status == "ok"
        if lookup.addresses:
            lookup.status = "ok"
        elif any_answer:
            lookup.status = "nodata"
        return lookup

    async def finalise(self) -> None:
        """Retry anything that depended on data found later, until stable.

        A nameserver lookup interrupted by a cycle may become resolvable once
        another nameserver in the cycle has been found.
        """
        while True:
            changed = False
            for zone in list(self.zones.values()):
                if zone.parent is not None:
                    changed |= await self._refresh_parent_answers(zone)
                if zone.unresolved:
                    changed |= await self._resolve_missing(zone)
                    if zone.addresses:
                        for probe in (
                            await self._fetch_all(zone, zone.name, NS)
                        ).values():
                            changed |= self._absorb_apex_ns(zone, probe)
            if not changed:
                return

    async def _refresh_parent_answers(self, zone: ZoneData) -> bool:
        parent = self.zones[zone.parent]
        missing = [ip for ip in parent.addresses if ip not in zone.parent_answers]
        if not missing:
            return False
        for ip in missing:
            store: dict[ProbeKey, Probe] = {}
            probe = await self._fetch(store, ip, zone.name, NS)
            zone.parent_answers[ip] = classify_parent_answer(probe, zone.name)
        self._absorb_parent_answers(zone)
        return True

    # -- gathering what the analysers need ------------------------------------

    async def _collect_parent_ds(self, zone: ZoneData) -> None:
        if zone.parent is None:
            return
        parent = self.zones[zone.parent]
        await asyncio.gather(
            *(
                self._fetch(zone.ds_probes, ip, zone.name, DS)
                for ip in sorted(parent.addresses)
            )
        )

    async def collect_full(self, zone: ZoneData) -> None:
        zone.full = True
        for name in sorted(zone.ns_names):
            lookup = await self.resolve_host(name)
            zone.hosts[name] = lookup
            for ip in lookup.addresses:
                zone.add_address(ip, name, "lookup")

        questions = [(zone.name, rdtype) for rdtype in APEX_TYPES]
        for name in zone.in_domain_hosts():
            questions += [(name, A), (name, AAAA)]
        questions += zone.extra_checks
        self.progress(f"Checking {zone.name} on {len(zone.addresses)} address(es)")

        async def ask(ip: str, proto: str, name: Name, rdtype) -> None:
            probe = await self.prober.query(ip, proto, name, rdtype)
            zone.probes[(ip, proto, name, rdtype)] = probe

        await asyncio.gather(
            *(
                ask(ip, proto, name, rdtype)
                for ip in sorted(zone.addresses)
                for proto in ("udp", "tcp")
                for name, rdtype in questions
            )
        )
        await self._collect_parent_ds(zone)

    async def collect_chain(self, zone: ZoneData) -> None:
        self.progress(f"Fetching chain of trust data for {zone.name}")
        await asyncio.gather(
            *(
                self._fetch(zone.probes, ip, zone.name, rdtype)
                for ip in sorted(zone.addresses)
                for rdtype in (DNSKEY, SOA, NS)
            )
        )
        await self._collect_parent_ds(zone)

    def _snapshot(self, full: set[Name]) -> tuple[int, ...]:
        return (
            len(full),
            len(self.zones),
            sum(len(z.addresses) for z in self.zones.values()),
            sum(len(z.ns_names) for z in self.zones.values()),
        )

    async def run(
        self,
        target: Name,
        full_path: bool = False,
        ns_domains: bool = False,
        extra_checks: Iterable[tuple[Name, dns.rdatatype.RdataType]] = (),
    ) -> Observations:
        await self.bootstrap()
        obs = Observations(
            target=target,
            zones=self.zones,
            notes=self.notes,
            now=self.now,
            full_path=full_path,
            ns_domains=ns_domains,
            policy=self.prober.policy,
        )
        obs.walk = await self.walk(target)
        obs.root_source = self.root_source
        if obs.walk.end != "apex":
            obs.queries_sent = self.prober.queries_sent
            return obs

        self.zones[target].extra_checks = list(extra_checks)
        full: dict[Name, None] = {target: None}
        while True:
            before = self._snapshot(set(full))
            await self.finalise()
            for name in list(full):
                await self.collect_full(self.zones[name])
            for name in list(full):
                zone = self.zones[name]
                if full_path and zone.parent is not None:
                    full.setdefault(zone.parent)
                if ns_domains:
                    for lookup in zone.hosts.values():
                        hosting = ns_hosting_zone(lookup)
                        if hosting is not None and hosting in self.zones:
                            full.setdefault(hosting)
            if self._snapshot(set(full)) == before:
                break

        chain: dict[Name, None] = {}
        for name in full:
            current: Name | None = name
            while current is not None:
                chain.setdefault(current)
                current = self.zones[current].parent
        for name in chain:
            if name not in full:
                await self.collect_chain(self.zones[name])
        obs.full_zones = list(full)
        obs.chain_zones = sorted(chain, key=lambda n: (len(n.labels), n))
        obs.queries_sent = self.prober.queries_sent
        return obs


# ---------------------------------------------------------------------------
# Small helpers shared by the analysers
# ---------------------------------------------------------------------------


def ns_hosting_zone(lookup: HostLookup) -> Name | None:
    """The zone a nameserver depends on. A name that doesn't exist isn't hosted."""
    return None if lookup.status == "nxdomain" else lookup.zone


def zone_answered(zone: ZoneData) -> bool:
    """Whether any of the zone's servers gave any authoritative answer."""
    return any(probe.answered and probe.aa for probe in zone.probes.values())


NOT_CHECKED = "Not checked: no server gave an authoritative answer."


def join_names(names: Iterable[Name]) -> str:
    return ", ".join(str(name) for name in sorted(names)) or "(none)"


def rdata_key(rrset: RRset | None) -> tuple:
    if rrset is None:
        return ()
    return tuple(sorted(rd.to_digestable(dns.name.root) for rd in rrset))


def rcode_text(probe: Probe) -> str:
    return dns.rcode.to_text(probe.rcode) if probe.answered else probe.outcome()


def server_label(zone: ZoneData, ip: str) -> str:
    info = zone.addresses.get(ip)
    if info is None or not info.names:
        return ip
    return f"{join_names(info.names)} ({ip})"


def servers_text(ips: Iterable[str]) -> str:
    return ", ".join(sorted(ips))


@dataclass
class NsView:
    """One distinct NS set a resolver might use for a zone, and its servers.

    A resolver that keeps the parent's delegation uses different servers from
    one that replaces it with the zone's own NS set, so when the sets differ,
    each one is reported on separately.
    """

    label: str  # such as "the parent's NS set"
    names: frozenset[Name]
    ips: set[str]
    chain: Chain | None = None


def ns_views(zone: ZoneData) -> list[NsView]:
    """The zone's distinct NS sets, or none if every source agrees."""
    referrals = [a for a in zone.parent_answers.values() if a.kind == "referral"]
    parent_sets = _group_by(
        ((a.ip, a) for a in referrals), lambda a: frozenset(a.ns)
    )
    parent_order = sorted(parent_sets, key=lambda s: (-len(parent_sets[s]), sorted(s)))
    child_variants, _ = group_variants(apex_probes(zone, zone.name, NS), zone.name, NS)
    child_sets = [
        (v.label, frozenset(rd.target for rd in v.rdatas)) for v in child_variants if v.rrset
    ]

    roles: dict[frozenset, list[str]] = {}
    for index, names in enumerate(parent_order, 1):
        suffix = f" {index}" if len(parent_order) > 1 else ""
        roles.setdefault(names, []).append(f"the parent's NS set{suffix}")
    for label, names in child_sets:
        suffix = f" {label}" if len(child_sets) > 1 else ""
        roles.setdefault(names, []).append(f"the zone's NS set{suffix}")
    if len(roles) < 2:
        return []

    views = []
    for names, labels in roles.items():
        label = labels[0] + (f" (also {' and '.join(labels[1:])})" if labels[1:] else "")
        ips = {ip for ip, info in zone.addresses.items() if info.names & names}
        views.append(NsView(label, names, ips))
    return views


def restrict(zone: ZoneData, ips: Iterable[str]) -> ZoneData:
    """A view of the zone that only includes some of its addresses."""
    keep = set(ips)
    return dataclasses.replace(
        zone, addresses={ip: info for ip, info in zone.addresses.items() if ip in keep}
    )


def view_tag(views: list[NsView], ips: Iterable[str]) -> str:
    """Which NS sets a group of servers belongs to, for labelling answers."""
    if not views:
        return ""
    wanted = {ip.split("/")[0] for ip in ips}
    labels = [view.label.split(" (also")[0] for view in views if view.ips & wanted]
    return f" ({'; '.join(labels)})" if labels else ""


def listed_by(zone: ZoneData, ip: str) -> str:
    names = zone.addresses[ip].names
    roles = []
    if names & zone.parent_ns:
        roles.append("parent")
    if names & zone.child_ns:
        roles.append("zone")
    return ",".join(roles) or "-"


def views_differ(views: list[NsView], states_by_ip: dict[str, set]) -> bool:
    """Whether the NS sets' servers, taken as groups, gave different answers."""
    per_view = []
    for view in views:
        states: set = set()
        for ip in view.ips:
            states |= states_by_ip.get(ip, set())
        if states:
            per_view.append(frozenset(states))
    return len(set(per_view)) > 1


def format_time(value: int) -> str:
    return time.strftime("%Y-%m-%d %H:%M:%SZ", time.gmtime(value))


def key_role(key) -> str:
    return "KSK" if key.flags & 1 else "ZSK"


def key_tag(key) -> int:
    return dns.dnssec.key_id(key)


def ds_text(ds) -> str:
    digest = DIGEST_NAMES.get(ds.digest_type, f"digest-{ds.digest_type}")
    return f"{ds.key_tag}/{int(ds.algorithm)}/{digest}"


def ds_presentation(owner: Name, ds) -> str:
    return f"{owner} IN DS {ds.to_text()}"


def bitmap_has(windows, rdtype: dns.rdatatype.RdataType) -> bool:
    window, offset = int(rdtype) >> 8, int(rdtype) & 0xFF
    for number, bitmap in windows:
        if number == window:
            index = offset // 8
            return index < len(bitmap) and bool(bitmap[index] & (0x80 >> (offset % 8)))
    return False


# ---------------------------------------------------------------------------
# DNSSEC primitives
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class SigCheck:
    status: str  # valid, bad, expired, not-yet-valid, unsupported or wrong-signer
    detail: str = ""

    @property
    def valid(self) -> bool:
        return self.status == "valid"


def check_signature(rrset: RRset, rrsig, key, zone: Name, now: float) -> SigCheck:
    """Verify the cryptography and the validity window separately.

    Verifying as of the signature's inception time lets "expired" and "bad
    signature" be told apart. allow_all_policy means deprecated algorithms are
    still verified, then reported as deprecated rather than looking broken.
    """
    if rrsig.signer != zone:
        return SigCheck("wrong-signer", f"signer name is {rrsig.signer}, not {zone}")
    if rrsig.expiration < rrsig.inception:
        return SigCheck("bad", "expiration is earlier than inception")
    keyset = dns.rdataset.from_rdata_list(0, [key])
    try:
        dns.dnssec.validate_rrsig(
            rrset,
            rrsig,
            {rrsig.signer: keyset},
            now=rrsig.inception,
            policy=dns.dnssec.allow_all_policy,
        )
    except dns.dnssec.UnsupportedAlgorithm:
        return SigCheck("unsupported", f"algorithm {int(rrsig.algorithm)} unsupported")
    except dns.dnssec.ValidationFailure as exc:
        return SigCheck("bad", str(exc))
    except Exception as exc:
        return SigCheck("unsupported", f"cannot verify: {exc}")
    if rrsig.expiration < now:
        return SigCheck("expired", f"expired at {format_time(rrsig.expiration)}")
    if rrsig.inception > now:
        return SigCheck("not-yet-valid", f"not valid until {format_time(rrsig.inception)}")
    return SigCheck("valid")


def algorithm_supported(algorithm: int) -> bool:
    try:
        get_algorithm_cls(algorithm)
        return True
    except Exception:
        return False


@dataclass
class SeenSig:
    rrsig: object
    servers: set[str] = field(default_factory=set)


@dataclass
class Variant:
    """One distinct answer, with the servers that returned it."""

    label: str
    rrset: RRset | None
    servers: set[str]
    sigs: list[SeenSig] = field(default_factory=list)

    @property
    def rdatas(self) -> list:
        return list(self.rrset) if self.rrset is not None else []


def group_variants(
    probes: Iterable[Probe],
    name: Name,
    rdtype: dns.rdatatype.RdataType,
    unusable_reason=None,
) -> tuple[list[Variant], dict[str, str]]:
    """Group answers by content. Returns variants and servers with no usable answer."""
    groups: dict[tuple, Variant] = {}
    sig_groups: dict[tuple, dict[bytes, SeenSig]] = {}
    unusable: dict[str, str] = {}
    for probe in probes:
        if probe.status == "skipped":
            continue
        reason = None
        if not probe.answered:
            reason = probe.outcome()
        elif probe.rcode not in (dns.rcode.NOERROR, dns.rcode.NXDOMAIN):
            reason = dns.rcode.to_text(probe.rcode)
        elif not probe.aa:
            reason = "not authoritative"
        elif unusable_reason is not None:
            reason = unusable_reason(probe)
        if reason is not None:
            unusable[probe.ip] = reason
            continue
        rrset = probe.rrset(name, rdtype)
        key = rdata_key(rrset)
        if key not in groups:
            groups[key] = Variant("", rrset, set())
            sig_groups[key] = {}
        groups[key].servers.add(probe.ip)
        sigs = probe.rrset(name, RRSIG, covers=rdtype)
        for rrsig in sigs or ():
            wire = rrsig.to_digestable(dns.name.root)
            seen = sig_groups[key].setdefault(wire, SeenSig(rrsig))
            seen.servers.add(probe.ip)
    variants = sorted(groups.values(), key=lambda v: (-len(v.servers), rdata_key(v.rrset)))
    for index, variant in enumerate(variants):
        variant.label = chr(ord("A") + index) if index < 26 else f"Z{index}"
        key = rdata_key(variant.rrset)
        variant.sigs = list(sig_groups[key].values())
    return variants, unusable


def apex_probes(
    zone: ZoneData, name: Name, rdtype: dns.rdatatype.RdataType
) -> list[Probe]:
    found = (
        best_probe(zone.probes, ip, name, rdtype) for ip in sorted(zone.addresses)
    )
    return [probe for probe in found if probe is not None]


def verdict_for_signature(check: SigCheck) -> str:
    if check.status == "bad":
        return f"bad signature ({check.detail})"
    return check.detail or check.status


@dataclass
class RRsetCheck:
    """How one RRset variant fares against one DNSKEY set."""

    ok: bool
    valid_servers: set[str]
    by_key: dict[int, SigCheck]
    reason: str = ""
    unverifiable: bool = False


def check_rrset_against_keys(
    variant: Variant, keys: Variant, zone: Name, now: float
) -> RRsetCheck:
    """Check every signature seen on this answer against one DNSKEY set."""
    if variant.rrset is None:
        return RRsetCheck(True, set(variant.servers), {})
    by_key: dict[int, SigCheck] = {}
    valid_servers: set[str] = set()
    problems: list[str] = []
    unverifiable = False
    for seen in variant.sigs:
        rrsig = seen.rrsig
        candidates = [
            key
            for key in keys.rdatas
            if key_tag(key) == rrsig.key_tag and key.algorithm == rrsig.algorithm
        ]
        if not candidates:
            problems.append(f"signed by key {rrsig.key_tag}, which isn't in the DNSKEY set")
            continue
        result = SigCheck("bad", "no candidate verified")
        for key in candidates:
            result = check_signature(variant.rrset, rrsig, key, zone, now)
            if result.valid:
                break
        previous = by_key.get(rrsig.key_tag)
        if previous is None or not previous.valid:
            by_key[rrsig.key_tag] = result
        if result.valid:
            valid_servers |= seen.servers
        elif result.status == "unsupported":
            unverifiable = True
            problems.append(f"key {rrsig.key_tag}: cannot verify ({result.detail})")
        else:
            problems.append(f"key {rrsig.key_tag}: {verdict_for_signature(result)}")
    if not variant.sigs:
        problems.append("missing RRSIG")
    ok = bool(valid_servers)
    reason = "; ".join(dict.fromkeys(problems))
    if ok and valid_servers != variant.servers:
        missing = variant.servers - valid_servers
        ok = False
        reason = f"no valid signature from {servers_text(missing)}" + (
            f" ({reason})" if reason else ""
        )
    return RRsetCheck(ok, valid_servers, by_key, reason, unverifiable and not ok)


@dataclass
class Entry:
    """One DS (or trust anchor) checked against one DNSKEY set."""

    ds: object
    keys: Variant
    key: object | None
    status: str  # ok, dead or cannot-verify
    reason: str = ""
    partial: str = ""


def build_entries(zone: Name, ds, keys: Variant, now: float) -> list[Entry]:
    """Follow one DS into one DNSKEY set: match, digest, then self-signature."""
    if ds.digest_type not in (1, 2, 4):
        return [
            Entry(ds, keys, None, "cannot-verify", f"digest type {ds.digest_type} unsupported")
        ]
    if not algorithm_supported(ds.algorithm):
        return [
            Entry(ds, keys, None, "cannot-verify", f"algorithm {int(ds.algorithm)} unsupported")
        ]
    if keys.rrset is None:
        return [Entry(ds, keys, None, "dead", "zone is unsigned (no DNSKEY returned)")]

    candidates = [
        key
        for key in keys.rdatas
        if key_tag(key) == ds.key_tag and key.algorithm == ds.algorithm
    ]
    if not candidates:
        return [Entry(ds, keys, None, "dead", "no matching DNSKEY")]

    matched = []
    for key in candidates:
        computed = dns.dnssec.make_ds(
            zone,
            key,
            ds.digest_type,
            policy=dns.dnssec.allow_all_policy,
            validating=True,
        )
        if computed.digest == ds.digest:
            matched.append(key)
    if not matched:
        return [
            Entry(
                ds,
                keys,
                candidates[0],
                "dead",
                f"digest doesn't match DNSKEY {ds.key_tag}",
            )
        ]

    entries = []
    for key in matched:
        tag = key_tag(key)
        sigs = [
            seen
            for seen in keys.sigs
            if seen.rrsig.key_tag == tag and seen.rrsig.algorithm == key.algorithm
        ]
        if not sigs:
            entries.append(
                Entry(ds, keys, key, "dead", f"DNSKEY set isn't signed by key {tag}")
            )
            continue
        valid_servers: set[str] = set()
        problems = []
        cannot_verify = False
        for seen in sigs:
            result = check_signature(keys.rrset, seen.rrsig, key, zone, now)
            if result.valid:
                valid_servers |= seen.servers
            else:
                problems.append(verdict_for_signature(result))
                cannot_verify = cannot_verify or result.status == "unsupported"
        reason = "; ".join(dict.fromkeys(problems))
        if not valid_servers:
            status = "cannot-verify" if cannot_verify else "dead"
            entries.append(
                Entry(ds, keys, key, status, f"RRSIG by key {tag} over DNSKEY set: {reason}")
            )
            continue
        partial = ""
        if valid_servers != keys.servers:
            partial = (
                f"RRSIG by key {tag} not valid from "
                f"{servers_text(keys.servers - valid_servers)}"
            )
        entries.append(Entry(ds, keys, key, "ok", partial=partial))
    return entries


@dataclass
class Denial:
    status: str  # ok, absent or invalid
    reason: str = ""
    signers: tuple[int, ...] = ()


def _check_proof_rrset(rrset: RRset, sigs, keysets: list[Variant], parent: Name, now: float):
    """A proof record only counts if a key in every parent DNSKEY set signed it."""
    if sigs is None:
        return False, "proof record has no RRSIG", ()
    signers: list[int] = []
    for keys in keysets:
        variant = Variant("", rrset, {"proof"}, [SeenSig(s, {"proof"}) for s in sigs])
        result = check_rrset_against_keys(variant, keys, parent, now)
        if not result.ok:
            return False, f"proof record {rrset.name}: {result.reason}", ()
        signers += [tag for tag, check in result.by_key.items() if check.valid]
    return True, "", tuple(sorted(set(signers)))


def _hash_covers(owner: str, nxt: str, value: str) -> bool:
    if owner < nxt:
        return owner < value < nxt
    return value > owner or value < nxt  # the last record wraps round


def check_ds_denial(
    msg: dns.message.Message,
    child: Name,
    parent: Name,
    keysets: list[Variant],
    now: float,
) -> Denial:
    """Is the parent's claim that this child has no DS properly signed and proved?"""
    records: dict[tuple, tuple[RRset, object]] = {}
    sigs: dict[tuple, object] = {}
    for rrset in msg.authority:
        if rrset.rdtype in (NSEC, NSEC3):
            records[(rrset.name, rrset.rdtype)] = (rrset, None)
        elif rrset.rdtype == RRSIG and rrset.covers in (NSEC, NSEC3):
            sigs[(rrset.name, rrset.covers)] = rrset
    if not records:
        return Denial("absent", "no NSEC or NSEC3 proof that the DS doesn't exist")

    def verified(key: tuple):
        return _check_proof_rrset(records[key][0], sigs.get(key), keysets, parent, now)

    # NSEC
    for key, (rrset, _) in records.items():
        if rrset.rdtype != NSEC or rrset.name != child:
            continue
        rd = rrset[0]
        if bitmap_has(rd.windows, DS):
            return Denial("invalid", f"NSEC for {child} says a DS exists")
        if not bitmap_has(rd.windows, NS):
            return Denial("invalid", f"NSEC for {child} says there is no delegation")
        ok, reason, signers = verified(key)
        return Denial("ok", signers=signers) if ok else Denial("invalid", reason)
    if any(k[1] == NSEC for k in records):
        return Denial("invalid", f"NSEC records don't prove {child} is a delegation without DS")

    # NSEC3
    def hashed(name: Name, rd) -> str:
        return dns.dnssec.nsec3_hash(name, rd.salt, rd.iterations, rd.algorithm)

    def owner_hash(rrset: RRset) -> str:
        return rrset.name.labels[0].decode().upper()

    entries = [k for k in records if k[1] == NSEC3]
    sample = records[entries[0]][0][0]
    if sample.algorithm != 1:
        return Denial("invalid", f"unsupported NSEC3 hash algorithm {sample.algorithm}")

    child_hash = hashed(child, sample)
    for key in entries:
        rrset = records[key][0]
        if owner_hash(rrset) == child_hash:
            if bitmap_has(rrset[0].windows, DS):
                return Denial("invalid", f"NSEC3 for {child} says a DS exists")
            ok, reason, signers = verified(key)
            return Denial("ok", signers=signers) if ok else Denial("invalid", reason)

    # No exact match, so this needs an opt-out span covering the next closer name.
    relative = child.relativize(parent).labels if child != parent else ()
    for depth in range(1, len(relative) + 1):
        encloser = Name(child.labels[depth:])
        encloser_hash = hashed(encloser, sample)
        encloser_key = next(
            (k for k in entries if owner_hash(records[k][0]) == encloser_hash), None
        )
        if encloser_key is None:
            continue
        next_closer = Name(child.labels[depth - 1 :])
        target_hash = hashed(next_closer, sample)
        for key in entries:
            rrset = records[key][0]
            rd = rrset[0]
            nxt = base64.b32hexencode(rd.next).decode().upper()
            if not _hash_covers(owner_hash(rrset), nxt, target_hash):
                continue
            if not rd.flags & 1:
                return Denial("invalid", f"NSEC3 span covering {child} isn't opt-out")
            ok, reason, signers = verified(key)
            if not ok:
                return Denial("invalid", reason)
            ok, reason, more = verified(encloser_key)
            if not ok:
                return Denial("invalid", reason)
            return Denial("ok", signers=tuple(sorted(set(signers) | set(more))))
    return Denial("invalid", f"NSEC3 records don't prove {child} has no DS")


# ---------------------------------------------------------------------------
# Chain of trust
# ---------------------------------------------------------------------------


@dataclass
class SigningEvidence:
    """DNSSEC records seen in the zone's own authoritative answers.

    A zone is looked at for signing whether or not it has a DS, so this records
    what was found, and how much was looked at, even when the answer is nothing.
    """

    answers: int = 0
    servers: set[str] = field(default_factory=set)
    dnskey: bool = False
    rrsig_types: set[str] = field(default_factory=set)
    denial: set[str] = field(default_factory=set)  # NSEC, NSEC3
    with_records: set[str] = field(default_factory=set)

    @property
    def any_records(self) -> bool:
        return bool(self.dnskey or self.rrsig_types or self.denial)

    def found_text(self) -> str:
        parts = []
        if self.rrsig_types:
            parts.append("RRSIG on " + ", ".join(sorted(self.rrsig_types)))
        parts += sorted(self.denial)
        return "; ".join(parts)

    def looked_text(self) -> str:
        return f"{self.answers} answer(s) from {len(self.servers)} server(s)"


def signing_evidence(zone: ZoneData) -> SigningEvidence:
    evidence = SigningEvidence()
    for (ip, _, _, _), probe in zone.probes.items():
        if ip not in zone.addresses or not probe.answered or not probe.aa or probe.msg is None:
            continue
        evidence.answers += 1
        evidence.servers.add(ip)
        for rrset in probe.msg.answer + probe.msg.authority:
            if not rrset.name.is_subdomain(zone.name):
                continue
            found = False
            if rrset.rdtype == DNSKEY and rrset.name == zone.name and len(rrset):
                evidence.dnskey = found = True
            elif rrset.rdtype == RRSIG:
                evidence.rrsig_types.add(dns.rdatatype.to_text(rrset.covers))
                found = True
            elif rrset.rdtype in (NSEC, NSEC3):
                evidence.denial.add(dns.rdatatype.to_text(rrset.rdtype))
                found = True
            if found:
                evidence.with_records.add(ip)
    return evidence


@dataclass
class Chain:
    """Everything known about one zone's place in the chain of trust."""

    zone: Name
    parent: Chain | None
    now: float = 0.0
    anchors: list = field(default_factory=list)
    ds_variants: list[Variant] = field(default_factory=list)
    ds_unusable: dict[str, str] = field(default_factory=dict)
    ds_server_count: int = 0
    key_variants: list[Variant] = field(default_factory=list)
    key_unusable: dict[str, str] = field(default_factory=dict)
    key_server_count: int = 0
    data_variants: dict[int, list[Variant]] = field(default_factory=dict)
    entries: list[tuple[str, Entry]] = field(default_factory=list)
    ds_checks: dict[tuple[str, str], RRsetCheck] = field(default_factory=dict)
    data_checks: dict[tuple[int, str, str], RRsetCheck] = field(default_factory=dict)
    denials: list[tuple[Denial, set[str]]] = field(default_factory=list)
    pair_states: dict[tuple[str, str], tuple[str, list[str]]] = field(default_factory=dict)
    own_state: str = "UNKNOWN"  # SECURE, BOGUS, PARTIAL, INSECURE or UNKNOWN
    state: str = "UNKNOWN"
    inherited_from: Name | None = None
    reasons: list[str] = field(default_factory=list)
    signing: SigningEvidence = field(default_factory=SigningEvidence)

    @property
    def dead_entries(self) -> list[tuple[str, Entry]]:
        if self.anchors:
            return []  # an unused trust anchor is a standby, not a fault
        return [(label, e) for label, e in self.entries if e.status == "dead"]

    @property
    def signed_parent(self) -> bool:
        return self.parent is not None and any(
            v.rrset is not None for v in self.parent.key_variants
        )

    def parent_keysets(self) -> list[Variant]:
        if self.parent is None:
            return []
        return [v for v in self.parent.key_variants if v.rrset is not None]

    def verdict(self) -> str:
        if self.state == "SECURE":
            return "SECURE, with dead paths" if self.dead_entries else "SECURE"
        if self.inherited_from is not None:
            own = (
                "own links valid"
                if self.own_state == "SECURE"
                else f"own state {self.own_state}"
            )
            return f"{self.state} (inherited from {self.inherited_from}; {own})"
        if self.state == "PARTIAL":
            if self.reasons:
                return "BOGUS on some paths"
            return "INCONSISTENT (secure on some paths, insecure on others)"
        if self.state == "INSECURE" and any(v.rrset is not None for v in self.key_variants):
            return "INSECURE (signed, but no DS: an island)"
        if self.state == "INSECURE" and self.parent is not None:
            source = "proven by the parent" if self.signed_parent else "in the parent"
            return f"INSECURE (no DS {source}; {self.signing_text()})"
        return self.state

    def signing_text(self) -> str:
        """What was found when looking for the zone's own signing."""
        evidence = self.signing
        if not self.key_variants or not evidence.answers:
            return "the zone's own signing couldn't be checked: no server answered"
        if evidence.any_records and not evidence.dnskey:
            return f"no DNSKEY, but {evidence.found_text()} found"
        if not evidence.any_records:
            return (
                "zone unsigned: no DNSKEY, RRSIG, NSEC or NSEC3 in "
                + evidence.looked_text()
            )
        return "zone signed"


def wrong_side_reason(zone: Name):
    """A DS answer from the child's side of the cut says nothing about the parent."""

    def check(probe: Probe) -> str | None:
        if probe.msg is None or probe.rrset(zone, DS) is not None:
            return None
        for rrset in probe.msg.authority:
            if rrset.rdtype == SOA and rrset.name == zone and zone != dns.name.root:
                return "answered from the child's side of the zone cut"
        return None

    return check


def combine_states(states: Iterable[str]) -> str:
    unique = set(states)
    if not unique:
        return "UNKNOWN"
    if len(unique) == 1:
        return next(iter(unique))
    if "SECURE" in unique or "INSECURE" in unique:
        if unique & {"BOGUS", "PARTIAL"}:
            return "PARTIAL"
    if "BOGUS" in unique or "PARTIAL" in unique:
        return "BOGUS"
    return "PARTIAL"


def keyset_state(
    chain: Chain, ds_rdatas: list, keys: Variant, now: float
) -> tuple[str, list[str], list[Entry]]:
    """The state of the zone if resolvers saw this DS set and this DNSKEY set.

    Signatures are always checked, whatever the DS link's state: a zone is
    checked for signing with or without a DS, and a fault above or at the DS
    must not hide a further fault below it.
    """
    entries = [
        entry for ds in ds_rdatas for entry in build_entries(chain.zone, ds, keys, now)
    ]
    problems = []
    if keys.rrset is not None:
        for rdtype, variants in chain.data_variants.items():
            for variant in variants:
                result = check_rrset_against_keys(variant, keys, chain.zone, now)
                chain.data_checks[(int(rdtype), variant.label, keys.label)] = result
                if not result.ok and not result.unverifiable:
                    problems.append(
                        f"{dns.rdatatype.to_text(rdtype)} from "
                        f"{servers_text(variant.servers)}: {result.reason}"
                    )
    if not ds_rdatas:
        if keys.rrset is not None:
            result = check_rrset_against_keys(keys, keys, chain.zone, now)
            if not result.ok and not result.unverifiable:
                problems.append(
                    f"DNSKEY from {servers_text(keys.servers)}: {result.reason}"
                )
        return "INSECURE", problems, entries

    good = [e for e in entries if e.status == "ok"]
    if not good:
        if all(e.status == "cannot-verify" for e in entries):
            return "INSECURE", problems, entries
        source = "anchor" if chain.anchors else "DS"
        reasons = [
            f"{source} {ds_text(e.ds)}: {e.reason}" for e in entries if e.status == "dead"
        ]
        return "BOGUS", reasons + problems, entries
    if problems:
        return "BOGUS", problems, entries
    return "SECURE", [], entries


def build_chain(
    zone: ZoneData, parent: Chain | None, parent_zone: ZoneData | None, anchors: list, now: float
) -> Chain:
    chain = Chain(zone.name, parent, now, anchors=anchors if parent is None else [])
    chain.signing = signing_evidence(zone)
    chain.key_server_count = len(zone.addresses)
    chain.key_variants, chain.key_unusable = group_variants(
        apex_probes(zone, zone.name, DNSKEY), zone.name, DNSKEY
    )
    for rdtype in (SOA, NS):
        variants, _ = group_variants(apex_probes(zone, zone.name, rdtype), zone.name, rdtype)
        chain.data_variants[int(rdtype)] = variants

    if parent is None:
        ds_sets = [Variant("", dns.rrset.from_rdata_list(zone.name, 0, anchors), set())]
    else:
        probes = [
            found
            for found in (
                best_probe(zone.ds_probes, ip, zone.name, DS)
                for ip in sorted(parent_zone.addresses)
            )
            if found is not None
        ]
        chain.ds_server_count = len(parent_zone.addresses)
        chain.ds_variants, chain.ds_unusable = group_variants(
            probes, zone.name, DS, wrong_side_reason(zone.name)
        )
        ds_sets = chain.ds_variants
        _check_ds_authentication(chain, probes, now)

    if parent is None:
        chain.ds_variants = ds_sets

    reasons: list[str] = []
    states: list[str] = []
    for ds_set in ds_sets:
        for keys in chain.key_variants:
            state, why, entries = keyset_state(chain, ds_set.rdatas, keys, now)
            chain.entries += [(ds_set.label, entry) for entry in entries]
            if parent is not None:
                state, why = _apply_ds_authentication(chain, ds_set, state, why)
            chain.pair_states[(ds_set.label, keys.label)] = (state, why)
            states.append(state)
            reasons += why
    chain.own_state = combine_states(states)
    chain.reasons = list(dict.fromkeys(reasons))
    if not chain.key_variants:
        if parent is not None and ds_sets and all(v.rrset is None for v in ds_sets):
            # No DS settles it for validators, whether or not the zone answers.
            outcomes = [_apply_ds_authentication(chain, v, "INSECURE", []) for v in ds_sets]
            chain.own_state = combine_states(state for state, _ in outcomes)
            chain.reasons = list(dict.fromkeys(r for _, why in outcomes for r in why))
        else:
            chain.own_state = "UNKNOWN"
            chain.reasons = ["no server returned a usable DNSKEY answer"]
    elif parent is not None and not chain.ds_variants:
        chain.own_state = "UNKNOWN"
        chain.reasons = ["no parent server returned a usable DS answer"]

    chain.state = chain.own_state
    if parent is not None and parent.state != "SECURE":
        chain.inherited_from = (
            parent.inherited_from if parent.inherited_from is not None else parent.zone
        )
        chain.state = {"PARTIAL": "BOGUS"}.get(parent.state, parent.state)
    return chain


def _check_ds_authentication(chain: Chain, probes: list[Probe], now: float) -> None:
    """Check DS sets against the parent's keys, and any proof that there is no DS."""
    keysets = chain.parent_keysets()
    for ds_set in chain.ds_variants:
        for keys in keysets:
            chain.ds_checks[(ds_set.label, keys.label)] = check_rrset_against_keys(
                ds_set, keys, chain.parent.zone, now
            )
    if not keysets:
        return
    grouped: dict[tuple, tuple[Denial, set[str]]] = {}
    for probe in probes:
        if not probe.answered or probe.msg is None or probe.rrset(chain.zone, DS) is not None:
            continue
        if probe.ip in chain.ds_unusable:
            continue
        denial = check_ds_denial(probe.msg, chain.zone, chain.parent.zone, keysets, now)
        key = (denial.status, denial.reason, denial.signers)
        grouped.setdefault(key, (denial, set()))[1].add(probe.ip)
    chain.denials = list(grouped.values())


def _apply_ds_authentication(
    chain: Chain, ds_set: Variant, state: str, why: list[str]
) -> tuple[str, list[str]]:
    keysets = chain.parent_keysets()
    if not keysets:
        return state, why
    if ds_set.rrset is None:
        problems = [
            f"proof of no DS for {chain.zone}: {denial.reason} ({servers_text(servers)})"
            for denial, servers in chain.denials
            if denial.status != "ok"
        ]
        return ("BOGUS", why + problems) if problems else (state, why)
    problems = []
    for keys in keysets:
        result = chain.ds_checks[(ds_set.label, keys.label)]
        if not result.ok and not result.unverifiable:
            problems.append(f"DS set signature under {chain.parent.zone}: {result.reason}")
    return ("BOGUS", why + problems) if problems else (state, why)


def build_chains(
    obs: Observations, anchors: list, progress: Callable[[str], None] = no_progress
) -> dict[Name, Chain]:
    chains: dict[Name, Chain] = {}
    for name in obs.chain_zones:  # shortest first, so parents come first
        progress(f"Validating the chain of trust at {name}")
        zone = obs.zones[name]
        parent = chains.get(zone.parent) if zone.parent is not None else None
        parent_zone = obs.zones.get(zone.parent) if zone.parent is not None else None
        chains[name] = build_chain(zone, parent, parent_zone, anchors, obs.now)
    return chains


@dataclass
class ChainPath:
    status: str  # OK, PARTIAL, DEAD, STANDBY, INSECURE or UNVERIFIABLE
    steps: list[str]
    reason: str = ""

    def text(self) -> str:
        path = " → ".join(self.steps)
        return f"{path} ({self.reason})" if self.reason else path


def _label(chain: Chain, text: str, variants: list[Variant], label: str) -> str:
    return f"{text}[{label}]" if len(variants) > 1 and label else text


def enumerate_chain_paths(chains: list[Chain]) -> list[ChainPath]:
    """Every path from a root anchor, via each DS and key, to one zone's data."""
    paths: list[ChainPath] = []

    def walk_zone(index: int, steps: list[str], signer: int | None, parent_keys: str | None):
        chain = chains[index]
        if not chain.ds_variants and index > 0:
            paths.append(ChainPath("DEAD", steps, f"no DS answer for {chain.zone}"))
            return
        for ds_set in chain.ds_variants:
            if index > 0 and ds_set.rrset is None:
                _end_without_ds(chain, ds_set, steps, signer)
                continue
            if index > 0 and signer is not None:
                check = chain.ds_checks.get((ds_set.label, parent_keys))
                if check is None or signer not in check.by_key or not check.by_key[signer].valid:
                    continue
            for ds in ds_set.rdatas:
                walk_entries(index, ds_set, ds, steps)

    def _end_without_ds(chain: Chain, ds_set: Variant, steps: list[str], signer: int | None):
        if chain.denials:
            for denial, _ in chain.denials:
                if denial.status != "ok":
                    paths.append(
                        ChainPath("DEAD", steps + [f"{chain.zone} no DS"], denial.reason)
                    )
                elif signer is None or signer in denial.signers:
                    paths.append(
                        ChainPath("INSECURE", steps + [f"{chain.zone} proven no DS"])
                    )
        elif chain.signed_parent:
            paths.append(ChainPath("DEAD", steps + [f"{chain.zone} no DS"], "no proof"))
        else:
            paths.append(ChainPath("INSECURE", steps + [f"{chain.zone} no DS"]))

    def walk_entries(index: int, ds_set: Variant, ds, steps: list[str]):
        chain = chains[index]
        is_anchor = bool(chain.anchors)
        prefix = (
            f"{_label(chain, str(chain.zone), chain.ds_variants, ds_set.label)} DS {ds.key_tag}"
            if not is_anchor
            else str(chain.zone)
        )
        for label, entry in chain.entries:
            if entry.ds is not ds and entry.ds != ds:
                continue
            if label != ds_set.label:
                continue
            here = steps + ([prefix] if not is_anchor else [])
            zone_key = _label(chain, str(chain.zone), chain.key_variants, entry.keys.label)
            if entry.status == "cannot-verify":
                tag = f"{prefix} {ds.key_tag}" if is_anchor else prefix
                paths.append(ChainPath("UNVERIFIABLE", here + ([tag] if is_anchor else []), entry.reason))
                continue
            if entry.status == "dead":
                step = f"{zone_key} {ds.key_tag}"
                status = "STANDBY" if is_anchor else "DEAD"
                paths.append(ChainPath(status, here + [step], entry.reason))
                continue
            here = here + [f"{zone_key} {key_tag(entry.key)}"]
            walk_exits(index, entry, here)

    def walk_exits(index: int, entry: Entry, steps: list[str]):
        chain = chains[index]
        keys = entry.keys
        ksk_tag = key_tag(entry.key)
        zone_key = _label(chain, str(chain.zone), chain.key_variants, keys.label)
        last = index == len(chains) - 1
        found = False
        for key in keys.rdatas:
            tag = key_tag(key)
            via = steps if tag == ksk_tag else steps + [f"{zone_key} {tag}"]
            if last:
                signed = []
                for rdtype, variants in chain.data_variants.items():
                    for variant in variants:
                        check = chain.data_checks.get((rdtype, variant.label, keys.label))
                        if check is not None and tag in check.by_key and check.by_key[tag].valid:
                            signed.append(dns.rdatatype.to_text(rdtype))
                if signed:
                    found = True
                    status = "PARTIAL" if entry.partial else "OK"
                    paths.append(
                        ChainPath(status, via + ["/".join(dict.fromkeys(signed))], entry.partial)
                    )
            else:
                next_chain = chains[index + 1]
                if _key_signs_next(next_chain, tag, keys.label):
                    found = True
                    walk_zone(index + 1, via, tag, keys.label)
        if not found:
            what = "its SOA or NS" if last else f"anything for {chains[index + 1].zone}"
            paths.append(ChainPath("DEAD", steps, f"no key in this DNSKEY set signs {what}"))

    def _key_signs_next(next_chain: Chain, tag: int, parent_keys: str) -> bool:
        for ds_set in next_chain.ds_variants:
            if ds_set.rrset is None:
                if not next_chain.denials:
                    return True
                if any(tag in d.signers or d.status != "ok" for d, _ in next_chain.denials):
                    return True
                continue
            check = next_chain.ds_checks.get((ds_set.label, parent_keys))
            if check is not None and tag in check.by_key and check.by_key[tag].valid:
                return True
        return False

    if chains:
        walk_zone(0, [], None, None)
    return paths


# ---------------------------------------------------------------------------
# Analysers: sections A to E
# ---------------------------------------------------------------------------


def analyse_delegation(zone: ZoneData, obs: Observations) -> list[Line]:
    lines: list[Line] = []

    def add(severity: Severity | None, text: str, detail: bool = False) -> None:
        lines.append(Line(severity, text, zone.name, "A. Delegation", detail))

    answers = zone.parent_answers
    referrals = {ip: a for ip, a in answers.items() if a.kind == "referral"}
    auths = {ip: a for ip, a in answers.items() if a.kind == "auth"}
    nocut = {ip: a for ip, a in answers.items() if a.kind in ("nodata", "nxdomain")}
    errors = {ip: a for ip, a in answers.items() if a.kind == "error"}

    # Parent NS, always shown: it's what everything below is judged against.
    ns_sets = _group_by(referrals.items(), lambda a: frozenset(a.ns))
    if zone.parent is not None:
        add(None, f"Parent zone: {zone.parent}")
    if len(ns_sets) == 1:
        add(None, f"Parent lists: {join_names(next(iter(ns_sets)))}")

    _analyse_ns_names(zone, add)

    if zone.parent is None:
        add(Severity.NOTE, "The root has no parent, so the parent checks don't apply.")
        return lines

    parent = obs.zones[zone.parent]
    if errors:
        for detail, ips in _group_by(errors.items(), lambda a: a.detail).items():
            add(Severity.WARN, f"Parent servers gave no delegation answer ({detail}): {servers_text(ips)}")
    if nocut:
        add(
            Severity.FAIL,
            "Parent servers disagree about the zone cut. No delegation from: "
            + servers_text(nocut),
        )

    if auths and not referrals:
        add(
            Severity.NOTE,
            f"All responding {zone.parent} servers answer authoritatively for {zone.name}, "
            "so the parent-side delegation and glue can't be observed. Comparing them "
            "with the zone's own data wasn't possible.",
        )
    elif auths:
        add(
            Severity.NOTE,
            "Some parent servers answer authoritatively, so the comparison uses only "
            f"those giving referrals. Authoritative: {servers_text(auths)}",
        )
    outside = sorted(ip for ip in auths if ip not in zone.addresses)
    if outside:
        add(
            Severity.NOTE,
            f"Parent servers answer authoritatively but aren't in the zone's NS set: {servers_text(outside)}",
        )
    if not referrals:
        _analyse_views(zone, obs, add)
        return lines

    # Parent NS against child NS, in both directions.
    if len(ns_sets) > 1:
        add(Severity.FAIL, "Parent servers return different NS sets:")
        for names, ips in ns_sets.items():
            add(None, f"    {join_names(names)}  [{servers_text(ips)}]")

    child_variants, _ = group_variants(apex_probes(zone, zone.name, NS), zone.name, NS)
    child_sets = [frozenset(rd.target for rd in v.rdatas) for v in child_variants if v.rrset]
    if not child_sets:
        if zone_answered(zone):
            add(Severity.FAIL, "No server gave an authoritative NS answer to compare with the parent.")
        else:
            add(Severity.NOTE, "Couldn't compare with the zone's own NS set: no server answered.")
    matched = True
    for parent_set in ns_sets:
        for child_set in child_sets:
            only_parent, only_child = parent_set - child_set, child_set - parent_set
            if only_parent:
                matched = False
                add(Severity.FAIL, f"NS in the parent but not the zone: {join_names(only_parent)}")
            if only_child:
                matched = False
                add(Severity.FAIL, f"NS in the zone but not the parent: {join_names(only_child)}")
    if matched and child_sets:
        add(Severity.OK, "Parent and zone NS sets match.")
    _analyse_views(zone, obs, add)

    ttls = {a.ns_ttl for a in referrals.values() if a.ns_ttl is not None}
    if zone.child_ns_ttl is not None and ttls and ttls != {zone.child_ns_ttl}:
        add(
            Severity.INFO,
            f"NS TTL differs: parent {', '.join(str(t) for t in sorted(ttls))}, zone {zone.child_ns_ttl}.",
        )

    _analyse_glue(zone, parent, referrals, add)
    return lines


@dataclass
class ViewStats:
    addresses: int
    working: int
    not_queried: int
    no_address: list[Name]
    serials: set[int]


def view_stats(zone: ZoneData, view: NsView, obs: Observations) -> ViewStats:
    working = not_queried = 0
    serials: set[int] = set()
    for ip in view.ips:
        probes = [zone.probes.get((ip, proto, zone.name, SOA)) for proto in ("udp", "tcp")]
        probes = [p for p in probes if p is not None]
        if obs.policy.skip_reason(ip) is not None:
            not_queried += 1
            continue
        good = [p for p in probes if p.status != "skipped" and _transport_fault(p) is None]
        working += bool(good)
        for probe in good:
            rrset = probe.rrset(zone.name, SOA)
            if rrset is not None:
                serials.add(rrset[0].serial)
    with_address = zone.names_with_addresses()
    return ViewStats(
        len(view.ips),
        working,
        not_queried,
        sorted(name for name in view.names if name not in with_address),
        serials,
    )


def _analyse_views(zone: ZoneData, obs: Observations, add) -> None:
    """When the NS sets differ, say how each one fares on its own."""
    views = obs.ns_views.get(zone.name, [])
    if not views:
        return
    add(
        None,
        "The NS sets differ, so the servers a resolver uses depend on whether it keeps "
        "the parent's set or replaces it with the zone's. Each set on its own:",
    )
    stats = {view.label: view_stats(zone, view, obs) for view in views}
    for view in views:
        info = stats[view.label]
        add(None, f"  {view.label[0].upper()}{view.label[1:]}: {join_names(view.names)}")
        parts = [f"{info.working} of {info.addresses} address(es) answer authoritatively"]
        if info.not_queried:
            parts[0] += f" ({info.not_queried} not publicly routable, so not queried)"
        if info.no_address:
            parts.append(f"no address for {join_names(info.no_address)}")
        if len(info.serials) == 1:
            parts.append(f"SOA serial {next(iter(info.serials))}")
        elif info.serials:
            parts.append("SOA serials " + ", ".join(str(s) for s in sorted(info.serials)))
        if view.chain is not None:
            parts.append(f"DNSSEC {view.chain.verdict()}")
        add(None, "    " + "; ".join(parts) + ".")
    if any(info.working for info in stats.values()):
        for view in views:
            info = stats[view.label]
            if info.working:
                continue
            why = "none of its servers answer authoritatively"
            if not info.addresses:
                why = "none of its nameservers has an address"
            elif info.not_queried == info.addresses:
                why = "none of its addresses is publicly routable"
            add(Severity.FAIL, f"Resolvers that use {view.label} can't reach the zone: {why}.")
    serial_sets = {frozenset(info.serials) for info in stats.values() if info.serials}
    if len(serial_sets) > 1:
        add(
            Severity.WARN,
            "The NS sets serve different versions of the zone: "
            + "; ".join(
                f"{view.label} has {', '.join(str(s) for s in sorted(stats[view.label].serials))}"
                for view in views
                if stats[view.label].serials
            )
            + ".",
        )
    states = {view.chain.state for view in views if view.chain is not None and view.chain.key_variants}
    if len(states) > 1:
        add(
            Severity.FAIL,
            "The DNSSEC result depends on which NS set a resolver uses: "
            + "; ".join(
                f"{view.chain.state} via {view.label}"
                for view in views
                if view.chain is not None and view.chain.key_variants
            )
            + ".",
        )


def _analyse_ns_names(zone: ZoneData, add) -> None:
    """Report nameserver hostnames that can't work."""
    for name, status in sorted(zone.unresolved.items()):
        listed = []
        if name in zone.parent_ns:
            listed.append("the parent")
        if name in zone.child_ns:
            listed.append("the zone")
        who = f"NS {name}, listed by {' and '.join(listed) or 'the zone'},"
        lookup = zone.hosts.get(name)
        source = f" from {lookup.zone}" if lookup is not None and lookup.zone is not None else ""
        if status == "cycle":
            add(
                Severity.FAIL,
                f"NS {name} can only be resolved through itself: no glue breaks "
                "this dependency cycle.",
            )
        elif status == "nxdomain":
            add(Severity.FAIL, f"{who} doesn't exist (NXDOMAIN{source}).")
        elif status == "nodata":
            add(Severity.FAIL, f"{who} exists but has no address records.")
        else:
            add(Severity.FAIL, f"{who} couldn't be resolved: its own zone's servers gave no answer.")
    for name, lookup in sorted(zone.hosts.items()):
        if lookup.cname is not None:
            add(Severity.FAIL, f"NS {name} is a CNAME to {lookup.cname} (RFC 2181 forbids this).")
        if lookup.status in ("nxdomain", "nodata") and name not in zone.unresolved:
            add(
                Severity.WARN,
                f"NS {name} has glue but its own zone says {lookup.status.upper()}.",
            )


def _group_by(items, key_of) -> dict:
    grouped: dict = {}
    for ip, item in items:
        grouped.setdefault(key_of(item), set()).add(ip)
    return grouped


def authoritative_addresses(zone: ZoneData, name: Name) -> set[str] | None:
    """A nameserver's addresses according to its own authoritative servers."""
    lookup = zone.hosts.get(name)
    addresses: set[str] = set()
    answered = False
    if lookup is not None and lookup.zone == zone.name:
        for rdtype in (A, AAAA):
            for probe in apex_probes(zone, name, rdtype):
                if probe.answered and probe.aa:
                    answered = True
                    rrset = probe.rrset(name, rdtype)
                    if rrset is not None:
                        addresses.update(dns.inet.canonicalize(r.address) for r in rrset)
        return addresses if answered else None
    if lookup is not None and lookup.status in ("ok", "nodata", "nxdomain"):
        return set(lookup.addresses)
    return None


def _analyse_glue(zone: ZoneData, parent: ZoneData, referrals, add) -> None:
    variants = _group_by(
        referrals.items(),
        lambda a: frozenset((name, frozenset(ips)) for name, ips in a.glue.items()),
    )
    if len(variants) > 1:
        add(Severity.WARN, f"Parent servers return {len(variants)} different sets of glue.")

    problems = 0
    compared = 0
    glue: dict[Name, set[str]] = {}
    for answer in referrals.values():
        for name, ips in answer.glue.items():
            glue.setdefault(name, set()).update(ips)
    delegated = set().union(*(a.ns for a in referrals.values()))

    for name in sorted(delegated):
        in_domain = name.is_subdomain(zone.name)
        given = glue.get(name, set())
        if in_domain and not given:
            problems += 1
            add(Severity.FAIL, f"Glue is required for {name} but the parent gives none.")
    for name in sorted(set(glue) - delegated):
        problems += 1
        add(Severity.WARN, f"Parent gives glue for {name}, which isn't in its NS set.")
    for name in sorted(set(glue) & delegated):
        if not name.is_subdomain(parent.name):
            problems += 1
            add(Severity.WARN, f"Unnecessary glue for {name}: it's outside {parent.name}.")
        auth = authoritative_addresses(zone, name)
        if auth is None:
            add(Severity.NOTE, f"Couldn't get {name}'s own addresses to compare with its glue.")
            continue
        compared += len(glue[name])
        wrong, missing = glue[name] - auth, auth - glue[name]
        if wrong:
            problems += 1
            add(
                Severity.FAIL,
                f"Glue for {name} isn't in its authoritative data: {servers_text(wrong)}",
            )
        if missing:
            problems += 1
            add(Severity.WARN, f"Glue for {name} lacks authoritative addresses: {servers_text(missing)}")
    if not glue and not problems:
        add(Severity.OK, "No glue given, and none is required.")
    elif compared and not problems:
        add(Severity.OK, f"Glue is consistent ({compared} address(es) compared).")


def analyse_reachability(zone: ZoneData, obs: Observations) -> list[Line]:
    lines: list[Line] = []
    section = "B. Reachability"

    def add(severity: Severity | None, text: str, detail: bool = False) -> None:
        lines.append(Line(severity, text, zone.name, section, detail))

    rows = []
    good_addresses = 0
    skipped = 0
    tested = 0
    server_lines: list[tuple[Severity, str]] = []
    address_lines: list[tuple[Severity, str]] = []
    fault_kinds: set[str] = set()
    not_queried = 0
    for ip in sorted(zone.addresses, key=lambda i: (join_names(zone.addresses[i].names), i)):
        info = zone.addresses[ip]
        udp = zone.probes.get((ip, "udp", zone.name, SOA))
        tcp = zone.probes.get((ip, "tcp", zone.name, SOA))
        special = obs.policy.special(ip)
        skipped_here = special is not None and not obs.policy.is_allowed(ip)
        rows.append(
            (
                join_names(info.names),
                ip,
                listed_by(zone, ip),
                ",".join(sorted(info.sources)),
                "not queried" if skipped_here else udp.outcome() if udp else "not tested",
                "not queried" if skipped_here else tcp.outcome() if tcp else "not tested",
            )
        )
        if special is not None:
            if skipped_here:
                not_queried += 1
                fault_kinds.add("addresses not publicly routable")
                address_lines.append(
                    (
                        Severity.FAIL,
                        f"{server_label(zone, ip)} is a {special} address, which isn't "
                        "publicly routable, so it wasn't queried.",
                    )
                )
            else:
                address_lines.append(
                    (
                        Severity.NOTE,
                        f"{server_label(zone, ip)} is a {special} address, which isn't "
                        "publicly routable. It was queried because --allow-range covers it.",
                    )
                )
            if skipped_here:
                continue
        working = 0
        results: dict[tuple[Severity, str], list[str]] = {}
        for probe in (udp, tcp):
            if probe is None:
                continue
            if probe.status == "skipped":
                skipped += 1
                continue
            tested += 1
            fault = _transport_fault(probe)
            if fault is not None:
                results.setdefault((Severity.FAIL, fault), []).append(probe.proto.upper())
                fault_kinds.add(fault)
                continue
            working += 1
            if probe.ra:
                results.setdefault((Severity.INFO, "offers recursion (RA=1)"), []).append(
                    probe.proto.upper()
                )
        for (severity, text), protos in results.items():
            server_lines.append(
                (severity, f"{server_label(zone, ip)} over {' and '.join(protos)}: {text}.")
            )
        good_addresses += working > 0
    # An unroutable address is its own fault, whatever else happens.
    for severity, text in address_lines:
        add(severity, text)
    # If nothing works, that is one fault: the table below shows each server's result.
    for severity, text in server_lines:
        if good_addresses or severity != Severity.FAIL:
            add(severity, text)
    for name in sorted(zone.ns_names - zone.names_with_addresses()):
        role = ",".join(
            r for r, names in (("parent", zone.parent_ns), ("zone", zone.child_ns)) if name in names
        )
        rows.append((str(name), "no address", role or "-", "-", "-", "-"))
    rows.sort(key=lambda row: (row[0], row[1]))

    columns = len(TABLE_HEADER)
    widths = [max(len(str(row[i])) for row in rows + [TABLE_HEADER]) for i in range(columns)]
    for row in [TABLE_HEADER] + rows:
        add(None, "  ".join(str(cell).ljust(width) for cell, width in zip(row, widths)).rstrip())

    for (ip, proto, name, rdtype), probe in sorted(
        zone.probes.items(), key=lambda kv: (kv[0][0], kv[0][1], kv[0][2], int(kv[0][3]))
    ):
        if proto != "udp" or not probe.tc:
            continue
        tcp = zone.probes.get((ip, "tcp", name, rdtype))
        if tcp is not None and not tcp.answered and tcp.status != "skipped":
            add(
                Severity.FAIL,
                f"{server_label(zone, ip)}: {name} {dns.rdatatype.to_text(rdtype)} is truncated "
                f"over UDP and TCP fails ({tcp.outcome()}), so it can't be retrieved.",
            )

    if not zone.addresses:
        add(Severity.FAIL, "No nameserver address is known, so the zone is unreachable.")
    elif (tested or not_queried) and not good_addresses:
        why = ", ".join(sorted(fault_kinds))
        add(Severity.FAIL, f"No nameserver gave an authoritative answer, so the zone is unreachable: {why}.")
    elif not [line for line in lines if line.severity == Severity.FAIL]:
        add(Severity.OK, f"All {tested} tested address and transport combinations answer authoritatively.")
    if skipped:
        add(Severity.NOTE, f"{skipped} address and transport combination(s) skipped.")
    return lines


def _transport_fault(probe: Probe) -> str | None:
    if not probe.answered:
        return f"unreachable ({probe.outcome()})"
    if probe.rcode != dns.rcode.NOERROR:
        return f"refusing ({rcode_text(probe)})"
    if not probe.aa:
        return "lame (answers, but not authoritatively)"
    return None


TABLE_HEADER = ("NS", "ADDRESS", "LISTED BY", "SOURCE", "UDP", "TCP")


def _soa_fields(rd) -> tuple:
    return (str(rd.mname).lower(), str(rd.rname).lower(), rd.refresh, rd.retry, rd.expire, rd.minimum)


def analyse_serials(zone: ZoneData, obs: Observations) -> list[Line]:
    lines: list[Line] = []
    section = "C. Zone version"

    def add(severity: Severity | None, text: str, detail: bool = False) -> None:
        lines.append(Line(severity, text, zone.name, section, detail))

    serials: dict[int, set[str]] = {}
    fields: dict[tuple, set[str]] = {}
    for (ip, proto, name, rdtype), probe in zone.probes.items():
        if name != zone.name or rdtype != SOA or not probe.answered or not probe.aa:
            continue
        rrset = probe.rrset(zone.name, SOA)
        if rrset is None:
            continue
        serials.setdefault(rrset[0].serial, set()).add(f"{ip}/{proto}")
        add(Severity.OK, f"{ip} over {proto.upper()}: serial {rrset[0].serial}", detail=True)
        fields.setdefault(_soa_fields(rrset[0]), set()).add(f"{ip}/{proto}")

    if not serials:
        if zone_answered(zone):
            add(Severity.FAIL, "No server returned an SOA record.")
        else:
            add(Severity.NOTE, NOT_CHECKED)
        return lines
    if len(serials) == 1:
        serial, where = next(iter(serials.items()))
        add(Severity.OK, f"SOA serial {serial} on all {len(where)} address and transport combinations.")
    else:
        spread = max(serials) - min(serials)
        # DNS is loosely coherent, so servers can legitimately be a version apart.
        add(Severity.WARN, f"SOA serials differ across servers (spread {spread}):")
        views = obs.ns_views.get(zone.name, [])
        for serial, where in sorted(serials.items()):
            add(None, f"    {serial}: {servers_text(where)}{view_tag(views, where)}")
    if len(fields) > 1:
        add(Severity.WARN, "Other SOA fields differ across servers:")
        for values, where in fields.items():
            add(None, f"    {' '.join(str(v) for v in values)}: {servers_text(where)}")
    return lines


def _answer_state(probe: Probe, name: Name, rdtype) -> tuple | None:
    if not probe.answered or probe.tc or not probe.aa:
        return None
    if probe.rcode == dns.rcode.NXDOMAIN:
        return ("NXDOMAIN",)
    if probe.rcode != dns.rcode.NOERROR:
        return (dns.rcode.to_text(probe.rcode),)
    rrset = probe.rrset(name, rdtype)
    if rrset is not None:
        return ("data", rdata_key(rrset))
    alias = probe.rrset(name, CNAME)
    if alias is not None:
        return ("CNAME", rdata_key(alias))
    return ("NODATA",)


def _state_text(state: tuple, probe: Probe, name: Name, rdtype) -> str:
    if state[0] == "data":
        rrset = probe.rrset(name, rdtype)
        return " | ".join(sorted(rd.to_text() for rd in rrset))
    if state[0] == "CNAME":
        return "CNAME " + str(probe.rrset(name, CNAME)[0].target)
    return state[0]


def analyse_rrsets(zone: ZoneData, obs: Observations) -> list[Line]:
    lines: list[Line] = []
    section = "D. RRset consistency"

    def add(severity: Severity | None, text: str, detail: bool = False) -> None:
        lines.append(Line(severity, text, zone.name, section, detail))

    questions = sorted(
        {(name, rdtype) for _, _, name, rdtype in zone.probes}, key=lambda q: (q[0], int(q[1]))
    )
    compared = 0
    consistent = 0
    varying_sigs = 0
    views = obs.ns_views.get(zone.name, [])
    for name, rdtype in questions:
        type_text = dns.rdatatype.to_text(rdtype)
        states: dict[tuple, tuple[set[str], Probe]] = {}
        ttls: dict[int, set[str]] = {}
        sig_sets: dict[frozenset, set[str]] = {}
        by_ip: dict[str, dict[str, tuple]] = defaultdict(dict)
        for (ip, proto, qname, qtype), probe in zone.probes.items():
            if qname != name or qtype != rdtype:
                continue
            state = _answer_state(probe, name, rdtype)
            if state is None:
                continue
            by_ip[ip][proto] = state
            entry = states.setdefault(state, (set(), probe))
            entry[0].add(f"{ip}/{proto}")
            rrset = probe.rrset(name, rdtype)
            if rrset is not None:
                ttls.setdefault(rrset.ttl, set()).add(f"{ip}/{proto}")
            sigs = probe.rrset(name, RRSIG, covers=rdtype)
            if sigs is not None:
                digest = frozenset(s.to_digestable(dns.name.root) for s in sigs)
                sig_sets.setdefault(digest, set()).add(ip)

        title = f"{name} {type_text}"
        if not states:
            continue  # nothing authoritative to compare
        compared += 1
        if rdtype == SOA and name == zone.name:
            consistent += 1
            continue  # section C reports the SOA
        if len(states) > 1:
            severity = Severity.FAIL if rdtype in STRICT_CONSISTENCY_TYPES else Severity.WARN
            states_by_ip = {ip: set(per_proto.values()) for ip, per_proto in by_ip.items()}
            if views_differ(views, states_by_ip):
                # Which answer a resolver gets depends on the NS set it follows.
                add(severity, f"{title} differs between NS sets:")
            else:
                add(severity, f"{title} differs across servers:")
            for state, (where, probe) in states.items():
                add(
                    None,
                    f"    {_state_text(state, probe, name, rdtype)}  [{servers_text(where)}]"
                    f"{view_tag(views, where)}",
                )
        else:
            consistent += 1
            if next(iter(states))[0] == "data":
                add(Severity.OK, f"{title} consistent", detail=True)
        differing = sorted(
            ip
            for ip, per_proto in by_ip.items()
            if len(per_proto) == 2 and per_proto["udp"] != per_proto["tcp"]
        )
        if differing:
            add(Severity.WARN, f"{title} differs between UDP and TCP on: {', '.join(differing)}")
        if len(ttls) > 1:
            add(
                Severity.INFO,
                f"{title} TTL varies across servers: {min(ttls)}s to {max(ttls)}s "
                f"({len(ttls)} different values).",
            )
            for ttl, where in sorted(ttls.items()):
                add(None, f"    {ttl}s: {servers_text(where)}", detail=True)
        if len(sig_sets) > 1:
            varying_sigs += 1
            add(Severity.INFO, f"{title}: RRSIG bytes differ ({len(sig_sets)} sets).", detail=True)
    if varying_sigs:
        add(
            Severity.INFO,
            f"RRSIG bytes differ across servers on {varying_sigs} RRset(s). This is normal "
            "for online signing and multi-signer setups; section F checks the signatures.",
        )
    if not compared:
        add(Severity.NOTE, NOT_CHECKED)
    else:
        add(
            Severity.OK if consistent == compared else None,
            f"{consistent} of {compared} name and type combinations are consistent.",
        )
    return lines


def analyse_signing(zone: ZoneData, chain: Chain, obs: Observations) -> list[Line]:
    lines: list[Line] = []
    section = "E. DNSSEC signing"
    now = obs.now

    def add(severity: Severity | None, text: str, detail: bool = False) -> None:
        lines.append(Line(severity, text, zone.name, section, detail))

    signed = [v for v in chain.key_variants if v.rrset is not None]
    unsigned = [v for v in chain.key_variants if v.rrset is None]
    has_ds = any(v.rrset is not None for v in chain.ds_variants)
    is_root = zone.parent is None

    if signed and unsigned:
        state = "mixed"
        add(
            Severity.FAIL,
            "Signing state is mixed. No DNSKEY from: "
            + servers_text(set().union(*(v.servers for v in unsigned))),
        )
    elif signed and (has_ds or is_root):
        state = "signed + DS"
        add(Severity.OK, "Zone is signed" + (" (trust anchor)." if is_root else " and has a DS in the parent."))
    elif signed:
        state = "signed, no DS"
        add(Severity.NOTE, "Zone is signed but has no DS in the parent, so it isn't validated (an island).")
    elif not chain.key_variants:
        state = "unknown"
        if zone_answered(zone):
            add(Severity.FAIL, "No server returned a usable DNSKEY answer.")
        else:
            add(Severity.NOTE, NOT_CHECKED)
    elif has_ds:
        state = "unsigned + DS"
        add(Severity.FAIL, "BOGUS: the parent has a DS, but the zone is unsigned.")
    else:
        state = "unsigned, no DS"
        if not chain.signing.any_records:
            add(
                Severity.INFO,
                "Zone is unsigned and has no DS: no DNSKEY, RRSIG, NSEC or NSEC3 in "
                + chain.signing.looked_text()
                + ".",
            )
    if not signed and chain.signing.any_records:
        # Signatures without keys: a partly signed zone, or one mid-transition.
        add(
            Severity.WARN,
            f"No DNSKEY is published, but answers carry DNSSEC records: "
            f"{chain.signing.found_text()} (from {servers_text(chain.signing.with_records)}). "
            "The zone may be partly signed or part-way through being signed or unsigned.",
        )

    if signed:
        _analyse_signatures(zone, signed, now, add)
        _analyse_algorithms(zone, chain, signed, add)
    _analyse_published_records(zone, chain, signed, add)

    if state == "signed, no DS":
        add(None, "DS records that could be published, from the zone's SEP keys:")
        for keys in signed:
            sep = [k for k in keys.rdatas if k.flags & 1] or keys.rdatas
            for key in sep:
                ds = dns.dnssec.make_ds(zone.name, key, "SHA256", policy=dns.dnssec.allow_all_policy)
                add(None, f"    {ds_presentation(zone.name, ds)}")
    return lines


def _analyse_signatures(zone: ZoneData, signed: list[Variant], now: float, add) -> None:
    grouped: dict[tuple, set[str]] = {}
    for rdtype in (SOA, NS, DNSKEY):
        type_text = dns.rdatatype.to_text(rdtype)
        for probe in apex_probes(zone, zone.name, rdtype):
            if not probe.answered or not probe.aa or probe.rrset(zone.name, rdtype) is None:
                continue
            sigs = probe.rrset(zone.name, RRSIG, covers=rdtype)
            if sigs is None:
                grouped.setdefault((Severity.FAIL, f"{type_text}: missing RRSIG"), set()).add(probe.ip)
                continue
            for rrsig in sigs:
                where = f"{type_text} RRSIG by key {rrsig.key_tag}"
                if rrsig.signer != zone.name:
                    grouped.setdefault(
                        (Severity.FAIL, f"{where}: wrong signer name {rrsig.signer}"), set()
                    ).add(probe.ip)
                if rrsig.expiration < now:
                    message = f"{where} expired at {format_time(rrsig.expiration)}"
                    grouped.setdefault((Severity.FAIL, message), set()).add(probe.ip)
                elif rrsig.inception > now:
                    message = f"{where} not valid until {format_time(rrsig.inception)}"
                    grouped.setdefault((Severity.FAIL, message), set()).add(probe.ip)
                elif rrsig.expiration - now < EXPIRY_WARNING_FRACTION * (
                    rrsig.expiration - rrsig.inception
                ):
                    message = f"{where} expires soon, at {format_time(rrsig.expiration)}"
                    grouped.setdefault((Severity.WARN, message), set()).add(probe.ip)
    for (severity, message), ips in sorted(grouped.items(), key=lambda kv: kv[0][1]):
        where = f"all {len(ips)} servers" if ips == set(zone.addresses) else servers_text(ips)
        add(severity, f"{message} [{where}]")
    if not grouped:
        add(Severity.OK, "SOA, NS and DNSKEY signatures are present and within their validity windows.")


def _analyse_algorithms(zone: ZoneData, chain: Chain, signed: list[Variant], add) -> None:
    for keys in signed:
        algorithms = {int(k.algorithm) for k in keys.rdatas}
        for ds_set in chain.ds_variants:
            for ds in ds_set.rdatas:
                if int(ds.algorithm) not in algorithms:
                    add(
                        Severity.WARN,
                        f"DS {ds_text(ds)} uses an algorithm with no DNSKEY (RFC 6840 §5.11).",
                    )
        for variant in chain.data_variants.get(int(SOA), []):
            signing = {int(seen.rrsig.algorithm) for seen in variant.sigs}
            for algorithm in sorted(algorithms - signing):
                add(
                    Severity.WARN,
                    f"DNSKEY set has algorithm {algorithm}, but the SOA from "
                    f"{servers_text(variant.servers)} has no signature with it (RFC 6840 §5.11).",
                )
        for key in keys.rdatas:
            if int(key.algorithm) in DEPRECATED_ALGORITHMS:
                add(
                    Severity.WARN,
                    f"DNSKEY {key_tag(key)} uses deprecated algorithm {int(key.algorithm)}.",
                )
    if zone.parent is not None:
        for ds_set in chain.ds_variants:
            for ds in ds_set.rdatas:
                if ds.digest_type in DEPRECATED_DIGESTS:
                    add(Severity.WARN, f"DS {ds_text(ds)} uses a deprecated digest type.")
                if int(ds.algorithm) in DEPRECATED_ALGORITHMS:
                    add(Severity.WARN, f"DS {ds_text(ds)} uses a deprecated algorithm.")


def _analyse_published_records(
    zone: ZoneData, chain: Chain, signed: list[Variant], add
) -> None:
    published = {
        (key_tag(k), int(k.algorithm), k.to_digestable(dns.name.root))
        for keys in signed
        for k in keys.rdatas
    }
    published_tags = {(tag, alg) for tag, alg, _ in published}
    current_ds = {
        (ds.key_tag, int(ds.algorithm), ds.digest_type, ds.digest)
        for ds_set in chain.ds_variants
        for ds in ds_set.rdatas
    }
    for rdtype, name in ((CDS, "CDS"), (CDNSKEY, "CDNSKEY")):
        variants, _ = group_variants(apex_probes(zone, zone.name, rdtype), zone.name, rdtype)
        for variant in variants:
            for rd in variant.rdatas:
                if rd.algorithm == 0:
                    add(Severity.INFO, f"{name} requests removal of the DS (RFC 8078).")
                elif rdtype == CDS:
                    if (rd.key_tag, int(rd.algorithm)) not in published_tags:
                        add(Severity.WARN, f"CDS {ds_text(rd)} matches no published DNSKEY.")
                    elif (rd.key_tag, int(rd.algorithm), rd.digest_type, rd.digest) not in current_ds:
                        add(Severity.INFO, f"CDS {ds_text(rd)} isn't in the current DS set: it requests a change.")
                else:
                    wire = rd.to_digestable(dns.name.root)
                    if not any(wire == item[2] for item in published):
                        add(Severity.WARN, f"CDNSKEY {key_tag(rd)} isn't in the DNSKEY set.")


# ---------------------------------------------------------------------------
# Section F: rendering the chain of trust
# ---------------------------------------------------------------------------


def chain_lines(chain: Chain, chains: dict[Name, Chain], obs: Observations) -> list[Line]:
    """Report one zone's links: a tree, then its verdict and any reasons."""
    lines: list[Line] = []
    section = "F. Chain of trust"

    def add(severity: Severity | None, text: str) -> None:
        lines.append(Line(severity, text, chain.zone, section))

    tag = severity_for_state(chain)
    zone = obs.zones[chain.zone]
    kind = "full checks" if zone.full else "chain only"
    add(None, f"{chain.zone}  ({kind})")

    for name, reason in sorted(chain.ds_unusable.items()):
        add(Severity.WARN, f"  Parent server {name} gave no usable DS answer: {reason}")
    answered = zone_answered(zone)
    if answered:
        for name, reason in sorted(chain.key_unusable.items()):
            add(Severity.WARN, f"  Server {name} gave no usable DNSKEY answer: {reason}")
    if len(chain.ds_variants) > 1 and chain.parent is not None:
        add(Severity.FAIL, f"  Parent servers return {len(chain.ds_variants)} different DS sets.")
    if len(chain.key_variants) > 1:
        add(Severity.FAIL, f"  Servers return {len(chain.key_variants)} different DNSKEY sets.")

    for ds_set in chain.ds_variants:
        for keys in chain.key_variants:
            parts = []
            if chain.anchors:
                parts.append("Trust anchors")
            else:
                parts.append(
                    f"DS set {ds_set.label} [parent: {len(ds_set.servers)}/{chain.ds_server_count}]"
                )
            views = obs.ns_views.get(chain.zone, [])
            parts.append(
                f"DNSKEY set {keys.label} [auth: {len(keys.servers)}/{chain.key_server_count}]"
                f"{view_tag(views, keys.servers)}"
            )
            add(None, "  " + "   ".join(parts))
            if not chain.anchors:
                lines.append(
                    Line(None, f"    DS from: {servers_text(ds_set.servers)}", chain.zone, section, True)
                )
            lines.append(
                Line(None, f"    DNSKEY from: {servers_text(keys.servers)}", chain.zone, section, True)
            )
            if not chain.anchors and ds_set.rrset is None:
                add(None, f"  └─ no DS records")
            for label, entry in chain.entries:
                if label != ds_set.label or entry.keys is not keys:
                    continue
                severity, text = _entry_line(chain, entry)
                lines.append(
                    Line(
                        severity,
                        text,
                        chain.zone,
                        section,
                        in_summary=entry.status != "dead" or chain.own_state == "SECURE",
                    )
                )
                if entry.partial:
                    add(Severity.WARN, f"  │    {entry.partial}")
    for keys in chain.key_variants:
        for key in keys.rdatas:
            add(None, _signer_line(chain, chains, keys, key))

    for denial, servers in chain.denials:
        if denial.status == "ok":
            add(Severity.OK, f"  Signed proof that no DS exists ({len(servers)} parent servers).")

    lines.append(
        Line(
            tag,
            f"  Verdict: {chain.verdict()}",
            chain.zone,
            section,
            in_summary=not chain.reasons and not chain.dead_entries,
        )
    )
    # Section A reports a difference between the sets; these say what each gives.
    for view in obs.ns_views.get(chain.zone, []):
        if view.chain is not None:
            add(None, f"    via {view.label}: {view.chain.verdict()}")
    if chain.inherited_from is None:
        for reason in chain.reasons:
            state = "BOGUS" if chain.own_state in ("BOGUS", "PARTIAL") else chain.own_state
            # Section B has already reported a fully checked zone as unreachable.
            lines.append(
                Line(
                    Severity.FAIL,
                    f"  {state} {chain.zone}: {reason}",
                    chain.zone,
                    section,
                    in_summary=answered or not zone.full,
                )
            )
    elif chain.reasons:
        for reason in chain.reasons:
            add(Severity.FAIL, f"  Own fault at {chain.zone}, separate from the inherited one: {reason}")
    return lines


def severity_for_state(chain: Chain) -> Severity:
    if chain.state in ("BOGUS", "PARTIAL", "UNKNOWN"):
        return Severity.FAIL
    if chain.state == "SECURE" and chain.dead_entries and not chain.anchors:
        return Severity.WARN
    if chain.state == "INSECURE":
        return Severity.NOTE
    return Severity.OK


def _entry_line(chain: Chain, entry: Entry) -> tuple[Severity, str]:
    ds = entry.ds
    source = f"anchor {ds_text(ds)}" if chain.anchors else f"DS {ds_text(ds)}"
    if entry.status == "ok":
        return (
            Severity.OK,
            f"  ├─ {source} → DNSKEY {key_tag(entry.key)} ({key_role(entry.key)}) digest OK → signs DNSKEY OK",
        )
    if entry.status == "cannot-verify":
        return Severity.NOTE, f"  ├─ {source} → cannot verify: {entry.reason}"
    if chain.anchors:
        return Severity.NOTE, f"  ├─ {source} → standby: {entry.reason}"
    return Severity.WARN, f"  ├─ {source} → {entry.reason} (dead path)"


def _signer_line(
    chain: Chain, chains: dict[Name, Chain], keys: Variant, key
) -> str:
    tag = key_tag(key)
    signs: list[str] = []

    def describe(what: str, result: RRsetCheck) -> None:
        check = result.by_key.get(tag)
        if check is not None:
            signs.append(f"{what} {'OK' if check.valid else verdict_for_signature(check)}")

    dnskey = check_rrset_against_keys(keys, keys, chain.zone, chain.now)
    describe("DNSKEY", dnskey)
    for rdtype, variants in chain.data_variants.items():
        for variant in variants:
            result = chain.data_checks.get((rdtype, variant.label, keys.label))
            if result is not None:
                describe(dns.rdatatype.to_text(rdtype), result)
    for other in chains.values():
        if other.parent is chain:
            for ds_set in other.ds_variants:
                result = other.ds_checks.get((ds_set.label, keys.label))
                if result is not None and ds_set.rrset is not None:
                    describe(f"DS of {other.zone}", result)
            if any(tag in d.signers for d, _ in other.denials):
                signs.append(f"no-DS proof for {other.zone} OK")
    text = ", ".join(dict.fromkeys(signs)) if signs else "signs nothing seen (standby)"
    return f"  │  DNSKEY {tag}/{int(key.algorithm)} ({key_role(key)}) set {keys.label}: {text}"


# ---------------------------------------------------------------------------
# Section G: what-if DS
# ---------------------------------------------------------------------------


@dataclass
class Candidate:
    """A DS the user might publish, for the zone named by its owner."""

    owner: Name
    rdata: object
    mode: str = "add"  # "add" to the live DS set, or "replace" it
    source: str = ""


def parse_ds_text(text: str, source: str, default_owner: Name) -> list[tuple[Name, object, str]]:
    """Parse DS records as full RRs, bare rdata or BIND dsset- file content.

    Returns (owner, rdata, where) for each record. Bare rdata, a missing owner
    and "@" mean default_owner; any other owner name is absolute, with or
    without its trailing dot.
    """
    records = []
    logical: list[tuple[int, str]] = []
    pending = ""
    pending_line = 0
    depth = 0
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.split(";", 1)[0]
        if not pending and line.lstrip().startswith("#"):
            continue
        if not line.strip() and not pending:
            continue
        if not pending:
            pending_line = number
        depth += line.count("(") - line.count(")")
        pending += " " + line.replace("(", " ").replace(")", " ")
        if depth <= 0:
            logical.append((pending_line, pending))
            pending, depth = "", 0
    if pending:
        logical.append((pending_line, pending))

    for number, line in logical:
        where = f"{source} line {number}"
        tokens = line.split()
        if not tokens:
            continue
        upper = [t.upper() for t in tokens]
        owner = default_owner
        if "DS" in upper:
            index = upper.index("DS")
            rdata_tokens = tokens[index + 1 :]
            header = tokens[:index]
            for token in header[:1]:
                if token.isdigit() or token == "@" or token.upper() in ("IN", "CH", "HS"):
                    continue
                try:
                    owner = dns.name.from_text(token, origin=dns.name.root)
                except dns.exception.DNSException as exc:
                    raise CheckError(f"{where}: bad owner name {token!r}: {exc}") from exc
        elif tokens[0].isdigit():
            rdata_tokens = tokens
        else:
            raise CheckError(f"{where}: can't parse as a DS record: {line.strip()!r}")
        try:
            rd = dns.rdata.from_text(IN, DS, " ".join(rdata_tokens))
        except Exception as exc:
            raise CheckError(f"{where}: can't parse as a DS record: {exc}") from exc
        records.append((owner, rd, where))
    return records


def _dedupe_ds(records: Iterable) -> list:
    seen: dict[bytes, object] = {}
    for rd in records:
        seen.setdefault(rd.to_digestable(dns.name.root), rd)
    return list(seen.values())


def whatif_verdict(current: str, scenario: str) -> str:
    """How a state after publishing compares with the state now."""
    if scenario == current:
        return "NO CHANGE"
    if scenario == "SECURE":
        return f"FIXES ({current} → SECURE)"
    if scenario == "PARTIAL":
        return "PARTIAL (works only with some server variants)"
    if scenario == "BOGUS":
        return f"BREAKS ({current} → BOGUS)"
    if current == "SECURE":
        return "SECURE → INSECURE"
    return f"FIXES ({current} → {scenario})"


@dataclass
class WhatIf:
    """One zone's chain-of-trust state now, and once the candidates are published."""

    zone: Name
    old_own: str
    old_state: str
    old_from: Name | None
    new_own: str
    new_state: str = "UNKNOWN"
    new_from: Name | None = None
    candidates: list[Candidate] = field(default_factory=list)
    dead: int = 0

    @property
    def changed(self) -> bool:
        return (self.old_own, self.old_state) != (self.new_own, self.new_state)

    def verdict(self) -> str:
        text = whatif_verdict(self.old_state, self.new_state)
        if self.dead and self.new_state == "SECURE":
            text += f", plus {self.dead} dead path(s)"
        if self.new_from is not None and self.old_state != self.new_state:
            text += f", inherited from {self.new_from}"
        if self.old_own != self.new_own and self.old_state == self.new_state:
            text += (
                f"; own link {whatif_verdict(self.old_own, self.new_own)}, "
                f"but still {self.new_state} because of {self.new_from}"
            )
        return text


def desired_ds_sets(chain: Chain, candidates: list[Candidate]) -> list[list]:
    """The DS sets the parent would serve: one per live DS variant when adding."""
    new = [c.rdata for c in candidates]
    if any(c.mode == "replace" for c in candidates):
        return [_dedupe_ds(new)]
    current = chain.ds_variants or [Variant("", None, set())]
    return [_dedupe_ds(variant.rdatas + new) for variant in current]


def whatif_states(
    chains: dict[Name, Chain],
    order: Iterable[Name],
    overrides: dict[Name, list[Candidate]],
    now: float,
) -> dict[Name, WhatIf]:
    """Every zone's state as it would be with the candidates published, parents first."""
    results: dict[Name, WhatIf] = {}
    for name in order:
        chain = chains[name]
        result = WhatIf(name, chain.own_state, chain.state, chain.inherited_from, chain.own_state)
        candidates = overrides.get(name, [])
        if candidates:
            result.candidates = candidates
            states = []
            dead: set[bytes] = set()
            for ds_rdatas in desired_ds_sets(chain, candidates):
                for keys in chain.key_variants:
                    # No parent, so no DS signature check: the parent would sign a DS it published.
                    scratch = Chain(chain.zone, None, now, data_variants=chain.data_variants)
                    state, _, entries = keyset_state(scratch, ds_rdatas, keys, now)
                    states.append(state)
                    dead |= {
                        e.ds.to_digestable(dns.name.root) for e in entries if e.status == "dead"
                    }
            result.new_own = combine_states(states)
            result.dead = len(dead)
        result.new_state = result.new_own
        parent = results.get(chain.parent.zone) if chain.parent is not None else None
        if parent is not None and parent.new_state != "SECURE":
            result.new_from = parent.new_from if parent.new_from is not None else parent.zone
            result.new_state = {"PARTIAL": "BOGUS"}.get(parent.new_state, parent.new_state)
        results[name] = result
    return results


def analyse_whatif(
    report: Report, obs: Observations, candidates: list[Candidate]
) -> tuple[list[Line], list[str]]:
    """Section G, and the lines it adds to the summary."""
    lines: list[Line] = []
    section = "G. What-if DS"

    def add(text: str, zone: Name | None = None) -> None:
        lines.append(Line(None, text, zone, section))

    if not candidates:
        return lines, []
    chains = report.chains
    overrides: dict[Name, list[Candidate]] = {}
    for candidate in candidates:
        if candidate.owner in chains:
            overrides.setdefault(candidate.owner, []).append(candidate)
            continue
        enclosing = max(
            (name for name in chains if candidate.owner.is_subdomain(name)),
            key=lambda name: len(name.labels),
            default=None,
        )
        where = f" (it would be part of {enclosing})" if enclosing is not None else ""
        add(
            f"Ignored DS {ds_text(candidate.rdata)} for {candidate.owner} ({candidate.source}): "
            f"{candidate.owner} isn't a zone checked on this run{where}, so its DS can't be tested"
        )
    if not overrides:
        return lines, []

    add("Candidates:")
    for name in obs.chain_zones:
        chain = chains[name]
        for candidate in overrides.get(name, []):
            prefix = f"  {name} DS {ds_text(candidate.rdata)} ({candidate.mode})"
            if not chain.key_variants:
                add(f"{prefix}: no DNSKEY answers to test it against", name)
            for keys in chain.key_variants:
                for entry in build_entries(name, candidate.rdata, keys, obs.now):
                    label = f"{prefix} with DNSKEY set {keys.label}:"
                    if entry.status == "ok":
                        add(f"{label} matches key {key_tag(entry.key)}, which signs the DNSKEY set", name)
                    else:
                        add(f"{label} {entry.reason}", name)

    results = whatif_states(chains, obs.chain_zones, overrides, obs.now)
    add("If published:")
    summary: list[str] = []
    for name in obs.chain_zones:
        result = results[name]
        if not result.candidates and not result.changed:
            continue
        text = result.verdict()
        if not result.candidates and result.new_own == "BOGUS" and chains[name].reasons:
            text += f": {chains[name].reasons[0]}"  # its own live fault, no longer masked
        add(f"  {name} {text}", name)
        verdict = whatif_verdict(result.old_state, result.new_state)
        if name == obs.target or verdict.startswith(("BREAKS", "PARTIAL")):
            summary.append(f"{name} {text}")
    if obs.target in results and not any(s.startswith(f"{obs.target} ") for s in summary):
        summary.insert(0, f"{obs.target} {whatif_verdict(results[obs.target].old_state, results[obs.target].new_state)}")
    add("Nothing has been published. Only live answers were compared.")
    return lines, summary


# ---------------------------------------------------------------------------
# Dependencies
# ---------------------------------------------------------------------------


def dependency_edges(obs: Observations) -> dict[Name, list[tuple[str, Name]]]:
    edges: dict[Name, list[tuple[str, Name]]] = {}
    in_scope = set(obs.chain_zones)
    for name in obs.chain_zones:
        zone = obs.zones[name]
        out: list[tuple[str, Name]] = []
        if obs.ns_domains and name in obs.full_zones:
            hosting = {ns_hosting_zone(lookup) for lookup in zone.hosts.values()}
            targets = {zone_name for zone_name in hosting if zone_name != name and zone_name in in_scope}
            out += [("ns", target) for target in sorted(targets)]
        if zone.parent is not None:
            out.append(("path", zone.parent))
        edges[name] = out
    return edges


def enumerate_dependency_paths(
    start: Name, edges: dict[Name, list[tuple[str, Name]]], limit: int = PATH_COUNT_LIMIT
) -> Iterator[list[tuple[str, Name]]]:
    """Every simple path from start, each cut where a zone would repeat."""
    count = 0

    def walk(node: Name, path: list[tuple[str, Name]], seen: set[Name]):
        nonlocal count
        onward = [(k, t) for k, t in edges.get(node, []) if t not in seen]
        if not onward:
            count += 1
            yield list(path)
            return
        for kind, target in onward:
            if count >= limit:
                return
            path.append((kind, target))
            seen.add(target)
            yield from walk(target, path, seen)
            seen.discard(target)
            path.pop()

    yield from walk(start, [("", start)], {start})


# ---------------------------------------------------------------------------
# Report
# ---------------------------------------------------------------------------


@dataclass
class Report:
    obs: Observations
    zone_lines: dict[Name, list[Line]] = field(default_factory=dict)
    chain_lines: list[Line] = field(default_factory=list)
    path_lines: list[Line] = field(default_factory=list)
    whatif_lines: list[Line] = field(default_factory=list)
    whatif_summary: list[str] = field(default_factory=list)
    dependency_lines: list[Line] = field(default_factory=list)
    extra_lines: list[Line] = field(default_factory=list)
    chains: dict[Name, Chain] = field(default_factory=dict)
    paths: dict[Name, list[ChainPath]] = field(default_factory=dict)

    def all_lines(self) -> Iterator[Line]:
        yield from self.obs.notes
        yield from self.extra_lines
        for lines in self.zone_lines.values():
            yield from lines
        yield from self.chain_lines
        yield from self.path_lines
        yield from self.dependency_lines

    def worst(self, zone: Name) -> Severity:
        severities = [
            line.severity
            for line in self.all_lines()
            if line.zone == zone and line.severity is not None
        ]
        return max(severities, default=Severity.OK)

    def exit_code(self) -> int:
        worst = max(
            (line.severity for line in self.all_lines() if line.severity is not None),
            default=Severity.OK,
        )
        if worst == Severity.FAIL:
            return 2
        return 1 if worst == Severity.WARN else 0


def analyse(
    obs: Observations,
    anchors: list,
    candidates: list | None = None,
    max_paths: int = 1000,
    progress: Callable[[str], None] = no_progress,
) -> Report:
    report = Report(obs)
    assert obs.walk is not None

    if obs.walk.end != "apex":
        _report_not_apex(obs, report)
        return report

    report.chains = build_chains(obs, anchors, progress)
    for name in obs.full_zones:
        zone = obs.zones[name]
        views = ns_views(zone)
        chain = report.chains[name]
        parent_zone = obs.zones.get(zone.parent) if zone.parent is not None else None
        for view in views:
            # The same checks, as a resolver following only this NS set would see them.
            view.chain = build_chain(
                restrict(zone, view.ips), chain.parent, parent_zone, anchors, obs.now
            )
        if views:
            obs.ns_views[name] = views
    for name in obs.full_zones:
        progress(f"Analysing {name}")
        zone = obs.zones[name]
        chain = report.chains[name]
        report.zone_lines[name] = (
            analyse_delegation(zone, obs)
            + analyse_reachability(zone, obs)
            + analyse_serials(zone, obs)
            + analyse_rrsets(zone, obs)
            + analyse_signing(zone, chain, obs)
        )
    for name in obs.chain_zones:
        report.chain_lines += chain_lines(report.chains[name], report.chains, obs)

    progress("Listing the chain of trust paths")
    for name in obs.full_zones:
        lineage = _lineage(report.chains[name])
        paths = enumerate_chain_paths(lineage)
        report.paths[name] = paths
        report.path_lines += _path_lines(name, paths, max_paths)
    standby = {p.text(): p for paths in report.paths.values() for p in paths if p.status == "STANDBY"}
    if standby:
        report.path_lines.append(Line(None, "Unused trust anchors:", None, "F. Chain of trust"))
        for text in sorted(standby):
            report.path_lines.append(Line(None, f"  STANDBY  {text}", None, "F. Chain of trust"))

    progress("Tracing dependencies")
    _propagate_ns_faults(obs, report)
    if obs.full_path or obs.ns_domains:
        report.dependency_lines = _dependency_lines(obs, report, max_paths)
    if candidates:
        report.whatif_lines, report.whatif_summary = analyse_whatif(report, obs, candidates)
    return report


def _report_not_apex(obs: Observations, report: Report) -> None:
    walk = obs.walk
    enclosing = walk.zones[-1].name
    if walk.end == "nxdomain":
        text = (
            f"{obs.target} isn't delegated: {walk.at} doesn't exist in {enclosing} (NXDOMAIN)."
        )
    elif walk.end == "nodata":
        text = (
            f"{obs.target} isn't a zone apex. Its enclosing zone is {enclosing}, "
            "which you can check instead."
        )
    else:
        text = (
            f"{obs.target} couldn't be reached: no server for {enclosing} "
            f"gave a usable answer about {walk.at}."
        )
    report.extra_lines.append(Line(Severity.FAIL, text, obs.target, "Delegation"))


def _lineage(chain: Chain) -> list[Chain]:
    lineage = []
    current: Chain | None = chain
    while current is not None:
        lineage.append(current)
        current = current.parent
    return list(reversed(lineage))


def _path_lines(name: Name, paths: list[ChainPath], max_paths: int) -> list[Line]:
    paths = [path for path in paths if path.status != "STANDBY"]  # listed once, separately
    counts: dict[str, int] = defaultdict(int)
    for path in paths:
        counts[path.status] += 1
    summary = ", ".join(f"{count} {status.lower()}" for status, count in sorted(counts.items()))
    lines = [Line(None, f"Paths to {name}: {summary or 'none'}", name, "F. Chain of trust")]
    order = {"OK": 0, "PARTIAL": 1, "INSECURE": 2, "UNVERIFIABLE": 3, "DEAD": 4}
    shown = sorted(paths, key=lambda p: order.get(p.status, 9))
    for path in shown[:max_paths]:
        lines.append(Line(None, f"  {path.status:<8} {path.text()}", name, "F. Chain of trust"))
    if len(shown) > max_paths:
        lines.append(
            Line(None, f"  ({len(shown) - max_paths} more paths not shown)", name, "F. Chain of trust")
        )
    return lines


def _zone_unreachable(obs: Observations, name: Name, report: Report) -> bool:
    chain = report.chains.get(name)
    if not obs.zones[name].addresses:
        return True
    return bool(chain and not chain.key_variants)


def _propagate_ns_faults(obs: Observations, report: Report) -> None:
    if not obs.ns_domains:
        return
    for name in obs.full_zones:
        zone = obs.zones[name]
        for ns_name, lookup in sorted(zone.hosts.items()):
            target = ns_hosting_zone(lookup)
            if target is None or target == name or target not in report.chains:
                continue
            chain = report.chains[target]
            lines = report.zone_lines.setdefault(name, [])
            if chain.state in ("BOGUS", "PARTIAL"):
                why = "; ".join(chain.reasons) or chain.verdict()
                lines.append(
                    Line(
                        Severity.FAIL,
                        f"NS {ns_name} depends on {target}, which is BOGUS: {why}",
                        name,
                        "Dependencies",
                    )
                )
            elif _zone_unreachable(obs, target, report):
                lines.append(
                    Line(
                        Severity.FAIL,
                        f"NS {ns_name} depends on {target}, which is unreachable.",
                        name,
                        "Dependencies",
                    )
                )


def _zone_status_text(obs: Observations, report: Report, name: Name) -> str:
    chain = report.chains[name]
    worst = report.worst(name)
    text = worst.name if worst >= Severity.WARN else "OK"
    if chain.state not in ("SECURE", "INSECURE"):
        text += f" {chain.verdict()}"
    if name not in obs.full_zones:
        text += " (chain only)"
    return text


def _missing_ns(obs: Observations, name: Name) -> list[tuple[str, Name]]:
    """Nameservers of a zone that don't exist, for showing in the dependency tree."""
    if not obs.ns_domains or name not in obs.full_zones:
        return []
    return [
        ("missing", ns_name)
        for ns_name, lookup in sorted(obs.zones[name].hosts.items())
        if ns_hosting_zone(lookup) is None and lookup.zone is not None
    ]


def _dependency_lines(obs: Observations, report: Report, max_paths: int) -> list[Line]:
    edges = dependency_edges(obs)
    section = "Dependencies"
    lines: list[Line] = [
        Line(None, "[ns] hosts a nameserver of the zone to its left. [path] is that zone's parent.", None, section),
        Line(None, "", None, section),
        Line(None, f"Dependencies of {obs.target}", None, section),
    ]
    shown: set[Name] = set()

    def status_of(name: Name) -> str:
        return _zone_status_text(obs, report, name)

    def walk(node: Name, kind: str, prefix: str, tail: bool, stack: list[Name], top: bool) -> None:
        branch = "" if top else ("└─ " if tail else "├─ ")
        tag = f"[{kind}] " if kind else ""
        head = f"  {prefix}{branch}{tag}{node}"
        if node in stack:
            zone = obs.zones[node]
            ok = bool(zone.addresses)
            lines.append(
                Line(
                    None if ok else Severity.FAIL,
                    f"{head}  (cycle, {'glue present: OK' if ok else 'no glue breaks it'})",
                    None,
                    section,
                )
            )
            return
        if node in shown:
            lines.append(Line(None, f"{head}  (shown above)", None, section))
            return
        shown.add(node)
        lines.append(Line(None, f"{head}  {status_of(node)}", None, section))
        children = _missing_ns(obs, node) + edges.get(node, [])
        extension = "" if top else ("    " if tail else "│   ")
        for index, (child_kind, child) in enumerate(children):
            last = index == len(children) - 1
            if child_kind == "missing":
                lookup = obs.zones[node].hosts[child]
                joint = "└─ " if last else "├─ "
                lines.append(
                    Line(
                        None,
                        f"  {prefix}{extension}{joint}[ns] {child}  FAIL doesn't exist "
                        f"(NXDOMAIN from {lookup.zone})",
                        None,
                        section,
                    )
                )
            else:
                walk(child, child_kind, prefix + extension, last, stack + [node], False)

    walk(obs.target, "", "", True, [], True)

    all_paths = 0
    printed: list[Line] = []
    for path in enumerate_dependency_paths(obs.target, edges):
        all_paths += 1
        if len(printed) < max_paths:
            # The first zone's own result is reported already, and would mask the rest.
            hops = [report.worst(node) for _, node in path[1:]]
            worst = max(hops, default=Severity.OK)
            status = worst.name if worst >= Severity.WARN else "OK"
            parts = [str(path[0][1])] + [
                f"[{kind}] {node}" + (f" ({hop.name})" if hop >= Severity.WARN else "")
                for (kind, node), hop in zip(path[1:], hops)
            ]
            printed.append(Line(None, f"  {status:<5} {' → '.join(parts)}", None, section))
    lines.append(Line(None, "", None, section))
    capped = "at least " if all_paths >= PATH_COUNT_LIMIT else ""
    lines.append(Line(None, f"Dependency paths: {capped}{all_paths}", None, section))
    lines.append(
        Line(
            None,
            "Each status is the worst zone after the first. A path stops where the next zone would repeat.",
            None,
            section,
        )
    )
    lines += printed
    if all_paths > len(printed):
        lines.append(
            Line(None, f"  ({all_paths - len(printed)} more paths not shown; all zones were checked)", None, section)
        )
    return lines


def use_colour(mode: str, stream, environ=None) -> bool:
    """Colour only for a terminal that can show it, unless told otherwise.

    An explicit --color always wins. See https://no-color.org for NO_COLOR.
    """
    if mode != "auto":
        return mode == "always"
    environ = os.environ if environ is None else environ
    if environ.get("NO_COLOR") or environ.get("TERM") == "dumb":
        return False
    return stream.isatty()


RED, YELLOW, GREEN, CYAN, DIM, BOLD = "1;31", "33", "32", "36", "2", "1"
SEVERITY_COLOURS = {
    Severity.OK: GREEN,
    Severity.INFO: DIM,
    Severity.NOTE: CYAN,
    Severity.WARN: YELLOW,
    Severity.FAIL: RED,
}
WORD_COLOURS = {
    **{word: RED for word in ("BOGUS", "BREAKS", "DEAD", "FAIL", "UNKNOWN")},
    **{word: RED for word in ("REFUSED", "SERVFAIL", "FORMERR", "NOTIMP", "timeout")},
    **{word: YELLOW for word in ("INCONSISTENT", "PARTIAL", "SKIPPED", "UNVERIFIABLE", "WARN")},
    **{word: CYAN for word in ("INSECURE", "NOTE", "STANDBY")},
    **{word: GREEN for word in ("FIXES", "NOERROR", "OK", "SECURE")},
}
WORD_PATTERN = re.compile(r"(?<![\w-])(" + "|".join(WORD_COLOURS) + r")(?![\w-])")


class Palette:
    """Adds colour without changing the text, so that alignment is unaffected."""

    def __init__(self, enabled: bool) -> None:
        self.enabled = enabled

    def paint(self, text: str, colour: str) -> str:
        return f"\x1b[{colour}m{text}\x1b[0m" if self.enabled and text else text

    def words(self, text: str) -> str:
        """Colour the status words within a line."""
        if not self.enabled:
            return text
        return WORD_PATTERN.sub(lambda m: self.paint(m[1], WORD_COLOURS[m[1]]), text)

    def tag(self, severity: Severity) -> str:
        return self.paint(f"{severity.name:<4}", SEVERITY_COLOURS[severity]) + "  "


def _names_its_zone(text: str, zone: Name | None) -> bool:
    """Whether a line already starts with its zone, so that it needs no prefix."""
    if zone is None:
        return True
    pattern = rf"(?:(?:BOGUS|INSECURE|UNKNOWN|PARTIAL) )?{re.escape(str(zone))}(?:[ :]|$)"
    return re.match(pattern, text) is not None


def render(report: Report, verbose: bool = False, out=None, colour: bool = False) -> None:
    out = out or sys.stdout
    obs = report.obs
    palette = Palette(colour)

    def heading(text: str) -> None:
        print(f"\n{palette.paint(f'=== {text} ===', BOLD)}", file=out)

    def emit(line: Line) -> None:
        if line.detail and not verbose:
            return
        tag = palette.tag(line.severity) if line.severity is not None else " " * 6
        print(f"{tag}{palette.words(line.text)}".rstrip(), file=out)

    print(f"Domain: {palette.paint(str(obs.target), BOLD)}", file=out)
    print(f"Root located using: {obs.root_source}", file=out)
    scope = [flag for flag, on in (("--full-path", obs.full_path), ("--ns-domains", obs.ns_domains)) if on]
    print(f"Scope: {' '.join(scope) if scope else 'the domain, with its ancestors chain only'}", file=out)
    for line in obs.notes + report.extra_lines:
        emit(line)

    for name, lines in report.zone_lines.items():
        heading(str(name))
        section = None
        for line in lines:
            if line.section != section:
                section = line.section
                print(f"\n{palette.paint(f'-- {section}', BOLD)}", file=out)
            emit(line)

    if report.chain_lines:
        heading("F. Chain of trust: all paths")
        print("", file=out)
        for line in report.chain_lines:
            emit(line)
        print("", file=out)
        for line in report.path_lines:
            emit(line)
    if report.whatif_lines:
        heading("G. What-if DS")
        print("", file=out)
        for line in report.whatif_lines:
            emit(line)
    if report.dependency_lines:
        heading("Dependencies")
        print("", file=out)
        for line in report.dependency_lines:
            emit(line)

    heading("Summary")
    print("", file=out)
    all_lines = [line for line in report.all_lines() if line.severity is not None]
    counts = {
        severity: sum(
            1
            for line in all_lines
            if line.severity == severity and line.in_summary and (verbose or not line.detail)
        )
        for severity in Severity
    }
    print(
        ", ".join(
            palette.paint(f"{counts[s]} {s.name}", SEVERITY_COLOURS[s] if counts[s] else DIM)
            for s in reversed(Severity)
        ),
        file=out,
    )
    print(f"Total queries sent: {obs.queries_sent:,}", file=out)
    if report.chains:
        chain = report.chains.get(obs.target)
        if chain is not None:
            print(palette.words(f"Chain of trust for {obs.target}: {chain.verdict()}"), file=out)
    for text in report.whatif_summary:
        print(palette.words(f"What-if: {text}"), file=out)
    problems = sorted(
        (line for line in all_lines if line.severity >= Severity.WARN and line.in_summary),
        key=lambda line: (-line.severity, line.zone != obs.target),
    )
    for line in problems:
        text = line.text.strip(" ├└│─")
        where = "" if _names_its_zone(text, line.zone) else f"{line.zone}: "
        print(f"{palette.tag(line.severity)}{where}{palette.words(text)}", file=out)


# ---------------------------------------------------------------------------
# Command line
# ---------------------------------------------------------------------------


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="check_domain.py",
        description="Check that a domain is correctly delegated, served and signed.",
        epilog="Exit code: 0 no issues, 1 warnings only, 2 failures, 3 usage or runtime error.",
    )
    parser.add_argument("domain")
    parser.add_argument("--ds", action="append", default=[], metavar="TEXT", help="candidate DS record(s) to add to the zone's live DS set (the owner names the zone; bare rdata means the domain)")
    parser.add_argument("--ds-file", action="append", default=[], metavar="FILE", help="file of candidate DS records to add ('-' = stdin)")
    parser.add_argument("--ds-replace", action="append", default=[], metavar="TEXT", help="candidate DS record(s) to replace the zone's live DS set with")
    parser.add_argument("--ds-replace-file", action="append", default=[], metavar="FILE", help="file of candidate DS records to replace the live DS set with ('-' = stdin)")
    parser.add_argument("--check", action="append", default=[], metavar="NAME/TYPE", help="extra RRset to compare across servers, e.g. www/A")
    parser.add_argument("--full-path", action="store_true", help="run the full checks on every zone from the root to the domain")
    parser.add_argument("--ns-domains", action="store_true", help="run the full checks on the zones hosting the domain's nameservers")
    parser.add_argument("--root-resolver", metavar="IP", help="use this recursive resolver only to locate the root servers (default: built-in hints)")
    parser.add_argument("--trust-anchor", metavar="FILE", help="override the built-in root trust anchors")
    parser.add_argument(
        "--allow-range",
        action="append",
        default=[],
        metavar="CIDR",
        help="query nameserver addresses in this range even though it isn't publicly "
        "routable (repeatable; 'all' allows every range). By default loopback, private, "
        "link-local, documentation and other special-purpose addresses are skipped",
    )
    family = parser.add_mutually_exclusive_group()
    family.add_argument("-4", dest="only_v4", action="store_true", help="only test IPv4")
    family.add_argument("-6", dest="only_v6", action="store_true", help="only test IPv6")
    parser.add_argument("--timeout", type=float, default=3.0, metavar="N", help="per-attempt timeout in seconds (default 3)")
    parser.add_argument("--retries", type=int, default=2, metavar="N", help="UDP attempts before calling a server unreachable (default 2)")
    parser.add_argument("--jobs", type=int, default=16, metavar="N", help="servers probed in parallel (default 16)")
    parser.add_argument("--max-paths", type=int, default=1000, metavar="N", help="paths to print per list (default 1000)")
    parser.add_argument("--color", choices=("auto", "always", "never"), default="auto", help="colour the report (default auto: only on a terminal, and not if NO_COLOR is set)")
    parser.add_argument("-v", "--verbose", action="store_true", help="show every result, even where all agree")
    return parser.parse_args(argv)


def parse_domain(text: str) -> Name:
    try:
        return dns.name.from_text(text)
    except Exception as exc:
        raise CheckError(f"{text!r} isn't a valid domain name: {exc}") from exc


def parse_extra_checks(items: list[str], target: Name) -> list[tuple[Name, dns.rdatatype.RdataType]]:
    checks = []
    for item in items:
        name_text, separator, type_text = item.rpartition("/")
        if not separator or not name_text:
            raise CheckError(f"--check {item!r}: expected NAME/TYPE, such as www/A")
        try:
            rdtype = dns.rdatatype.from_text(type_text)
            name = dns.name.from_text(name_text, origin=target)
        except Exception as exc:
            raise CheckError(f"--check {item!r}: {exc}") from exc
        checks.append((name, rdtype))
    return checks


def load_candidates(args: argparse.Namespace, target: Name) -> list[Candidate]:
    sources: list[tuple[str, str, str]] = []
    for flag, texts, mode in (("--ds", args.ds, "add"), ("--ds-replace", args.ds_replace, "replace")):
        sources += [(text, f"{flag} #{index}", mode) for index, text in enumerate(texts, 1)]
    for paths, mode in ((args.ds_file, "add"), (args.ds_replace_file, "replace")):
        for path in paths:
            try:
                text = sys.stdin.read() if path == "-" else open(path, encoding="utf-8").read()
            except OSError as exc:
                raise CheckError(f"can't read {path}: {exc}") from exc
            if not parse_ds_text(text, path, target):
                raise CheckError(f"{path}: no DS records found")
            sources.append((text, path, mode))
    candidates = []
    for text, source, mode in sources:
        for owner, rd, where in parse_ds_text(text, source, target):
            if owner == dns.name.root:
                raise CheckError(f"{where}: a DS for the root isn't a candidate; use --trust-anchor")
            candidates.append(Candidate(owner, rd, mode, source))
    return candidates


def load_anchors(path: str | None) -> list:
    if path is None:
        return [rd for _, rd, _ in parse_ds_text(ROOT_ANCHORS, "built-in anchors", dns.name.root)]
    try:
        text = open(path, encoding="utf-8").read()
    except OSError as exc:
        raise CheckError(f"can't read {path}: {exc}") from exc
    anchors = []
    for owner, rd, where in parse_ds_text(text, path, dns.name.root):
        if owner != dns.name.root:
            raise CheckError(f"{where}: DS owner is {owner}, expected .")
        anchors.append(rd)
    if not anchors:
        raise CheckError(f"{path}: no DS records found")
    return anchors


async def run(args: argparse.Namespace) -> int:
    target = parse_domain(args.domain)
    checks = parse_extra_checks(args.check, target)
    candidates = load_candidates(args, target)
    anchors = load_anchors(args.trust_anchor)
    if args.root_resolver and not dns.inet.is_address(args.root_resolver):
        raise CheckError(f"--root-resolver {args.root_resolver!r} isn't an IP address")

    disabled: dict[int, str] = {}
    if args.only_v4:
        disabled[6] = "-4 given"
    if args.only_v6:
        disabled[4] = "-6 given"
    no_route = not args.only_v4 and not has_ipv6_route()
    if no_route and args.only_v6:
        raise CheckError("-6 given, but this host has no IPv6 route")
    if no_route:
        disabled[6] = "no local IPv6"

    prober = Prober(
        RealTransport(args.timeout),
        retries=args.retries,
        jobs=args.jobs,
        disabled_families=disabled,
        policy=AddressPolicy(parse_allowed_ranges(args.allow_range)),
    )
    progress = Progress(prober)
    collector = Collector(prober, root_resolver=args.root_resolver, progress=progress.set)
    if no_route:
        collector.notes.append(
            Line(
                Severity.WARN,
                "This host has no IPv6 route. IPv6 addresses are skipped, so coverage is incomplete.",
                section="Root",
            )
        )
    progress.start()
    try:
        obs = await collector.run(
            target,
            full_path=args.full_path,
            ns_domains=args.ns_domains,
            extra_checks=checks,
        )
        # In a thread, so the progress line keeps moving during signature checks.
        report = await asyncio.to_thread(
            analyse,
            obs,
            anchors,
            candidates,
            max_paths=args.max_paths,
            progress=progress.set,
        )
    finally:
        progress.stop()
    render(report, verbose=args.verbose, colour=use_colour(args.color, sys.stdout))
    return report.exit_code()


def main(argv: list[str] | None = None) -> int:
    args = parse_args(sys.argv[1:] if argv is None else argv)
    try:
        return asyncio.run(run(args))
    except CheckError as exc:
        print(f"check_domain.py: {exc}", file=sys.stderr)
        return 3
    except KeyboardInterrupt:
        return 3


if __name__ == "__main__":
    sys.exit(main())
