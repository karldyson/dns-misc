"""Offline tests: a fake transport serves in-memory zones signed with throwaway keys.

The real collector and analysers run against it, so these tests cover the path
from a query going out to a line being reported, including faults that can't be
found on demand on the live internet.
"""

from __future__ import annotations

import asyncio
import base64
import copy
import io
import re
import sys
from pathlib import Path

import dns.dnssec
import dns.exception
import dns.flags
import dns.message
import dns.name
import dns.rcode
import dns.rdata
import dns.rdataclass
import dns.rdatatype
import dns.rrset
import pytest
from cryptography.hazmat.primitives.asymmetric import ed25519

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import check_domain as cd  # noqa: E402

NOW = 1_800_000_000
DAY = 86400
IN = dns.rdataclass.IN
T = dns.rdatatype


def N(text: str) -> dns.name.Name:
    return dns.name.from_text(text)


class Key:
    def __init__(self, flags: int) -> None:
        self.private = ed25519.Ed25519PrivateKey.generate()
        self.dnskey = dns.dnssec.make_dnskey(
            self.private.public_key(), dns.dnssec.Algorithm.ED25519, flags=flags
        )
        self.tag = dns.dnssec.key_id(self.dnskey)


class Zone:
    """A zone as held by one server. Servers can hold differing copies."""

    def __init__(self, name: str, signed: bool = True) -> None:
        self.name = N(name)
        self.signed = signed
        self.ksk = Key(257)
        self.zsk = Key(256)
        self.keys = [self.ksk, self.zsk]
        self.signers = {T.DNSKEY: self.ksk}
        self.default_signer = self.zsk
        self.inception = NOW - DAY
        self.expiration = NOW + 30 * DAY
        self.records: dict = {}
        self.sigs: dict = {}
        self.delegations: dict = {}
        self.nsec3: list = []

    def set(self, name, rdtype, *rdatas, ttl: int = 3600) -> None:
        owner = N(name) if isinstance(name, str) else name
        rds = [dns.rdata.from_text(IN, rdtype, text, origin=dns.name.root, relativize=False) for text in rdatas]
        self.records[(owner, rdtype)] = dns.rrset.from_rdata_list(owner, ttl, rds)
        self.sign_rrset(owner, rdtype)

    def sign_rrset(self, owner, rdtype, signers=None) -> None:
        if not self.signed:
            return
        rrset = self.records[(owner, rdtype)]
        if signers is None:
            signers = [self.signers.get(rdtype, self.default_signer)]
        self.sigs[(owner, rdtype)] = self.make_sigs(rrset, signers)

    def make_sigs(self, rrset, signers, signer_name=None):
        sigs = [
            dns.dnssec.sign(
                rrset,
                key.private,
                signer_name or self.name,
                key.dnskey,
                inception=self.inception,
                expiration=self.expiration,
                policy=dns.dnssec.allow_all_policy,
            )
            for key in signers
        ]
        return dns.rrset.from_rdata_list(rrset.name, rrset.ttl, sigs)

    def publish_keys(self, signers=None) -> None:
        rds = [key.dnskey for key in self.keys]
        self.records[(self.name, T.DNSKEY)] = dns.rrset.from_rdata_list(self.name, 3600, rds)
        self.sign_rrset(self.name, T.DNSKEY, signers)

    def resign_all(self) -> None:
        for owner, rdtype in list(self.records):
            self.sign_rrset(owner, rdtype)
        for delegation in self.delegations.values():
            if delegation.ds_rrset is not None:
                delegation.ds_sigs = self.make_sigs(delegation.ds_rrset, [self.default_signer])
            delegation.proof = [
                (rrset, self.make_sigs(rrset, [self.default_signer]))
                for rrset, _ in delegation.proof
            ]

    def corrupt_sig(self, owner, rdtype) -> None:
        sigs = self.sigs[(owner, rdtype)]
        wrong = []
        for sig in sigs:
            blob = bytearray(sig.signature)
            blob[0] ^= 0xFF
            wrong.append(sig.replace(signature=bytes(blob)))
        self.sigs[(owner, rdtype)] = dns.rrset.from_rdata_list(owner, sigs.ttl, wrong)


class Delegation:
    def __init__(self, name, ns, glue) -> None:
        self.name = name
        self.ns = ns
        self.glue = glue
        self.ds_rrset = None
        self.ds_sigs = None
        self.proof: list = []


def nsec3_label(name) -> str:
    return dns.dnssec.nsec3_hash(name, b"", 0, 1)


def shift_hash(value: str, delta: int) -> str:
    raw = base64.b32hexdecode(value)
    number = (int.from_bytes(raw, "big") + delta) % (1 << 160)
    return base64.b32hexencode(number.to_bytes(20, "big")).decode()


class World:
    """A small signed DNS tree and the fake network serving it."""

    def __init__(self, monkeypatch) -> None:
        self.servers: dict[str, list[Zone]] = {}
        self.zones: dict = {}
        self.requests: list = []
        self.hook = None
        self.next_ip = 1
        # The fake network uses private ranges, which are skipped by default.
        self.policy = cd.AddressPolicy(["10.0.0.0/8", "fd00::/8"])
        self.root = self.add_root()
        monkeypatch.setattr(cd, "ROOT_HINTS", {"ns.root.": ("10.0.0.1",)})
        self.add_zone("com.", ns={"ns.com.": None})
        self.add_zone("org.", ns={"ns.org.": None})

    @property
    def anchors(self) -> list:
        return [
            dns.dnssec.make_ds(dns.name.root, self.root.ksk.dnskey, "SHA256")
        ]

    def allocate(self) -> str:
        self.next_ip += 1
        return f"10.0.{self.next_ip // 250}.{self.next_ip % 250 + 1}"

    def add_root(self) -> Zone:
        zone = Zone(".")
        zone.publish_keys()
        zone.set(".", T.SOA, "ns.root. host.root. 1 2 3 4 5")
        zone.set(".", T.NS, "ns.root.")
        zone.set("ns.root.", T.A, "10.0.0.1")
        self.servers["10.0.0.1"] = [zone]
        self.zones[zone.name] = zone
        return zone

    def add_zone(
        self,
        name: str,
        ns: dict | None = None,
        signed: bool = True,
        ds: bool = True,
        proof: str = "nsec",
        glue: bool = True,
        parent: str | None = None,
        hosted_on_parent: bool = False,
    ) -> Zone:
        """ns maps each hostname to its address, or None to allocate one."""
        owner = N(name)
        ns = dict(ns or {f"ns1.{name}": None, f"ns2.{name}": None})
        parent_zone = self.zones[N(parent) if parent else owner.parent()]
        zone = Zone(name, signed=signed)
        if signed:
            zone.publish_keys()
        zone.set(owner, T.SOA, f"{next(iter(ns))} hostmaster.{name} 100 2 3 4 5")
        zone.set(owner, T.NS, *ns)
        addresses = {}
        for host, ip in ns.items():
            addresses[host] = ip or self.allocate() if not hosted_on_parent else None
            host_name = N(host)
            if host_name.is_subdomain(owner) and addresses[host]:
                zone.set(host_name, T.A, addresses[host])

        glue_map = {}
        if glue:
            glue_map = {
                N(host): ip
                for host, ip in addresses.items()
                if ip and N(host).is_subdomain(parent_zone.name)
            }
        delegation = Delegation(owner, [N(host) for host in ns], glue_map)
        parent_zone.delegations[owner] = delegation
        if ds and signed:
            rds = [dns.dnssec.make_ds(owner, zone.ksk.dnskey, "SHA256")]
            delegation.ds_rrset = dns.rrset.from_rdata_list(owner, 3600, rds)
            if parent_zone.signed:
                delegation.ds_sigs = parent_zone.make_sigs(
                    delegation.ds_rrset, [parent_zone.default_signer]
                )
        elif parent_zone.signed and proof != "none":
            self.add_proof(parent_zone, delegation, proof)

        self.zones[owner] = zone
        if hosted_on_parent:
            for ip, zones in self.servers.items():
                if parent_zone in zones:
                    zones.append(zone)
        else:
            for ip in addresses.values():
                if ip_is_ours(ip):
                    self.servers.setdefault(ip, []).append(zone)
        return zone

    @staticmethod
    def add_proof(parent: Zone, delegation: Delegation, kind: str) -> None:
        owner = delegation.name
        records = []
        if kind == "nsec":
            rd = dns.rdata.from_text(IN, T.NSEC, f"z-next.{parent.name} NS RRSIG NSEC")
            records.append(dns.rrset.from_rdata_list(owner, 3600, [rd]))
        elif kind == "nsec-claims-ds":
            rd = dns.rdata.from_text(IN, T.NSEC, f"z-next.{parent.name} NS DS RRSIG NSEC")
            records.append(dns.rrset.from_rdata_list(owner, 3600, [rd]))
        elif kind == "nsec3":
            label = nsec3_label(owner)
            nxt = shift_hash(label, 1).rstrip("=")
            rd = dns.rdata.from_text(IN, T.NSEC3, f"1 0 0 - {nxt} NS")
            records.append(
                dns.rrset.from_rdata_list(N(f"{label}.{parent.name}"), 3600, [rd])
            )
        elif kind == "optout":
            target = nsec3_label(owner)
            cover_owner = shift_hash(target, -1)
            cover_next = shift_hash(target, 1).rstrip("=")
            cover = dns.rdata.from_text(IN, T.NSEC3, f"1 1 0 - {cover_next}")
            records.append(
                dns.rrset.from_rdata_list(N(f"{cover_owner}.{parent.name}"), 3600, [cover])
            )
            encloser = nsec3_label(parent.name)
            nxt = shift_hash(encloser, 1).rstrip("=")
            rd = dns.rdata.from_text(IN, T.NSEC3, f"1 1 0 - {nxt} SOA NS")
            records.append(
                dns.rrset.from_rdata_list(N(f"{encloser}.{parent.name}"), 3600, [rd])
            )
        elif kind == "no-optout-cover":
            target = nsec3_label(owner)
            cover_owner = shift_hash(target, -1)
            cover_next = shift_hash(target, 1).rstrip("=")
            cover = dns.rdata.from_text(IN, T.NSEC3, f"1 0 0 - {cover_next}")
            records.append(
                dns.rrset.from_rdata_list(N(f"{cover_owner}.{parent.name}"), 3600, [cover])
            )
            encloser = nsec3_label(parent.name)
            nxt = shift_hash(encloser, 1).rstrip("=")
            rd = dns.rdata.from_text(IN, T.NSEC3, f"1 0 0 - {nxt} SOA NS")
            records.append(
                dns.rrset.from_rdata_list(N(f"{encloser}.{parent.name}"), 3600, [rd])
            )
        delegation.proof = [
            (rrset, parent.make_sigs(rrset, [parent.default_signer])) for rrset in records
        ]

    def copy_for(self, ip: str, zone: Zone) -> Zone:
        """Give one server its own copy of a zone, so that it can differ."""
        clone = copy.copy(zone)
        clone.records = dict(zone.records)
        clone.sigs = dict(zone.sigs)
        clone.delegations = dict(zone.delegations)
        clone.keys = list(zone.keys)
        clone.signers = dict(zone.signers)
        self.servers[ip] = [clone if z is zone else z for z in self.servers[ip]]
        return clone

    def ips_of(self, name: str) -> list[str]:
        zone = N(name)
        return sorted(ip for ip, zones in self.servers.items() if any(z.name == zone for z in zones))

    # -- the fake network ------------------------------------------------------

    async def exchange(self, ip, proto, request):
        self.requests.append((ip, proto, request))
        question = request.question[0]
        qname, qtype = question.name, question.rdtype
        if ip not in self.servers:
            raise dns.exception.Timeout
        response = dns.message.make_response(request)
        response.flags &= ~dns.flags.RD
        self.fill(self.servers[ip], qname, qtype, response)
        if self.hook is not None:
            response = self.hook(ip, proto, qname, qtype, response)
        return dns.message.from_wire(response.to_wire(max_size=65535))

    def fill(self, zones, qname, qtype, response) -> None:
        hosted = [z for z in zones if qname.is_subdomain(z.name)]
        if not hosted:
            response.set_rcode(dns.rcode.REFUSED)
            return
        hosted.sort(key=lambda z: len(z.name.labels), reverse=True)
        zone = hosted[0]
        if qtype == T.DS and qname == zone.name and len(hosted) > 1:
            zone = hosted[1]  # the DS belongs to the parent side of the cut
        elif qtype == T.DS and qname == zone.name and zone.name != dns.name.root:
            self.negative(zone, qname, response, nxdomain=False)
            return

        delegation = self.find_delegation(zone, qname)
        if delegation is not None:
            if qtype == T.DS and qname == delegation.name:
                response.flags |= dns.flags.AA
                if delegation.ds_rrset is not None:
                    response.answer.append(delegation.ds_rrset)
                    if delegation.ds_sigs is not None:
                        response.answer.append(delegation.ds_sigs)
                else:
                    self.add_soa(zone, response)
                    for rrset, sigs in delegation.proof:
                        response.authority += [rrset, sigs]
                return
            ns = dns.rrset.from_text_list(
                delegation.name, 3600, IN, T.NS, [str(n) for n in delegation.ns]
            )
            response.authority.append(ns)
            for host, ip in delegation.glue.items():
                response.additional.append(dns.rrset.from_text(host, 3600, IN, T.A, ip))
            return

        response.flags |= dns.flags.AA
        rrset = zone.records.get((qname, qtype))
        if rrset is not None:
            response.answer.append(rrset)
            sigs = zone.sigs.get((qname, qtype))
            if sigs is not None:
                response.answer.append(sigs)
            return
        exists = any(
            owner.is_subdomain(qname) for owner, _ in zone.records
        ) or any(owner.is_subdomain(qname) for owner in zone.delegations)
        self.negative(zone, qname, response, nxdomain=not exists)

    @staticmethod
    def find_delegation(zone, qname):
        best = None
        for owner, delegation in zone.delegations.items():
            if qname.is_subdomain(owner) and (
                best is None or len(owner.labels) > len(best.name.labels)
            ):
                best = delegation
        return best

    def negative(self, zone, qname, response, nxdomain: bool) -> None:
        response.flags |= dns.flags.AA
        if nxdomain:
            response.set_rcode(dns.rcode.NXDOMAIN)
        self.add_soa(zone, response)

    @staticmethod
    def add_soa(zone, response) -> None:
        response.authority.append(zone.records[(zone.name, T.SOA)])
        sigs = zone.sigs.get((zone.name, T.SOA))
        if sigs is not None:
            response.authority.append(sigs)

    # -- running the tool ------------------------------------------------------

    def run(
        self,
        target: str,
        full_path: bool = False,
        ns_domains: bool = False,
        candidates=None,
        anchors=None,
        root_resolver=None,
        checks=(),
        max_paths: int = 1000,
    ) -> "Result":
        async def go():
            prober = cd.Prober(self, retries=1, policy=self.policy)
            collector = cd.Collector(prober, root_resolver=root_resolver, now=NOW)
            return await collector.run(
                N(target), full_path=full_path, ns_domains=ns_domains, extra_checks=checks
            )

        obs = asyncio.run(go())
        report = cd.analyse(
            obs,
            self.anchors if anchors is None else anchors,
            candidates,
            max_paths=max_paths,
        )
        out = io.StringIO()
        cd.render(report, out=out)
        return Result(report, obs, out.getvalue())


def ip_is_ours(ip) -> bool:
    return bool(ip) and ip.startswith("10.")


class Result:
    def __init__(self, report, obs, text) -> None:
        self.report = report
        self.obs = obs
        self.text = text

    @property
    def code(self) -> int:
        return self.report.exit_code()

    def chain(self, name: str):
        return self.report.chains[N(name)]

    def lines(self, severity=None):
        return [
            line
            for line in self.report.all_lines()
            if severity is None or line.severity == severity
        ]

    def fails(self) -> str:
        return "\n".join(line.text for line in self.lines(cd.Severity.FAIL))

    def warns(self) -> str:
        return "\n".join(line.text for line in self.lines(cd.Severity.WARN))


@pytest.fixture
def world(monkeypatch) -> World:
    return World(monkeypatch)


@pytest.fixture
def healthy(world) -> World:
    world.add_zone("example.com.")
    return world


# ---------------------------------------------------------------------------
# A healthy zone
# ---------------------------------------------------------------------------


def test_healthy_signed_zone_is_clean(healthy):
    result = healthy.run("example.com.")
    assert result.fails() == ""
    assert result.warns() == ""
    assert result.code == 0
    assert result.chain("example.com.").verdict() == "SECURE"


def test_chain_path_runs_from_the_root_anchor_to_the_zone_data(healthy):
    result = healthy.run("example.com.")
    paths = result.report.paths[N("example.com.")]
    assert [p.status for p in paths] == ["OK"]
    text = paths[0].text()
    assert text.startswith(". ")
    assert "com. DS" in text and "example.com. DS" in text
    assert text.endswith("SOA/NS") or text.endswith("NS/SOA")


def test_every_server_is_tested_over_both_transports(healthy):
    healthy.run("example.com.")
    for ip in healthy.ips_of("example.com."):
        for proto in ("udp", "tcp"):
            assert any(r[0] == ip and r[1] == proto for r in healthy.requests)


def test_no_query_sets_cd_or_rd_without_a_root_resolver(healthy):
    healthy.run("example.com.")
    assert healthy.requests
    for _, _, request in healthy.requests:
        assert not request.flags & dns.flags.CD
        assert not request.flags & dns.flags.RD
        assert request.ednsflags & dns.flags.DO


# ---------------------------------------------------------------------------
# Walking from the root
# ---------------------------------------------------------------------------


def test_glueless_ns_in_another_tld_is_resolved_from_the_root(world):
    world.add_zone("provider.org.")
    provider_ip = world.ips_of("provider.org.")[0]
    world.add_zone("example.com.", ns={"ns1.provider.org.": provider_ip})
    result = world.run("example.com.")
    zone = result.obs.zones[N("example.com.")]
    assert provider_ip in zone.addresses
    assert "lookup" in zone.addresses[provider_ip].sources
    assert result.code == 0, result.text
    assert not any(r[2].flags & dns.flags.RD for r in world.requests)


def test_empty_non_terminal_is_walked_through(world):
    world.add_zone("uk.", ns={"ns.uk.": None})
    uk = world.zones[N("uk.")]
    uk.set("placeholder.co.uk.", T.TXT, '"exists so co.uk. is an empty non-terminal"')
    world.add_zone("example.co.uk.", parent="uk.")
    result = world.run("example.co.uk.")
    assert result.code == 0, result.text
    assert N("co.uk.") not in result.obs.zones
    assert result.obs.zones[N("example.co.uk.")].parent == N("uk.")


def test_target_that_is_not_an_apex_names_the_enclosing_zone(healthy):
    healthy.zones[N("example.com.")].set("www.example.com.", T.A, "192.0.2.1")
    result = healthy.run("www.example.com.")
    assert result.code == 2
    assert "isn't a zone apex" in result.fails()
    assert "example.com." in result.fails()


def test_undelegated_target_fails_cleanly(world):
    result = world.run("missing.com.")
    assert result.code == 2
    assert "isn't delegated" in result.fails()


def test_no_answer_from_anywhere_is_a_clean_failure(world):
    def hook(address, proto, qname, qtype, response):
        raise dns.exception.Timeout

    world.hook = hook
    result = world.run("example.com.")
    assert result.code == 2
    assert "couldn't be reached" in result.fails()


def test_hint_differences_are_noted(world, monkeypatch):
    monkeypatch.setattr(cd, "ROOT_HINTS", {"old.root.": ("10.0.0.1",)})
    result = world.run(".")
    notes = "\n".join(line.text for line in result.lines(cd.Severity.NOTE))
    assert "differs from the built-in hints: ns.root., old.root." in notes


def test_root_as_target_has_no_parent_checks(world):
    result = world.run(".")
    assert result.fails() == ""
    assert "no parent" in result.text


# ---------------------------------------------------------------------------
# The root resolver
# ---------------------------------------------------------------------------


def resolver_hook(world, resolver_ip):
    zone = world.root

    def hook(ip, proto, qname, qtype, response):
        return response

    world.servers[resolver_ip] = [zone]
    world.hook = hook


def test_root_resolver_is_only_used_to_locate_the_root(healthy):
    resolver_hook(healthy, "10.9.9.9")
    result = healthy.run("example.com.", root_resolver="10.9.9.9")
    assert "10.9.9.9" in result.obs.root_source
    recursive = [r for r in healthy.requests if r[2].flags & dns.flags.RD]
    assert recursive
    assert {r[0] for r in recursive} == {"10.9.9.9"}
    questions = {(r[2].question[0].name, r[2].question[0].rdtype) for r in recursive}
    assert (dns.name.root, T.NS) in questions
    assert all(q[1] in (T.NS, T.A, T.AAAA) for q in questions)
    assert not any(
        r[0] == "10.9.9.9" and not r[2].flags & dns.flags.RD for r in healthy.requests
    )


def test_unreachable_root_resolver_falls_back_to_hints_with_a_warning(healthy):
    result = healthy.run("example.com.", root_resolver="192.0.2.1")
    assert result.obs.root_source == "built-in hints"
    assert "gave no usable answer" in result.warns()
    assert result.chain("example.com.").state == "SECURE"


def test_wrong_root_fails_validation_against_the_anchors(healthy):
    other = Key(257)
    wrong = [dns.dnssec.make_ds(dns.name.root, other.dnskey, "SHA256")]
    result = healthy.run("example.com.", anchors=wrong)
    assert result.chain(".").state == "BOGUS"
    assert result.chain("example.com.").state == "BOGUS"
    assert result.chain("example.com.").inherited_from == dns.name.root


# ---------------------------------------------------------------------------
# A. Delegation
# ---------------------------------------------------------------------------


def test_ns_in_parent_but_not_zone(healthy):
    zone = healthy.zones[N("example.com.")]
    zone.set("example.com.", T.NS, "ns1.example.com.")
    result = healthy.run("example.com.")
    assert "in the parent but not the zone: ns2.example.com." in result.fails()
    assert result.code == 2


def test_ns_in_zone_but_not_parent(healthy):
    zone = healthy.zones[N("example.com.")]
    ip = healthy.ips_of("example.com.")[0]
    zone.set("ns3.example.com.", T.A, ip)
    zone.set("example.com.", T.NS, "ns1.example.com.", "ns2.example.com.", "ns3.example.com.")
    result = healthy.run("example.com.")
    assert "in the zone but not the parent: ns3.example.com." in result.fails()


def test_required_glue_missing(world):
    world.add_zone("example.com.", glue=False)
    # With no glue at all the in-domain names can't be reached.
    result = world.run("example.com.")
    assert "Glue is required for ns1.example.com." in result.fails()
    assert "cycle" in result.fails() or "through itself" in result.fails()


def test_wrong_glue(healthy):
    com = healthy.zones[N("com.")]
    delegation = com.delegations[N("example.com.")]
    host = N("ns1.example.com.")
    real = delegation.glue[host]
    healthy.zones[N("example.com.")].set(host, T.A, "10.200.0.1")
    healthy.servers["10.200.0.1"] = list(healthy.servers[real])
    result = healthy.run("example.com.")
    assert f"Glue for {host} isn't in its authoritative data: {real}" in result.fails()
    assert "lacks authoritative addresses: 10.200.0.1" in result.warns()


def add_second_com_server(world, ip: str) -> Zone:
    """A second com. server holding its own copy of the zone."""
    com = world.zones[N("com.")]
    second = copy.copy(com)
    second.delegations = dict(com.delegations)
    world.servers[ip] = [second]
    root_delegation = world.root.delegations[N("com.")]
    root_delegation.ns.append(N("ns2.com."))
    root_delegation.glue[N("ns2.com.")] = ip
    return second


def test_differing_glue_across_parent_servers(world):
    world.add_zone("example.com.")
    second = add_second_com_server(world, "10.77.0.1")
    original = second.delegations[N("example.com.")]
    delegation = copy.copy(original)
    delegation.glue = dict(original.glue)
    delegation.glue[N("ns1.example.com.")] = "10.200.0.9"
    second.delegations[N("example.com.")] = delegation
    result = world.run("example.com.")
    assert "different sets of glue" in result.warns()
    assert "isn't in its authoritative data: 10.200.0.9" in result.fails()


def test_all_parent_servers_cohosted_is_a_note_not_a_failure(world):
    world.add_zone("co.com.", ns={"ns.com.": None}, hosted_on_parent=True)
    # The child's records need its own address data to be reachable.
    result = world.run("co.com.")
    notes = "\n".join(line.text for line in result.lines(cd.Severity.NOTE))
    assert "can't be observed" in notes
    assert result.code == 0, result.text
    assert "Glue is required" not in result.text


def test_partly_cohosted_parent_names_the_authoritative_servers(world):
    world.add_zone("example.com.", ns={"ns1.example.com.": None})
    child = world.zones[N("example.com.")]
    com = world.zones[N("com.")]
    # A second com. server, which also hosts the child.
    ip = "10.77.0.2"
    world.servers[ip] = [com, child]
    root_delegation = world.root.delegations[N("com.")]
    root_delegation.ns.append(N("ns2.com."))
    root_delegation.glue[N("ns2.com.")] = ip
    com.set("com.", T.NS, "ns.com.", "ns2.com.")
    result = world.run("example.com.")
    notes = "\n".join(line.text for line in result.lines(cd.Severity.NOTE))
    assert "Some parent servers answer authoritatively" in notes
    assert ip in notes
    assert "NS sets match" in result.text


# ---------------------------------------------------------------------------
# B. Reachability
# ---------------------------------------------------------------------------


def refuse_zone(zone, ips=None):
    """A hook making servers refuse everything about a zone."""

    def hook(address, proto, qname, qtype, response):
        if qname.is_subdomain(zone) and (ips is None or address in ips):
            # The parent still answers about its child, so leave its servers alone.
            if ips is not None or not parent_side(response):
                response.set_rcode(dns.rcode.REFUSED)
                response.answer.clear()
                response.authority.clear()
                response.additional.clear()
                response.flags &= ~dns.flags.AA
        return response

    return hook


def parent_side(response) -> bool:
    """A referral, or a DS answer or denial, which only the parent's servers give."""
    question = response.question[0]
    if question.rdtype == T.DS:
        return True
    return not response.flags & dns.flags.AA and bool(response.authority)


def only_at(world, zone_name):
    """Make every server of a zone refuse it, leaving the parent's answers alone."""
    zone = N(zone_name)
    return refuse_zone(zone, set(world.ips_of(zone_name)))


def test_one_unreachable_zone_gives_one_failure(healthy):
    healthy.hook = only_at(healthy, "example.com.")
    result = healthy.run("example.com.")
    fails = [line.text for line in result.lines(cd.Severity.FAIL) if line.in_summary]
    assert len(fails) == 1, fails
    assert "the zone is unreachable: refusing (REFUSED)" in fails[0]
    assert "Not checked" in result.text
    # The table still shows what each server did.
    for ip in healthy.ips_of("example.com."):
        assert ip in result.text and "REFUSED" in result.text


def test_nothing_answering_gives_no_false_ok(healthy):
    healthy.hook = only_at(healthy, "example.com.")
    result = healthy.run("example.com.")
    sections = ("C. Zone version", "D. RRset consistency", "E. DNSSEC signing")
    for line in result.report.zone_lines[N("example.com.")]:
        if line.section in sections:
            assert line.severity == cd.Severity.NOTE, line
            assert "Not checked" in line.text


def test_partial_failures_are_still_reported_per_server(healthy):
    ip = healthy.ips_of("example.com.")[0]
    healthy.hook = refuse_zone(N("example.com."), {ip})
    result = healthy.run("example.com.")
    assert f"({ip}) over UDP and TCP: refusing" in result.fails()
    assert "the zone is unreachable" not in result.fails()
    assert "SOA serial 100" in result.text


def test_parent_ns_is_shown_even_when_nothing_answers(healthy):
    healthy.hook = only_at(healthy, "example.com.")
    result = healthy.run("example.com.")
    assert "Parent lists: ns1.example.com., ns2.example.com." in result.text
    delegation = [
        line for line in result.report.zone_lines[N("example.com.")] if line.section == "A. Delegation"
    ]
    assert delegation[0].text == "Parent zone: com."


def test_verdict_is_insecure_when_no_ds_is_proven_and_nothing_answers(world):
    world.add_zone("example.com.", ds=False)
    world.hook = only_at(world, "example.com.")
    chain = world.run("example.com.").chain("example.com.")
    assert chain.state == "INSECURE"
    assert chain.verdict() == (
        "INSECURE (no DS proven by the parent; the zone's own signing couldn't be "
        "checked: no server answered)"
    )


def test_verdict_is_unknown_when_a_ds_exists_and_nothing_answers(healthy):
    healthy.hook = only_at(healthy, "example.com.")
    result = healthy.run("example.com.")
    assert result.chain("example.com.").state == "UNKNOWN"
    assert "no server returned a usable DNSKEY answer" in result.fails()


def test_invalid_proof_is_still_bogus_when_nothing_answers(world):
    world.add_zone("example.com.", ds=False, proof="none")
    world.hook = only_at(world, "example.com.")
    chain = world.run("example.com.").chain("example.com.")
    assert chain.own_state == "BOGUS"
    assert "no NSEC or NSEC3 proof" in chain.reasons[0]


def test_nameserver_with_no_address_gets_a_table_row(world):
    world.add_zone("provider.org.")
    ip = world.ips_of("provider.org.")[0]
    world.add_zone("example.com.", ns={"ns1.provider.org.": ip, "drns1.missing.org.": None})
    result = world.run("example.com.")
    assert any(
        line.text.startswith("drns1.missing.org.") and "no address" in line.text
        for line in result.report.zone_lines[N("example.com.")]
    )


def test_not_aa_is_only_shown_on_noerror():
    request = dns.message.make_query("example.com.", T.SOA)
    response = dns.message.make_response(request)
    response.flags &= ~dns.flags.AA
    probe = cd.Probe("192.0.2.1", "udp", N("example.com."), T.SOA, "ok", msg=response, rtt=0.01)
    assert "not-aa" in probe.outcome()
    response.set_rcode(dns.rcode.REFUSED)
    assert "not-aa" not in probe.outcome()


def test_glue_wording_when_there_is_none_to_compare(world):
    world.add_zone("provider.org.")
    ip = world.ips_of("provider.org.")[0]
    world.add_zone("example.com.", ns={"ns1.provider.org.": ip})
    result = world.run("example.com.")
    assert "No glue given, and none is required." in result.text
    assert "0 address" not in result.text


def test_unreachable_on_one_transport_only(healthy):
    ip = healthy.ips_of("example.com.")[0]

    def hook(address, proto, qname, qtype, response):
        if address == ip and proto == "tcp":
            raise dns.exception.Timeout
        return response

    healthy.hook = hook
    result = healthy.run("example.com.")
    assert f"({ip}) over TCP: unreachable" in result.fails()
    assert f"({ip}) over UDP" not in result.fails()


def test_refusing_is_reported(healthy):
    ip = healthy.ips_of("example.com.")[0]
    healthy.hook = refuse_zone(N("example.com."), {ip})
    result = healthy.run("example.com.")
    assert f"({ip}) over UDP and TCP: refusing (REFUSED)" in result.fails()


def test_lame_is_told_apart_from_refusing(healthy):
    ip = healthy.ips_of("example.com.")[0]

    def hook(address, proto, qname, qtype, response):
        if qname.is_subdomain(N("example.com.")) and address == ip:
            response.flags &= ~dns.flags.AA
        return response

    healthy.hook = hook
    result = healthy.run("example.com.")
    assert f"({ip}) over UDP and TCP: lame" in result.fails()


def test_different_failures_on_each_transport_get_their_own_lines(healthy):
    ip = healthy.ips_of("example.com.")[0]

    def hook(address, proto, qname, qtype, response):
        if address == ip and qname.is_subdomain(N("example.com.")):
            if proto == "tcp":
                raise dns.exception.Timeout
            response.set_rcode(dns.rcode.REFUSED)
            response.answer.clear()
            response.flags &= ~dns.flags.AA
        return response

    healthy.hook = hook
    result = healthy.run("example.com.")
    assert f"({ip}) over UDP: refusing (REFUSED)" in result.fails()
    assert f"({ip}) over TCP: unreachable" in result.fails()


def test_udp_truncation_where_tcp_fails_is_a_fault(healthy):
    ip = healthy.ips_of("example.com.")[0]

    def hook(address, proto, qname, qtype, response):
        if address == ip and qtype == T.DNSKEY:
            if proto == "tcp":
                raise dns.exception.Timeout
            response.flags |= dns.flags.TC
            response.answer.clear()
        return response

    healthy.hook = hook
    result = healthy.run("example.com.")
    assert "truncated over UDP and TCP fails" in result.fails()


def test_udp_truncation_where_tcp_works_is_fine(healthy):
    ip = healthy.ips_of("example.com.")[0]

    def hook(address, proto, qname, qtype, response):
        if address == ip and qtype == T.DNSKEY and proto == "udp":
            response.flags |= dns.flags.TC
            response.answer.clear()
        return response

    healthy.hook = hook
    result = healthy.run("example.com.")
    assert result.code == 0, result.text
    assert result.chain("example.com.").state == "SECURE"


def test_ipv6_with_no_answers_anywhere_is_treated_as_local(world, monkeypatch):
    monkeypatch.setattr(cd, "ROOT_HINTS", {"ns.root.": ("10.0.0.1", "fd00::1")})
    world.root.set("ns.root.", T.AAAA, "fd00::1")
    result = world.run(".")
    assert "local IPv6 appears broken" in result.warns()
    assert "SKIPPED" in result.text
    assert "fd00::1" in result.text
    assert "unreachable" not in result.fails()


# ---------------------------------------------------------------------------
# C and D. Serial and RRset consistency
# ---------------------------------------------------------------------------


def test_serial_mismatch_is_reported_with_its_spread(healthy):
    ip = healthy.ips_of("example.com.")[1]
    clone = healthy.copy_for(ip, healthy.zones[N("example.com.")])
    clone.set("example.com.", T.SOA, "ns1.example.com. hostmaster.example.com. 150 2 3 4 5")
    result = healthy.run("example.com.")
    assert "SOA serials differ across servers (spread 50)" in result.warns()


def test_serial_mismatch_is_a_warning_because_dns_is_loosely_coherent(healthy):
    ip = healthy.ips_of("example.com.")[1]
    clone = healthy.copy_for(ip, healthy.zones[N("example.com.")])
    clone.set("example.com.", T.SOA, "ns1.example.com. hostmaster.example.com. 150 2 3 4 5")
    result = healthy.run("example.com.")
    assert "SOA serials" not in result.fails()
    assert result.code == 1


def test_other_soa_fields_are_reported_separately(healthy):
    ip = healthy.ips_of("example.com.")[1]
    clone = healthy.copy_for(ip, healthy.zones[N("example.com.")])
    clone.set("example.com.", T.SOA, "ns1.example.com. hostmaster.example.com. 100 2 3 4 99")
    result = healthy.run("example.com.")
    assert "Other SOA fields differ" in result.warns()
    assert "SOA serial 100" in result.text


def test_rrset_difference_is_reported_and_strict_for_key_types(healthy):
    ips = healthy.ips_of("example.com.")
    zone = healthy.zones[N("example.com.")]
    zone.set("example.com.", T.TXT, '"one"')
    clone = healthy.copy_for(ips[1], zone)
    clone.set("example.com.", T.TXT, '"two"')
    result = healthy.run("example.com.")
    assert "example.com. TXT differs across servers" in result.warns()
    assert "TXT differs" not in result.fails()


def test_udp_and_tcp_differences_are_reported(healthy):
    ip = healthy.ips_of("example.com.")[0]
    zone = healthy.zones[N("example.com.")]
    zone.set("example.com.", T.TXT, '"one"')
    other = dns.rrset.from_text("example.com.", 3600, IN, T.TXT, '"two"')

    def hook(address, proto, qname, qtype, response):
        if address == ip and proto == "tcp" and qtype == T.TXT:
            response.answer[0] = other
        return response

    healthy.hook = hook
    result = healthy.run("example.com.")
    assert f"differs between UDP and TCP on: {ip}" in result.warns()


def test_extra_checks_are_compared(healthy):
    ips = healthy.ips_of("example.com.")
    zone = healthy.zones[N("example.com.")]
    zone.set("www.example.com.", T.A, "192.0.2.1")
    clone = healthy.copy_for(ips[1], zone)
    clone.set("www.example.com.", T.A, "192.0.2.2")
    result = healthy.run("example.com.", checks=[(N("www.example.com."), T.A)])
    assert "www.example.com. A differs across servers" in result.warns()


def test_differing_rrsig_bytes_alone_are_only_info(healthy):
    ip = healthy.ips_of("example.com.")[1]
    zone = healthy.zones[N("example.com.")]
    clone = healthy.copy_for(ip, zone)
    clone.inception = zone.inception - 100
    clone.sign_rrset(N("example.com."), T.NS)
    result = healthy.run("example.com.")
    assert result.code == 0, result.text
    assert "RRSIG bytes differ across servers on 1 RRset" in result.text


# ---------------------------------------------------------------------------
# E. Signing state, whatever the DS says
# ---------------------------------------------------------------------------


def test_unsigned_with_no_ds_is_not_a_fault(world):
    world.add_zone("example.com.", signed=False, ds=False)
    result = world.run("example.com.")
    assert result.code == 0, result.text
    assert result.chain("example.com.").state == "INSECURE"
    assert "unsigned and has no DS" in result.text


def test_signed_with_no_ds_is_an_island_and_prints_a_ds(world):
    zone = world.add_zone("example.com.", ds=False)
    result = world.run("example.com.")
    assert result.code == 0, result.text
    assert "an island" in result.chain("example.com.").verdict()
    assert f"example.com. IN DS {zone.ksk.tag} 15 2" in result.text


def test_island_with_a_bad_signature_is_still_reported(world):
    zone = world.add_zone("example.com.", ds=False)
    zone.corrupt_sig(N("example.com."), T.SOA)
    result = world.run("example.com.")
    assert "bad signature" in result.fails()
    assert result.code == 2


def test_mixed_signing_state_fails(healthy):
    ip = healthy.ips_of("example.com.")[1]
    clone = healthy.copy_for(ip, healthy.zones[N("example.com.")])
    del clone.records[(clone.name, T.DNSKEY)]
    del clone.sigs[(clone.name, T.DNSKEY)]
    result = healthy.run("example.com.")
    assert "Signing state is mixed" in result.fails()


def test_rfc6840_algorithm_rule(healthy):
    zone = healthy.zones[N("example.com.")]
    rsa = dns.rdata.from_text(IN, T.DS, f"12345 8 2 {'00' * 32}")
    delegation = healthy.zones[N("com.")].delegations[N("example.com.")]
    both = list(delegation.ds_rrset) + [rsa]
    delegation.ds_rrset = dns.rrset.from_rdata_list(zone.name, 3600, both)
    delegation.ds_sigs = healthy.zones[N("com.")].make_sigs(
        delegation.ds_rrset, [healthy.zones[N("com.")].zsk]
    )
    result = healthy.run("example.com.")
    assert "uses an algorithm with no DNSKEY" in result.warns()


def test_deprecated_digest_is_warned_about(healthy):
    zone = healthy.zones[N("example.com.")]
    com = healthy.zones[N("com.")]
    delegation = com.delegations[N("example.com.")]
    sha1 = dns.dnssec.make_ds(
        zone.name, zone.ksk.dnskey, "SHA1", policy=dns.dnssec.allow_all_policy
    )
    both = list(delegation.ds_rrset) + [sha1]
    delegation.ds_rrset = dns.rrset.from_rdata_list(zone.name, 3600, both)
    delegation.ds_sigs = com.make_sigs(delegation.ds_rrset, [com.zsk])
    result = healthy.run("example.com.")
    assert "uses a deprecated digest type" in result.warns()
    assert result.chain("example.com.").state == "SECURE"


def test_signature_near_expiry_warns_relative_to_its_lifetime(healthy):
    zone = healthy.zones[N("example.com.")]
    zone.inception = NOW - 29 * DAY
    zone.expiration = NOW + DAY
    zone.sign_rrset(N("example.com."), T.SOA)
    assert "expires soon" in healthy.run("example.com.").warns()


def test_short_lived_online_signatures_do_not_warn(healthy):
    zone = healthy.zones[N("example.com.")]
    zone.inception = NOW - DAY
    zone.expiration = NOW + DAY
    zone.sign_rrset(N("example.com."), T.SOA)
    assert "expires soon" not in healthy.run("example.com.").warns()


def test_cds_for_an_unknown_key_warns(healthy):
    zone = healthy.zones[N("example.com.")]
    zone.set("example.com.", T.CDS, f"1 15 2 {'AA' * 32}")
    assert "matches no published DNSKEY" in healthy.run("example.com.").warns()


# ---------------------------------------------------------------------------
# F. The chain of trust and its BOGUS reasons
# ---------------------------------------------------------------------------


def set_ds(world, name, rds, signer=None):
    owner = N(name)
    parent = world.zones[owner.parent()]
    delegation = parent.delegations[owner]
    delegation.ds_rrset = dns.rrset.from_rdata_list(owner, 3600, rds)
    delegation.ds_sigs = parent.make_sigs(delegation.ds_rrset, [signer or parent.zsk])
    delegation.proof = []


def bogus_reason(world, name="example.com."):
    result = world.run(name)
    chain = result.chain(name)
    assert chain.own_state == "BOGUS", result.text
    assert result.code == 2
    assert f"BOGUS {name}: " in result.fails()
    return "\n".join(chain.reasons)


def test_bogus_ds_with_no_matching_dnskey(healthy):
    set_ds(healthy, "example.com.", [dns.rdata.from_text(IN, T.DS, f"1 15 2 {'AB' * 32}")])
    assert "no matching DNSKEY" in bogus_reason(healthy)


def test_bogus_digest_mismatch(healthy):
    tag = healthy.zones[N("example.com.")].ksk.tag
    set_ds(healthy, "example.com.", [dns.rdata.from_text(IN, T.DS, f"{tag} 15 2 {'AB' * 32}")])
    assert f"digest doesn't match DNSKEY {tag}" in bogus_reason(healthy)


def test_bogus_dnskey_set_not_signed_by_the_key_the_ds_points_to(healthy):
    zone = healthy.zones[N("example.com.")]
    zone.publish_keys([zone.zsk])
    assert f"DNSKEY set isn't signed by key {zone.ksk.tag}" in bogus_reason(healthy)


def test_bogus_bad_signature_over_dnskey(healthy):
    zone = healthy.zones[N("example.com.")]
    zone.corrupt_sig(zone.name, T.DNSKEY)
    assert "bad signature" in bogus_reason(healthy)


def test_bogus_expired_is_not_reported_as_a_bad_signature(healthy):
    zone = healthy.zones[N("example.com.")]
    zone.inception = NOW - 20 * DAY
    zone.expiration = NOW - 10 * DAY
    zone.sign_rrset(zone.name, T.SOA)
    reason = bogus_reason(healthy)
    assert "expired at" in reason
    assert "bad signature" not in reason


def test_bogus_not_yet_valid(healthy):
    zone = healthy.zones[N("example.com.")]
    zone.inception = NOW + 10 * DAY
    zone.expiration = NOW + 20 * DAY
    zone.sign_rrset(zone.name, T.SOA)
    assert "not valid until" in bogus_reason(healthy)


def test_bogus_missing_rrsig(healthy):
    zone = healthy.zones[N("example.com.")]
    del zone.sigs[(zone.name, T.SOA)]
    assert "missing RRSIG" in bogus_reason(healthy)


def test_bogus_wrong_signer_name(healthy):
    zone = healthy.zones[N("example.com.")]
    rrset = zone.records[(zone.name, T.SOA)]
    zone.sigs[(zone.name, T.SOA)] = zone.make_sigs(rrset, [zone.zsk], signer_name=N("com."))
    assert "signer name is com." in bogus_reason(healthy)


def test_bogus_ds_present_but_zone_unsigned(world):
    world.add_zone("example.com.", signed=False, ds=False, proof="none")
    set_ds(world, "example.com.", [dns.rdata.from_text(IN, T.DS, f"1 15 2 {'AB' * 32}")])
    result = world.run("example.com.")
    assert "the parent has a DS, but the zone is unsigned" in result.fails()
    assert "zone is unsigned (no DNSKEY returned)" in "\n".join(result.chain("example.com.").reasons)


def test_bogus_missing_proof_of_no_ds(world):
    world.add_zone("example.com.", ds=False, proof="none")
    assert "no NSEC or NSEC3 proof" in bogus_reason(world)


@pytest.mark.parametrize("kind", ["nsec", "nsec3", "optout"])
def test_valid_proofs_of_no_ds(world, kind):
    world.add_zone("example.com.", signed=False, ds=False, proof=kind)
    result = world.run("example.com.")
    assert result.code == 0, result.text
    assert result.chain("example.com.").state == "INSECURE"
    assert "proven no DS" in result.report.paths[N("example.com.")][0].text()


def test_nsec_that_claims_a_ds_exists_is_invalid(world):
    world.add_zone("example.com.", signed=False, ds=False, proof="nsec-claims-ds")
    assert "says a DS exists" in bogus_reason(world)


def test_nsec3_cover_without_opt_out_is_invalid(world):
    world.add_zone("example.com.", signed=False, ds=False, proof="no-optout-cover")
    assert "isn't opt-out" in bogus_reason(world)


def test_proof_with_a_bad_signature_is_invalid(world):
    world.add_zone("example.com.", signed=False, ds=False)
    delegation = world.zones[N("com.")].delegations[N("example.com.")]
    other = Key(256)
    rrset = delegation.proof[0][0]
    delegation.proof = [(rrset, world.zones[N("com.")].make_sigs(rrset, [other]))]
    assert "which isn't in the DNSKEY set" in bogus_reason(world)


def test_ds_set_not_signed_by_the_parent_is_bogus(healthy):
    zone = healthy.zones[N("example.com.")]
    rds = [dns.dnssec.make_ds(zone.name, zone.ksk.dnskey, "SHA256")]
    set_ds(healthy, "example.com.", rds, signer=Key(256))
    assert "DS set signature under com." in bogus_reason(healthy)


def test_dead_path_alongside_a_working_one_is_a_warning(healthy):
    zone = healthy.zones[N("example.com.")]
    good = dns.dnssec.make_ds(zone.name, zone.ksk.dnskey, "SHA256")
    dead = dns.rdata.from_text(IN, T.DS, f"1 15 2 {'AB' * 32}")
    set_ds(healthy, "example.com.", [good, dead])
    result = healthy.run("example.com.")
    chain = result.chain("example.com.")
    assert chain.verdict() == "SECURE, with dead paths"
    assert result.code == 1
    statuses = sorted(p.status for p in result.report.paths[zone.name])
    assert statuses == ["DEAD", "OK"]


def test_multiple_valid_paths_are_all_listed(healthy):
    zone = healthy.zones[N("example.com.")]
    zone.keys.append(extra := Key(257))
    zone.publish_keys([zone.ksk, extra])
    rds = [
        dns.dnssec.make_ds(zone.name, key.dnskey, "SHA256") for key in (zone.ksk, extra)
    ]
    set_ds(healthy, "example.com.", rds)
    result = healthy.run("example.com.")
    assert result.code == 0, result.text
    paths = [p for p in result.report.paths[zone.name] if p.status == "OK"]
    assert len(paths) == 2
    assert {str(zone.ksk.tag) in p.text() for p in paths} == {True, False}


def test_secure_and_insecure_mix_is_not_called_bogus(world):
    world.add_zone("example.com.")
    second = add_second_com_server(world, "10.77.0.4")
    delegation = copy.copy(second.delegations[N("example.com.")])
    delegation.ds_rrset = None
    delegation.ds_sigs = None
    world.add_proof(second, delegation, "nsec")
    second.delegations[N("example.com.")] = delegation
    chain = world.run("example.com.").chain("example.com.")
    assert chain.verdict().startswith("INCONSISTENT")


def test_unused_trust_anchor_is_a_standby_not_a_fault(healthy):
    other = Key(257)
    anchors = healthy.anchors + [dns.dnssec.make_ds(dns.name.root, other.dnskey, "SHA256")]
    result = healthy.run("example.com.", anchors=anchors)
    assert result.code == 0, result.text
    assert result.chain(".").verdict() == "SECURE"
    assert "STANDBY" in result.text


def test_dnskey_variants_are_cross_checked_against_the_ds(healthy):
    """Mid-rollover: one server publishes keys the DS can't reach."""
    ip = healthy.ips_of("example.com.")[1]
    zone = healthy.zones[N("example.com.")]
    clone = healthy.copy_for(ip, zone)
    clone.ksk = Key(257)
    clone.keys = [clone.ksk, clone.zsk]
    clone.signers = {T.DNSKEY: clone.ksk}
    clone.publish_keys()
    result = healthy.run("example.com.")
    chain = result.chain("example.com.")
    assert len(chain.key_variants) == 2
    assert chain.own_state == "PARTIAL"
    assert chain.verdict() == "BOGUS on some paths"
    assert "different DNSKEY sets" in result.fails()
    assert "no matching DNSKEY" in result.fails()


def test_server_signing_with_a_key_another_server_does_not_publish(healthy):
    """A resolver could take DNSKEY from one server and SOA from the other."""
    ip = healthy.ips_of("example.com.")[1]
    zone = healthy.zones[N("example.com.")]
    clone = healthy.copy_for(ip, zone)
    clone.zsk = Key(256)
    clone.default_signer = clone.zsk
    clone.keys = [clone.ksk, clone.zsk]
    clone.signers = {T.DNSKEY: clone.ksk}
    clone.publish_keys()
    clone.sign_rrset(zone.name, T.SOA)
    clone.sign_rrset(zone.name, T.NS)
    result = healthy.run("example.com.")
    chain = result.chain("example.com.")
    assert chain.own_state in ("PARTIAL", "BOGUS")
    assert f"signed by key {clone.zsk.tag}, which isn't in the DNSKEY set" in result.fails()


def test_differing_ds_sets_are_cross_checked(world):
    world.add_zone("example.com.")
    com = world.zones[N("com.")]
    second = add_second_com_server(world, "10.77.0.3")
    delegation = copy.copy(com.delegations[N("example.com.")])
    delegation.ds_rrset = dns.rrset.from_rdata_list(
        N("example.com."), 3600, [dns.rdata.from_text(IN, T.DS, f"1 15 2 {'AB' * 32}")]
    )
    delegation.ds_sigs = com.make_sigs(delegation.ds_rrset, [com.zsk])
    second.delegations[delegation.name] = delegation
    result = world.run("example.com.")
    chain = result.chain("example.com.")
    assert len(chain.ds_variants) == 2
    assert chain.own_state == "PARTIAL"
    assert "different DS sets" in result.fails()


# ---------------------------------------------------------------------------
# BOGUS never stops the run
# ---------------------------------------------------------------------------


def test_bogus_target_still_completes_every_section(world):
    zone = world.add_zone("example.com.")
    other = world.ips_of("example.com.")[1]
    clone = world.copy_for(other, zone)
    clone.set("example.com.", T.SOA, "ns1.example.com. hostmaster.example.com. 101 2 3 4 5")
    set_ds(world, "example.com.", [dns.rdata.from_text(IN, T.DS, f"1 15 2 {'AB' * 32}")])
    result = world.run("example.com.")
    assert result.chain("example.com.").state == "BOGUS"
    assert "SOA serials differ" in result.warns()  # section C
    for heading in ("A. Delegation", "B. Reachability", "C. Zone version", "D. RRset", "E. DNSSEC", "F. Chain"):
        assert heading in result.text
    assert "=== Summary ===" in result.text


def test_zone_below_a_bogus_ancestor_keeps_own_and_inherited_faults_apart(healthy):
    com = healthy.zones[N("com.")]
    com.corrupt_sig(com.name, T.DNSKEY)
    result = healthy.run("example.com.")
    assert result.chain("com.").state == "BOGUS"
    chain = result.chain("example.com.")
    assert chain.state == "BOGUS"
    assert chain.inherited_from == N("com.")
    assert chain.own_state == "SECURE"
    assert chain.verdict() == "BOGUS (inherited from com.; own links valid)"
    assert "A. Delegation" in result.text


def test_own_fault_below_a_bogus_ancestor_is_also_reported(healthy):
    com = healthy.zones[N("com.")]
    com.corrupt_sig(com.name, T.DNSKEY)
    zone = healthy.zones[N("example.com.")]
    zone.corrupt_sig(zone.name, T.SOA)
    result = healthy.run("example.com.")
    chain = result.chain("example.com.")
    assert chain.inherited_from == N("com.")
    assert chain.own_state == "BOGUS"
    assert "Own fault at example.com." in result.fails()


def test_bogus_ns_zone_is_reported_on_both_and_checking_continues(world):
    provider = world.add_zone("provider.org.")
    provider_ip = world.ips_of("provider.org.")[0]
    second = world.add_zone("second.org.")
    second_ip = world.ips_of("second.org.")[0]
    world.add_zone("example.com.", ns={"ns1.provider.org.": provider_ip, "ns1.second.org.": second_ip})
    provider.corrupt_sig(provider.name, T.DNSKEY)
    result = world.run("example.com.", ns_domains=True)
    assert result.chain("provider.org.").state == "BOGUS"
    assert "bad signature" in result.fails()
    assert "NS ns1.provider.org. depends on provider.org., which is BOGUS: " in result.fails()
    assert N("second.org.") in result.obs.full_zones
    assert result.chain("second.org.").state == "SECURE"
    assert result.chain("example.com.").state == "SECURE"
    assert result.code == 2
    assert result.report.worst(N("example.com.")) == cd.Severity.FAIL


def test_unreachable_ns_zone_is_reported_on_the_dependent_zone(world):
    world.add_zone("provider.org.")
    provider_ip = world.ips_of("provider.org.")[0]
    other_ip = world.ips_of("provider.org.")[1]
    world.add_zone("example.com.", ns={"ns1.provider.org.": provider_ip})

    def hook(address, proto, qname, qtype, response):
        if address in (provider_ip, other_ip) and qname.is_subdomain(N("provider.org.")):
            raise dns.exception.Timeout
        return response

    world.hook = hook
    result = world.run("example.com.", ns_domains=True)
    assert result.code == 2
    assert "=== Summary ===" in result.text


# ---------------------------------------------------------------------------
# Scope: the four flag combinations
# ---------------------------------------------------------------------------


@pytest.fixture
def provider_world(world) -> World:
    world.add_zone("provider.org.")
    ip = world.ips_of("provider.org.")[0]
    world.add_zone("example.com.", ns={"ns1.provider.org.": ip})
    return world


def names(items) -> set[str]:
    return {str(item) for item in items}


def test_scope_no_flags(provider_world):
    result = provider_world.run("example.com.")
    assert names(result.obs.full_zones) == {"example.com."}
    assert names(result.obs.chain_zones) == {".", "com.", "example.com."}


def test_scope_full_path(provider_world):
    result = provider_world.run("example.com.", full_path=True)
    assert names(result.obs.full_zones) == {".", "com.", "example.com."}
    assert names(result.obs.chain_zones) == {".", "com.", "example.com."}


def test_scope_ns_domains_gives_their_parents_the_chain_only(provider_world):
    result = provider_world.run("example.com.", ns_domains=True)
    assert names(result.obs.full_zones) == {"example.com.", "provider.org."}
    assert names(result.obs.chain_zones) == {".", "com.", "org.", "example.com.", "provider.org."}
    assert "(chain only)" in result.text


def test_scope_both_flags_reaches_everything(provider_world):
    result = provider_world.run("example.com.", full_path=True, ns_domains=True)
    assert names(result.obs.full_zones) == {".", "com.", "org.", "example.com.", "provider.org."}


def test_ns_domains_follows_dependencies_of_dependencies(world):
    world.add_zone("third.org.")
    third_ip = world.ips_of("third.org.")[0]
    provider = world.add_zone("provider.org.", ns={"ns1.third.org.": third_ip})
    provider.set("ns1.provider.org.", T.A, third_ip)
    world.add_zone("example.com.", ns={"ns1.provider.org.": third_ip})
    result = world.run("example.com.", ns_domains=True)
    assert names(result.obs.full_zones) == {"example.com.", "provider.org.", "third.org."}


def test_ns_domains_does_not_expand_ancestors_nameservers(world):
    world.add_zone("provider.org.")
    ip = world.ips_of("provider.org.")[0]
    # com. itself is served from provider.org. in this variation.
    world.zones[N("com.")].set("com.", T.NS, "ns.com.", "ns1.provider.org.")
    world.add_zone("example.com.")
    result = world.run("example.com.", ns_domains=True)
    assert "provider.org." not in names(result.obs.full_zones)
    assert ip  # the address was allocated, even though it's out of scope


def test_ns_zone_comes_from_real_cuts_not_the_last_two_labels(world):
    world.add_zone("deep.provider.org.", parent="org.")
    ip = world.ips_of("deep.provider.org.")[0]
    world.add_zone("example.com.", ns={"ns1.deep.provider.org.": ip})
    result = world.run("example.com.", ns_domains=True)
    assert "deep.provider.org." in names(result.obs.full_zones)
    assert "provider.org." not in names(result.obs.full_zones)


def test_zones_are_checked_once_and_identical_queries_sent_once(provider_world):
    provider_world.run("example.com.", full_path=True, ns_domains=True)
    seen = [
        (ip, proto, str(r.question[0].name).lower(), r.question[0].rdtype)
        for ip, proto, r in provider_world.requests
    ]
    assert len(seen) == len(set(seen))


# ---------------------------------------------------------------------------
# Cycles
# ---------------------------------------------------------------------------


def make_cycle(world, glue_on_a: bool) -> None:
    ip_a, ip_b = "10.50.0.1", "10.50.0.2"
    zone_a = world.add_zone("a-cycle.com.", ns={"ns.b-cycle.org.": ip_a}, glue=False)
    zone_b = world.add_zone("b-cycle.org.", ns={"ns.a-cycle.com.": ip_b}, glue=False)
    zone_a.set("ns.a-cycle.com.", T.A, ip_b)
    zone_b.set("ns.b-cycle.org.", T.A, ip_a)
    world.servers[ip_a] = [zone_a, zone_b]
    world.servers[ip_b] = [zone_b, zone_a]
    if glue_on_a:
        # A sibling nameserver with glue gives a way into the cycle.
        ip_c = "10.50.0.3"
        zone_a.set("a-cycle.com.", T.NS, "ns.b-cycle.org.", "ns2.a-cycle.com.")
        zone_a.set("ns2.a-cycle.com.", T.A, ip_c)
        delegation = world.zones[N("com.")].delegations[N("a-cycle.com.")]
        delegation.ns.append(N("ns2.a-cycle.com."))
        delegation.glue[N("ns2.a-cycle.com.")] = ip_c
        world.servers[ip_c] = [zone_a]


def test_cycle_with_no_glue_fails_on_every_zone_in_it(world):
    make_cycle(world, glue_on_a=False)
    result = world.run("a-cycle.com.", ns_domains=True)
    assert result.code == 2
    assert "NS ns.b-cycle.org. can only be resolved through itself" in result.fails()
    assert "NS ns.a-cycle.com. can only be resolved through itself" in result.fails()
    assert "=== Summary ===" in result.text


def test_cycle_with_glue_resolves_and_is_shown(world):
    make_cycle(world, glue_on_a=True)
    result = world.run("a-cycle.com.", ns_domains=True)
    assert "through itself" not in result.fails()
    zone = result.obs.zones[N("b-cycle.org.")]
    assert zone.addresses
    assert "(cycle, glue present: OK)" in result.text


# ---------------------------------------------------------------------------
# Dependency report
# ---------------------------------------------------------------------------


def test_dependency_report_lists_every_path(provider_world):
    result = provider_world.run("example.com.", full_path=True, ns_domains=True)
    assert "Dependencies of example.com." in result.text
    assert "[ns] provider.org." in result.text
    assert "Dependency paths: 2" in result.text
    assert "(shown above)" in result.text


def test_summary_names_the_zone_even_if_the_message_contains_it(healthy):
    zone = healthy.zones[N("example.com.")]
    zone.set("example.com.", T.NS, "ns1.example.com.")
    summary = healthy.run("example.com.").text.split("=== Summary ===")[1]
    assert "FAIL  example.com.: NS in the parent but not the zone: ns2.example.com." in summary


def path_lines(result) -> list[str]:
    return [
        line.text.strip()
        for line in result.report.dependency_lines
        if "→" in line.text
    ]


def test_path_status_ignores_a_failing_start_zone(provider_world):
    zone = provider_world.zones[N("example.com.")]
    zone.set("example.com.", T.NS, "ns1.provider.org.", "extra.provider.org.")
    result = provider_world.run("example.com.", ns_domains=True)
    assert result.report.worst(N("example.com.")) == cd.Severity.FAIL
    assert path_lines(result)
    for line in path_lines(result):
        assert line.startswith("OK "), line
        assert "(FAIL)" not in line


def test_path_status_marks_the_hop_with_the_problem(provider_world):
    ip = provider_world.ips_of("provider.org.")[1]
    clone = provider_world.copy_for(ip, provider_world.zones[N("provider.org.")])
    clone.set("provider.org.", T.SOA, "ns1.provider.org. hostmaster.provider.org. 150 2 3 4 5")
    result = provider_world.run("example.com.", ns_domains=True)
    marked = [line for line in path_lines(result) if "[ns] provider.org. (WARN)" in line]
    assert marked and marked[0].startswith("WARN ")
    assert any(line.startswith("OK ") and "provider.org." not in line for line in path_lines(result))


def test_dependency_report_explains_itself(provider_world):
    text = provider_world.run("example.com.", ns_domains=True).text
    assert "[ns] hosts a nameserver of the zone to its left" in text
    assert "Each status is the worst zone after the first" in text


def missing_ns_world(world):
    world.add_zone("provider.org.")
    ip = world.ips_of("provider.org.")[0]
    world.add_zone("uk.", ns={"ns.uk.": None})
    world.add_zone("example.com.", ns={"ns1.provider.org.": ip, "drns1.missing.uk.": None})
    return world


def test_nonexistent_nameserver_adds_no_zone_to_the_checks(world):
    result = missing_ns_world(world).run("example.com.", ns_domains=True)
    assert names(result.obs.full_zones) == {"example.com.", "provider.org."}
    assert "uk." not in names(result.obs.chain_zones)


def test_nonexistent_nameserver_is_a_leaf_in_the_tree(world):
    result = missing_ns_world(world).run("example.com.", ns_domains=True)
    assert "[ns] drns1.missing.uk.  FAIL doesn't exist (NXDOMAIN from uk.)" in result.text
    assert "[ns] uk." not in result.text


def test_nonexistent_nameserver_says_who_lists_it(world):
    result = missing_ns_world(world).run("example.com.")
    assert "NS drns1.missing.uk., listed by the parent and the zone, doesn't exist (NXDOMAIN from uk.)" in result.fails()


def test_unreachable_nameserver_zone_is_still_a_dependency(world):
    world.add_zone("provider.org.")
    ip = world.ips_of("provider.org.")[0]
    world.add_zone("example.com.", ns={"ns1.provider.org.": ip})
    provider_ips = set(world.ips_of("provider.org."))

    def hook(address, proto, qname, qtype, response):
        if address in provider_ips and qname.is_subdomain(N("provider.org.")):
            raise dns.exception.Timeout
        return response

    world.hook = hook
    result = world.run("example.com.", ns_domains=True)
    assert "provider.org." in names(result.obs.full_zones)


def test_cyclic_nameserver_zone_is_still_a_dependency(world):
    make_cycle(world, glue_on_a=False)
    result = world.run("a-cycle.com.", ns_domains=True)
    assert "b-cycle.org." in names(result.obs.full_zones)


def test_ttl_differences_are_info_and_state_the_range(healthy):
    zone = healthy.zones[N("example.com.")]
    zone.set("example.com.", T.TXT, '"one"', ttl=300)
    clone = healthy.copy_for(healthy.ips_of("example.com.")[1], zone)
    clone.set("example.com.", T.TXT, '"one"', ttl=20)
    result = healthy.run("example.com.")
    assert result.code == 0, result.text
    assert "example.com. TXT TTL varies across servers: 20s to 300s (2 different values)." in result.text
    assert "20s: " not in result.text
    verbose = io.StringIO()
    cd.render(result.report, verbose=True, out=verbose)
    assert "20s: " in verbose.getvalue() and "300s: " in verbose.getvalue()


def test_summary_never_doubles_the_zone_name(healthy):
    zone = healthy.zones[N("example.com.")]
    zone.set("example.com.", T.TXT, '"one"')
    clone = healthy.copy_for(healthy.ips_of("example.com.")[1], zone)
    clone.set("example.com.", T.TXT, '"two"')
    set_ds(healthy, "example.com.", [dns.rdata.from_text(IN, T.DS, f"1 15 2 {'AB' * 32}")])
    summary = healthy.run("example.com.").text.split("=== Summary ===")[1]
    assert "WARN  example.com. TXT differs" in summary
    assert "FAIL  BOGUS example.com.: " in summary
    assert "example.com.: example.com." not in summary
    assert "FAIL  example.com.: BOGUS" not in summary


def test_summary_leads_with_the_specified_domain(provider_world):
    for name in ("provider.org.", "example.com."):
        zone = provider_world.zones[N(name)]
        zone.set(name, T.NS, f"ns1.{name}", f"extra.{name}")
    summary = provider_world.run("example.com.", ns_domains=True).text.split("=== Summary ===")[1]
    assert summary.index("FAIL  example.com.") < summary.index("FAIL  provider.org.")


def test_standby_anchor_is_listed_once(provider_world):
    other = Key(257)
    anchors = provider_world.anchors + [dns.dnssec.make_ds(dns.name.root, other.dnskey, "SHA256")]
    result = provider_world.run("example.com.", ns_domains=True, anchors=anchors)
    assert len(result.report.paths) == 2
    assert result.text.count("STANDBY ") == 1


def test_no_dependency_report_without_a_flag(provider_world):
    assert "Dependencies of" not in provider_world.run("example.com.").text


def test_max_paths_reports_what_it_left_out(provider_world):
    result = provider_world.run("example.com.", full_path=True, ns_domains=True, max_paths=1)
    assert "Dependency paths: 2" in result.text
    assert "(1 more paths not shown; all zones were checked)" in result.text


def test_path_enumeration_terminates_on_cycles():
    a, b, c = N("a."), N("b."), N("c.")
    edges = {a: [("ns", b)], b: [("ns", a), ("path", c)], c: []}
    paths = list(cd.enumerate_dependency_paths(a, edges))
    assert [[n for _, n in p] for p in paths] == [[a, b, c]]


# ---------------------------------------------------------------------------
# G. What-if DS
# ---------------------------------------------------------------------------


def whatif(result) -> dict[str, str]:
    """The verdict for each zone listed under "If published:"."""
    found = {}
    for line in result.report.whatif_lines:
        if line.zone is None:
            continue
        rest = line.text.strip()[len(str(line.zone)) + 1 :]
        if not rest.startswith("DS "):
            found[str(line.zone)] = rest
    return found


def cand(rd, owner="example.com.", mode="add"):
    return cd.Candidate(N(owner), rd, mode, "test")


def good_ds(world, name="example.com.", mode="add"):
    zone = world.zones[N(name)]
    return cand(dns.dnssec.make_ds(zone.name, zone.ksk.dnskey, "SHA256"), name, mode)


def bad_ds(world, name="example.com.", mode="add"):
    tag = world.zones[N(name)].ksk.tag
    return cand(dns.rdata.from_text(IN, T.DS, f"{tag} 15 2 {'AB' * 32}"), name, mode)


def test_whatif_wrong_ds_breaks_on_replace_and_is_dead_on_add(healthy):
    result = healthy.run("example.com.", candidates=[bad_ds(healthy, mode="replace")])
    assert whatif(result)["example.com."].startswith("BREAKS (SECURE → BOGUS)")
    assert "digest doesn't match" in result.text
    result = healthy.run("example.com.", candidates=[bad_ds(healthy)])
    assert whatif(result)["example.com."] == "NO CHANGE, plus 1 dead path(s)"


def test_whatif_current_ds_changes_nothing(healthy):
    for mode in ("add", "replace"):
        verdicts = whatif(healthy.run("example.com.", candidates=[good_ds(healthy, mode=mode)]))
        assert verdicts == {"example.com.": "NO CHANGE"}


def test_whatif_correct_ds_fixes_a_bogus_zone(healthy):
    correct = good_ds(healthy, mode="replace")
    set_ds(healthy, "example.com.", [dns.rdata.from_text(IN, T.DS, f"1 15 2 {'AB' * 32}")])
    result = healthy.run("example.com.", candidates=[correct])
    assert whatif(result)["example.com."] == "FIXES (BOGUS → SECURE)"
    assert result.code == 2  # the live fault still counts
    correct.mode = "add"
    result = healthy.run("example.com.", candidates=[correct])
    assert whatif(result)["example.com."] == "FIXES (BOGUS → SECURE), plus 1 dead path(s)"


def test_whatif_ds_for_an_island_secures_it(world):
    world.add_zone("example.com.", ds=False)
    verdicts = whatif(world.run("example.com.", candidates=[good_ds(world)]))
    assert verdicts["example.com."].startswith("FIXES (INSECURE → SECURE)")


def test_whatif_ds_for_an_unsigned_zone_breaks_it(world):
    world.add_zone("example.com.", signed=False, ds=False)
    candidate = cand(dns.rdata.from_text(IN, T.DS, f"1 15 2 {'AB' * 32}"))
    verdicts = whatif(world.run("example.com.", candidates=[candidate]))
    assert verdicts["example.com."].startswith("BREAKS (INSECURE → BOGUS)")


def test_whatif_partial_when_only_some_servers_have_the_key(healthy):
    zone = healthy.zones[N("example.com.")]
    ip = healthy.ips_of("example.com.")[1]
    clone = healthy.copy_for(ip, zone)
    clone.ksk = Key(257)
    clone.keys = [clone.ksk, clone.zsk]
    clone.signers = {T.DNSKEY: clone.ksk}
    clone.publish_keys()
    candidate = cand(dns.dnssec.make_ds(zone.name, clone.ksk.dnskey, "SHA256"), mode="replace")
    result = healthy.run("example.com.", candidates=[candidate])
    assert whatif(result)["example.com."] in (
        "NO CHANGE",
        "PARTIAL (works only with some server variants)",
    )
    # The current state is PARTIAL too, because the live DS only reaches one set.
    assert result.chain("example.com.").own_state == "PARTIAL"


def test_whatif_partial_from_a_secure_state(healthy):
    zone = healthy.zones[N("example.com.")]
    extra = Key(257)
    ip = healthy.ips_of("example.com.")[1]
    clone = healthy.copy_for(ip, zone)
    clone.keys = [clone.ksk, clone.zsk, extra]
    clone.publish_keys([clone.ksk, extra])
    candidate = cand(dns.dnssec.make_ds(zone.name, extra.dnskey, "SHA256"), mode="replace")
    result = healthy.run("example.com.", candidates=[candidate])
    assert whatif(result)["example.com."].startswith("PARTIAL")
    assert "What-if: example.com. PARTIAL" in result.text


def test_whatif_unsupported_algorithm_downgrades_to_insecure(healthy):
    candidate = cand(dns.rdata.from_text(IN, T.DS, f"1 253 2 {'AB' * 32}"), mode="replace")
    verdicts = whatif(healthy.run("example.com.", candidates=[candidate]))
    assert verdicts["example.com."] == "SECURE → INSECURE"


def test_whatif_does_not_affect_the_exit_code(healthy):
    assert healthy.run("example.com.", candidates=[bad_ds(healthy, mode="replace")]).code == 0


def test_whatif_notes_a_fault_above_the_zone(healthy):
    com = healthy.zones[N("com.")]
    com.corrupt_sig(com.name, T.DNSKEY)
    set_ds(healthy, "example.com.", [dns.rdata.from_text(IN, T.DS, f"1 15 2 {'AB' * 32}")])
    result = healthy.run("example.com.", candidates=[good_ds(healthy, mode="replace")])
    verdict = whatif(result)["example.com."]
    assert verdict.startswith("NO CHANGE; own link FIXES (BOGUS → SECURE)")
    assert "because of com." in verdict


@pytest.fixture
def islands(world) -> World:
    """example.com. and sub.example.com., both signed, neither with a DS."""
    world.add_zone("example.com.", ds=False)
    world.add_zone("sub.example.com.", ds=False)
    return world


def test_whatif_child_ds_alone_is_held_back_by_its_parent(islands):
    result = islands.run("sub.example.com.", candidates=[good_ds(islands, "sub.example.com.")])
    verdict = whatif(result)["sub.example.com."]
    assert verdict.startswith("NO CHANGE; own link FIXES (INSECURE → SECURE)")
    assert "because of example.com." in verdict


def test_whatif_ds_at_two_levels_secures_both(islands):
    result = islands.run(
        "sub.example.com.",
        candidates=[good_ds(islands, "example.com."), good_ds(islands, "sub.example.com.")],
    )
    assert whatif(result) == {
        "example.com.": "FIXES (INSECURE → SECURE)",
        "sub.example.com.": "FIXES (INSECURE → SECURE)",
    }
    assert "What-if: sub.example.com. FIXES (INSECURE → SECURE)" in result.text


def test_whatif_parent_ds_breaks_a_child_with_a_stale_ds(islands):
    set_ds(islands, "sub.example.com.", [dns.rdata.from_text(IN, T.DS, f"1 15 2 {'AB' * 32}")])
    result = islands.run("sub.example.com.", candidates=[good_ds(islands, "example.com.")])
    verdicts = whatif(result)
    assert verdicts["example.com."] == "FIXES (INSECURE → SECURE)"
    assert verdicts["sub.example.com."].startswith("BREAKS (INSECURE → BOGUS): DS 1/15/")
    assert "no matching DNSKEY" in verdicts["sub.example.com."]
    assert "What-if: sub.example.com. BREAKS (INSECURE → BOGUS)" in result.text


def test_whatif_replace_and_add_for_one_zone_make_one_set(healthy):
    # Replacing with a bad DS alone breaks the zone; adding the good one alongside keeps it.
    candidates = [bad_ds(healthy, mode="replace"), good_ds(healthy, mode="add")]
    verdicts = whatif(healthy.run("example.com.", candidates=candidates))
    assert verdicts["example.com."] == "NO CHANGE, plus 1 dead path(s)"


def test_whatif_ignores_a_ds_for_a_name_that_isnt_a_zone(healthy):
    stray = cand(good_ds(healthy).rdata, "nope.example.com.")
    result = healthy.run("example.com.", candidates=[stray, good_ds(healthy)])
    assert "nope.example.com. isn't a zone checked on this run (it would be part of example.com.)" in result.text
    assert whatif(result) == {"example.com.": "NO CHANGE"}


# ---------------------------------------------------------------------------
# DS parsing
# ---------------------------------------------------------------------------

DIGEST = "AB" * 32
OWNER = N("example.com.")


@pytest.mark.parametrize(
    "text",
    [
        f"1 15 2 {DIGEST}",
        f"example.com. IN DS 1 15 2 {DIGEST}",
        f"example.com 3600 IN DS 1 15 2 {DIGEST}",
        f"example.com. 3600 DS 1 15 2 {DIGEST}",
        f"EXAMPLE.COM. IN DS 1 15 2 {DIGEST}",
        f"@ IN DS 1 15 2 {DIGEST}",
        f"example.com. IN DS 1 15 2 {DIGEST[:32]} {DIGEST[32:]}",
        f"example.com. IN DS 1 15 2 (\n  {DIGEST[:32]}\n  {DIGEST[32:]} )",
        f"; a comment\n\nexample.com. IN DS 1 15 2 {DIGEST} ; trailing\n",
        f"# another comment\n1 15 2 {DIGEST}",
        f"IN DS 1 15 2 {DIGEST}",
    ],
)
def test_ds_formats_are_parsed(text):
    records = cd.parse_ds_text(text, "test", OWNER)
    assert len(records) == 1
    owner, rd, _ = records[0]
    assert owner == OWNER
    assert rd.key_tag == 1
    assert rd.digest.hex().upper() == DIGEST


def test_several_records_are_parsed():
    text = f"1 15 2 {DIGEST}\n2 15 2 {DIGEST}\n"
    assert [rd.key_tag for _, rd, _ in cd.parse_ds_text(text, "test", OWNER)] == [1, 2]


def test_each_record_keeps_its_owner():
    text = f"other.com IN DS 1 15 2 {DIGEST}\nsub.example.com. IN DS 2 15 2 {DIGEST}\n"
    owners = [owner for owner, _, _ in cd.parse_ds_text(text, "test", OWNER)]
    assert owners == [N("other.com."), N("sub.example.com.")]


@pytest.mark.parametrize(
    "text, message",
    [
        ("garbage here", "test line 1"),
        ("1 15 2 ZZ", "test line 1"),
        ("1 15 2 ABCD", "digest length inconsistent"),
        ("example.com. IN DS not numbers", "test line 1"),
    ],
)
def test_ds_errors_name_the_line(text, message):
    with pytest.raises(cd.CheckError, match=message):
        cd.parse_ds_text(text, "test", OWNER)


def test_command_line_candidates_carry_owner_and_mode(tmp_path):
    path = tmp_path / "dsset"
    path.write_text(f"sub.example.com. IN DS 3 15 2 {DIGEST}\n")
    args = cd.parse_args(
        [
            "example.com",
            "--ds", f"1 15 2 {DIGEST}",
            "--ds-replace", f"com. IN DS 2 15 2 {DIGEST}",
            "--ds-replace-file", str(path),
        ]
    )
    found = [(str(c.owner), c.rdata.key_tag, c.mode) for c in cd.load_candidates(args, OWNER)]
    assert found == [
        ("example.com.", 1, "add"),
        ("com.", 2, "replace"),
        ("sub.example.com.", 3, "replace"),
    ]


def test_a_candidate_for_the_root_is_refused():
    args = cd.parse_args(["example.com", "--ds", f". IN DS 1 15 2 {DIGEST}"])
    with pytest.raises(cd.CheckError, match="use --trust-anchor"):
        cd.load_candidates(args, OWNER)


def test_trust_anchor_owner_must_be_the_root(tmp_path):
    path = tmp_path / "anchors"
    path.write_text(f"other.com. IN DS 1 15 2 {DIGEST}\n")
    with pytest.raises(cd.CheckError, match="DS owner is other.com., expected ."):
        cd.load_anchors(str(path))


def test_built_in_anchors_parse():
    anchors = cd.load_anchors(None)
    assert sorted(a.key_tag for a in anchors) == [20326, 38696]


def test_trust_anchor_file_with_no_records_is_an_error(tmp_path):
    path = tmp_path / "anchors"
    path.write_text("; nothing here\n")
    with pytest.raises(cd.CheckError, match="no DS records"):
        cd.load_anchors(str(path))


# ---------------------------------------------------------------------------
# Command line
# ---------------------------------------------------------------------------


def test_summary_gives_the_total_queries_sent(healthy):
    result = healthy.run("example.com.")
    summary = result.text.split("=== Summary ===")[1]
    assert f"Total queries sent: {len(healthy.requests):,}" in summary


def test_summary_counts_only_the_lines_shown(healthy):
    result = healthy.run("example.com.")
    shown = sum(
        1 for line in result.text.split("=== Summary ===")[0].splitlines() if line.startswith("OK ")
    )
    assert f" {shown} OK" in result.text.split("=== Summary ===")[1]


class FakeTerminal(io.StringIO):
    def isatty(self) -> bool:
        return True


ANSI = re.compile(r"\x1b\[[0-9;]*m")


def render_text(result, colour: bool) -> str:
    out = io.StringIO()
    cd.render(result.report, out=out, colour=colour)
    return out.getvalue()


def test_colour_changes_nothing_but_the_colour(world):
    """Stripped of colour, the report must be identical, including its alignment."""
    world.add_zone("example.com.")
    set_ds(world, "example.com.", [dns.rdata.from_text(IN, T.DS, f"1 15 2 {'AB' * 32}")])
    result = world.run("example.com.", ns_domains=True, candidates=[good_ds(world)])
    plain = render_text(result, colour=False)
    coloured = render_text(result, colour=True)
    assert "\x1b" not in plain
    assert "\x1b" in coloured
    assert ANSI.sub("", coloured) == plain


def test_severities_and_status_words_are_coloured(world):
    world.add_zone("example.com.")
    set_ds(world, "example.com.", [dns.rdata.from_text(IN, T.DS, f"1 15 2 {'AB' * 32}")])
    coloured = render_text(world.run("example.com."), colour=True)
    assert "\x1b[1;31mFAIL\x1b[0m  " in coloured
    assert "\x1b[32mOK  \x1b[0m  " in coloured
    assert "\x1b[1;31mBOGUS\x1b[0m" in coloured
    assert "\x1b[1m=== Summary ===\x1b[0m" in coloured


def test_status_words_inside_other_words_and_names_are_left_alone():
    palette = cd.Palette(True)
    assert palette.words("INSECURE") == "\x1b[36mINSECURE\x1b[0m"
    assert palette.words("OK-host.example. NOK") == "OK-host.example. NOK"


def test_zero_counts_are_dimmed_rather_than_alarming(healthy):
    coloured = render_text(healthy.run("example.com."), colour=True)
    assert "\x1b[2m0 FAIL\x1b[0m" in coloured


@pytest.mark.parametrize(
    "mode, terminal, environ, expected",
    [
        ("auto", True, {"TERM": "xterm-256color"}, True),
        ("auto", False, {"TERM": "xterm-256color"}, False),
        ("auto", True, {"TERM": "dumb"}, False),
        ("auto", True, {"NO_COLOR": "1"}, False),
        ("auto", True, {"NO_COLOR": ""}, True),
        ("always", False, {"NO_COLOR": "1"}, True),
        ("never", True, {}, False),
    ],
)
def test_colour_is_only_used_where_suitable(mode, terminal, environ, expected):
    stream = FakeTerminal() if terminal else io.StringIO()
    assert cd.use_colour(mode, stream, environ) is expected


def run_with_progress(stream) -> str:
    async def go():
        progress = cd.Progress(cd.Prober(None), stream=stream)
        progress.set("Checking example.com.")
        progress.start()
        await asyncio.sleep(0)
        await asyncio.sleep(0)
        progress.stop()

    asyncio.run(go())
    return stream.getvalue()


def test_progress_draws_on_a_terminal_and_clears_itself():
    written = run_with_progress(FakeTerminal())
    assert "Checking example.com. (0 queries, 0s)" in written
    assert written.endswith("\r\x1b[K")


def test_progress_writes_nothing_when_not_a_terminal():
    assert run_with_progress(io.StringIO()) == ""


def test_progress_line_never_wraps():
    async def go():
        progress = cd.Progress(cd.Prober(None), stream=FakeTerminal())
        progress.set("x" * 200)
        return progress.line(40)

    assert len(asyncio.run(go())) == 39


def test_every_stage_reports_progress(provider_world):
    stages: list[str] = []

    async def go():
        collector = cd.Collector(
            cd.Prober(provider_world, retries=1, policy=provider_world.policy),
            now=NOW,
            progress=stages.append,
        )
        return await collector.run(N("example.com."), ns_domains=True)

    obs = asyncio.run(go())
    cd.analyse(obs, provider_world.anchors, progress=stages.append)
    for expected in (
        "Locating the root servers",
        "Walking the delegation: asking . about com.",
        "Finding the addresses of ns1.provider.org.",
        "Checking example.com. on 1 address(es)",
        "Fetching chain of trust data for org.",
        "Validating the chain of trust at example.com.",
        "Analysing provider.org.",
        "Listing the chain of trust paths",
        "Tracing dependencies",
    ):
        assert expected in stages


def test_minus_6_without_an_ipv6_route_is_a_usage_error(monkeypatch, capsys):
    monkeypatch.setattr(cd, "has_ipv6_route", lambda: False)
    assert cd.main(["-6", "example.com"]) == 3
    assert "no IPv6 route" in capsys.readouterr().err


def test_usage_errors_exit_3(capsys):
    assert cd.main(["example.com", "--ds", "garbage"]) == 3
    assert "can't parse" in capsys.readouterr().err
    assert cd.main(["example.com", "--check", "noslash"]) == 3
    assert cd.main(["example.com", "--root-resolver", "not-an-ip"]) == 3
    assert cd.main(["bad..name"]) == 3


def test_check_names_are_relative_to_the_domain():
    checks = cd.parse_extra_checks(["www/A", "other.example./TXT"], OWNER)
    assert checks == [(N("www.example.com."), T.A), (N("other.example."), T.TXT)]


# ---------------------------------------------------------------------------
# Addresses that aren't publicly routable
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "ip, reason",
    [
        ("127.0.0.1", "loopback"),
        ("10.1.2.3", "private (RFC 1918)"),
        ("172.20.0.1", "private (RFC 1918)"),
        ("192.168.1.1", "private (RFC 1918)"),
        ("100.64.0.1", "shared address space (RFC 6598)"),
        ("169.254.1.1", "link-local"),
        ("192.0.2.53", "documentation (RFC 5737)"),
        ("198.51.100.1", "documentation (RFC 5737)"),
        ("203.0.113.1", "documentation (RFC 5737)"),
        ("240.0.0.1", "reserved (RFC 1112)"),
        ("::1", "loopback"),
        ("fd12::1", "unique local (RFC 4193)"),
        ("fe80::1", "link-local"),
        ("2001:db8::53", "documentation (RFC 3849)"),
        ("3fff::53", "documentation (RFC 9637)"),
        ("192.0.0.170", "special-purpose"),
    ],
)
def test_special_addresses_are_named(ip, reason):
    assert cd.AddressPolicy.special(ip) == reason


@pytest.mark.parametrize("ip", ["198.41.0.4", "2001:503:ba3e::2:30", "2001:4:112::1", "192.31.196.1"])
def test_public_addresses_are_not_special(ip):
    # AS112 (2001:4:112::/48, 192.31.196.0/24) is special-purpose but globally reachable.
    assert cd.AddressPolicy.special(ip) is None


def test_allowed_ranges_override_the_skip():
    policy = cd.AddressPolicy(cd.parse_allowed_ranges(["127.0.0.0/8"]))
    assert policy.skip_reason("127.0.0.1") is None
    assert policy.skip_reason("10.0.0.1") == "not public: private (RFC 1918)"
    everything = cd.AddressPolicy(cd.parse_allowed_ranges(["all"]))
    assert everything.skip_reason("10.0.0.1") is None
    assert everything.skip_reason("fe80::1") is None
    with pytest.raises(cd.CheckError):
        cd.parse_allowed_ranges(["not-a-range"])


def loopback_world(world):
    world.add_zone("example.com.", ns={"ns1.example.com.": None, "ns2.example.com.": "127.0.0.1"})
    return world


def test_loopback_nameserver_is_not_queried_by_default(world):
    result = loopback_world(world).run("example.com.")
    assert not any(ip == "127.0.0.1" for ip, _, _ in world.requests)
    assert (
        "ns2.example.com. (127.0.0.1) is a loopback address, which isn't publicly routable, "
        "so it wasn't queried." in result.fails()
    )
    row = next(
        line for line in result.text.splitlines() if "127.0.0.1" in line and not line.startswith("FAIL")
    )
    assert row.count("not queried") == 2
    # The other server still answers, so the zone isn't called unreachable.
    assert "unreachable" not in result.fails()


def test_nothing_publicly_routable_is_unreachable(world):
    world.add_zone("example.com.", ns={"ns1.example.com.": "127.0.0.1"})
    result = world.run("example.com.")
    assert "the zone is unreachable: addresses not publicly routable" in result.fails()


def test_allowed_range_is_queried_with_a_note(world):
    loopback_world(world)
    world.policy = cd.AddressPolicy(["10.0.0.0/8", "127.0.0.0/8"])
    result = world.run("example.com.")
    assert any(ip == "127.0.0.1" for ip, _, _ in world.requests)
    notes = "\n".join(line.text for line in result.lines(cd.Severity.NOTE))
    assert "queried because --allow-range covers it" in notes
    assert "isn't publicly routable, so it wasn't queried" not in result.fails()


def test_allow_range_is_a_command_line_option():
    args = cd.parse_args(["--allow-range", "127.0.0.0/8", "--allow-range", "all", "example.com"])
    assert args.allow_range == ["127.0.0.0/8", "all"]


# ---------------------------------------------------------------------------
# Parent and zone NS sets that differ
# ---------------------------------------------------------------------------


def split_world(world, serve=True, **zone_options):
    """example.com. delegated to ns1/ns2, while the zone itself lists ns3/ns4.

    With serve, ns3/ns4 hold their own copy of the zone, so the two sets can be
    made to answer differently; otherwise their addresses don't answer.
    """
    zone = world.add_zone("example.com.", **zone_options)
    ips = [world.allocate(), world.allocate()]
    zone.set("ns3.example.com.", T.A, ips[0])
    zone.set("ns4.example.com.", T.A, ips[1])
    zone.set("example.com.", T.NS, "ns3.example.com.", "ns4.example.com.")
    clone = None
    if serve:
        clone = copy.copy(zone)
        clone.records = dict(zone.records)
        clone.sigs = dict(zone.sigs)
        for ip in ips:
            world.servers[ip] = [clone]
    return zone, clone, ips


def test_matching_ns_sets_have_no_per_set_report(healthy):
    result = healthy.run("example.com.")
    assert "Each set on its own" not in result.text
    assert not result.obs.ns_views
    row = next(line for line in result.text.splitlines() if line.strip().startswith("ns1.example.com."))
    assert "parent,zone" in row


def test_each_ns_set_is_summarised_when_they_differ(world):
    _, _, ips = split_world(world)
    result = world.run("example.com.")
    assert "Each set on its own:" in result.text
    assert "The parent's NS set: ns1.example.com., ns2.example.com." in result.text
    assert "The zone's NS set: ns3.example.com., ns4.example.com." in result.text
    assert result.text.count("2 of 2 address(es) answer authoritatively; SOA serial 100") == 2
    assert "Resolvers that use" not in result.fails()
    for ip in ips:
        row = next(line for line in result.text.splitlines() if ip in line and "NOERROR" in line)
        assert " zone " in row
    # Same keys on both sets: the DNSKEY set is labelled with both.
    assert "(the parent's NS set; the zone's NS set)" in result.text
    assert "via the parent's NS set: SECURE" in result.text
    assert "via the zone's NS set: SECURE" in result.text


def test_ns_set_whose_servers_do_not_answer_fails(world):
    split_world(world, serve=False)
    result = world.run("example.com.")
    assert (
        "Resolvers that use the zone's NS set can't reach the zone: "
        "none of its servers answer authoritatively." in result.fails()
    )
    assert "0 of 2 address(es) answer authoritatively" in result.text


def test_ns_sets_serving_different_data_are_told_apart(world):
    _, clone, _ = split_world(world)
    clone.set("example.com.", T.SOA, "ns1.example.com. hostmaster.example.com. 200 2 3 4 5")
    clone.set("example.com.", T.TXT, '"zone set"')
    world.zones[N("example.com.")].set("example.com.", T.TXT, '"parent set"')
    result = world.run("example.com.")
    assert (
        "The NS sets serve different versions of the zone: the parent's NS set has 100; "
        "the zone's NS set has 200." in result.warns()
    )
    assert "example.com. TXT differs between NS sets:" in result.warns()
    assert re.search(r'"parent set".*\(the parent\'s NS set\)', result.text)
    assert re.search(r'"zone set".*\(the zone\'s NS set\)', result.text)
    assert re.search(r"200: .*\(the zone's NS set\)", result.text)


def test_dnssec_result_that_depends_on_the_ns_set_fails(world):
    _, clone, _ = split_world(world)
    clone.corrupt_sig(N("example.com."), T.DNSKEY)
    result = world.run("example.com.")
    assert (
        "The DNSSEC result depends on which NS set a resolver uses: "
        "SECURE via the parent's NS set; BOGUS via the zone's NS set." in result.fails()
    )
    assert "via the zone's NS set: BOGUS" in result.text


def test_differing_ns_answers_from_the_zone_are_separate_sets(healthy):
    ip = healthy.ips_of("example.com.")[1]
    clone = healthy.copy_for(ip, healthy.zones[N("example.com.")])
    clone.set("ns3.example.com.", T.A, ip)
    clone.set("example.com.", T.NS, "ns1.example.com.", "ns2.example.com.", "ns3.example.com.")
    result = healthy.run("example.com.")
    labels = [view.label for view in result.obs.ns_views[N("example.com.")]]
    assert labels == ["the parent's NS set (also the zone's NS set A)", "the zone's NS set B"]


# ---------------------------------------------------------------------------
# Looking for signing whether or not there is a DS
# ---------------------------------------------------------------------------


def test_unsigned_zone_says_what_was_looked_at(world):
    world.add_zone("example.com.", signed=False, ds=False)
    result = world.run("example.com.")
    verdict = result.chain("example.com.").verdict()
    assert re.fullmatch(
        r"INSECURE \(no DS proven by the parent; zone unsigned: no DNSKEY, RRSIG, NSEC or "
        r"NSEC3 in \d+ answer\(s\) from 2 server\(s\)\)",
        verdict,
    ), verdict
    assert "Zone is unsigned and has no DS: no DNSKEY, RRSIG, NSEC or NSEC3 in" in result.text


def test_signatures_without_a_dnskey_are_reported(world):
    zone = world.add_zone("example.com.", ds=False)
    del zone.records[(zone.name, T.DNSKEY)]
    result = world.run("example.com.")
    assert "No DNSKEY is published, but answers carry DNSSEC records: RRSIG on" in result.warns()
    verdict = result.chain("example.com.").verdict()
    assert "no DNSKEY, but RRSIG on" in verdict and "SOA" in verdict
    assert "Zone is unsigned and has no DS" not in result.text


def test_signed_island_is_still_reported_as_signed(world):
    world.add_zone("example.com.", ds=False)
    assert "an island" in world.run("example.com.").chain("example.com.").verdict()


def test_each_ns_set_says_whether_its_zone_is_signed(world):
    split_world(world, serve=False, signed=False, ds=False)
    result = world.run("example.com.")
    parent_summary = result.text.split("The parent's NS set:")[1].split("The zone's NS set:")[0]
    assert "zone unsigned: no DNSKEY, RRSIG, NSEC or NSEC3 in" in parent_summary
    zone_summary = result.text.split("The zone's NS set:")[1].split("FAIL")[0]
    assert "signing couldn't be checked: no server answered" in zone_summary
