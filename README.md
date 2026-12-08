## Introduction

This repo contains a bunch of misc tools that do things for me that I need or find useful
for various aspects of life/hobbies/work.

## Code

The scripts don't know things they can't determine by looking at the state of the DNS.

This might seem obvious, but for example, it cannot determine if a DS is present in order
to be ready for an emergency roll to a key that's not published (yet) for example.

It is therefore assumed that you're using these tools in conjunction with knowledge about
your operations, operational state, etc.

### identifyKeyToTidy

identifyKeyToTidy <domain> [nameserver]

This script takes a domain as a mandatory CLI paramter, and an optional nameserver.

The nameserver can be specified by name or IP.

If the nameserver is not specified, the nameserver set in the SOA MNAME will be used.

The code outputs a list of keys currently being used to sign the zone and tells you which
ones can be removed.

This is simply done by enumerating the keys being used to sign the records in the zone.

It does this by looking at the sigs on the SOA to enumerate the ZSK and the DNSKEY record
set in order to enumerate the KSK (of course, picking up the ZSK again if the signer is
signing the DNSKEY RR set with both keys.

Any other keys in the DNSKEY RR set are deemed to be removable.

The code gives you the command line to set the parameters on the keys if you're using BIND.

### identifyDsToTidy

identifyDsToTidy <domain> [nameserver]

As per the identifyKeyToTidy code, this code does a similar thing in that it will tell you
if there are unused DS records in the parent zone.

The code determines the nameservers for the parent automatically.

Making it possible to supply this as a CLI parameter is on the TODO list.

## watchSerial

watchSerial [domain] [nameserver]

Basic utility to watch the serial number of  zone.

Defaults to the root, and if a nameserver is not specified, it'll go work out the authoritative
nameservers for the zone and use one of those.

## checkSigKeysArePublished

checkSigKeysArePublished <domain> <nameserver a> <nameserver b>

This utility compares the signatures and keysets between two different nameservers to facilitate
the ability to see if both parties are publishing the keys being used to sign records both by parties.

It's useful when transitioning a zone between two providers in order to ensure that pre and post publication
of keys is done.

Understanding of the TTLs involved and the timings and wait periods is expected to be understood by the
operator.

## sort-domainwise

ls /path/to/zonefiles | sort-domainwise

sort-domainwise < list-of-domains

This utility can be used to sort a list of domains by label right-to-left

## reverse-domain

reverse-domain some.domain.example

cat list-of-domains | reverse-domain

This utility will output each domain reversed, so some.domain.example => example.domain.some

## check_domain.py

check_domain.py [options] <domain>

Checks that a domain is correctly delegated, served and signed. It isn't a resolver: it asks every
nameserver on every address, over UDP and TCP, and reports every disagreement and broken path, even
where a resolver would succeed by another route.

Nameservers are found by walking down from the root. The only recursive query it can make is the
optional `--root-resolver` lookup, which is used just to locate the root servers.

### Installing

This one is Python, and needs dnspython in a virtual environment:

    python3 -m venv .venv
    .venv/bin/pip install -r requirements.txt
    .venv/bin/python check_domain.py example.com

### What it checks

* **Delegation:** the parent's NS set and glue against the zone's own data. If the parent's servers
  answer authoritatively for the domain, this can't be observed, and the output says so.
* **Each NS set separately:** when the parent's NS set and the zone's own NS set differ, a resolver
  that keeps the parent's set talks to different servers from one that replaces it with the zone's.
  Each set then gets its own summary: how many of its addresses answer, which SOA serial they serve
  and the DNSSEC result through those servers alone. It's a failure if one set can't reach the zone
  or gets a different DNSSEC result, and a warning if the sets serve different versions. Answers
  in later sections are labelled with the set their servers belong to.
* **Reachability:** every nameserver on every address, over UDP and TCP. The table's `LISTED BY`
  column says whether the parent, the zone or both list that nameserver. Addresses that aren't
  publicly routable, such as loopback, RFC 1918, link-local and documentation ranges, are reported
  as failures and not queried, because querying them would test the local network, not the zone.
* **Zone version:** the SOA serial on every server.
* **RRset consistency:** SOA, NS, DNSKEY, CDS, CDNSKEY, NSEC3PARAM, A, AAAA, MX, TXT, CAA and HTTPS
  at the apex, the addresses of in-domain nameservers, and anything added with `--check`.
* **Signing:** whether the zone is signed, with or without a DS, along with signature validity,
  algorithm rules and CDS/CDNSKEY. Every authoritative answer is searched for DNSKEY, RRSIG, NSEC and
  NSEC3 records, so the verdict says whether the zone was found unsigned (and how many answers were
  looked at), couldn't be checked because nothing answered, or carries signatures without a
  published DNSKEY. A signed zone with no DS gets the DS records it could publish.
* **Chain of trust:** every path from the root trust anchors to the zone's data, each listed with its
  status. Differing answers are grouped into variants, and each variant of the DS set is checked
  against each variant of the DNSKEY set, which catches faults that only appear when a resolver
  mixes answers from different servers, such as mid-rollover.

A BOGUS result is reported with its reason, and checking continues. A zone below a bogus one keeps
its own faults separate from the inherited one.

### Options

    --ds 'TEXT'         candidate DS record(s) to evaluate (repeatable)
    --ds-file FILE      file of candidate DS records (repeatable; '-' = stdin)
    --check NAME/TYPE   extra RRset to compare across servers (repeatable; e.g. www/A)
    --full-path         run the full checks on every zone from the root to the domain
    --ns-domains        run the full checks on the zones hosting the domain's nameservers
    --root-resolver IP  use this recursive resolver only to locate the root servers, e.g. 9.9.9.9
                        (default: built-in root hints)
    --trust-anchor F    override the built-in root trust anchors
    --allow-range CIDR  query nameserver addresses in this range even though it isn't publicly
                        routable (repeatable; 'all' allows every range). Such addresses are
                        then a NOTE rather than a FAIL
    -4 / -6             only test that address family
    --timeout N         per-attempt timeout in seconds (default 3)
    --retries N         UDP attempts before calling a server unreachable (default 2)
    --jobs N            servers probed in parallel (default 16)
    --max-paths N       paths to print per list (default 1000)
    --color WHEN        colour the report: auto (default), always or never
    -v                  show every result, even where all agree

Exit code: 0 no issues, 1 warnings only, 2 failures, 3 usage or runtime error. NOTE and INFO lines
don't affect it, and neither do what-if verdicts.

While it runs, a status line on stderr shows the current step, queries so far and elapsed time. It
only appears when stderr is a terminal and is cleared before the report prints; add `2>/dev/null` to
hide it. The summary gives the total queries sent, including retries.

The report is coloured when stdout is a terminal, unless `NO_COLOR` is set or `TERM` is `dumb`. To keep
the colour when paging, use `--color always | less -R`.

### Testing a DS before publishing it

`--ds` and `--ds-file` take full DS records, bare `tag alg digtype digest` or BIND `dsset-` files. Each
candidate is checked against the live DNSKEY answers in two scenarios, replacing the current DS set
and adding to it, and each gets a verdict: `FIXES`, `BREAKS`, `NO CHANGE`, `PARTIAL` or
`SECURE → INSECURE`. Nothing is published.

### Scope

By default the domain gets the full checks, and its ancestors get only the chain of trust.

| Flags                       | Full checks                                         | Chain only                 |
|-----------------------------|-----------------------------------------------------|----------------------------|
| None                        | The domain                                          | Its ancestors              |
| `--full-path`               | The domain and every ancestor                       | None                       |
| `--ns-domains`              | The domain and its nameservers' zones, transitively | Ancestors of all of those  |
| `--full-path --ns-domains`  | Everything reachable through either relationship    | None                       |

Either flag adds a dependency tree and a list of every dependency path. In both, `[ns]` means the zone
hosts a nameserver of the zone to its left, and `[path]` means it's that zone's parent. Each path's
status is the worst zone after the first, with any problem hop marked, and a path stops where the next
zone would repeat. Each zone is only checked once, and cycles such as `com.` and `gtld-servers.net.`
are handled.

A nameserver name that doesn't exist isn't a dependency, so it adds no zones to the checks. It's
reported as a failure, and shown as a leaf in the tree.

The cost grows quickly. For example, on a typical connection in November 2026:

| Command                                     | Zones fully checked | Queries | Time  |
|---------------------------------------------|---------------------|---------|-------|
| `cloudflare.com`                            | 1                   | 1,240   | 3s    |
| `--full-path cloudflare.com`                | 3                   | 3,930   | 28s   |
| `--ns-domains amazon.com`                   | 5                   | 2,911   | 13s   |
| `--full-path --ns-domains amazon.com`       | 24                  | 13,143  | 1m47s |

### Known limits

* Results come from one vantage point. Other anycast instances of the same address may behave
  differently.
* Data that changes during the run shows as an inconsistency. DNS is loosely coherent, so differing
  SOA serials are a WARN, not a FAIL. Busy zones such as `com.` often show this, so re-run to see
  whether a difference settles.
* Consistency checks cover the RRsets listed above, not the whole zone.
* The larger scopes send many queries, including to the root and TLD servers. Rate limiting could
  look like an unreachable server, so re-check a timeout on its own before believing it.

### Tests

The tests run offline against in-memory signed zones:

    .venv/bin/pip install -r requirements-dev.txt
    .venv/bin/python -m pytest tests

## ToDo

* Add ability to specify nameserver(s) for parent zone

## Bug Reporting

Please use the issues feature, or, of course, offer to contribute.

## Licence and Copyright

This code is Copyright (c) 2024 Karl Dyson.

All rights reserved.

## Warranty

There's no warranty that this code is safe, secure, or fit for any purpose.

I'm not responsible if you don't read the code, check its suitability for your
use case, and wake up to find it's eaten your cat...
