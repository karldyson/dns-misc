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

## check-domain

`check_domain.py` has moved to its own repo, with its history:
[karldyson/check-domain](https://github.com/karldyson/check-domain). Install it with
`pipx install check-domain`.

## ToDo

* Add ability to specify nameserver(s) for parent zone

## Bug Reporting

Please use the issues feature, or, of course, offer to contribute.

## Licence and Copyright

This code is Copyright (c) 2024-2026 Karl Dyson.

Licensed under the [Apache License, Version 2.0](LICENSE).

## Warranty

There's no warranty that this code is safe, secure, or fit for any purpose.

I'm not responsible if you don't read the code, check its suitability for your
use case, and wake up to find it's eaten your cat...
