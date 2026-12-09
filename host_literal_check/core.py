"""Offline interpretations of a saved host string."""
import ipaddress
import re

NAMES = ("whatwg", "inet_aton", "rfc3986", "careless-decimal")
ORDER = ("address-mismatch", "reader-split", "non-canonical-ipv4", "embedded-ipv4", "hidden-internal-target", "percent-in-host", "non-ascii-host", "ipv6-zone", "ipv6-parse-failure")
ERRORS = {"address-mismatch", "hidden-internal-target", "non-ascii-host", "ipv6-zone", "ipv6-parse-failure"}
V4_CLASSES = [("169.254.169.254/32", "cloud-metadata-address"), ("0.0.0.0/8", "unspecified"), ("127.0.0.0/8", "loopback"), ("10.0.0.0/8", "private"), ("172.16.0.0/12", "private"), ("192.168.0.0/16", "private"), ("169.254.0.0/16", "link-local"), ("100.64.0.0/10", "cgnat"), ("192.0.2.0/24", "documentation"), ("198.51.100.0/24", "documentation"), ("203.0.113.0/24", "documentation"), ("224.0.0.0/4", "multicast"), ("240.0.0.0/4", "reserved")]
V6_CLASSES = [("::1/128", "loopback"), ("::/128", "unspecified"), ("fe80::/10", "link-local"), ("fc00::/7", "private"), ("2001:db8::/32", "documentation"), ("ff00::/8", "multicast")]
DENY = {name for _, name in V4_CLASSES} | {"public"}


def classify_ip(address):
    classes = V4_CLASSES if address.version == 4 else V6_CLASSES
    return next((name for network, name in classes if address in ipaddress.ip_network(network)), "public")


def number(part, aton=False):
    if not part:
        return None
    base = 10
    if part.startswith(("0x", "0X")):
        if aton and len(part) == 2:
            return None
        base, part = 16, part[2:]
    elif len(part) >= 2 and part[0] == "0":
        base, part = 8, part[1:]
    digits = "0123456789abcdef"[:base]
    if any(c.lower() not in digits or ord(c) > 127 for c in part):
        return None
    # Accumulate with a cap to avoid huge integer conversion limits.
    value = 0
    for c in part.lower():
        value = value * base + digits.index(c)
        if value > 0xffffffff:
            return 0x100000000
    return value


def ends_in_number(host):
    parts = host.split(".")
    if parts[-1] == "":
        parts.pop()
    if not parts or not parts[-1]:
        return False
    last = parts[-1]
    return bool(re.fullmatch(r"[0-9]+", last)) or number(last) is not None


def whatwg(host):
    if not ends_in_number(host):
        return None, "not-ends-in-number"
    parts = host.split(".")
    if parts[-1] == "" and len(parts) > 1:
        parts.pop()
    if len(parts) > 4:
        return None, "ipv4-parse-failure"
    values = [number(p) for p in parts]
    if any(v is None for v in values) or any(v > 255 for v in values[:-1]) or values[-1] >= 256 ** (5 - len(values)):
        return None, "ipv4-parse-failure"
    return str(ipaddress.IPv4Address(values[-1] + sum(v * 256 ** (3 - i) for i, v in enumerate(values[:-1])))), None


def inet_aton(host):
    parts = host.split(".")
    if not 1 <= len(parts) <= 4:
        return None, "inet-aton-failure"
    values = [number(p, True) for p in parts]
    widths = [8] * (len(parts) - 1) + [8 * (5 - len(parts))]
    if any(v is None or v >= 2 ** width for v, width in zip(values, widths)):
        return None, "inet-aton-failure"
    return str(ipaddress.IPv4Address(values[-1] + sum(v * 256 ** (3 - i) for i, v in enumerate(values[:-1])))), None


def decimal(host, strict):
    reason = "reg-name" if strict else "not-four-decimal"
    parts = host.split(".")
    if len(parts) != 4 or any(not re.fullmatch(r"[0-9]+", p) for p in parts):
        return None, reason
    if strict and any(len(p) > 1 and p[0] == "0" for p in parts):
        return None, reason
    # Strip zeros before conversion to accept arbitrarily long decimal parts.
    trimmed = [p.lstrip("0") or "0" for p in parts]
    if any(len(p) > 3 or int(p) > 255 for p in trimmed):
        return None, reason
    return ".".join(str(int(p)) for p in trimmed), None


def extract_host(value):
    if "://" in value:
        value = value.split("://", 1)[1]
    value = re.split(r"[/?#]", value, maxsplit=1)[0].rsplit("@", 1)[-1]
    if value.startswith("["):
        end = value.find("]")
        if end >= 0:
            return value[:end + 1]
        return value
    return re.sub(r":[0-9]+$", "", value)


def inspect(host, url=False):
    findings = set()
    if any(ord(c) > 127 for c in host):
        findings.add("non-ascii-host")
        return {"host": host, "readers": None, "class": None, "findings": make_findings(findings)}
    if url and "%" in host:
        findings.add("percent-in-host")
    results = [whatwg(host), inet_aton(host), decimal(host, True), decimal(host, False)]
    readers = {name: ({"address": address} if address is not None else {"address": None, "reason": reason}) for name, (address, reason) in zip(NAMES, results)}
    addresses = [address for address, _ in results if address is not None]
    if len(set(addresses)) > 1:
        findings.add("address-mismatch")
    if 0 < len(addresses) < 4:
        findings.add("reader-split")
    category = None
    if host.startswith("[") and host.endswith("]"):
        inside = host[1:-1]
        if "%" in inside:
            findings.add("ipv6-zone")
        else:
            try:
                address = ipaddress.IPv6Address(inside)
            except ValueError:
                findings.add("ipv6-parse-failure")
            else:
                embedded = address.ipv4_mapped
                if embedded is None and address in ipaddress.ip_network("64:ff9b::/96"):
                    embedded = ipaddress.IPv4Address(int(address) & 0xffffffff)
                if embedded is not None:
                    category = classify_ip(embedded)
                    findings.add("embedded-ipv4")
                    if category != "public":
                        findings.add("hidden-internal-target")
                else:
                    category = classify_ip(address)
    elif results[0][0] is not None:
        canonical = results[0][0]
        category = classify_ip(ipaddress.IPv4Address(canonical))
        if host != canonical:
            findings.add("non-canonical-ipv4")
            if category != "public":
                findings.add("hidden-internal-target")
    return {"host": host, "readers": readers, "class": category, "findings": make_findings(findings)}


def make_findings(codes):
    return [{"level": "error" if code in ERRORS else "warning", "code": code} for code in ORDER if code in codes]
