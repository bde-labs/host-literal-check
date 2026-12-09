"""Command line interface."""
import ipaddress
import json
import sys

from .core import DENY, NAMES, classify_ip, extract_host, inspect


def usage():
    print("usage arguments", file=sys.stderr)
    return 2


def main(argv=None):
    args = list(sys.argv[1:] if argv is None else argv)
    if not args or args[0] not in ("read", "classify", "guard"):
        return usage()
    command = args.pop(0)
    url = False
    json_output = False
    denied = None
    hosts = []
    while args:
        arg = args.pop(0)
        if arg == "--url" and not url:
            url = True
        elif arg == "--json" and command == "read" and not json_output:
            json_output = True
        elif arg == "--deny" and command == "guard" and denied is None and args:
            denied = set(args.pop(0).split(","))
            if not denied or not denied <= DENY:
                return usage()
        elif arg.startswith("-"):
            return usage()
        else:
            hosts.append(arg)
    if (command == "guard" and (denied is None or not hosts)) or (command != "guard" and len(hosts) != 1):
        return usage()
    hosts = [extract_host(host) if url else host for host in hosts]
    if command == "guard":
        if "link-local" in denied:
            denied.add("cloud-metadata-address")
        bypass = False
        for host in hosts:
            result = inspect(host, url)
            reader = result["readers"]
            address = reader["careless-decimal"]["address"] if reader else None
            blocked = address is not None and classify_ip(ipaddress.IPv4Address(address)) in denied
            verdict = "bypass" if not blocked and result["class"] in denied else "over-block" if blocked and result["class"] not in denied else "agree"
            print(host, verdict)
            bypass |= verdict == "bypass"
        return int(bypass)
    result = inspect(hosts[0], url)
    if json_output:
        print(json.dumps(result))
    else:
        if command == "read":
            if result["readers"] is None:
                print("readers skipped")
            else:
                for name in NAMES:
                    reader = result["readers"][name]
                    print(name, reader["address"] if reader["address"] is not None else "not-an-address " + reader["reason"])
        print("class", result["class"] or "none")
        for finding in result["findings"]:
            print("finding", finding["level"], finding["code"])
    return int(any(f["level"] == "error" for f in result["findings"]))


if __name__ == "__main__":
    sys.exit(main())
