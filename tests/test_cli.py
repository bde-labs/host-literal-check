import subprocess
import sys
import json
import unittest

class CliTests(unittest.TestCase):
    def run_cli(self, *args):
        result = subprocess.run([sys.executable, "-B", "-m", "host_literal_check.cli", *args], capture_output=True, text=True, check=False)
        return result.returncode, result.stdout, result.stderr

    def read(self, host, expected, category, findings=(), code=0):
        status, out, err = self.run_cli("read", host)
        lines = []
        for name, value in zip(("whatwg", "inet_aton", "rfc3986", "careless-decimal"), expected):
            lines.append(name + " " + value)
        lines.append("class " + category)
        lines.extend("finding " + item for item in findings)
        self.assertEqual((status, out, err), (code, "\n".join(lines) + "\n", ""))

    def test_alternate_ipv4_spellings(self):
        mismatch = ("error address-mismatch", "warning reader-split", "warning non-canonical-ipv4", "error hidden-internal-target")
        for host, address, decimal, category in [("012.0.0.1", "10.0.0.1", "12.0.0.1", "private"), ("012.012.012.012", "10.10.10.10", "12.12.12.12", "private"), ("0177.0.0.1", "127.0.0.1", "177.0.0.1", "loopback")]:
            self.read(host, [address, address, "not-an-address reg-name", decimal], category, mismatch, 1)
        self.read("010.0.0.1", ["8.0.0.1", "8.0.0.1", "not-an-address reg-name", "10.0.0.1"], "public", mismatch[:-1], 1)
        findings = ("warning reader-split", "warning non-canonical-ipv4", "error hidden-internal-target")
        for host in ("0x7f.0.0.1", "0x7f000001", "2130706433", "127.1", "127.0.1", "0x7f.1"):
            self.read(host, ["127.0.0.1", "127.0.0.1", "not-an-address reg-name", "not-an-address not-four-decimal"], "loopback", findings, 1)
        self.read("127.0.0.1.", ["127.0.0.1", "not-an-address inet-aton-failure", "not-an-address reg-name", "not-an-address not-four-decimal"], "loopback", findings, 1)
        self.read("0x", ["0.0.0.0", "not-an-address inet-aton-failure", "not-an-address reg-name", "not-an-address not-four-decimal"], "unspecified", findings, 1)
        self.read("00.0.0.1", ["0.0.0.1", "0.0.0.1", "not-an-address reg-name", "0.0.0.1"], "unspecified", findings, 1)

    def test_failures_and_classes(self):
        self.read("09.0.0.1", ["not-an-address ipv4-parse-failure", "not-an-address inet-aton-failure", "not-an-address reg-name", "9.0.0.1"], "none", ["warning reader-split"])
        for host, category in [("127.0.0.1", "loopback"), ("192.0.2.1", "documentation"), ("198.51.100.1", "documentation"), ("203.0.113.1", "documentation"), ("10.0.0.1", "private"), ("172.16.0.1", "private"), ("192.168.0.1", "private"), ("169.254.1.1", "link-local"), ("169.254.169.254", "cloud-metadata-address"), ("100.64.0.1", "cgnat"), ("0.0.0.0", "unspecified"), ("0.0.0.1", "unspecified"), ("224.0.0.1", "multicast"), ("240.0.0.1", "reserved"), ("255.255.255.255", "reserved")]:
            self.read(host, [host] * 4, category)
        for host, reason in [("256.1.1.1", "ipv4-parse-failure"), ("1.2.3.4.5", "ipv4-parse-failure"), ("127.0.0.1..", "not-ends-in-number"), ("example.test", "not-ends-in-number"), ("", "not-ends-in-number"), ("127.0.0.1 ", "not-ends-in-number"), ("+1.2.3.4", "ipv4-parse-failure")]:
            self.read(host, ["not-an-address " + reason, "not-an-address inet-aton-failure", "not-an-address reg-name", "not-an-address not-four-decimal"], "none")

    def test_ipv6_and_non_ascii(self):
        readers = ["not-an-address not-ends-in-number", "not-an-address inet-aton-failure", "not-an-address reg-name", "not-an-address not-four-decimal"]
        embedded = ["warning embedded-ipv4", "error hidden-internal-target"]
        for host, category in [("[::ffff:7f00:1]", "loopback"), ("[::ffff:127.0.0.1]", "loopback"), ("[64:ff9b::a9fe:a9fe]", "cloud-metadata-address"), ("[64:ff9b::a9fe:0101]", "link-local")]:
            self.read(host, readers, category, embedded, 1)
        self.read("[2001:db8::1]", readers, "documentation")
        self.read("[fe80::1%eth0]", readers, "none", ["error ipv6-zone"], 1)
        self.read("[gggg]", readers, "none", ["error ipv6-parse-failure"], 1)
        self.assertEqual(self.run_cli("read", "１"), (1, "readers skipped\nclass none\nfinding error non-ascii-host\n", ""))
        self.assertTrue(self.run_cli("read", "--url", "http://[fe80::1%eth0]/")[1].endswith("class none\nfinding warning percent-in-host\nfinding error ipv6-zone\n"))

    def test_url_json_classify(self):
        for url, host in [("http://012.0.0.1:8080/x", "012.0.0.1"), ("http://example.test@0x7f.1/", "0x7f.1"), ("http://[::ffff:7f00:1]/", "[::ffff:7f00:1]"), ("http://example.test/a?b=1#c", "example.test")]:
            self.assertEqual(self.run_cli("read", "--url", url), self.run_cli("read", host))
        code, out, _ = self.run_cli("read", "--url", "http://%31%32%37.0.0.1/")
        self.assertEqual(code, 0)
        self.assertTrue(out.endswith("class none\nfinding warning percent-in-host\n"))
        for host, category in [("127.0.0.1", "loopback"), ("example.test", None), ("[2001:db8::1]", "documentation"), ("１", None)]:
            code, out, _ = self.run_cli("read", "--json", host)
            obj = json.loads(out)
            self.assertEqual(obj["class"], category)
            self.assertEqual(obj["host"], host)
            self.assertEqual(code, int(host == "１"))
            self.assertEqual(obj["readers"] is None, host == "１")
            if host == "127.0.0.1":
                self.assertTrue(all(r == {"address": host} for r in obj["readers"].values()))
        for host in ("127.0.0.1", "192.0.2.1", "169.254.169.254", "example.test", "256.1.1.1", "09.0.0.1", "012.0.0.1", "[64:ff9b::a9fe:a9fe]", "[64:ff9b::a9fe:0101]", "[2001:db8::1]"):
            status, text, err = self.run_cli("read", host)
            expected = text[text.index("class "):]
            self.assertEqual(self.run_cli("classify", host), (status, expected, err))
        self.assertEqual(self.run_cli("classify", "--url", "http://012.0.0.1:8080/x"), self.run_cli("classify", "012.0.0.1"))

    def test_guard_and_usage(self):
        deny = "private,loopback,link-local,cgnat,unspecified"
        for host, verdict, code in [("012.0.0.1", "bypass", 1), ("010.0.0.1", "over-block", 0), ("10.0.0.1", "agree", 0), ("example.test", "agree", 0), ("169.254.169.254", "agree", 0), ("127.0.0.1", "agree", 0), ("0x7f.1", "bypass", 1), ("[64:ff9b::a9fe:a9fe]", "bypass", 1)]:
            self.assertEqual(self.run_cli("guard", "--deny", deny, host), (code, host + " " + verdict + "\n", ""))
        self.assertEqual(self.run_cli("guard", "--url", "--deny", deny, "http://0x7f.1/", "example.test"), (1, "0x7f.1 bypass\nexample.test agree\n", ""))
        self.assertEqual(self.run_cli("guard", "--deny", "public", "8.8.8.8"), (0, "8.8.8.8 agree\n", ""))
        self.assertEqual(self.run_cli("guard", "--deny", "public", "012.0.0.1"), (0, "012.0.0.1 over-block\n", ""))
        self.assertEqual(self.run_cli("guard", "--deny", "public", "010.0.0.1"), (1, "010.0.0.1 bypass\n", ""))
        for args in [(), ("--unknown",), ("unknown",), ("read",), ("read", "one", "two"), ("classify",), ("guard", "one"), ("guard", "--deny", "private"), ("guard", "--deny", "nope", "one"), ("classify", "--json", "127.0.0.1"), ("guard", "--json", "--deny", "private", "10.0.0.1")]:
            self.assertEqual(self.run_cli(*args), (2, "", "usage arguments\n"))


if __name__ == "__main__":
    unittest.main()
