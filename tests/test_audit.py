import hashlib
import http.server
import json
import os
import pathlib
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest
from datetime import date

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, ROOT)
import audit
import licensing
import report_pdf

SAMPLE = pathlib.Path(ROOT, "sample", "config.xml").read_bytes()


def checks(xml, zones=None):
    return {(f["check"], f["severity"]) for f in audit.audit(audit.parse_xml(xml), zones)["findings"]}


class SampleConfig(unittest.TestCase):
    def test_deliberate_mistakes_are_found(self):
        self.assertLessEqual({
            ("MGMT-INTERNET", "critical"), ("RULE-REMOTE", "high"), ("RULE-ANY", "high"),
            ("RULE-SHADOWED", "medium"), ("RULE-LOG", "medium"), ("ZONE-PROTECT", "medium"),
            ("MGMT-CLEAR", "high")}, checks(SAMPLE))

    def test_internet_zone_found_from_dhcp_route(self):
        self.assertEqual(audit.audit(audit.parse_xml(SAMPLE))["internet_zones"], ["ISP"])

    def test_good_rule_is_not_flagged(self):
        report = audit.audit(audit.parse_xml(SAMPLE))
        self.assertFalse([f for f in report["findings"] if "LAN web" in f["where"]])

    def test_any_any_from_internet_is_critical(self):
        self.assertIn(("RULE-ANY", "critical"), checks(SAMPLE.replace(b"<from><member>Guest", b"<from><member>ISP")))

    def test_disabled_rule_is_ignored(self):
        xml = SAMPLE.replace(b"<action>allow</action><log-end>no", b"<disabled>yes</disabled><action>allow</action><log-end>no")
        found = {c for c, _ in checks(xml)}
        self.assertNotIn("RULE-ANY", found)
        self.assertNotIn("RULE-SHADOWED", found)

    def test_scheduled_rule_does_not_shadow(self):
        xml = SAMPLE.replace(b"<action>allow</action><log-end>no", b"<schedule>weekend</schedule><action>allow</action><log-end>no")
        self.assertNotIn("RULE-SHADOWED", {c for c, _ in checks(xml)})

    def test_panorama_note_needs_a_server(self):
        def noted(section):
            xml = SAMPLE.replace(b"<hostname>", section + b"<hostname>", 1)
            return any("Panorama" in n for n in audit.audit(audit.parse_xml(xml))["notes"])
        self.assertFalse(noted(b""))
        self.assertFalse(noted(b"<panorama><local-panorama/></panorama>"))
        self.assertFalse(noted(b"<panorama><local-panorama><panorama-server/></local-panorama></panorama>"))
        self.assertTrue(noted(b"<panorama><local-panorama><panorama-server>192.0.2.1</panorama-server></local-panorama></panorama>"))
        self.assertTrue(noted(b"<panorama-server>192.0.2.1</panorama-server>"))

    def test_bad_input(self):
        for xml in (b"<!DOCTYPE x><config/>", b"not xml", b"<other/>", b"<config/>"):
            with self.assertRaises(audit.AuditError):
                audit.audit(audit.parse_xml(xml))
        with self.assertRaises(audit.AuditError):
            checks(SAMPLE, ["Nope"])


class LiveApi(unittest.TestCase):
    """Runs against a local HTTPS server that answers like the PAN-OS API."""

    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.TemporaryDirectory()
        cert, key = os.path.join(cls.dir.name, "c.pem"), os.path.join(cls.dir.name, "k.pem")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=fw",
                        "-keyout", key, "-out", cert], check=True, capture_output=True)
        cls.requests = seen = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                body = self.rfile.read(int(self.headers["Content-Length"])).decode()
                seen.append((self.path, self.headers.get("X-PAN-KEY"), body))
                self.send_response(200)
                self.end_headers()
                inner = SAMPLE[SAMPLE.index(b"<config"):]
                self.wfile.write(b'<response status="success"><result>' + inner + b"</result></response>")

            def log_message(self, *a):
                pass

        cls.server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key)
        cls.server.socket = context.wrap_socket(cls.server.socket, server_side=True)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.host = "127.0.0.1:%d" % cls.server.server_port
        cls.fingerprint = hashlib.sha256(ssl.PEM_cert_to_DER_cert(pathlib.Path(cert).read_text())).hexdigest()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.dir.cleanup()

    def setUp(self):
        self.requests.clear()
        os.environ["PANOS_API_KEY"] = "test-key"
        self.addCleanup(os.environ.pop, "PANOS_API_KEY")

    def test_reads_config_with_matching_fingerprint(self):
        report = audit.audit(audit.fetch_config(self.host, "test-key", self.fingerprint))
        self.assertEqual(report["hostname"], "sample-firewall")
        path, key, body = self.requests[0]
        self.assertEqual(key, "test-key")
        self.assertNotIn("test-key", path + body)

    def test_key_is_not_sent_to_untrusted_server(self):
        for fingerprint in (None, "00" * 32):
            with self.assertRaises(audit.AuditError):
                audit.fetch_config(self.host, "test-key", fingerprint)
        self.assertEqual(self.requests, [])


class Recommendations(unittest.TestCase):
    def titles(self, *changes):
        xml = SAMPLE
        for old, new in changes:
            self.assertIn(old, xml)
            xml = xml.replace(old, new, 1)
        report = audit.audit(audit.parse_xml(xml))
        return {r["title"] for r in report["recommendations"]}, report["in_place"]

    def test_sample_gets_suggestions(self):
        titles, good = self.titles()
        self.assertFalse([g for g in good if "six main types" in g])  # its profile group is not in the file
        self.assertLessEqual({"Add a second step to admin sign-in", "Set time servers", "Set up a DNS sinkhole",
                              "Block known bad addresses", "Lock accounts after failed sign-ins"}, titles)

    def test_suggestion_goes_away_once_done(self):
        titles, good = self.titles((b"</system>", b"<ntp-servers><primary-ntp-server><ntp-server-address>pool.ntp.org"
                                    b"</ntp-server-address></primary-ntp-server></ntp-servers></system><setting><management>"
                                    b"<idle-timeout>10</idle-timeout><admin-lockout><failed-attempts>5</failed-attempts>"
                                    b"</admin-lockout></management></setting>"))
        self.assertFalse({"Set time servers", "Sign idle admins out sooner", "Lock accounts after failed sign-ins"} & titles)
        self.assertIn("The clock is synced with NTP.", good)

    def test_profile_groups(self):
        group = (b"<zone>", b"<profile-group><entry name='default-protect'><virus><member>default</member></virus>"
                 b"<spyware><member>sink</member></spyware><url-filtering><member>web</member></url-filtering></entry></profile-group>"
                 b"<profiles><spyware><entry name='sink'><botnet-domains><sinkhole/></botnet-domains></entry></spyware>"
                 b"<url-filtering><entry name='web'><block><member>malware</member></block></entry></url-filtering></profiles><zone>")
        titles, _ = self.titles(group)
        self.assertLessEqual({"Fill the gaps in your security profiles", "Block dangerous website categories"}, titles)
        self.assertNotIn("Set up a DNS sinkhole", titles)

    def test_unused_objects(self):
        objects = (b"<zone>", b"<address><entry name='home-pc'/><entry name='old-nas'/></address>"
                   b"<external-list><entry name='my-list'/></external-list><zone>")
        report = audit.audit(audit.parse_xml(SAMPLE.replace(*objects)))
        seen = {r["title"]: r["seen"] for r in report["recommendations"]}
        self.assertEqual(seen["Remove unused address objects"], "1 not used anywhere: old-nas.")
        self.assertIn("my-list", seen["Use or remove your external lists"])

    def test_empty_config(self):
        report = audit.audit(audit.parse_xml(b"<config><devices><entry name='x'/></devices></config>"))
        self.assertTrue(report["recommendations"])


LICENSES = """
License entry:
Feature: Threat Prevention
Serial: 000000000000
Expires: January 01, 2020
Expired?: yes

License entry:
Feature: Advanced URL Filtering
Expires: January 20, 2027
Expired?: no

License entry:
Feature: WildFire License
Expires: Never
Expired?: no
"""


class Licenses(unittest.TestCase):
    def check(self, text, used, today=date(2026, 12, 31)):
        out, recs = audit.Findings(), []
        licensing.check(licensing.from_text(text), used, False, out, lambda code, *rest: recs.append(code), [], today)
        return {f["id"] for f in out}, set(recs)

    def test_expired_expiring_and_unused(self):
        found, recs = self.check(LICENSES, {"virus", "url-filtering"})
        self.assertEqual(found, {"LICENSE-EXPIRED-THREAT", "LICENSE-SOON-URL"})
        self.assertEqual(recs, {"LICENSE-UNUSED-WILDFIRE"})

    def test_old_license_replaced_by_a_current_one(self):
        found, _ = self.check(LICENSES + "Feature: Advanced Threat Prevention\nExpires: June 01, 2028\nExpired?: no\n", None)
        self.assertNotIn("LICENSE-EXPIRED-THREAT", found)

    def test_profile_without_license(self):
        self.assertIn("LICENSE-MISSING-WILDFIRE", self.check("Feature: Premium\nExpires: Never\n", {"wildfire-analysis"})[0])

    def test_xml_matches_text(self):
        xml = b"<r><entry><feature>Threat Prevention</feature><expires>January 01, 2020</expires><expired>yes</expired></entry></r>"
        self.assertEqual(licensing.from_xml(audit.parse_xml(xml)), licensing.from_text(LICENSES)[:1])

    def test_old_content(self):
        report = audit.audit(audit.parse_xml(SAMPLE), system_info={"app-release-date": "2020/01/01 10:00:00"})
        self.assertIn("UPDATE-OLD", [f["id"] for f in report["findings"]])


class ActionIds(unittest.TestCase):
    def test_unique_and_stable(self):
        report = audit.audit(audit.parse_xml(SAMPLE))
        ids = [row[0] for row in audit.action_plan(report)]
        self.assertEqual(len(ids), len(set(ids)))
        priorities = [row[1] for row in audit.action_plan(report)]
        self.assertLess(priorities.index("do first"), priorities.index("medium"))
        self.assertEqual(len(ids), len(report["findings"]) + len(report["recommendations"]))
        fixed = audit.audit(audit.parse_xml(SAMPLE.replace(b"<log-end>no</log-end>", b"")))
        kept = {row[0] for row in audit.action_plan(fixed)}
        self.assertEqual({i for i in ids if i not in kept and not i.startswith("RULE-LOG-")}, set())


class Pdf(unittest.TestCase):
    def build(self, items):
        return report_pdf.build("App", "audit", "T", [("Name", "x")], [("High", 1, "red")], ["note"], "Findings", items, ["end"])

    def item(self, text):
        return {"tag": "high", "color": "red", "ref": text, "title": text, "rows": [("Where", text)]}

    def test_file_structure(self):
        data = self.build([self.item("rule (a) \\ b")] * 30)
        start = int(data.rsplit(b"startxref\n", 1)[1].split()[0])
        self.assertTrue(data[start:].startswith(b"xref"))
        offsets = [int(line[:10]) for line in data[start:].split(b"\n") if line.endswith(b" n ")]
        for number, offset in enumerate(offsets, 1):
            self.assertTrue(data[offset:].startswith(b"%d 0 obj" % number))
        self.assertGreater(data.count(b"/Type /Page "), 1)

    def test_awkward_text(self):
        for text in ("", "x" * 9000, "word " * 6000, "\u9632\u706b\u5899 caf\u00e9 \U0001f525"):
            self.assertTrue(self.build([self.item(text)]).endswith(b"%%EOF\n"))

    def test_lines_fit(self):
        for line in report_pdf.wrap("W" * 500 + " some words " * 40, 9, False, 300):
            self.assertLessEqual(report_pdf.text_width(line, 9), 300)

    def test_saved_privately_and_only_as_pdf(self):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "r.pdf")
            sample = os.path.join(ROOT, "sample", "config.xml")
            command = [sys.executable, os.path.join(ROOT, "audit.py"), sample, "--json", "--pdf"]
            done = subprocess.run(command + [path], capture_output=True)
            self.assertEqual(done.returncode, 1)
            json.loads(done.stdout)
            self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)
            before = pathlib.Path(sample).read_bytes()
            self.assertEqual(subprocess.run(command + [sample], capture_output=True).returncode, 2)
            self.assertEqual(pathlib.Path(sample).read_bytes(), before)


if __name__ == "__main__":
    unittest.main()
