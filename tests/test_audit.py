import csv
import hashlib
import http.server
import io
import json
import os
import pathlib
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest
import unittest.mock
from datetime import date, timedelta

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, ROOT)
import audit
import licensing
import vulns
import report_pdf

# The sample, with one more mistake: admin access on the internet interface.
SAMPLE = pathlib.Path(ROOT, "sample", "config.xml").read_bytes().replace(b">ping-only</interface", b">allow-mgmt</interface", 1)


def checks(xml, zones=None):
    return {(i["check"], i["severity"]) for i in audit.audit(audit.parse_xml(xml), zones)["items"]}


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
        self.assertFalse([i for i in report["items"] if "LAN web" in i["where"]])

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
        return {i["title"] for i in report["items"]}, report["in_place"]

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
        seen = {i["title"]: i["where"] for i in report["items"]}
        self.assertEqual(seen["Remove unused address objects"], "1 not used anywhere: old-nas.")
        self.assertIn("my-list", seen["Use or remove your external lists"])

    def test_empty_config(self):
        report = audit.audit(audit.parse_xml(b"<config><devices><entry name='x'/></devices></config>"))
        self.assertTrue(report["items"])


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
        return {f["check"] for f in out}, set(recs)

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
        self.assertIn("UPDATE-OLD", [i["check"] for i in report["items"]])


class Vulnerabilities(unittest.TestCase):
    """The matching rules were compared with js/match.js in paloalto_vuln. These cover the main cases."""

    def advisory(self, **kw):
        return dict({"id": "CVE-0000-0001", "title": "PAN-OS: Test", "severity": "HIGH", "baseScore": 8.0, "branches": [
            {"product": "PAN-OS 11.1", "affected": "< 11.1.4-h9, < 11.1.6-h2", "fixed": ">= 11.1.4-h9, >= 11.1.6-h2"}]}, **kw)

    def status(self, version, answers=None, model="PA-440", **kw):
        return vulns.evaluate(self.advisory(**kw), vulns.parse(version), model, answers or {})["status"]

    def test_versions(self):
        self.assertEqual([self.status(v) for v in ("11.1.4", "11.1.4-h9", "11.1.5", "11.1.6-h2", "11.1.7", "12.1.2")],
                         ["affected", "unaffected", "affected", "unaffected", "unaffected", "unaffected"])

    def test_settings(self):
        text = "Applies only to firewalls configured with DNS Proxy."
        self.assertEqual([self.status("11.1.4", {"dnsProxy": a}, configuration=text) for a in (True, False, None)],
                         ["affected", "not-exposed", "conditional"])
        portal = "Required: a GlobalProtect portal must be enabled."
        self.assertEqual(self.status("11.1.4", {"globalprotect": False}, configuration=portal), "not-exposed")

    def test_unknown_model_is_not_ruled_out(self):
        rows = [{"product": "PAN-OS 11.1", "affected": "< 11.1.6 on PA-7500", "fixed": ">= 11.1.6"}]
        self.assertEqual([self.status("11.1.4", model=m, branches=rows) for m in (None, "PA-7500", "PA-440")],
                         ["conditional", "affected", "unaffected"])

    def test_report(self):
        releases = [{"branch": "11.1", "latest": "11.1.6-h3", "eol": "2020-01-01"}, {"branch": "11.2", "latest": "11.2.9", "eol": (date.today() + timedelta(days=90)).isoformat()},
                    {"branch": "12.1", "latest": "12.1.5", "eol": "2999-01-01"}]
        report = audit.audit(audit.parse_xml(SAMPLE), advisories=({"advisories": [self.advisory()]}, releases))
        items = {i["check"]: i for i in report["items"]}
        self.assertIn("12.1.5", items["VULN-UPGRADE"]["action"])
        self.assertEqual(items["VERSION-EOL"]["severity"], "high")
        self.assertEqual(report["vulnerabilities"]["smallest_upgrade"], "11.1.4-h9")
        self.assertTrue(any("without a hotfix number" in n for n in report["notes"]))
        self.assertTrue(audit.pdf_report(report).startswith(b"%PDF-"))
        exact = audit.audit(audit.parse_xml(SAMPLE), advisories=({"advisories": [self.advisory()]}, []), version="11.1.4-h9")
        self.assertEqual(exact["vulnerabilities"]["items"], [])

    def test_admin_page_issues_say_who_can_reach_it(self):
        adv = self.advisory(title="PAN-OS: Bypass in the Management Web Interface", configuration="Risk is highest if exposed.")
        for reach in vulns.REACH:
            known = vulns.check({"advisories": [adv]}, [], "11.1.4", "", {}, audit.Findings(), reach=reach)
            self.assertEqual(known["items"][0]["reason"], vulns.REACH[reach])

    def test_skipping_the_check_is_obvious(self):
        report = audit.audit(audit.parse_xml(SAMPLE))
        self.assertIn("NOT CHECKED", report["notes"][0])
        self.assertEqual(audit.vulnerability_count(report["vulnerabilities"]), "Not checked")

    def test_settings_come_from_the_config(self):
        root = audit.parse_xml(SAMPLE)
        answers = vulns.answers_from(root, root.find("devices/entry"), set(), False)
        self.assertIs(answers["globalprotect"], False)
        self.assertIs(answers["gpCookies"], False)
        self.assertIsNone(vulns.answers_from(root, root.find("devices/entry"), set(), True)["globalprotect"])


class Plan(unittest.TestCase):
    def setUp(self):
        self.report = audit.audit(audit.parse_xml(SAMPLE))

    def test_ids_run_from_most_to_least_severe(self):
        items = self.report["items"]
        self.assertEqual([i["id"] for i in items], ["PAN-ID-%02d" % n for n in range(1, len(items) + 1)])
        ranks = [(audit.SEVERITIES.index(i["severity"]), i["step"]) for i in items]
        self.assertEqual(ranks, sorted(ranks))
        self.assertTrue(all(i["action"] and i["step"] for i in items))

    def test_spreadsheet(self):
        self.report["items"][0]["where"] = "=1+1"
        rows = list(csv.reader(io.StringIO(audit.csv_report(self.report).decode("utf-8-sig"))))
        self.assertEqual(len(rows), len(self.report["items"]) + 1)
        self.assertEqual(rows[0][:2], ["ID", "Severity"])
        self.assertEqual(rows[1][3], "'=1+1")

    def test_grade(self):
        def grade(critical=0, high=0, medium=0, low=0, checked=True):
            items = [{"severity": s} for s, n in (("critical", critical), ("high", high), ("medium", medium), ("low", low)) for _ in range(n)]
            return audit.plan.grade(items, checked)[0]
        self.assertEqual([grade(), grade(medium=5, low=50), grade(medium=6), grade(high=1), grade(high=3), grade(high=4),
                          grade(critical=1), grade(critical=2)], list("AABCCDDF"))
        self.assertEqual([grade(checked=False), grade(high=1, checked=False)], ["B", "C"])
        self.assertEqual(audit.plan.grade([{"severity": "high"}], True)[1], "1 high item to fix")
        self.assertEqual(self.report["grade"], "D" if sum(i["severity"] == "critical" for i in self.report["items"]) == 1 else "F")

    def test_crowded_cover_stays_above_the_footer(self):
        c = audit.report_pdf.Canvas("dark")
        audit.report_pdf.cover(c, "App", "audit", "Security audit report", [("Firewall", "long-name-" * 5)] + [("Fact", "value")] * 5,
                               [("High", 1, "red")] * 5, ["A note that is long enough to need two lines on the cover page. " * 2] * 4,
                               ("F", "red", "2 critical items to fix"))
        self.assertLessEqual(c.y, audit.report_pdf.HEIGHT - audit.report_pdf.BOTTOM)

    def test_good_sample_has_few_items(self):
        good = audit.audit(audit.parse_xml(pathlib.Path(ROOT, "sample", "config-good.xml").read_bytes()),
                           licenses=audit.licensing.from_text(pathlib.Path(ROOT, "sample", "licenses-good.txt").read_text()))
        self.assertEqual([i["check"] for i in good["items"] if i["severity"] != "low"], [])

    def test_only_vulnerabilities_to_check(self):
        out = audit.Findings()
        advisory = {"id": "CVE-1", "title": "T", "severity": "HIGH"}
        result = {"status": "depends", "reason": "", "row": {}}
        with unittest.mock.patch.object(vulns, "evaluate", return_value=result), \
                unittest.mock.patch.object(vulns, "OPEN", {"depends"}), unittest.mock.patch.object(vulns, "fixed_builds", return_value=[]):
            vulns.check({"advisories": [advisory]}, [], "12.1.4", "", {}, out)
        self.assertEqual((out[0]["severity"], out[0]["title"]), ("medium", "1 known vulnerability to check on PAN-OS 12.1.4"))

    def test_steps_run_from_most_to_least_severe(self):
        def finding(check, severity):
            return dict(check=check, severity=severity, title=check, where="x", why="", fix="")
        items, steps = audit.plan.build([finding("RULE-INBOUND", "high"), finding("RULE-LOG", "medium"),
                                         finding("VULN-OS", "critical"), finding("MGMT-HTTP", "high")], [])
        self.assertEqual([(i["severity"], i["step"]) for i in items], [("critical", 1), ("high", 2), ("high", 3), ("medium", 4)])
        self.assertEqual([s["title"] for s in steps][:2], ["Upgrade PAN-OS", "Close what is open to the internet"])
        worst = {}
        for i in self.report["items"]:
            worst.setdefault(i["step"], audit.SEVERITIES.index(i["severity"]))
        ranks = [worst[n] for n in sorted(worst)]
        self.assertEqual(ranks, sorted(ranks))

    def test_every_item_is_in_exactly_one_step(self):
        planned = [i for step in self.report["plan"] for i in step["items"]]
        self.assertEqual(sorted(planned), [i["id"] for i in self.report["items"]])
        self.assertEqual([s["step"] for s in self.report["plan"]], list(range(1, len(self.report["plan"]) + 1)))

    def test_internet_exposure_comes_first(self):
        first = self.report["plan"][0]["items"]
        checks = {i["check"] for i in self.report["items"] if i["id"] in first}
        self.assertEqual(checks, {"MGMT-INTERNET", "RULE-REMOTE"})

    def test_items_solved_by_deleting_a_rule_say_so(self):
        item = next(i for i in self.report["items"] if i["check"] == "RULE-PROFILES" and "Remote desktop" in i["where"])
        exposed = next(i for i in self.report["items"] if i["check"] == "RULE-REMOTE")
        self.assertIn("Not needed if you delete the rule for %s in step 1" % exposed["id"], item["note"])

    def test_fixes_to_one_rule_are_grouped(self):
        rules = {name: ids for step in self.report["plan"] for name, ids in step["by_rule"].items()}
        self.assertEqual(len(rules["Guest temp fix"]), 3)


class Pdf(unittest.TestCase):
    def build(self, items):
        return report_pdf.build("App", "audit", "T", [("Name", "x")], [("High", 1, "red")], ["note"], [("Findings", "", items)])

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

    def test_long_table(self):
        row = [[("PAN-ID-01", "ink", True)], [("word " * 60, "ink2", False)]]
        data = self.build([{"columns": [("ID", 70), ("Action", 454)], "rows": [row] * 40}])
        self.assertGreater(data.count(b"/Type /Page "), 2)

    def test_lines_fit(self):
        for line in report_pdf.wrap("W" * 500 + " some words " * 40, 9, False, 300):
            self.assertLessEqual(report_pdf.text_width(line, 9), 300)

    def test_saved_privately_and_only_as_pdf(self):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "r.pdf")
            sample = os.path.join(ROOT, "sample", "config.xml")
            command = [sys.executable, os.path.join(ROOT, "audit.py"), sample, "--offline", "--json", "--pdf"]
            done = subprocess.run(command + [path], capture_output=True)
            self.assertEqual(done.returncode, 1)
            json.loads(done.stdout)
            self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)
            before = pathlib.Path(sample).read_bytes()
            self.assertEqual(subprocess.run(command + [sample], capture_output=True).returncode, 2)
            self.assertEqual(pathlib.Path(sample).read_bytes(), before)


if __name__ == "__main__":
    unittest.main()
