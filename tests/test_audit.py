import hashlib
import http.server
import os
import pathlib
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, ROOT)
import audit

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
        report = audit.audit(audit.fetch_config(self.host, None, self.fingerprint))
        self.assertEqual(report["hostname"], "demo-fw")
        path, key, body = self.requests[0]
        self.assertEqual(key, "test-key")
        self.assertNotIn("test-key", path + body)

    def test_key_is_not_sent_to_untrusted_server(self):
        for fingerprint in (None, "00" * 32):
            with self.assertRaises(audit.AuditError):
                audit.fetch_config(self.host, None, fingerprint)
        self.assertEqual(self.requests, [])


if __name__ == "__main__":
    unittest.main()
