#!/usr/bin/env python3
"""Read-only security audit of a PAN-OS firewall configuration.

  python3 audit.py sample/config.xml                 audit an exported config file
  python3 audit.py sample/config.xml --pdf out.pdf   also save a PDF report
  python3 audit.py --host 192.168.1.1                read the running config over the API
  python3 audit.py --host 192.168.1.1 --user audit   same, signing in instead of using a key

Standard library only. It never sends a command that changes the firewall.
Not affiliated with Palo Alto Networks.
"""
import argparse
import csv
import getpass
import hashlib
import http.client
import io
import json
import os
import re
import ssl
import sys
import urllib.parse
import xml.etree.ElementTree as ET
from datetime import datetime

import hardening
import licensing
import plan
import report_pdf
import vulns

BEFORE = "Before you start, save a named configuration snapshot (Device > Setup > Operations) so you can go back."
CLOSING = ["These checks cover common mistakes, not everything. A short list does not prove the firewall is secure.",
           "Look up any PAN-OS version at https://paloalto.masonlanders.com"]
SEVERITIES = plan.ORDER
INTERNET_NAME = re.compile(r"untrust|outside|internet|external|(^|[-_ ])wan([-_ ]|\d|$)", re.I)
RISKY_APPS = {
    "ms-rdp", "ssh", "telnet", "ftp", "tftp", "vnc", "ms-ds-smb", "ms-ds-smbv1", "ms-ds-smbv2",
    "ms-ds-smbv3", "netbios-ss", "mssql-db", "mysql", "postgres", "snmp", "snmpv1", "snmpv2", "ldap",
}


class AuditError(Exception):
    """A problem to show the user without a traceback."""


# ---------- reading XML ----------

def parse_xml(data):
    if b"<!DOCTYPE" in data or b"<!ENTITY" in data:
        raise AuditError("The XML contains a DOCTYPE or ENTITY, which PAN-OS configs never do. Refusing to parse it.")
    try:
        return ET.fromstring(data)
    except ET.ParseError as exc:
        raise AuditError("That is not valid XML: %s" % exc)


def clean(value):
    """Names go to a terminal, so drop control characters."""
    return "".join(c for c in (value or "").strip() if c.isprintable())


def members(node, path):
    """Values of a <member> list, or of a single plain value."""
    found = node.find(path)
    if found is None:
        return []
    listed = [clean(m.text) for m in found.findall("member")]
    if listed:
        return listed
    return [clean(found.text)] if clean(found.text) else []


def text(node, path, default=""):
    return clean(node.findtext(path)) or default


# ---------- model ----------

class Rule:
    def __init__(self, entry, vsys):
        self.entry = entry
        self.name = clean(entry.get("name"))
        self.vsys = vsys
        self.src_zones = members(entry, "from") or ["any"]
        self.dst_zones = members(entry, "to") or ["any"]
        self.src = members(entry, "source") or ["any"]
        self.dst = members(entry, "destination") or ["any"]
        self.apps = members(entry, "application") or ["any"]
        self.services = members(entry, "service") or ["any"]
        self.users = members(entry, "source-user") or ["any"]
        self.categories = members(entry, "category") or ["any"]
        self.action = text(entry, "action", "allow")
        self.type = text(entry, "rule-type", "universal")
        self.disabled = text(entry, "disabled") == "yes"
        self.log_end = text(entry, "log-end", "yes") == "yes"
        self.log_start = text(entry, "log-start") == "yes"
        self.log_setting = text(entry, "log-setting")
        self.negated = "yes" in (text(entry, "negate-source"), text(entry, "negate-destination"))
        # Conditions this script does not model. Rules using them are left out of the overlap check.
        self.conditional = self.negated or self.type != "universal" or any(
            [v for v in members(entry, p) if v not in ("any", "no")]
            for p in ("schedule", "source-hip", "destination-hip", "hip-profiles"))
        group = [g for g in members(entry, "profile-setting/group") if g.lower() != "none"]
        profiles = entry.find("profile-setting/profiles")
        self.has_profiles = bool(group) or (profiles is not None and any(
            [m for m in members(p, ".") if m.lower() != "none"] for p in profiles))

    @property
    def where(self):
        return "%s, rule '%s'" % (self.vsys, self.name)


class Findings(list):
    def add(self, severity, check, title, where, why, fix):
        self.append({"severity": severity, "check": check, "title": title, "where": where, "why": why, "fix": fix})


def is_any(values):
    return "any" in values


def covers(earlier, later):
    return is_any(earlier) or (not is_any(later) and set(later) <= set(earlier))


# ---------- checks ----------

def interface_nodes(device):
    """Yield (name, settings node) for every layer 3 interface and subinterface."""
    root = device.find("network/interface")
    if root is None:
        return
    for kind in ("ethernet", "aggregate-ethernet"):
        for entry in root.findall(kind + "/entry"):
            layer3 = entry.find("layer3")
            if layer3 is not None:
                yield clean(entry.get("name")), layer3
                for unit in layer3.findall("units/entry"):
                    yield clean(unit.get("name")), unit
    for kind in ("vlan", "loopback", "tunnel"):
        for unit in root.findall(kind + "/units/entry"):
            yield clean(unit.get("name")), unit


def internet_interfaces(device):
    """Interfaces that carry a default route, whether static or from DHCP/PPPoE."""
    found = set()
    for path in ("network/virtual-router/entry/routing-table/ip/static-route/entry",
                 "network/logical-router/entry/vrf/entry/routing-table/ip/static-route/entry"):
        for route in device.findall(path):
            if text(route, "destination") == "0.0.0.0/0" and text(route, "interface"):
                found.add(text(route, "interface"))
    for name, node in interface_nodes(device):
        dhcp = node.find("dhcp-client")
        if dhcp is not None and text(dhcp, "enable", "yes") == "yes" and text(dhcp, "create-default-route", "yes") == "yes":
            found.add(name)
        if text(node, "pppoe/enable") == "yes":
            found.add(name)
    return found


def find_internet_zones(device, chosen):
    if chosen:
        return set(chosen)
    by_route = internet_interfaces(device)
    zones = set()
    for zone in device.findall("vsys/entry/zone/entry"):
        name = clean(zone.get("name"))
        if INTERNET_NAME.search(name) or by_route & set(members(zone, "network/layer3")):
            zones.add(name)
    return zones


def check_rule(rule, internet, out):
    if rule.action != "allow":
        return
    from_internet = is_any(rule.src_zones) or bool(internet & set(rule.src_zones))
    to_inside = is_any(rule.dst_zones) or bool(set(rule.dst_zones) - internet)
    inbound = from_internet and to_inside and rule.type != "intrazone"
    any_traffic = is_any(rule.apps) and is_any(rule.services)
    any_address = is_any(rule.src) and is_any(rule.dst)
    restricted = not (is_any(rule.users) and is_any(rule.categories)) or rule.conditional
    broad = False

    if any_traffic and any_address and not restricted:
        broad = True
        if inbound:
            out.add("critical", "RULE-ANY", "Allows anything in from the internet", rule.where,
                    "Any address on the internet side can use any application and port to reach zones behind the firewall.",
                    "Delete the rule, or limit it to the exact destination, application and service that must be public.")
        else:
            out.add("high" if set(rule.dst_zones) - internet else "medium", "RULE-ANY",
                    "Allows any traffic between its zones", rule.where,
                    "Every address, application and port is allowed, so a compromised device can use this path freely.",
                    "List the applications that are really used (check the Traffic log) and set service to application-default.")
    elif inbound and is_any(rule.src) and is_any(rule.apps):
        broad = True
        out.add("high", "RULE-INBOUND", "Inbound rule does not name an application", rule.where,
                "Internet sources can use any application on the allowed ports, so App-ID is not limiting anything.",
                "Set the application to the published service and use application-default.")

    risky = sorted(RISKY_APPS & set(rule.apps))
    if inbound and is_any(rule.src) and risky:
        out.add("high", "RULE-REMOTE", "Risky service open to the internet: " + ", ".join(risky), rule.where,
                "These services are scanned constantly and are a common way in through guessed or stolen passwords.",
                "Remove the rule and reach the service through GlobalProtect with multi-factor sign-in.")

    if not rule.has_profiles:
        out.add("high" if inbound else "medium", "RULE-PROFILES", "No security profiles on an allow rule", rule.where,
                "Traffic matching this rule is not checked for exploits, malware or malicious sites.",
                "Attach a security profile group (needs the matching subscriptions).")
    if not rule.log_end:
        out.add("medium", "RULE-LOG", "Session logging is off", rule.where,
                "Allowed traffic leaves no record at session end, so you could not trace an incident through this rule.",
                "Turn on Log at Session End.")
    if not broad and is_any(rule.services) and not is_any(rule.apps):
        out.add("low", "RULE-SERVICE", "Named applications allowed on any port", rule.where,
                "The applications can run on ports they don't normally use, which makes evasion easier.",
                "Set service to application-default unless the app needs a custom port.")
    if not broad and is_any(rule.apps) and not is_any(rule.services):
        out.add("low", "RULE-APP", "Rule filters by port only", rule.where,
                "Any application can use the allowed ports.", "Name the applications you expect on this rule.")


def check_overlap(rules, out):
    """Flag a rule that can never match because one earlier rule covers all of it."""
    for i, later in enumerate(rules):
        if later.conditional:
            continue
        for earlier in rules[:i]:
            if earlier.conditional or not all(covers(getattr(earlier, f), getattr(later, f)) for f in (
                    "src_zones", "dst_zones", "src", "dst", "apps", "services", "users", "categories")):
                continue
            conflict = (earlier.action == "allow") != (later.action == "allow")
            out.add("medium" if conflict else "low", "RULE-SHADOWED", "Rule never matches", later.where,
                    "Rule '%s' is above it and already matches all of the same traffic%s." % (
                        earlier.name, " with the opposite effect" if conflict else ""),
                    "Move it above '%s', or delete it if it isn't needed." % earlier.name)
            break


def check_vsys(vsys, internet, out):
    name = clean(vsys.get("name"))
    rules = [Rule(e, name) for e in vsys.findall("rulebase/security/rules/entry")]
    active = [r for r in rules if not r.disabled]
    for rule in active:
        check_rule(rule, internet, out)
    check_overlap(active, out)

    unforwarded = [r.name for r in active if (r.log_end or r.log_start) and not r.log_setting]
    if unforwarded:
        out.add("low", "RULE-FORWARD", "%d rule(s) don't forward logs" % len(unforwarded),
                "%s: %s" % (name, ", ".join(unforwarded)),
                "Logs exist only on the firewall. They roll over when storage fills and could be lost with the device.",
                "Attach a log forwarding profile that sends to syslog, Panorama or a cloud logging service.")
    disabled = [r.name for r in rules if r.disabled]
    if disabled:
        out.add("info", "RULE-DISABLED", "%d disabled rule(s)" % len(disabled), "%s: %s" % (name, ", ".join(disabled)),
                "Disabled rules do nothing, but one click brings them back.", "Delete the ones you no longer need.")

    default = vsys.find("rulebase/default-security-rules/rules/entry[@name='interzone-default']")
    if default is not None and text(default, "action") == "allow":
        out.add("critical", "DEFAULT-ALLOW", "The interzone default rule allows traffic", name,
                "Traffic between zones that matches no rule is let through instead of dropped.",
                "Set interzone-default back to deny.")
    if default is None or text(default, "log-end") != "yes":
        out.add("low", "DEFAULT-LOG", "Traffic dropped by the default rule is not logged", name,
                "Port scans and blocked attempts between zones don't appear in the Traffic log.",
                "Override interzone-default and turn on Log at Session End.")

    for zone in vsys.findall("zone/entry"):
        zone_name = clean(zone.get("name"))
        if zone_name in internet and not text(zone, "network/zone-protection-profile"):
            out.add("medium", "ZONE-PROTECT", "Internet zone has no zone protection profile", "%s, zone '%s'" % (name, zone_name),
                    "Floods, port scans and malformed packets from the internet are not limited.",
                    "Create a zone protection profile and attach it to the zone. Start with alert thresholds.")
    return active


def check_management(device, internet, out):
    system = device.find("deviceconfig/system")
    if system is None:
        system = ET.Element("system")
    if system.find("permitted-ip/entry") is None:
        out.add("medium", "MGMT-PERMIT", "Management port accepts any source address", "Device > Setup > Interfaces > Management",
                "Any device that can route to the management port can try to sign in.",
                "Add your admin workstation or management subnet to Permitted IP Addresses. Include your own address first.")
    clear = [s for s in ("http", "telnet") if text(system, "service/disable-" + s) == "no"]
    if clear:
        out.add("high", "MGMT-CLEAR", "Management port allows " + " and ".join(clear), "Device > Setup > Interfaces > Management",
                "Admin passwords cross the network unencrypted.", "Turn them off and use HTTPS and SSH.")

    internet_ifs = internet_interfaces(device)
    for zone in device.findall("vsys/entry/zone/entry"):
        if clean(zone.get("name")) in internet:
            internet_ifs |= set(members(zone, "network/layer3"))
    profiles = {clean(p.get("name")): p for p in device.findall("network/profiles/interface-management-profile/entry")}
    for name, node in interface_nodes(device):
        profile = profiles.get(text(node, "interface-management-profile"))
        if profile is None:
            continue
        services = [s for s in ("https", "ssh", "http", "telnet") if text(profile, s) == "yes"]
        where = "interface %s, management profile '%s'" % (name, clean(profile.get("name")))
        limited = profile.find("permitted-ip/entry") is not None
        if services and name in internet_ifs:
            out.add("medium" if limited else "critical", "MGMT-INTERNET",
                    "Firewall admin access on an internet interface: " + ", ".join(services), where,
                    "Admin sign-in is reachable from " + (
                        "the listed internet addresses. A flaw in the login page would still be exposed to them." if limited else
                        "the whole internet. PAN-OS login pages have been attacked in the wild."),
                    "Remove these services from the profile and manage the firewall from inside or over VPN.")
        elif set(services) & {"http", "telnet"}:
            out.add("high", "MGMT-CLEAR", "Unencrypted admin access on an interface", where,
                    "Admin passwords cross the network unencrypted.", "Turn off HTTP and Telnet in the profile.")

    if text(system, "snmp-setting/access-setting/version/v2c/snmp-community-string"):
        out.add("low", "MGMT-SNMP", "SNMP v2c is in use", "Device > Setup > Operations > SNMP Setup",
                "The community string is sent unencrypted.", "Move to SNMPv3.")
    if system.find("update-schedule/threats/recurring") is None:
        out.add("medium", "UPDATE-THREATS", "No schedule for Apps & Threats updates", "Device > Dynamic Updates",
                "Protection goes stale unless someone installs content updates by hand.",
                "Schedule download-and-install, with a delay threshold if you want a safety margin.")


def check_admins(root, out):
    names = [clean(u.get("name")) for u in root.findall("mgt-config/users/entry")]
    if "admin" in names:
        out.add("low", "ADMIN-DEFAULT", "The built-in 'admin' account is still there", "Device > Administrators",
                "It is the first name attackers try, and shared accounts hide who made a change.",
                "Create named admin accounts, confirm they work, then delete or lock down 'admin'.")
    if text(root, "mgt-config/password-complexity/enabled") != "yes":
        out.add("low", "ADMIN-PASSWORD", "No password complexity rules for admins", "Device > Setup > Management",
                "Local admin accounts can have weak passwords.", "Turn on Minimum Password Complexity.")


def audit(root, internet_zones=None, licenses=None, system_info=None, advisories=None, version=None, model=None):
    """Return a report dict for a PAN-OS <config> element."""
    if root.tag != "config":
        nested = root.find(".//config")
        if nested is None:
            raise AuditError("No <config> element found. Export a named configuration snapshot (XML) from the firewall.")
        root = nested
    device = root.find("devices/entry")
    if device is None:
        raise AuditError("No device section found in this config.")
    if device.find("device-group") is not None:
        raise AuditError("This looks like a Panorama config. Only firewall configs are supported.")

    out = Findings()
    internet = find_internet_zones(device, internet_zones)
    notes = []
    if not internet:
        notes.append("No internet zone was recognised, so internet exposure checks did not run. Name it with --internet-zone.")
    known = {clean(z.get("name")) for z in device.findall("vsys/entry/zone/entry")}
    if internet_zones and set(internet_zones) - known:
        raise AuditError("No such zone: %s. Zones in this config: %s" % (
            ", ".join(sorted(set(internet_zones) - known)), ", ".join(sorted(known)) or "none"))
    rules = [r for v in device.findall("vsys/entry") for r in check_vsys(v, internet, out)]
    if not rules:
        notes.append("No active security rules were found in this config.")
    # An unmanaged firewall can still have an empty <panorama> section, so look for a server address.
    system = device.find("deviceconfig/system")
    if system is not None and any(n.tag.startswith("panorama-server") and clean(n.text) for n in system.iter()):
        notes.append("This firewall is managed by Panorama. Rules and settings pushed from Panorama may be missing here.")
    check_management(device, internet, out)
    check_admins(root, out)
    recommendations, in_place, used = hardening.recommend(root, device, internet, rules, out, licenses)
    if not licenses:
        notes.append("Licenses were not checked, because a config file doesn't include them. Add --licenses to check them.")
    check_content_age(system_info, out)
    managed = any("Panorama" in n for n in notes)
    exact = version or (system_info or {}).get("sw-version")
    version = exact or clean(root.get("detail-version") or root.get("version"))
    known = None
    if advisories:
        # How far the admin page can be reached decides how serious the login page vulnerabilities are.
        reach = "internet" if any(f["check"] == "MGMT-INTERNET" for f in out) else (
            "open" if any(f["check"] == "MGMT-PERMIT" for f in out) else "limited")
        try:
            known = vulns.check(advisories[0], advisories[1], version, model or (system_info or {}).get("model"),
                                vulns.answers_from(root, device, used, managed), out, reach=reach)
        except ValueError as exc:
            notes.insert(0, "KNOWN VULNERABILITIES WERE NOT CHECKED: %s. Add --panos with the version from the Dashboard." % exc)
        else:
            if not exact and "-h" not in version:
                notes.insert(0, "This config shows PAN-OS %s without a hotfix number. If the Dashboard shows one, such as %s-h7, run again "
                             "with --panos, because hotfixes change which vulnerabilities apply." % (version, version))
    else:
        notes.insert(0, "KNOWN VULNERABILITIES WERE NOT CHECKED. Run again with an internet connection and without --offline.")
    manual = [m for m in hardening.MANUAL_CHECKS if not (licenses and m[0] == "LICENSES")]
    items, steps = plan.build(out, recommendations)
    letter, reason = plan.grade(items, known is not None)
    return {
        "grade": letter, "grade_reason": reason,
        "hostname": text(device, "deviceconfig/system/hostname", "unknown"),
        "version": version or "unknown", "vulnerabilities": known,
        "internet_zones": sorted(internet), "active_rules": len(rules), "notes": notes, "items": items, "plan": steps,
        "serious_findings": sum(f["severity"] in ("critical", "high") for f in out), "in_place": in_place, "manual_checks": [m[1] for m in manual],
    }


def check_content_age(system_info, out):
    released = licensing.parse_day(((system_info or {}).get("app-release-date") or "")[:10])
    age = (datetime.now().date() - released).days if released else 0
    if age > 14:
        out.add("high", "UPDATE-OLD", "Threat content is %d days old" % age, "Device > Dynamic Updates",
                "The firewall can't recognise attacks and applications added since %s." % released,
                "Check the license and the update schedule, then install the latest Applications and Threats version.")


# ---------- live firewall ----------

def api_call(host, params, key=None, fingerprint=None):
    """POST to the XML API. Certificates are always checked: by trusted CA, or by exact fingerprint."""
    context = ssl.create_default_context()
    if fingerprint:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE  # replaced by the fingerprint comparison below
    conn = http.client.HTTPSConnection(host, timeout=60, context=context)
    try:
        conn.connect()
        if fingerprint:
            actual = hashlib.sha256(conn.sock.getpeercert(binary_form=True)).hexdigest()
            if actual != re.sub(r"[^0-9a-f]", "", fingerprint.lower()):
                raise AuditError("Certificate fingerprint does not match. Nothing was sent.\nThe firewall presented: " + actual)
        headers = {"Content-Type": "application/x-www-form-urlencoded"}
        if key:
            headers["X-PAN-KEY"] = key
        conn.request("POST", "/api/", urllib.parse.urlencode(params), headers)
        response = conn.getresponse()
        body = response.read()
    except ssl.SSLCertVerificationError:
        raise AuditError(
            "The firewall's certificate isn't trusted by this computer (normal for a self-signed one). Nothing was sent.\n"
            "Get its SHA-256 fingerprint from a connection you trust, such as a direct cable, then add --fingerprint <value>:\n"
            "  openssl s_client -connect %s:443 </dev/null 2>/dev/null | openssl x509 -noout -fingerprint -sha256" % host)
    except (OSError, http.client.HTTPException) as exc:
        raise AuditError("Could not reach the firewall at %s: %s" % (host, exc))
    finally:
        conn.close()
    if response.status in (401, 403):
        raise AuditError("The firewall refused the sign-in or key (HTTP %d)." % response.status)
    if response.status != 200:
        raise AuditError("The firewall answered HTTP %d." % response.status)
    root = parse_xml(body)
    if root.get("status") != "success":
        raise AuditError("The firewall returned an error: " + (clean(" ".join(root.itertext())) or "no details"))
    return root


def get_key(host, user, fingerprint):
    if user:
        password = getpass.getpass("Password for %s: " % user)
        reply = api_call(host, {"type": "keygen", "user": user, "password": password}, fingerprint=fingerprint)
        key = text(reply, "result/key")
    else:
        key = os.environ.get("PANOS_API_KEY") or getpass.getpass("API key (hidden): ")
    if not key:
        raise AuditError("No API key.")
    return key


def fetch_extras(host, key, fingerprint):
    """License and version details. The audit still runs if this account may not read them."""
    licenses, info = None, None
    try:
        licenses = licensing.from_xml(api_call(host, {"type": "op", "cmd": "<request><license><info></info></license></request>"}, key, fingerprint))
    except AuditError as exc:
        print("Could not read licenses: %s" % exc, file=sys.stderr)
    try:
        system = api_call(host, {"type": "op", "cmd": "<show><system><info></info></system></show>"}, key, fingerprint).find("result/system")
        info = {n.tag: clean(n.text) for n in system} if system is not None else None
    except AuditError as exc:
        print("Could not read system info: %s" % exc, file=sys.stderr)
    return licenses, info


def fetch_config(host, key, fingerprint):
    return api_call(host, {"type": "op", "cmd": "<show><config><running></running></config></show>"}, key, fingerprint)


# ---------- output ----------

def print_report(report):
    colors = {"critical": "1;31", "high": "31", "medium": "33", "low": "36", "info": "2"}
    use_color = sys.stdout.isatty() and "NO_COLOR" not in os.environ
    print("Firewall: %(hostname)s   PAN-OS: %(version)s   Active rules: %(active_rules)d" % report)
    print("Overall grade: %(grade)s (%(grade_reason)s)" % report)
    print("Known vulnerabilities: " + vulnerability_count(report["vulnerabilities"]))
    print("Internet zones: " + (", ".join(report["internet_zones"]) or "none recognised"))
    for note in report["notes"]:
        print("NOTE: " + note)
    print("Findings: " + ", ".join("%d %s" % (sum(i["severity"] == s for i in report["items"]), s) for s in SEVERITIES) + "\n")
    print("FINDINGS (most serious first)\n")
    for i in report["items"]:
        label = i["severity"].upper()
        if use_color:
            label = "\033[%sm%s\033[0m" % (colors[i["severity"]], label)
        print("%s [%s] %s\n  Where:  %s\n  Why:    %s\n  Fix in: Step %d\n" % (
            i["id"], label, clean(i["title"]), clean(i["where"]), i["why"], i["step"]))
    if report["plan"]:
        print("STEPS TO FIX\n" + BEFORE + "\n")
    for step in report["plan"]:
        print("=== Step %d: %s ===\nWhere: %s\nHow:   %s\n" % (step["step"], step["title"], step["where"], step["how"]))
        for i in (i for i in report["items"] if i["step"] == step["step"]):
            named = " (%s)" % clean(i["where"]) if "'" in i["where"] else ""  # say which rule or profile
            print("  %s %s%s\n    %s" % (i["id"], clean(i["title"]), named, " ".join(filter(None, (i["action"], i["note"])))))
        print("\nThen:  %s\n" % step["check"])
    if report["vulnerabilities"]:
        known = report["vulnerabilities"]
        print("KNOWN VULNERABILITIES (%d advisories compared, data from %s)\n" % (known["compared"], known["data_date"]))
        for v in known["items"]:
            print("%s [%s] %s\n  %s %s\n  Fixed in: %s\n" % (
                clean(v["id"]), v["severity"].upper(), clean(v["title"]), "Affected." if v["status"] == "affected" else "To check.",
                clean(v["reason"]), clean(v["fixed_in"]) or "see the advisory"))
    for heading, lines in (("ALREADY IN PLACE", report["in_place"]), ("CHECK BY HAND (a config file can't show these)", report["manual_checks"])):
        if lines:
            print(heading + "\n" + "\n".join("  - " + clean(line) for line in lines) + "\n")
    for line in CLOSING:
        print(line)


def shorten(text, limit=300):
    return text if len(text) <= limit else text[:limit].rsplit(" ", 1)[0] + " ..."


def csv_report(report):
    """The findings and their fixes, one row each, for Excel or another spreadsheet."""
    def cell(value):
        # A name starting with one of these would run as a formula when the file is opened.
        return "'" + value if value[:1] in ("=", "+", "-", "@") else value
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(["ID", "Severity", "Finding", "Where", "Why", "Action to resolve", "Step", "Note", "Done"])
    names = {step["step"]: "%d. %s" % (step["step"], step["title"]) for step in report["plan"]}
    for i in report["items"]:
        writer.writerow([cell(v) for v in (i["id"], i["severity"].capitalize(), i["title"], i["where"], i["why"], i["action"],
                                           names[i["step"]], i["note"], "")])
    return out.getvalue().encode("utf-8-sig")  # the marker tells Excel the text is UTF-8


def vulnerability_count(known):
    if not known:
        return "Not checked"
    affected = sum(v["status"] == "affected" for v in known["items"])
    return "%d affected, %d to check" % (affected, len(known["items"]) - affected)


def vulnerability_section(known, colors, light):
    if not known:
        return "", "", []
    rows = []
    for status, title, line in (("affected", "Affected", "The version is vulnerable, and no setting in this config rules it out."),
                                ("check", "To check", "The version is vulnerable, but only with certain settings. Look these up on the firewall.")):
        group = [v for v in known["items"] if v["status"] == status]
        if group:
            rows.append({"title": "%s: %d" % (title, len(group)), "lines": [line]})
        for v in group:
            until = [("Until then, block Threat ID " + clean(v["signature"]), "ink3", False)] if v["signature"] else []
            rows.append([[(clean(v["id"]), "ink", True), (v["published"], "ink3", False)],
                         [(v["severity"].capitalize(), "ink" if light else colors[v["severity"]], False), (str(v["score"] or ""), "ink3", False)],
                         [(clean(v["title"]), "ink2", False)], [(shorten(clean(v["reason"])), "ink2", False)],
                         [(clean(v["fixed_in"]) or "See advisory", "ink", True)] + until])
    intro = "PAN-OS %s compared with %d Palo Alto Networks advisories (data from %s). " % (known["version"], known["compared"], known["data_date"])
    if known["upgrade_to"]:
        left = known["left_after_upgrade"]
        intro += "Upgrading to %s %s. " % (known["upgrade_to"], "clears all of them" if not left else "leaves %d to check" % left)
    intro += "Details for each: security.paloaltonetworks.com/ followed by the ID."
    return ("Known vulnerabilities", intro, [{"columns": [("Advisory", 92), ("Severity", 54), ("What it is", 142), ("Why it applies", 138),
                                                          ("Fixed in", 98)], "rows": rows}] if rows else ["None found for this version."])


def pdf_report(report, light=False):
    colors = {"critical": "red", "high": "orange", "medium": "yellow", "low": "gray", "info": "dim"}
    items = report["items"]
    grade_color = {"A": "green", "B": "green", "C": "yellow", "D": "orange", "F": "red"}[report["grade"]]
    def severity(i):
        return [(i["severity"].capitalize(), "ink" if light else colors[i["severity"]], False)]
    findings = {"columns": [("ID", 62), ("Severity", 54), ("Finding", 178), ("Why it matters", 180), ("Fix in", 50)],
                "rows": [[[(i["id"], "ink", True)], severity(i), [(i["title"], "ink", True), (shorten(i["where"]), "ink3", False)],
                          [(i["why"], "ink2", False)], [("Step %d" % i["step"], "ink", False)]] for i in items]}
    rows = []
    for step in report["plan"]:
        rows.append({"title": "Step %d: %s" % (step["step"], step["title"]),
                     "lines": ["Where: " + step["where"], "How: " + step["how"], "Then: " + step["check"]]})
        rows += [[[(i["id"], "ink", True)], severity(i),
                  [(i["title"], "ink", True)] + ([(shorten(i["where"]), "ink3", False)] if "'" in i["where"] else []),
                  [(i["action"], "ink2", False)] + ([(i["note"], "ink3", False)] if i["note"] else [])]
                 for i in items if i["step"] == step["step"]]
    fixes = {"columns": [("Fixes", 62), ("Severity", 54), ("Finding", 158), ("What to do", 250)], "rows": rows}
    return report_pdf.build(
        app="PAN-OS Config Audit", icon="audit", title="Security audit report",
        grade=(report["grade"], grade_color, report["grade_reason"]),
        facts=[("Firewall", report["hostname"]), ("PAN-OS version", report["version"]), ("Active rules", str(report["active_rules"])),
               ("Known vulnerabilities", vulnerability_count(report["vulnerabilities"])),
               ("Internet zones", ", ".join(report["internet_zones"]) or "none recognised"),
               ("Created", datetime.now().strftime("%Y-%m-%d %H:%M"))],
        tiles=[(s.capitalize(), sum(i["severity"] == s for i in items), colors[s]) for s in SEVERITIES],
        notes=report["notes"] + [" ".join(CLOSING)],
        sections=[("Findings", "Most serious first. How the grade works: " + plan.GRADES, [findings] if items else []),
                  ("Steps to fix", "Each step groups the findings you can fix in one visit. Work from top to bottom. " + BEFORE, [fixes] if items else []),
                  vulnerability_section(report["vulnerabilities"], colors, light),
                  ("Already in place", "", report["in_place"]),
                  ("Check by hand", "A config file can't show these.", report["manual_checks"], True)], light=light)


def main():
    parser = argparse.ArgumentParser(description="Read-only security audit of a PAN-OS firewall configuration.")
    parser.add_argument("config", nargs="?", help="exported config file (XML)")
    parser.add_argument("--host", help="read the running config from this firewall instead")
    parser.add_argument("--user", help="sign in as this admin instead of using an API key")
    parser.add_argument("--fingerprint", help="SHA-256 fingerprint of the firewall's self-signed certificate")
    parser.add_argument("--internet-zone", action="append", metavar="ZONE", help="zone facing the internet (repeatable; default: detected)")
    parser.add_argument("--licenses", metavar="FILE", help="saved output of the CLI command: request license info")
    parser.add_argument("--offline", action="store_true", help="don't download the public advisory list, and skip the vulnerability check")
    parser.add_argument("--vulns", action="store_true", help=argparse.SUPPRESS)  # older name: the check now always runs
    parser.add_argument("--vuln-data", metavar="FOLDER", help="use this copy of the advisory data instead of downloading it")
    parser.add_argument("--panos", metavar="VERSION", help="exact version from the Dashboard, such as 11.1.4-h7")
    parser.add_argument("--model", help="firewall model, such as PA-440")
    parser.add_argument("--json", action="store_true", help="print JSON")
    parser.add_argument("--pdf", metavar="FILE.pdf", help="also save a PDF report")
    parser.add_argument("--csv", metavar="FILE.csv", help="also save the findings and plan as a spreadsheet")
    parser.add_argument("--pdf-light", action="store_true", help="use a light background in the PDF, better for printing")
    args = parser.parse_args()
    if bool(args.config) == bool(args.host):
        parser.error("give either a config file or --host")
    if args.panos and not vulns.parse(args.panos):
        parser.error("--panos needs a full version, such as 11.1.4 or 11.1.4-h7")
    if args.pdf and not args.pdf.lower().endswith(".pdf"):
        parser.error("the --pdf file name must end in .pdf")
    if args.csv and not args.csv.lower().endswith(".csv"):
        parser.error("the --csv file name must end in .csv")
    licenses, info = None, None
    try:
        if args.host:
            key = get_key(args.host, args.user, args.fingerprint)
            root = fetch_config(args.host, key, args.fingerprint)
            licenses, info = fetch_extras(args.host, key, args.fingerprint)
        else:
            with open(args.config, "rb") as handle:
                root = parse_xml(handle.read())
        if args.licenses:
            with open(args.licenses, encoding="utf-8", errors="replace") as handle:
                licenses = licensing.from_text(handle.read())
            if not licenses:
                raise AuditError("No licenses found in %s. Save the output of: request license info" % args.licenses)
        advisories = None
        if args.vuln_data or not args.offline:
            if not args.vuln_data:
                print("Downloading the public advisory list (nothing about your firewall is sent)...", file=sys.stderr)
            try:
                advisories = vulns.load(args.vuln_data)
            except (OSError, ValueError) as exc:
                print("WARNING: could not get the advisory list, so known vulnerabilities were NOT checked: %s" % exc, file=sys.stderr)
        report = audit(root, args.internet_zone, licenses, info, advisories, args.panos, args.model)
    except (AuditError, OSError) as exc:
        print("Error: %s" % exc, file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print_report(report)
    if args.pdf:
        try:
            report_pdf.write_private(args.pdf, pdf_report(report, args.pdf_light))
        except OSError as exc:
            print("Could not save the PDF: %s" % exc, file=sys.stderr)
            return 2
        print("Saved PDF report: " + args.pdf, file=sys.stderr)
    if args.csv:
        try:
            report_pdf.write_private(args.csv, csv_report(report))
        except OSError as exc:
            print("Could not save the spreadsheet: %s" % exc, file=sys.stderr)
            return 2
        print("Saved spreadsheet: " + args.csv, file=sys.stderr)
    # 1 when something serious was found, so it can fail a scheduled job.
    return 1 if report["serious_findings"] else 0


if __name__ == "__main__":
    sys.exit(main())
