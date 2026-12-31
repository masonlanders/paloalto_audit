"""Recommendations beyond the rule checks: hardening, features not in use, and cleanup.

Findings in audit.py are mistakes. These are suggestions, each based on something the config shows.
"""
import licensing

FIRST, WORTH, OPTIONAL = "do first", "worth doing", "optional"
PRIORITIES = [FIRST, WORTH, OPTIONAL]
PROFILE_TYPES = {"virus": "Antivirus", "spyware": "Anti-Spyware", "vulnerability": "Vulnerability Protection",
                 "url-filtering": "URL Filtering", "file-blocking": "File Blocking", "wildfire-analysis": "WildFire Analysis"}
BAD_URLS = ["malware", "phishing", "command-and-control", "ransomware", "grayware"]
BUILT_IN_LISTS = {"panw-known-ip-list", "panw-highrisk-ip-list", "panw-bulletproof-ip-list", "panw-torexit-ip-list"}
MANUAL_CHECKS = [
    ("KEY", "Change the default master key (Device > Master Key and Diagnostics). Store the new key safely and note when it expires: losing it can mean a factory reset."),
    ("LICENSES", "Check that your subscriptions are active (Device > Licenses). Profiles without a current subscription protect less than they appear to."),
    ("UPDATES", "Check that content updates are really installing (Device > Dynamic Updates), not only scheduled."),
    ("UNUSED", "Look for rules that are never used (Policies > Security > Policy Optimizer) and remove them."),
    ("BACKUP", "Keep a recent config export somewhere other than the firewall, stored like a password."),
    ("TEST", "Test from the network that blocks really work: https://paloredteam.masonlanders.com"),
]


def value(node, path):
    return (node.findtext(path) or "").strip() if node is not None else ""


def names(node, path):
    return {(m.text or "").strip() for m in node.findall(path)}


def some(items, limit=6):
    items = sorted(items)
    return ", ".join(items[:limit]) + (" and %d more" % (len(items) - limit) if len(items) > limit else "")


def recommend(root, device, internet, rules, out, licenses=None):
    """rules: active audit.Rule objects. out: findings to add license problems to. Returns (recommendations, things already in place)."""
    recs, good = [], []

    def add(code, priority, area, title, seen, why, how):
        recs.append({"id": code, "priority": priority, "area": area, "title": title, "seen": seen, "why": why, "how": how})

    system = device.find("deviceconfig/system")
    management = device.find("deviceconfig/setting/management")
    allows = [r for r in rules if r.action == "allow"]
    denies = [r for r in rules if r.action != "allow"]
    outbound = [r for r in allows if "any" in r.dst_zones or internet & set(r.dst_zones)]
    vsys_list = device.findall("vsys/entry")
    scopes = vsys_list + ([root.find("shared")] if root.find("shared") is not None else [])

    def definitions(path):
        return {(e.get("name") or ""): e for scope in reversed(scopes) for e in scope.findall(path + "/entry")}

    # ---------- admin access and system ----------
    users = root.findall("mgt-config/users/entry")
    if users and not value(system, "authentication-profile") and not all(
            value(u, "authentication-profile") or value(u, "client-certificate-only") == "yes" for u in users):
        add("ADMIN-MFA", FIRST, "Admin access", "Add a second step to admin sign-in",
            "At least one admin account signs in with only a local password.",
            "One guessed or stolen password is enough to take over the firewall.",
            "Use an authentication profile backed by SAML or RADIUS with multi-factor sign-in, or client certificates. "
            "Keep one local account with a long, unique password for emergencies.")
    idle = value(management, "idle-timeout")
    if not idle.isdigit() or int(idle) == 0 or int(idle) > 15:
        add("ADMIN-TIMEOUT", WORTH, "Admin access", "Sign idle admins out sooner",
            "Idle timeout is %s." % ("not set, so the default applies" if not idle else "off" if idle == "0" else idle + " minutes"),
            "A forgotten browser tab stays signed in to the firewall.",
            "Device > Setup > Management > Authentication Settings: set Idle Timeout to 10 or 15 minutes.")
    else:
        good.append("Idle admins are signed out after %s minutes." % idle)
    if value(management, "admin-lockout/failed-attempts") in ("", "0"):
        add("ADMIN-LOCKOUT", WORTH, "Admin access", "Lock accounts after failed sign-ins",
            "No limit on failed attempts is set in the management settings.",
            "Without a limit, someone on the network can keep guessing passwords.",
            "Device > Setup > Management > Authentication Settings: set Failed Attempts to about 5 and Lockout Time to about "
            "30 minutes. Don't use a lockout time of 0, which locks the account until another admin unlocks it.")
    else:
        good.append("Admin accounts lock after repeated failed sign-ins.")
    if not value(system, "ssl-tls-service-profile"):
        add("ADMIN-CERT", OPTIONAL, "Admin access", "Use your own certificate for the admin page",
            "No SSL/TLS service profile is assigned to the management interface.",
            "Browser warnings on the default certificate teach you to click past them, which would hide a real attack.",
            "Create or import a certificate your computers trust, add an SSL/TLS service profile with TLS 1.2 as the minimum, "
            "and select it in Device > Setup > Management > General Settings.")
    if system is not None and system.find("permitted-ip/entry") is not None:
        good.append("The management port only accepts listed addresses.")
    if not value(system, "ntp-servers/primary-ntp-server/ntp-server-address"):
        add("SYSTEM-NTP", WORTH, "System", "Set time servers", "No NTP server is configured.",
            "If the clock drifts, logs can't be matched to other devices, and certificates and schedules can misbehave.",
            "Device > Setup > Services > NTP: add a primary and a secondary server.")
    else:
        good.append("The clock is synced with NTP.")

    # ---------- alerts and updates ----------
    if root.find(".//log-settings/system/match-list/entry") is None:
        add("ALERT-SYSTEM", WORTH, "Alerts", "Get told when something important happens",
            "System logs aren't sent anywhere.",
            "Failed admin sign-ins, failed updates and hardware problems go unnoticed unless you happen to look.",
            "Create an email or syslog server profile, then use it in Device > Log Settings for System (high and critical) "
            "and Configuration logs.")
    if device.find("deviceconfig/system/update-schedule/threats/recurring") is not None:
        actions = {(a.text or "").strip() for a in device.findall("deviceconfig/system/update-schedule/threats/recurring/*/action")}
        if "download-only" in actions:
            add("UPDATE-INSTALL", FIRST, "Updates", "Install threat updates automatically", "Apps & Threats updates download but don't install.",
                "New protections do nothing until someone installs them.",
                "Device > Dynamic Updates: change the Applications and Threats schedule to download-and-install.")
        else:
            good.append("Apps & Threats updates are scheduled.")
    missing = [label for tag, label in (("anti-virus", "Antivirus"), ("wildfire", "WildFire"))
               if system is None or system.find("update-schedule/%s/recurring" % tag) is None]
    if missing:
        add("UPDATE-SCHEDULE", WORTH, "Updates", "Schedule %s updates" % " and ".join(missing), "No schedule is set for: %s." % ", ".join(missing),
            "New malware signatures come out daily for Antivirus and far more often for WildFire.",
            "Device > Dynamic Updates: set Antivirus to install daily, and WildFire to real-time or the shortest interval "
            "offered. Each needs its subscription.")

    # ---------- threat protection ----------
    groups = definitions("profile-group")
    used = {t: set() for t in PROFILE_TYPES}
    gaps, readable, unreadable = set(), 0, 0
    for rule in allows:
        if not rule.has_profiles:
            continue
        group_names = [g for g in names(rule.entry, "profile-setting/group/member") if g in groups]
        sources = [groups[g] for g in group_names] or rule.entry.findall("profile-setting/profiles")
        readable += bool(sources)
        unreadable += not sources
        for tag in PROFILE_TYPES:
            found = set().union(*(names(s, tag + "/member") for s in sources)) - {"", "none", "None"} if sources else set()
            used[tag] |= found
            if sources and not found:
                gaps.add(tag)
    if gaps:
        add("PROFILE-GAPS", WORTH, "Threat protection", "Fill the gaps in your security profiles",
            "Some rules with profiles have no: %s." % ", ".join(PROFILE_TYPES[t] for t in PROFILE_TYPES if t in gaps),
            "Each profile stops a different stage of an attack, so a missing one leaves that stage unchecked.",
            "Objects > Security Profile Groups: add the missing types to the groups you use. Some need a subscription.")
    elif readable and not unreadable:
        good.append("Every rule with security profiles uses all six main types.")
    basic = [PROFILE_TYPES[t] for t in ("spyware", "vulnerability") if "default" in used[t]]
    if basic:
        add("PROFILE-STRICT", WORTH, "Threat protection", "Move up from the default profiles", "The built-in 'default' profile is used for: %s." % ", ".join(basic),
            "The default profiles alert on some threats that the strict ones block.",
            "Clone the built-in 'strict' profile, use the copy in your group, and watch the Threat log for false alarms for a week.")
    if "default" not in groups:
        add("PROFILE-DEFAULT", OPTIONAL, "Threat protection", "Protect new rules automatically", "No security profile group is named 'default'.",
            "A group with exactly that name is attached to every new rule, so you can't forget it.",
            "Create or clone a security profile group and name it: default")
    spyware = definitions("profiles/spyware")
    if outbound and not any(spyware[n].find(".//sinkhole") is not None for n in used["spyware"] if n in spyware):
        add("DNS-SINKHOLE", WORTH, "Threat protection", "Set up a DNS sinkhole",
            "No custom Anti-Spyware profile with a sinkhole is used by your rules. A built-in profile's settings can't be seen in the config.",
            "A sinkhole blocks lookups of malicious domains and shows which device in your home made them.",
            "In a custom Anti-Spyware profile, open DNS Policies and set the action for malicious domains to sinkhole. "
            "The DNS Security subscription adds much wider coverage.")
    urls = definitions("profiles/url-filtering")
    unblocked = {c for n in used["url-filtering"] if n in urls for c in BAD_URLS if c not in names(urls[n], "block/member")}
    if unblocked:
        add("URL-BLOCK", FIRST, "Threat protection", "Block dangerous website categories",
            "A URL Filtering profile in use doesn't block: %s." % ", ".join(c for c in BAD_URLS if c in unblocked),
            "These categories have almost no legitimate use and are how many infections start.",
            "Objects > Security Profiles > URL Filtering: set these categories to block.")
    referenced = {(n.text or "").strip() for n in root.iter() if n.text and not len(n)}
    if not any(BUILT_IN_LISTS & set(r.src + r.dst) for r in denies):
        add("BLOCK-LISTS", WORTH, "Threat protection", "Block known bad addresses", "No block rule uses Palo Alto's built-in address lists.",
            "They cover addresses used for attacks, and are updated for you.",
            "Add two rules at the top: block traffic from these lists, and block traffic to them. Use the known malicious, "
            "high-risk and bulletproof hosting lists under Objects > External Dynamic Lists. Needs Threat Prevention.")
    else:
        good.append("Block rules use Palo Alto's built-in lists of bad addresses.")
    unused_lists = {n for n in definitions("external-list") if n not in referenced}
    if unused_lists:
        add("LISTS-UNUSED", WORTH, "Threat protection", "Use or remove your external lists", "Nothing refers to: %s." % some(unused_lists),
            "A block list does nothing until a rule or profile uses it.",
            "Add each list to a block rule (IP lists) or a profile (domain and URL lists), or delete it.")

    if licenses:
        dns_used = any(spyware[n].find("botnet-domains/dns-security-categories/entry") is not None
                       for n in used["spyware"] if n in spyware)
        licensing.check(licenses, None if unreadable else {t for t in used if used[t]}, dns_used, out, add, good)

    # ---------- VPN and encryption ----------
    weak_crypto = {"des", "3des", "md5", "sha1", "group1", "group2", "group5"}
    ike = {(e.get("name") or ""): e for e in device.findall("network/ike/crypto-profiles/ike-crypto-profiles/entry")}
    ipsec = {(e.get("name") or ""): e for e in device.findall("network/ike/crypto-profiles/ipsec-crypto-profiles/entry")}
    in_use = [ike[n] for n in {(x.text or "").strip() for x in device.findall("network/ike/gateway/entry/protocol//ike-crypto-profile")} if n in ike]
    in_use += [ipsec[n] for n in {(x.text or "").strip() for x in device.findall("network/tunnel/ipsec//ipsec-crypto-profile")} if n in ipsec]
    weak_vpn = {(e.get("name") or ""): {(x.text or "").strip() for x in e.iter()} & weak_crypto for e in in_use}
    weak_vpn = {n: w for n, w in weak_vpn.items() if w}
    if weak_vpn:
        add("VPN-CRYPTO", FIRST, "VPN", "Remove weak encryption from site-to-site VPNs",
            "Weak options are allowed in: %s." % "; ".join("%s (%s)" % (n, some(w)) for n, w in sorted(weak_vpn.items())),
            "The other side can pick the weakest option you allow.",
            "Network > Network Profiles > IKE Crypto and IPSec Crypto: use AES-256, SHA-256 or better, and DH group 19 or 20. "
            "Change both ends together, or the tunnel will drop.")
    old_tls = {(e.get("name") or "") for scope in scopes for e in scope.findall("ssl-tls-service-profile/entry")
               if value(e, "protocol-settings/min-version") in ("tls1-0", "tls1-1")}
    if old_tls:
        add("TLS-OLD", WORTH, "Encryption", "Turn off old TLS versions", "TLS 1.0 or 1.1 is allowed in: %s." % some(old_tls),
            "These versions have known weaknesses and are no longer supported by browsers.",
            "Device > Certificate Management > SSL/TLS Service Profile: set Min Version to TLSv1.2 or higher.")
    if any(v.find("global-protect/global-protect-gateway/entry") is not None or
           v.find("global-protect/global-protect-portal/entry") is not None for v in vsys_list):
        add("VPN-GLOBALPROTECT", WORTH, "VPN", "Harden GlobalProtect", "A GlobalProtect portal or gateway is configured.",
            "It faces the internet, so it is the part of the firewall attackers see first.",
            "Require multi-factor sign-in or client certificates, turn off the portal's login page if you don't need it, allow only "
            "the countries you connect from, and attach a Vulnerability Protection profile to the rule that allows it. "
            "Keep PAN-OS patched: https://paloalto.masonlanders.com")

    # ---------- network ----------
    zones = {(z.get("name") or ""): z for v in vsys_list for z in v.findall("zone/entry")}
    protection = {(p.get("name") or ""): p for p in device.findall("network/profiles/zone-protection-profile/entry")}
    for name in sorted(internet & set(zones)):
        profile = protection.get(value(zones[name], "network/zone-protection-profile"))
        if profile is None:
            continue
        weak = []
        if value(profile, "flood/tcp-syn/enable") != "yes":
            weak.append("SYN flood protection")
        if profile.find("scan/entry") is None:
            weak.append("port scan detection")
        if value(profile, "discard-ip-spoof") != "yes":
            weak.append("spoofed address drops")
        if weak:
            add("ZONE-TUNE-" + name.upper().replace(" ", "-"), WORTH, "Network", "Strengthen zone protection on '%s'" % name, "Not turned on in its profile: %s." % ", ".join(weak),
                "The profile is attached, but these parts of it do nothing.",
                "Network > Network Profiles > Zone Protection: turn them on. Start with alert, then block once the levels look right.")
        else:
            good.append("Zone protection on '%s' covers floods, scans and spoofing." % name)
    exposed_ids = [n for n in internet & set(zones) if value(zones[n], "enable-user-identification") == "yes"]
    if exposed_ids:
        add("ZONE-USERID", FIRST, "Network", "Turn off User-ID on the internet zone", "User-ID is on for: %s." % some(exposed_ids),
            "The firewall may probe outside addresses to identify users, which can leak account details.",
            "Network > Zones: clear Enable User Identification on that zone.")
    inside = {n for n, z in zones.items() if n not in internet and z.find("network/layer3/member") is not None}
    if internet and len(inside) == 1:
        add("ZONE-SPLIT", FIRST, "Network", "Split your network into zones", "There is only one inside zone: %s." % some(inside),
            "A hacked camera or TV can reach your computers directly, and the firewall never sees it.",
            "Create separate VLANs and zones for trusted devices, smart home devices and guests. Then allow only what each needs.")
    elif len(inside) > 1:
        good.append("The inside network is split into %d zones." % len(inside))

    published = [r for v in vsys_list for r in v.findall("rulebase/nat/rules/entry") if value(r, "disabled") != "yes"
                 and (r.find("destination-translation") is not None or r.find("dynamic-destination-translation") is not None)
                 and (names(r, "from/member") & (internet | {"any"}))]
    if published:
        add("NAT-PUBLISHED", WORTH, "Network", "Review what you publish to the internet",
            "NAT rules that send internet traffic inside: %s." % some({r.get("name") or "" for r in published}),
            "Each one lets strangers reach a device in your home if a security rule also allows it.",
            "Remove any you don't need. Reach private services through GlobalProtect. For the rest, limit source countries, "
            "keep the device in its own zone, and add a DoS protection rule.")

    # ---------- visibility ----------
    decrypts = any(value(r, "action") == "decrypt" and value(r, "disabled") != "yes"
                   for v in vsys_list for r in v.findall("rulebase/decryption/rules/entry"))
    if outbound and not decrypts:
        add("DECRYPT-START", OPTIONAL, "Visibility", "Consider decrypting some web traffic", "No decryption rule is active.",
            "Most traffic is encrypted, so antivirus and file checks can't see inside it.",
            "Start with one computer you manage: install the firewall's CA certificate on it and decrypt low-risk categories. "
            "Leave out banking and health sites. Phones, smart home devices and some apps will break, so exclude them.")
    elif decrypts:
        good.append("Some traffic is decrypted for inspection.")
    bypass = {"quic", "dns-over-https", "dns-over-tls"}
    denied = {a for r in denies for a in r.apps}
    if any("any" in r.apps or bypass & set(r.apps) for r in outbound) and not bypass <= denied:
        add("BLOCK-BYPASS", OPTIONAL, "Visibility", "Block QUIC and encrypted DNS", "No block rule names all of: %s." % ", ".join(sorted(bypass)),
            "They can carry traffic around your web and DNS filtering. Browsers fall back to normal HTTPS.",
            "Above your outbound rules, add a rule that denies these applications. Allow your own resolver first if it uses encrypted DNS.")
    log_profiles = definitions("log-settings/profiles")
    if "default" not in log_profiles:
        add("LOG-DEFAULT", OPTIONAL, "Visibility", "Forward logs from new rules automatically", "No log forwarding profile is named 'default'.",
            "A profile with exactly that name is attached to every new rule.",
            "Objects > Log Forwarding: create or clone a profile and name it: default")

    # ---------- upkeep ----------
    undescribed = [r.name for r in rules if not value(r.entry, "description")]
    if undescribed:
        add("RULE-DESCRIBE", OPTIONAL, "Upkeep", "Write down why each rule exists", "%d of %d active rules have no description." % (len(undescribed), len(rules)),
            "In a year you won't remember which rules are safe to remove.",
            "Add a short description and date to each rule. Device > Setup > Management > Policy Rulebase Settings can require it.")
    elif rules:
        good.append("Every active rule has a description.")
    # Dynamic groups pick addresses by tag, so an address can be in use without being named anywhere.
    if not any(scope.find("address-group/entry/dynamic") is not None for scope in scopes):
        unused = {n for n in definitions("address") if n not in referenced}
        if unused:
            add("OBJECTS-UNUSED", OPTIONAL, "Upkeep", "Remove unused address objects", "%d not used anywhere: %s." % (len(unused), some(unused)),
                "Leftovers make it easier to pick the wrong object in a rule.", "Objects > Addresses: delete the ones you don't need.")

    recs.sort(key=lambda r: PRIORITIES.index(r["priority"]))
    return recs, good
