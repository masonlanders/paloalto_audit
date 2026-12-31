"""Numbers every item by severity and groups the fixes so each screen is visited once."""
import re

ORDER = ["critical", "high", "medium", "low", "info"]
# (title, where, how, check afterwards)
STEPS = {
    1: ("Close what is open to the internet", "Policies > Security, Policies > NAT and Network > Interfaces",
        "Commit this on its own. It removes a lot of risk with few changes.",
        "From a phone on mobile data, confirm these no longer open."),
    2: ("Upgrade PAN-OS", "Device > Software",
        "Export the config and read the release notes first. The firewall reboots, so pick a time when nobody needs the internet.",
        "Confirm the new version on the Dashboard, then check internet access and VPNs."),
    3: ("Sort out licenses and updates", "Device > Licenses and Device > Dynamic Updates",
        "Security profiles rely on these, so confirm they work before you count on a profile.",
        "Click Check Now in Dynamic Updates and confirm the newest version installs."),
    4: ("Lock down admin access and device settings", "Device tab",
        "Make all of these changes in one visit, then commit once. Add your own address before you limit who can connect.",
        "Stay signed in, and confirm you can sign in from a second browser before you close the first."),
    5: ("Build the protection profiles", "Objects tab and Network > Network Profiles",
        "Build all of these in one visit. If you already put built-in profiles on your rules, swap these in afterwards.",
        "Commit, then watch the Threat log for a few days for anything blocked by mistake."),
    6: ("Edit the security rules in one pass", "Policies > Security",
        "Open each rule once and fix everything listed for it, then commit once. If you haven't built your own profiles yet, use the built-in ones for now.",
        "Use the internet normally for a day, and look in the Traffic log for anything newly denied."),
    7: ("Change network and VPN settings", "Network tab",
        "Pick a quiet time, because these can briefly drop connections.",
        "Confirm every network and VPN tunnel is back up."),
    8: ("Bigger projects and cleanup", "Various",
        "These take longer. Take them one at a time, and let each one settle before the next.",
        "Export the config, run the audit again, and compare."),
    9: ("Look up the vulnerabilities that depend on your settings", "Known vulnerabilities page of this report",
        "Your version is on these advisories' lists, but the config can't show whether they apply.",
        "Note the ones you ruled out, so you can skip them next time."),
}
PREFIXES = [  # first match wins
    (1, ("MGMT-INTERNET", "RULE-INBOUND", "RULE-REMOTE", "DEFAULT-ALLOW", "NAT-PUBLISHED")),
    (9, ("VULN-CHECK",)),
    (2, ("VULN-", "VERSION-")),
    (8, ("RULE-DISABLED", "OBJECTS-", "DECRYPT-", "ZONE-SPLIT", "RULE-DESCRIBE")),
    (5, ("LICENSE-UNUSED", "PROFILE-", "DNS-", "URL-", "LOG-DEFAULT", "ZONE-PROTECT", "ZONE-TUNE")),
    (3, ("LICENSE-", "UPDATE-")),
    (4, ("MGMT-", "ADMIN-", "SYSTEM-", "ALERT-", "TLS-")),
    (6, ("RULE-", "DEFAULT-", "BLOCK-", "LISTS-")),
    (7, ("ZONE-", "VPN-")),
]


GRADES = ("A: no critical or high items, and 5 or fewer medium. B: no critical or high items. C: 1 to 3 high. "
          "D: 1 critical, or 4 or more high. F: 2 or more critical.")


def grade(items, vulnerabilities_checked):
    """Return (letter, reason). Low and info items don't count."""
    count = {s: sum(i["severity"] == s for i in items) for s in ORDER}
    critical, high, medium = count["critical"], count["high"], count["medium"]
    parts = ["%d %s" % (count[s], s) for s in ("critical", "high") if count[s]]
    reason = "%s item%s to fix" % (" and ".join(parts), "" if critical + high == 1 else "s")
    if critical or high:
        return ("F" if critical > 1 else "D" if critical or high > 3 else "C"), reason
    if not vulnerabilities_checked:
        return "B", "No critical or high items, but known vulnerabilities weren't checked"
    return ("B" if medium > 5 else "A"), "No critical or high items, and %d medium" % medium


def step_for(check, severity):
    if check == "RULE-ANY" and severity == "critical":
        return 1
    return next((step for step, starts in PREFIXES if check.startswith(starts)), 8)


def build(findings, recommendations):
    """Return (items, steps). Items run from most to least severe and are numbered in that order. Steps run by their
    most severe item, and steps that tie keep the order of STEPS."""
    items = [dict(check=f["check"], severity=f["severity"], title=f["title"], where=f["where"], why=f["why"], action=f["fix"])
             for f in findings]
    items += [dict(check=r["check"], severity=r["severity"], title=r["title"], where=r["seen"], why=r["why"], action=r["how"])
              for r in recommendations]
    items.sort(key=lambda i: ORDER.index(i["severity"]))
    grouped = {}
    for item in items:
        grouped.setdefault(step_for(item["check"], item["severity"]), []).append(item)
    keys = sorted(grouped, key=lambda k: (ORDER.index(grouped[k][0]["severity"]), k))
    items = [item for key in keys for item in grouped[key]]
    items.sort(key=lambda i: ORDER.index(i["severity"]))  # items that tie stay in step order
    for number, item in enumerate(items, 1):
        item["id"] = "PAN-ID-%02d" % number
    exposed = {i["where"]: i["id"] for i in grouped.get(1, []) if ", rule '" in i["where"]}
    steps = []
    for number, key in enumerate(keys, 1):
        title, where, how, check = STEPS[key]
        members, by_rule = grouped[key], {}
        for item in members:
            rule = re.search(r"rule '(.*)'$", item["where"])
            if rule:
                by_rule.setdefault(rule.group(1), []).append(item)
        for item in members:
            item["step"] = number
            notes = []
            same = next((v for v in by_rule.values() if any(i is item for i in v)), [])
            same = [i["id"] for i in same if i is not item]
            if same:
                notes.append("Same rule as %s, so fix them together." % " and ".join(same))
            if key != 1 and item["where"] in exposed:
                notes.append("Not needed if you delete the rule for %s in step %d." % (exposed[item["where"]], keys.index(1) + 1))
            item["note"] = " ".join(notes)
        steps.append({"step": number, "title": title, "where": where, "how": how, "check": check,
                      "items": [i["id"] for i in members],
                      "by_rule": {name: [i["id"] for i in v] for name, v in by_rule.items() if len(v) > 1}})
    return items, steps
