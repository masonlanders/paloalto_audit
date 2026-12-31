"""Subscription checks. A config file has no license data, so it comes from the API or from the saved
output of the CLI command "request license info"."""
import re
from datetime import date, datetime

SOON_DAYS = 60
WHERE = "Device > Licenses"
# family: (words in the license name, label, profile types that depend on it)
FAMILIES = {
    "THREAT": ("threat prevention", "Threat Prevention", ("virus", "spyware", "vulnerability")),
    "WILDFIRE": ("wildfire", "WildFire", ("wildfire-analysis",)),
    "URL": ("url filtering", "URL Filtering", ("url-filtering",)),
    "DNS": ("dns security", "DNS Security", ()),
}


def parse_day(text):
    for style in ("%B %d, %Y", "%b %d, %Y", "%Y-%m-%d", "%Y/%m/%d"):
        try:
            return datetime.strptime(text.strip(), style).date()
        except ValueError:
            pass
    return None


def from_xml(root):
    return [entry(e.findtext("feature"), e.findtext("expires"), e.findtext("expired"))
            for e in root.iter("entry") if (e.findtext("feature") or "").strip()]


def from_text(text):
    found = []
    for block in re.split(r"(?im)^\s*Feature:", text)[1:]:
        def field(name):
            match = re.search(r"(?im)^\s*%s:[ \t]*(.*)$" % name, block)
            return match.group(1) if match else ""
        found.append(entry(block.split("\n", 1)[0], field("Expires"), field(r"Expired\?")))
    return found


def entry(feature, expires, expired):
    name = "".join(c for c in (feature or "") if c.isprintable()).strip()
    family = next((k for k, v in FAMILIES.items() if v[0] in name.lower()), None)
    return {"feature": name, "family": family, "expires": parse_day(expires or ""),
            "expired": (expired or "").strip().lower() == "yes"}


def check(licenses, used, dns_used, out, add, good, today=None):
    """used: profile types on active rules, or None when that could not be worked out."""
    today = today or date.today()
    active, lapsed = {}, {}
    for item in licenses:
        ended = item["expired"] or (item["expires"] is not None and item["expires"] < today)
        key = item["family"] or re.sub(r"[^A-Z0-9]+", "-", item["feature"].upper()).strip("-")
        side = lapsed if ended else active
        # Several licenses can cover the same thing, so keep the one that lasts longest.
        if key not in side or (item["expires"] or date.max) > (side[key]["expires"] or date.max):
            side[key] = item
    for key, item in sorted(lapsed.items()):
        if key in active:
            continue
        when = " on %s" % item["expires"] if item["expires"] else ""
        out.add("high" if key in FAMILIES else "medium", "LICENSE-EXPIRED-" + key, "License expired: " + item["feature"], WHERE,
                "It ended%s. New protections, updates or support that depend on it have stopped, even if the settings still look right." % when,
                "Renew it, then use Retrieve license keys from license server. If you don't plan to renew, remove the settings that rely on it.")
    for key, item in sorted(active.items()):
        if item["expires"] and (item["expires"] - today).days <= SOON_DAYS:
            out.add("medium", "LICENSE-SOON-" + key, "License expires soon: " + item["feature"], WHERE,
                    "It ends on %s, in %d days." % (item["expires"], (item["expires"] - today).days),
                    "Start the renewal now so protection doesn't lapse.")
    if used is not None:
        for key, (_, label, types) in FAMILIES.items():
            in_use = dns_used if key == "DNS" else bool(set(types) & used)
            if key in active and not in_use:
                how = ("In your Anti-Spyware profile, open DNS Policies and set the DNS Security categories to sinkhole."
                       if key == "DNS" else "Add the matching profile to the security profile group used by your allow rules.")
                add("LICENSE-UNUSED-" + key, "do first", "Licensing", "Use the %s subscription you already have" % label,
                    "The license is active, but no rule uses it.", "You are paying for protection that isn't doing anything.", how)
            if types and in_use and key not in active and key not in lapsed:
                out.add("medium", "LICENSE-MISSING-" + key, "Profiles in use without a %s license" % label, WHERE,
                        "The profiles are attached to rules, but much of what they do depends on this subscription.",
                        "Add the subscription, or don't count on those profiles for protection.")
    if active and not any(k not in active for k in lapsed):
        good.append("No license has expired.")
