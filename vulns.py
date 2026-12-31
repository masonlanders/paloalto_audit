"""Known vulnerabilities, using the data and matching rules of https://paloalto.masonlanders.com

A Python version of js/match.js from github.com/masonlanders/paloalto_vuln (firewalls only). If the rules change
there, change them here. advisory_features.json is that file's FEATURES table.
The advisory list is downloaded and compared on this computer, so nothing about the firewall is sent.
"""
import json
import os
import re
import urllib.request
from datetime import date, timedelta

SITE = "https://paloalto.masonlanders.com/data/"
LIMIT = 30 * 1024 * 1024
SEVERITY = {"CRITICAL": "critical", "HIGH": "high", "MEDIUM": "medium", "LOW": "low"}
RANK = ["critical", "high", "medium", "low", "info"]
OPEN = ("affected", "conditional", "unknown")


def compile_js(pair):
    return re.compile(pair[0], re.I if pair and "i" in pair[1] else 0) if pair else None


with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "advisory_features.json"), encoding="utf-8") as _handle:
    FEATURES = [dict(f, re=compile_js(f["re"]), skip=compile_js(f.get("skip")), neg=compile_js(f.get("neg"))) for f in json.load(_handle)]


def load(folder=None):
    """Return (advisories data, release branches), from a folder or the website."""
    def read(name):
        if folder:
            with open(os.path.join(folder, name), "rb") as handle:
                return json.loads(handle.read(LIMIT))
        request = urllib.request.Request(SITE + name, headers={"User-Agent": "panos-config-audit"})
        with urllib.request.urlopen(request, timeout=30) as response:
            return json.loads(response.read(LIMIT))
    data = read("advisories.json")
    if not isinstance(data.get("advisories"), list) or not data["advisories"]:
        raise ValueError("the advisory list is empty")
    return data, read("releases.json").get("branches", [])


# ---------- versions ----------

def parse(text):
    """(major, minor, patch, hotfix), or None."""
    m = re.match(r"(\d+)\.(\d+)\.(\d+)(?:-h(\d+))?$", str(text or "").strip())
    return (int(m[1]), int(m[2]), int(m[3]), int(m[4] or 0)) if m else None


def fmt(v):
    return "%d.%d.%d" % v[:3] + ("-h%d" % v[3] if v[3] else "")


def branch(v):
    return "%d.%d" % v[:2]


def qualifier_applies(text, model):
    """True or False when the text names platforms, None when it names none. "model" means the model is needed."""
    found = re.findall(r"panorama|m-\d+|vm-series|cn-series|pa-\d+", text.lower())
    if not found:
        return None
    own = re.match(r"PA-(\d+)", model or "")
    for name in found:
        if name in ("vm-series", "cn-series") and (model or "").lower() == name:
            return True
        if name.startswith("pa-") and own and int(name[3:]) // 100 == int(own[1]) // 100:
            return True
    if not model and any(not re.match(r"panorama|m-", n) for n in found):
        return "model"
    return False


def eval_range(text, v, model, fixed=""):
    res = {"status": "unknown", "mismatch": False, "gp": False, "model": False}
    text = (text or "").strip()
    if not text:
        if re.match(r"all\b", fixed.strip(), re.I) or re.match(r"(>=\s*)?\d+\.\d+\.0$", fixed.strip()):
            res["status"] = "unaffected"
        return res
    clauses = [c.strip() for c in text.split(",") if c.strip()]
    uppers, lowers, every, none, parsed, skipped = [], [], False, False, 0, 0
    for c in clauses:
        on = re.search(r"\s(on|with)\s(.*)$", c, re.I)
        by_model = False
        if on:
            c = c[:on.start()].strip()
            if re.search("globalprotect", on[2], re.I):
                res["gp"] = True
            applies = qualifier_applies(on[2], model)
            if applies is False:
                if c.lower() != "none":
                    res["mismatch"] = True
                parsed += 1
                skipped += 1
                continue
            by_model = applies == "model"
        upper = re.match(r"(<=?)\s*(\S+)$", c)
        lower = re.match(r">=\s*(\S+)$", c)
        wild = re.match(r"(\d+)\.(\d+)\.\*$", c)
        named = re.match(r"(\d+\.\d+)\s+(all|none)$", c, re.I)
        if c.lower() == "all":
            every = True
        elif c.lower() == "none":
            none = True
        elif upper and parse(upper[2]):
            uppers.append((parse(upper[2]), upper[1] == "<="))
        elif lower and parse(lower[1]):
            lowers.append(parse(lower[1]))
        elif wild:
            every = every or v[:2] == (int(wild[1]), int(wild[2]))
        elif named:
            if named[1] == branch(v):
                every, none = every or named[2].lower() == "all", none or named[2].lower() == "none"
        elif parse(c):
            every = every or parse(c) == v
        else:
            continue
        parsed += 1
        res["model"] = res["model"] or by_model
    if not parsed:
        return res
    if skipped == len(clauses):
        res["status"] = "unaffected"
    elif every:
        res["status"] = "affected"
    elif lowers and all(v < low for low in lowers):
        res["status"] = "unaffected"
    elif uppers:
        fixed_here = any(u[:3] == v[:3] and (v > u if inclusive else v >= u) for u, inclusive in uppers)
        below = any(v <= u if inclusive else v < u for u, inclusive in uppers)
        res["status"] = "affected" if below and not fixed_here else "unaffected"
    elif none or res["mismatch"]:
        res["status"] = "unaffected"
    return res


# ---------- conditions in the advisory text ----------

GP_NEEDED = re.compile(
    r"(only|requires?|required|must|configured with|enabled|exposed if|impacted if|vulnerable if)[^.]{0,160}globalprotect\s+(portal|gateway)"
    r"|globalprotect\s+(portal|gateway)[^.]{0,80}(must be|is|are)\s+(enabled|configured)", re.I)
GP_ONE_OF = re.compile(r"(any|other) login interfaces?|(management|captive portal)[^.]{0,60}(or|and)[^.]{0,30}globalprotect", re.I)
OR_TEXT = re.compile(r"\beither\b|one or more of the following|any of the following|\bor\s*(\d+\.|\*)|\w,\s+or\s+\w", re.I)
AND_TEXT = re.compile(r"all of the following|all three of the following|both of the following", re.I)
STEPS_TEXT = re.compile(r"\b(To (check|verify|determine)|You (can|should) (verify|check|determine|find)|Follow these steps|"
                        r"Use the following steps|Navigate to)\b")


def needs_globalprotect(adv):
    text = adv.get("configuration") or adv.get("problem") or ""
    return bool(GP_NEEDED.search(text)) and not GP_ONE_OF.search(text)


def special_configuration(adv):
    text = (adv.get("configuration") or "").strip()
    return bool(text) and not re.search("no special configuration", text, re.I)


def condition_text(adv):
    text = adv.get("configuration") or ""
    steps = STEPS_TEXT.search(text)
    return text[:steps.start()] if steps and steps.start() > 40 else text


def features_for(adv):
    if not special_configuration(adv):
        return []
    text = condition_text(adv)
    needed = [f for f in FEATURES if f["re"].search(text) and not (f["skip"] and f["skip"].search(text))]
    implied = {f.get("implies") for f in needed}
    return [f for f in needed if f["key"] not in implied]


def resolve(adv, answers, out):
    """Settle a "depends on settings" advisory from what the config shows. Returns none, open or settled."""
    text, needed = condition_text(adv), features_for(adv)
    if not needed:
        return "none"

    def inverted(f):
        return bool(f["neg"] and f["neg"].search(text))

    def exposing(f):
        answer = answers.get(f["key"])
        return None if answer is None else answer != inverted(f)

    def label(fs):
        return ", ".join(f["label"] + (" turned off" if inverted(f) else "") for f in fs)

    off, on = [f for f in needed if exposing(f) is False], [f for f in needed if exposing(f) is True]
    either = bool(OR_TEXT.search(text)) and not AND_TEXT.search(text)
    if len(off) == len(needed) or (off and not either):
        out["status"], out["reason"] = "not-exposed", "Needs %s, which this config doesn't use." % label(off)
        return "settled"
    if len(on) == len(needed) or (either and on):
        out["status"], out["reason"] = "affected", "This config uses %s, which the advisory requires." % label(on)
        return "settled"
    unknown = [f for f in needed if exposing(f) is None]
    out["reason"] = ("You use %s. " % label(on) if on else "") + "Check: %s." % label(unknown)
    return "open"


def panorama_only(adv):
    result = None
    for line in re.split(r"(?<=\.)\s+|\n+", (adv.get("problem") or "") + "\n" + (adv.get("configuration") or "")):
        m = re.match(r"(.*?)\b(?:is|are) not (?:affected|impacted)\b(.*)$", line, re.I)
        if (m and re.search(r"\bPanorama\b", m[1]) and not re.search("firewall|PA-Series|VM-Series", m[1], re.I)
                and not re.search(r"\d+\.\d+", m[1]) and not re.search(r"\bby CVE-", m[2], re.I)):
            result = "firewall"
        if re.search(r"\b(?:applicable|applies)\s+(?:only\s+)?to\b", line, re.I) and re.search(r"\bonly\b", line, re.I):
            firewall = re.search("firewall|PA-Series|VM-Series|CN-Series", line, re.I)
            panorama = re.search(r"\bPanorama\b", line)
            if firewall and not panorama:
                result = result or "firewall"
            if panorama and not firewall:
                result = "panorama"
    return result == "panorama"


REACH = {
    "internet": "Attacks the admin page, which this config opens to the internet. Close that today.",
    "open": "Attacks the admin page, which any address that can reach the management port can open. Limit it to your admin devices.",
    "limited": "Attacks the admin page. This config limits it to listed addresses, which lowers the risk but doesn't fix it.",
}


def management_issue(adv):
    return bool(re.search(r"management (web )?interface", (adv.get("title") or "") + " " + (adv.get("problem") or "")[:600], re.I))


def signature(adv):
    """Threat Prevention signatures that block the attack, when the advisory lists them."""
    text = adv.get("workaround") or ""
    content = re.search(r"content versions?\s+(\d+(?:-\d+)?)", text, re.I)
    ids = re.search(r"Threat IDs?\s+([\d,\s and]+)", text, re.I)
    if not content or not ids:
        return ""
    return "%s (content %s or later)" % (re.sub(r"\s+and\s+", ", ", ids[1]).strip(" ,\n"), content[1])


# ---------- one advisory against one firewall ----------

def row_branch(row):
    m = re.match(r"PAN-OS(?:\s+Firewall)?\s+(\d+\.\d+)(?:\.\d+)?$", (row.get("product") or "").strip(), re.I)
    return m[1] if m else None


def fixed_builds(row):
    """[(version, is it still only planned)]"""
    found = [re.search(r">=?\s*(\d+\.\d+\.\d+(?:-h\d+)?)(\s*\(ETA[^)]*\))?", c) for c in ((row or {}).get("fixed") or "").split(",")]
    return [(parse(m[1]), bool(m[2])) for m in found if m]


def evaluate(adv, v, model, answers):
    """None when the advisory isn't about PAN-OS, else {status, reason, row}."""
    rows = [b for b in adv.get("branches") or [] if re.match(r"PAN-OS\b", (b.get("product") or "").strip())]
    if not rows:
        return None
    row = next((b for b in rows if row_branch(b) == branch(v)), None) or next(
        (b for b in rows if re.match(r"PAN-OS(\s+all)?$", b["product"].strip(), re.I)
         and ((b.get("affected") or "").strip() or (b.get("fixed") or "").strip())), None)
    out = {"status": "unknown", "reason": "", "row": row}
    listed = adv.get("affectedList") or []
    exact = [p for p in (parse(re.sub(r"^(PAN-OS|Panorama)\s+", "", s)) for s in listed) if p and p[:2] == v[:2]]
    ranged = eval_range(row.get("affected"), v, model, row.get("fixed") or "") if row else None
    known = bool(ranged) and ranged["status"] != "unknown"
    if exact:
        hit = v in exact
    elif "PAN-OS " + branch(v) in listed and not (known and row_branch(row) == branch(v)):
        out["reason"] = "The advisory doesn't say which builds are affected."
        return out
    elif known:
        hit = ranged["status"] == "affected"
    elif not row and any(row_branch(b) for b in rows):
        hit = False
    else:
        out["reason"] = "The advisory has no version data that can be compared."
        return out
    if not hit:
        out["status"] = "unaffected"
        return out
    out["status"], out["reason"] = "affected", "No particular setting is needed."
    if (ranged and ranged["mismatch"] and ranged["status"] != "affected") or panorama_only(adv):
        out["status"], out["reason"] = "not-exposed", "Only affects other platforms."
        return out
    needs_gp = bool(ranged and ranged["gp"]) or needs_globalprotect(adv)
    more = False
    if needs_gp:
        if answers.get("globalprotect") is False:
            out["status"], out["reason"] = "not-exposed", "Needs GlobalProtect, which isn't configured."
            return out
        out["reason"] = "Needs GlobalProtect, which is in use."
        more = bool(re.search(r"following conditions|all of the following|and\s*\n|\b2\.\s", adv.get("configuration") or "", re.I))
    elif special_configuration(adv):
        more = True
    if more:
        out["status"] = "conditional"
        out["reason"] = "Depends on settings described in the advisory."
        resolve(adv, answers, out)
    elif needs_gp and [f for f in features_for(adv) if f["key"] != "globalprotect"] and resolve(adv, answers, out) == "open":
        out["status"] = "conditional"
    if ranged and ranged["model"] and out["status"] == "affected":
        out["status"], out["reason"] = "conditional", "Affects only some models: %s. Add --model to settle it." % row["affected"].strip()
    return out


# ---------- what the config says about each feature ----------

def answers_from(root, device, used, managed):
    """True, False or None (can't tell) for each feature. used: profile types on rules, or None."""
    def has(path):
        return device.find(path) is not None

    def on(path):
        return any((n.text or "").strip() == "yes" for n in device.findall(path))

    def anywhere(tag):
        return root.find(".//%s/entry" % tag) is not None

    a = {
        "globalprotect": has("vsys/entry/global-protect/global-protect-portal/entry") or has("vsys/entry/global-protect/global-protect-gateway/entry"),
        "ipsec": has("network/ike/gateway/entry") or has("network/tunnel/ipsec/entry"),
        "authPortal": has("vsys/entry/captive-portal") and not any(
            (n.text or "").strip() == "no" for n in device.findall("vsys/entry/captive-portal/enable-captive-portal")),
        "userId": on("vsys/entry/zone/entry/enable-user-identification"),
        "tsa": anywhere("ts-agent"),
        "saml": anywhere("saml-idp"),
        "radius": anywhere("radius"),
        "scep": anywhere("scep"),
        "customRole": anywhere("admin-role"),
        "decryption": any((r.findtext("action") or "").strip() == "decrypt" and (r.findtext("disabled") or "").strip() != "yes"
                          for r in device.findall("vsys/entry/rulebase/decryption/rules/entry")),
        "urlFiltering": None if used is None else "url-filtering" in used,
        "wildfire": None if used is None else "wildfire-analysis" in used,
        "urlCustom": anywhere("custom-url-category") or anywhere("external-list"),
        "dnsProxy": has("network/dns-proxy/entry"),
        "ipv6": on("network/interface//ipv6/enabled"),
        "ospfv3": on("network//protocol/ospfv3/enable") or on("network//ospfv3/enable"),
        "bgp": on("network//bgp/enable"),
        "lldp": on("network/lldp/enable"),
        "telnet": any((n.text or "").strip() == "no" for n in device.findall("deviceconfig/system/service/disable-telnet"))
        or on("network/profiles/interface-management-profile/entry/telnet"),
        "logForwarding": root.find(".//log-settings//match-list/entry") is not None,
        "sysProxy": has("deviceconfig/system/secure-proxy-server"),
        "dynUpdates": True if has("deviceconfig/system/update-schedule/threats/recurring") else None,
    }
    for f in FEATURES:  # an option can't be in use when the feature it belongs to is off
        if f.get("implies") and a.get(f["implies"]) is False:
            a[f["key"]] = False
    if managed:  # settings pushed from Panorama may be missing from this config
        a = {k: v or None for k, v in a.items()}
    return a


# ---------- the check ----------

def check(data, releases, version, model, answers, out, today=None, reach=None):
    """Compare every advisory, add findings, and return a summary for the report.
    reach: who can open the admin page, "internet", "open" (any inside address) or "limited" (listed addresses)."""
    v = parse(version)
    if not v:
        raise ValueError("'%s' is not a full PAN-OS version such as 11.1.4-h7" % version)
    today = today or date.today()

    def still_open(target):
        found = []
        for adv in data["advisories"]:
            result = evaluate(adv, target, model, answers)
            if result and result["status"] in OPEN:
                found.append((adv, result))
        return found

    current, items, builds = still_open(v), [], {}
    for adv, result in current:
        later = sorted(b for b in fixed_builds(result["row"]) if b[0] > v)
        for build, planned in later:
            if build[:2] == v[:2] and not planned:
                builds[build] = True
        fix = next((b for b in later if b[0][:3] == v[:3]), later[0] if later else None)
        score = adv.get("threatScore") if adv.get("threatScore") is not None else adv.get("baseScore")
        if reach and management_issue(adv):
            result["reason"] = ("" if result["reason"].startswith("Depends on settings") else result["reason"] + " ") + REACH[reach]
        items.append({"id": adv["id"], "title": re.sub(r"^PAN-OS:\s*", "", (adv.get("title") or "").strip()),
                      "severity": SEVERITY.get(adv.get("severity"), "info"), "score": score, "published": (adv.get("published") or "")[:10],
                      "status": "affected" if result["status"] == "affected" else "check", "reason": result["reason"],
                      "fixed_in": fmt(fix[0]) + (" (planned)" if fix[1] else "") if fix else "", "signature": signature(adv),
                      "url": "https://security.paloaltonetworks.com/" + adv["id"]})
    items.sort(key=lambda i: (i["status"] != "affected", RANK.index(i["severity"]), -(i["score"] or 0)))

    # The newest build on this branch, or on the next supported branch when this one has ended.
    own = next((r for r in releases if r.get("branch") == branch(v)), None)
    alive = [r for r in releases if (r.get("eol") or "") >= today.isoformat() and parse(r.get("latest"))]
    # Only suggest moving to a branch with at least a year of support left.
    lasting = (today + timedelta(days=365)).isoformat()
    newer = sorted(parse(r["latest"]) for r in alive if parse(r["latest"])[:2] > v[:2] and r["eol"] >= lasting)
    target = parse(own["latest"]) if own in alive else (newer[0] if newer else None)
    target = target if target and target > v else None
    # The smallest move on this branch that clears as many as any other.
    left = {b: len(still_open(b)) for b in builds}
    smallest = min(left, key=lambda b: (left[b], b)) if left else None

    affected = [i for i in items if i["status"] == "affected"]
    summary = {"version": fmt(v), "model": model or "", "data_date": (data.get("generatedAt") or "")[:10], "compared": len(data["advisories"]),
               "items": items, "upgrade_to": fmt(target) if target else "", "smallest_upgrade": fmt(smallest) if smallest else "",
               "left_after_upgrade": len(still_open(target)) if target else None}
    if items:
        worst = affected or items
        counts = ", ".join("%d %s" % (n, s) for s in RANK for n in [sum(i["severity"] == s for i in worst)] if n)
        why = ("%s. The most serious is %s: %s." % (counts[0].upper() + counts[1:], worst[0]["id"], worst[0]["title"].rstrip("."))
               + (" Another %d depend on settings to check." % (len(items) - len(affected)) if affected and len(items) > len(affected) else ""))
        if target:
            how = "Upgrade to PAN-OS %s, the newest build on a supported branch%s." % (
                fmt(target), "" if summary["left_after_upgrade"] else ", which clears all of them")
            if smallest and smallest < target and target[:2] == v[:2]:
                how += " The smallest upgrade that clears the most is %s." % fmt(smallest)
        elif smallest:
            how = "Upgrade to PAN-OS %s, the lowest build that clears the most of them." % fmt(smallest)
        else:
            how = "No fixed build is listed yet. Follow the workarounds in each advisory."
        number = len(worst)
        noun = "%d known vulnerabilit%s" % (number, "y" if number == 1 else "ies")
        if affected:
            title = "%s affect%s PAN-OS %s" % (noun, "s" if number == 1 else "", fmt(v))
        else:
            title = "%s to check on PAN-OS %s" % (noun, fmt(v))
            better = target or smallest
            how = "Look up each one on the Known vulnerabilities page and compare it with your settings. If one applies, " + (
                "upgrade to PAN-OS %s, or follow" % fmt(better) if better else "follow") + " the workaround in its advisory."
        if affected:
            how += " Back up first, read the release notes, and plan for a reboot. See the Known vulnerabilities page."
        out.add(worst[0]["severity"] if affected else "medium", "VULN-UPGRADE" if affected else "VULN-CHECK", title,
                "Device > Software" if affected else "See the Known vulnerabilities page", why, how)
    if own and own.get("eol"):
        days = (date.fromisoformat(own["eol"]) - today).days
        if days <= 180:
            out.add("high" if days < 0 else "medium", "VERSION-EOL", "PAN-OS %s support %s %s" % (branch(v), "ended on" if days < 0 else "ends on", own["eol"]),
                    "Device > Software", "After that date the branch stops getting security fixes.",
                    "Plan a move to a newer branch your model supports%s." % (", such as " + branch(newer[0]) if newer else ""))
    return summary
