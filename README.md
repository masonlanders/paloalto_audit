# PAN-OS Config Audit

**<https://paloaudit.masonlanders.com>**

Built by [Mason Landers](https://masonlanders.com), network security engineer.

A read-only script that finds risky rules and settings in a Palo Alto Networks firewall configuration and explains how to fix them. It runs on your own computer and needs only Python 3.9 or newer.

Not affiliated with Palo Alto Networks.

## Try it

```sh
git clone https://github.com/masonlanders/paloalto_audit.git
cd paloalto_audit
python3 audit.py sample/config.xml
```

The sample is a made-up firewall with deliberate mistakes.

See a [sample PDF report](https://paloaudit.masonlanders.com/sample-report.pdf).

## Audit your firewall

**From a file.** In the web interface: Device > Setup > Operations > Export named configuration snapshot > `running-config.xml`.

```sh
python3 audit.py running-config.xml
```

**Over the API.** Create an admin with the built-in **Superuser (read-only)** role.

```sh
python3 audit.py --host 192.168.1.1 --user audit --fingerprint <sha256>
```

`--fingerprint` is for self-signed certificates. Without it, the script stops before sending anything and shows how to get the value. To use an API key, set `PANOS_API_KEY` and leave out `--user`.

| Option | Use |
|---|---|
| `--internet-zone ZONE` | Name the internet-facing zone if it isn't detected (repeatable) |
| `--offline` | Skip the vulnerability check. Without it, the script downloads the public advisory list from [PAN-OS Advisory Check](https://paloalto.masonlanders.com) and compares it on your computer. Nothing about your firewall is sent |
| `--panos VERSION` | Exact version from the Dashboard, such as `11.1.4-h7`. An exported config may leave out the hotfix |
| `--model MODEL` | Firewall model, such as `PA-440`, for advisories that affect only some models |
| `--vuln-data FOLDER` | Use a local copy of the advisory data (the `data` folder of [paloalto_vuln](https://github.com/masonlanders/paloalto_vuln)) |
| `--licenses FILE` | Saved output of the CLI command `request license info`, to check licenses with an exported config. `--host` reads them itself |
| `--json` | JSON output |
| `--pdf FILE.pdf` | Also save a PDF report styled like the website |
| `--csv FILE.csv` | Also save the findings and fixes as a spreadsheet that opens in Excel |
| `--pdf-light` | Light background in the PDF, better for printing |

Exit code: `0` no serious mistakes, `1` at least one critical or high mistake (suggestions don't count), `2` the audit could not run.

## What's in the report

- **Overall grade:** a letter on the cover, set by the most serious items left to fix. Low items don't count, and the best grade without the vulnerability check is a B. An A means few common mistakes were found, not that the firewall is secure.

  | Grade | Items left |
  |---|---|
  | A | No critical or high, and 5 or fewer medium |
  | B | No critical or high |
  | C | 1 to 3 high |
  | D | 1 critical, or 4 or more high |
  | F | 2 or more critical |

- **Findings:** every item from critical to low, with an ID, severity, why it matters and the step that fixes it. IDs run from `PAN-ID-01` in that order.
- **Steps to fix:** the same IDs grouped into the fewest steps, starting with the step that has the most severe item. Each step says what to do and what to check afterwards.
- **Known vulnerabilities:** each advisory that applies, why, and the build that fixes it.
- **Already in place** and **Check by hand:** good practice found, and things a config file can't show.

IDs are numbered fresh on each run, so finish working from one report before you create the next.

## Use it safely

- **You don't have to take our word for it.** [All of the code is public](https://github.com/masonlanders/paloalto_audit), so you can read exactly what it does before you run it. It's plain Python with nothing else to install.
- **Not sure about running an audit tool? Run it offline.** Copy the repo and your config file to a virtual machine, turn off its internet access, and run the audit there. See [Run it offline](#run-it-offline).
- **Audit only firewalls you own** or have written permission to review.
- **Treat the config file like a password.** It holds password hashes, keys and your network layout. Don't email it, upload it or commit it to Git, and delete it when you're done.
- **Use a separate read-only admin account.** It can still read the whole config, so delete the account or change its password when you finish. Never use your main admin login.
- **Don't open the management port to the internet** to run this. Run it from inside your network.
- **Check the certificate fingerprint** over a connection you trust before using `--fingerprint`. That is what stops someone in the middle from collecting your key.
- **Reports are sensitive too.** They list your weak spots. Remove names before posting one in an issue.
- **Back up before fixing anything.** Save a named config snapshot, change one thing at a time, and use a commit description. Be careful with management access: you can lock yourself out.

## Run it offline

While the VM is still online, download the tool and the vulnerability list:

```sh
git clone https://github.com/masonlanders/paloalto_audit.git
git clone https://github.com/masonlanders/paloalto_vuln.git
```

Copy your config file into the `paloalto_audit` folder and turn off the VM's network. Then run the audit:

```sh
cd paloalto_audit
python3 audit.py running-config.xml --vuln-data ../paloalto_vuln/data --pdf report.pdf
```

Delete the VM, or at least the config file, when you're done.

## Limits

It looks for common mistakes and can't prove a firewall is secure. It looks at only the main settings in VPN, NAT, decryption and security profiles. Panorama configs aren't supported, and rules pushed from Panorama may be missing. To test the firewall from the network, use the [PAN-OS Red Team Check](https://github.com/masonlanders/paloalto_redteam).

## Development

`report_pdf.py` is shared by both projects. Keep the two copies identical.

```sh
python3 -m unittest discover -s tests
```

Rule and setting checks are in `audit.py`, and recommendations are in `hardening.py`, license checks are in `licensing.py`, and the numbering and steps are in `plan.py`. Give each new check a step in `plan.py`.

`vulns.py` is a Python version of `js/match.js` in [paloalto_vuln](https://github.com/masonlanders/paloalto_vuln), and `advisory_features.json` is its feature table. If the matching rules change there, change them here too. When adding one, add a mistake to `sample/config.xml` or a test for it. Never commit a real config.

MIT license.
