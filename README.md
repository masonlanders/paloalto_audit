# PAN-OS Config Audit

**<https://paloaudit.masonlanders.com>**

A read-only script that finds risky rules and settings in a Palo Alto Networks firewall configuration and explains how to fix them. It runs on your own computer and needs only Python 3.9 or newer.

Not affiliated with Palo Alto Networks.

## Try it

```sh
git clone https://github.com/masonlanders/paloalto_audit.git
cd paloalto_audit
python3 audit.py sample/config.xml
```

The sample is a made-up firewall with deliberate mistakes.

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
| `--json` | JSON output |
| `--pdf FILE.pdf` | Also save a PDF report styled like the website |
| `--pdf-light` | Light background in the PDF, better for printing |

Exit code: `0` nothing critical or high, `1` critical or high findings, `2` the audit could not run.

## Use it safely

- **Audit only firewalls you own** or have written permission to review.
- **Treat the config file like a password.** It holds password hashes, keys and your network layout. Don't email it, upload it or commit it to Git, and delete it when you're done.
- **Use a separate read-only admin account.** It can still read the whole config, so delete the account or change its password when you finish. Never use your main admin login.
- **Don't open the management port to the internet** to run this. Run it from inside your network.
- **Check the certificate fingerprint** over a connection you trust before using `--fingerprint`. That is what stops someone in the middle from collecting your key.
- **Reports are sensitive too.** They list your weak spots. Remove names before posting one in an issue.
- **Back up before fixing anything.** Save a named config snapshot, change one thing at a time, and use a commit description. Be careful with management access: you can lock yourself out.

## Limits

It looks for common mistakes and can't prove a firewall is secure. It doesn't read NAT, decryption, VPN settings or the contents of security profiles. Panorama configs aren't supported, and rules pushed from Panorama may be missing. For known vulnerabilities, use the [PAN-OS Advisory Check](https://paloalto.masonlanders.com). To test the firewall from the network, use the [PAN-OS Red Team Check](https://github.com/masonlanders/paloalto_redteam).

## Development

`report_pdf.py` is shared by both projects. Keep the two copies identical.

```sh
python3 -m unittest discover -s tests
```

Each check is a few lines in `audit.py`. When adding one, add a mistake to `sample/config.xml` or a test for it. Never commit a real config.

MIT license.
