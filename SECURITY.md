# Security policy

## Reporting a vulnerability
Report it privately with GitHub's [private report form](https://github.com/git-cgallagher/ItsAlwaysDNS/security/advisories/new). Please don't open a public issue for a security problem.

Include:
- the version (`itsalwaysdns --version`) or commit, and the operating system
- the interception mode, and the VPN client if one is involved
- the steps to reproduce it, and what an attacker gains

Replace real domains, server addresses and tokens with placeholders.

## Supported versions
There are no tagged releases yet. Fixes go into the `main` branch, so check that the problem still happens there.

## What matters most here
The service runs as root or LocalSystem and handles every DNS query, so these are the most useful reports:
- a way for a local user without administrator rights, or a web page, to change the config or make the service write or open files (see [docs/api.md](docs/api.md) for how the API token and the admin token divide access)
- queries that go to a different server than the rules say, or that leave unencrypted when the server is an encrypted one
- accepting a forged DNS answer or an invalid certificate
- redirection that stays in place after the service stops or is uninstalled
