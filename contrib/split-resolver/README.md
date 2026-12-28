# split-resolver — minimal per-domain DNS via `/etc/resolver`

The no-daemon alternative to ItsAlwaysDNS. For each lab zone it writes an
`/etc/resolver/<zone>` file pointing at that zone's DNS server(s), so macOS sends
those names straight to the lab servers. Nothing else changes; no app runs.

## Precondition
Only works when **nothing is hijacking port 53**. With GlobalProtect's DNS-proxy
system extension **active**, every port-53 query is captured and `/etc/resolver`
is ignored. Use this when:
- GP's system extension is **disabled** (unmanaged Macs), or
- Prisma is configured so GP **does not run its DNS proxy** (managed Macs).

`./split-resolver.sh status` runs a hijack check and warns if port 53 is captured.

## Use
```bash
cp split-resolver.conf.example split-resolver.conf   # then edit (gitignored)
sudo ./split-resolver.sh install      # write /etc/resolver files + flush cache
./split-resolver.sh status            # hijack check, list files, resolution test
sudo ./split-resolver.sh remove       # remove the files for zones in the conf
sudo ./split-resolver.sh remove --all # remove everything this tool wrote
```

## Conf format
```
# zone              server[,server2,...]   [port]
lab.example         10.0.10.53
staging.example     10.0.20.53,10.0.20.54
relaylab.example    10.9.9.9                5353
```
Multiple servers = failover order. Port defaults to 53; set it only for a DNS
server on a non-53 port (e.g. a lab relay).

## Notes / gotchas
- Test with `dscacheutil -q host -a name <name>` or `host`, **not `dig`** — `dig`
  bypasses the system resolver and won't use `/etc/resolver`.
- Each generated file carries a marker comment; `remove` only ever deletes files
  this tool created, never hand-made `/etc/resolver` entries.
- Files persist across reboot. If GP's extension re-enables (reboot/reconnect on
  an unmanaged Mac), the hijack returns and these are ignored until it's off again.
- vs ItsAlwaysDNS: this has no health checks, failover beyond listing servers,
  status UI, or query log. Use ItsAlwaysDNS when you want those; use this when you
  want zero software.
