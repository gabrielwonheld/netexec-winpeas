# netexec-winpeas

A [NetExec](https://github.com/Pennyw0rth/NetExec) module that runs
[winPEAS](https://github.com/peass-ng/PEASS-ng) on a target end to end — it
delivers the binary, runs it, pulls the output back to your machine, and
triages the result in your terminal.

> ⚠️ For authorized security assessments and labs only. This is **not** an
> AMSI/AV bypass and does no obfuscation — winPEAS is noisy by design.

## Why

Running winPEAS over a session usually means manually uploading the binary and
fetching the output, then scrolling through thousands of red lines. Inspired by
how `--bloodhound` wraps the ingestor, this module automates the
upload → run → download → triage loop.

## Features

- **SMB (admin):** uploads winPEAS to the admin share (`<drive>$`), runs it in
  the background, polls `out.txt` until it stabilizes, downloads it and cleans up.
- **WinRM (user context):** works for non-admin users in the *Remote Management
  Users* group, using the winrm `put_file`/`get_file` — no C$, no HTTP server.
- **Triage:** saves the full raw log to `~/.nxc/logs/winpeas_<host>.txt` and
  prints a 3-tier summary (ALERTS / HIGHLIGHTS / SUMMARY), filtering the usual
  DC noise (PEASS banner, box borders, admin-only ACLs, inventory sections).

## Install

Copy the module into your NetExec modules directory:

```bash
# locate your nxc modules dir (pipx install example)
cp winpeas.py "$(python -c 'import nxc, os; print(os.path.join(os.path.dirname(nxc.__file__), "modules"))')/"
nxc smb -L | grep -i winpeas
```

Or drop `winpeas.py` directly into `nxc/modules/` of your install/clone.

## Usage

```bash
# SMB, admin — downloads the latest winPEAS from PEASS-ng automatically
nxc smb <target> -u <user> -p <pass> -M winpeas

# Use a local binary instead of downloading it
nxc smb <target> -u <user> -p <pass> -M winpeas -o BINARY=/path/winPEASany.exe

# WinRM, non-admin user in the Remote Management Users group
nxc winrm <target> -u <user> -p <pass> -M winpeas
```

## Options

| Option    | Default          | Description                                             |
|-----------|------------------|--------------------------------------------------------|
| BINARY    | (download)       | Local winPEASany.exe; empty downloads latest PEASS-ng  |
| ARGS      | (full run)       | winPEAS arguments                                      |
| RPATH     | C:\Windows\Temp  | Remote staging dir (SMB mode)                          |
| OUTDIR    | ~/.nxc/logs      | Local dir for the raw per-host log                    |
| CLEANUP   | True             | Delete remote exe + out.txt when done                 |
| MAXPERSEC | 8                | Cap of red lines per section in the summary           |
| SUPPRESS  | Listening Ports  | Section-name substrings to suppress (count only)      |
| ADMINONLY | True             | Drop ACL lines that only grant Admin/SYSTEM           |
| MAXWAIT   | 600              | Max seconds to wait for winPEAS to finish             |
| POLL      | 15               | Interval (s) between out.txt checks                   |

## Output

The full raw winPEAS log is saved to `~/.nxc/logs/winpeas_<host>.txt`. The
terminal shows a triage:

- **ALERTS** — `[!]` lines (actionable, all shown)
- **HIGHLIGHTS** — high-signal privesc phrases without `[!]`
- **SUMMARY** — the remaining red, per section, capped (`MAXPERSEC`)

## Example run

### WinRM — admin (`Administrator`)

Full flow over WinRM as a domain admin on the DC: delivery → background run →
download → triage. 32 actionable ALERTs, including GPO abuse vectors,
`SeEnableDelegationPrivilege`, and HKLM keys writable by standard users.

![winpeas over WinRM as admin](docs/winpeas-winrm-admin.png)

### WinRM — non-admin (Remote Management Users)

Same flow in the user's own context, as a non-admin member of *Remote Management
Users* (`ana.souza`). 30 actionable ALERTs.

![winpeas over WinRM as a non-admin user](docs/winpeas-winrm-nonadmin.png)

## Tests

The parser/triage logic has unit tests (NetExec is stubbed, so they run without
it installed):

```bash
pip install pytest
pytest -q
```

## AI assistance

This module was largely AI-assisted (Claude). All the tests were written and run
manually by me, and it was validated in lab environments.

## License

BSD-2-Clause — see [LICENSE](LICENSE), matching NetExec's license.
