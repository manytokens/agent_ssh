# agent_ssh

`assh` lets an agent on a Linux server work on your computer as if it were sitting at it. Your computer can run Windows, Linux or macOS.

On your computer, `assh` starts an SSH server for your own user. Your normal OpenSSH client then dials out to the Linux server (the *relay*), and the reverse tunnel maps that SSH server onto the relay's loopback interface. Anything on the relay can then run PowerShell, move files, forward ports or speak MCP to your computer over plain SSH. No inbound port is opened, no key is copied, and nothing is installed or written on the relay.

```mermaid
flowchart LR
    subgraph computer["Your computer — Windows, Linux or macOS"]
        server["assh embedded SSH server<br/>Shell, SFTP and tools"]
        key["In-memory agent key"]
        client["Native OpenSSH client"]
    end
    subgraph relay["Relay — Linux / POSIX"]
        sshd["sshd"]
        port["127.0.0.1:22222"]
        socket["SSH_AUTH_SOCK"]
        agent["Agent running assh commands"]
    end
    client -->|"Outbound SSH connection"| sshd
    port -->|"Reverse tunnel: ssh -R"| server
    key -->|"Agent forwarding"| socket
    agent -->|"SSH commands / SCP / SFTP / MCP"| port
    agent -.->|"Authenticate"| socket
```

## Platforms

| Your computer | Commands run in | Status |
| --- | --- | --- |
| Windows 10 1809+ / 11 | PowerShell 7, falling back to Windows PowerShell 5.1 | Primary target; covered by the full integration suite |
| Linux | bash (change with `--shell`) | Tested end to end: tunnel, tools, file transfer, interactive login with MOTD and resize |
| macOS | bash (change with `--shell`) | Unit tests in CI on `macos-latest`; a full SSH QA pass on an arm64 runner with the system Bash 3.2 (tools, files, SCP/SFTP, forwarding, MCP, reconnect) |

These features exist on Windows only:

- `clip get/set`
- the Git Bash and WSL entry points (`assh bash` on Linux and macOS is the native bash)
- the crash-recovery cleanup of escaped processes. It addresses a Windows job-object gap; on Unix, process groups end whole trees.

The relay is always a Linux (or other POSIX) server.

## Quick start

Download the archive for your platform from [Releases](https://github.com/manytokens/agent_ssh/releases): Windows, Linux and macOS, each for amd64 and arm64. Every archive has a `.sha256` file next to it and contains `assh` (`assh.exe` on Windows), `LICENSE` and `README.md`.

To build any platform yourself, use Go 1.26.6+:

```sh
go build -o bin/assh ./cmd/assh      # bin/assh.exe on Windows
```

Requirements:

- **On your computer:** the system OpenSSH client 8.7+. Windows also needs PowerShell 7 or Windows PowerShell 5.1.
- **On the relay:** OpenSSH with TCP and agent forwarding allowed, a POSIX login shell, and `bash`, `base64` and `gzip`. Python 3.9+ is needed only for `assh put/get/sync`.

```powershell
# Once: make sure non-interactive key login to the relay works.
assh login user@relay

# Connect. You land in a Bash shell on the relay.
assh user@relay -p 2222 -o ServerAliveInterval=3

# Any ssh arguments work, e.g. a jump host, a port forward and your own agent.
assh -J me@bastion user@relay -L 8080:127.0.0.1:3000 -A
```

In that relay shell, the `assh` function reaches back to your computer:

```bash
assh run 'Get-Location; Get-Date'
assh put ./build.zip 'D:/drop/build.zip'
assh status
```

Exiting the relay shell stops everything: the tunnel, the embedded server and every process it started.

## How it works

- **One process, one session.** `assh user@relay` runs the embedded SSH server, the reverse tunnel and your interactive login in a single process. `start`, `run` and `stop` provide a background service instead.
- **Your OpenSSH, your config.** The tunnel and the login use the system `ssh` with your `~/.ssh/config`, keys, ssh-agent and jump hosts, and with your ssh arguments as given (see [OpenSSH arguments](#openssh-arguments)). The tunnel runs with `BatchMode=yes` and `StrictHostKeyChecking=yes`, so it never prompts and never accepts an unknown relay host key.
- **In-memory authorization.** Each start creates an Ed25519 key that exists only in assh's memory. It is offered to the relay through a dedicated forwarded agent, and the embedded server trusts it. The relay never sees a private key, and authorization ends with the process. `authorize FILE` adds further keys for agents elsewhere.
- **Strict in both directions.** The relay side verifies your computer's persistent host key, which is passed on the command line (`KnownHostsCommand`), so no known_hosts file is involved.
- **Readiness.** Before the tunnel counts as online, the relay checks two things in parallel. `ssh-keyscan` must find your computer's host key behind the forwarded port, and the forwarded agent must answer `ssh-add -l`. Without `ssh-keyscan`, a full login to the in-process `ping` tool is used.
- **Native login.** `ssh` runs directly on your terminal, so resizing, wrapping, full-screen programs and Ctrl+C behave exactly as with plain `ssh`. The relay environment arrives as a compressed rcfile inside the session command (about 12 KB). Nothing is typed into the shell. Bash 4+ reads the rcfile from a pipe. Bash 3 (as on macOS) cannot, so it gets a private temporary file that deletes itself before any profile runs. The rcfile:
  1. prints `/run/motd.dynamic` and `/etc/motd`;
  2. loads `/etc/profile` and the first of `~/.bash_profile`, `~/.bash_login` and `~/.profile`, once;
  3. defines the helpers.

  `Last login` is not shown, and the shell is interactive rather than a login shell; `logout` and `~/.bash_logout` still work.
- **Progress.** On a terminal, assh shows the current attempt, why it turns to another kind of connection, and then the details of the connection. It uses the terminal's own 16 colors; `NO_COLOR=1` turns them off. Output to a file or pipe stays plain ASCII lines without colors.
- **Reconnects.** A silent connection counts as lost after about a minute, or as your own `ServerAliveInterval` and `ServerAliveCountMax` say. The tunnel is then retried with backoff (1 s doubling to 30 s, with jitter). The relay port is kept, and the helpers find the new agent socket by themselves. When a computer sleeps or changes its network, the relay's sshd can hold the port for hours for the dead connection; assh ends that one sshd process, which it recognizes by an ID in its session's environment, and takes the port back. This needs `/proc` on the relay. With the default `--remote-port 0`, the first free port from 22222 to 22285 is used.
- **Repeated logins.** On a terminal, assh also repeats a login that has lost its connection, until you press Ctrl+C. It first ends whatever a cut-off program has left turned on in the terminal (other screen, mouse, colors, scroll region, ...), clears the screen and says why the connection was lost. Then it waits until the tunnel has answered or has connected again, and logs in. Keys pressed in the meantime are discarded. If the last login was in a session of `screen` or `tmux` on the relay, the new one goes back there; a program outside of them is lost to you, as with `ssh`. When the relay has noticed the loss before the new login, it no longer knows the session, and assh takes the one that was left last; two logins of one relay account that are cut at the same time can then change places. Without a `ServerAliveInterval` of your own, the login uses 15 seconds. `exit` ends assh as before, and so does `~.` in a login that hangs. A login whose input is not a terminal is not repeated.
- **PTY fallback.** Some networks drop every packet marked as low priority, and that is how an OpenSSH server marks port forwards, jumps and sessions without a terminal (`IPQoS`). The connection then falls silent soon after the login. assh can therefore carry it, with its own encryption and host key check, inside a terminal session, whose packets have high priority: on the last jump host (`-J` or `ProxyJump`) or on the relay itself. That host needs `nc` or Bash. When the normal connection is not ready after half the `--connect-timeout` (5 seconds by default), or times out, assh prints `no connection yet; falling back to a PTY connection ... as well` and tries that beside it, through the jump host and as much later to the relay. The first to work is used and the others end.
  - A PTY connection that has worked is kept until assh ends; the other one still follows beside it. If neither works from the start, the normal connection is tried again.
  - assh remembers it, for these ssh arguments, in `pty_fallback.json`: for 24 hours after the normal connection last got no answer at a start, the next one begins with it and says so (`starting with the PTY connection ... that worked last time`). A normal connection that gets online ends this; delete the file to try it sooner. `--pty` begins with the PTY connection at once.
  - A normal connection that falls silent within 10 minutes is followed by the PTY connection (`connection timed out; falling back to ...`), but the next start tries the normal one first.
  - Later changes are also in `assh.log`, and `assh status --json` shows `pty_fallback`. A `ProxyCommand` of your own is used as it is, so give jump hosts with `-J`.

## On the relay

The login shell defines `assh` and `asscp`, plus these variables. Agents started from that shell inherit them.

| Variable | Meaning |
| --- | --- |
| `ASSH_HOST`, `ASSH_PORT`, `ASSH_USER` | Where your computer's SSH server is reachable on the relay |
| `ASSH_HOST_KEY` | Its host key, for strict verification |
| `ASSH_SSH_COMMAND`, `ASSH_SCP_COMMAND` | Complete `ssh`/`scp` prefixes with port, host verification and `IdentityAgent=$ASSH_AGENT_SOCKET` |
| `ASSH_AGENT_SOCKET` | The tunnel's forwarded agent socket, which holds the in-memory key |
| `ASSH_CONNECTION_JSON` | `host`, `port`, `user`, `host_key`, `target_os` as JSON |
| `ASSH_AGENT_HELP` | The capability hint shown at login |

`SSH_AUTH_SOCK` is left to OpenSSH: it is your own agent when you log in with `-A` (or `ForwardAgent`), and unset otherwise. The helpers never use it.

The tunnel's agent socket changes when the tunnel reconnects. Before each call, the helpers look it up in the environment of the tunnel's session process on the relay (Linux `/proc`; only your own processes are readable) and update `ASSH_AGENT_SOCKET`. Programs that use `ASSH_SSH_COMMAND` directly read `ASSH_AGENT_SOCKET` from their own environment; after a reconnect, run `__assh_agent` first (it is exported to child Bash shells) or go through the `assh` function. Without `/proc`, the socket from login time is used.

`assh fs`, `info`, `status`, `job` and the other queries do not read stdin, so they are safe inside `while read` loops. `run` and `bash` pass stdin on to the script. Without a terminal, a bare `assh` or `assh bash` runs the script it gets on stdin.

Calls from one shell share a single SSH connection through OpenSSH ControlMaster. The control socket goes in `$XDG_RUNTIME_DIR` when that directory is yours and short enough for a socket path, one for each port and host key; `ASSH_NO_MUX=1` disables sharing. Processes outside this shell can use the `relay_command` printed by `status`. Re-read it after a reconnect, because the agent socket changes.

### Several computers

Several computers can be connected to one relay account, each with its own port and login shell. `assh list` shows them, and `@NAME` or `@PORT` as the first argument of `assh` or `asscp` addresses one of them for that call:

```console
$ assh list
  PORT   NAME                  HOST KEY
* 22222  DESKTOP-1             SHA256:cB8WKYzHO9Zo7Fw6md9Og0ZIsEMmPjrWpyIrTkg/Tto
  22223  laptop                SHA256:xiDokyE9+DsS3Ieg2Z6OkmCvqdtN9dh6JHGsxCwCDls
$ assh @laptop run 'Get-Date'
$ assh @laptop put ./build.zip 'D:/drop/build.zip'
$ asscp @22223 ./notes.txt 'agent@127.0.0.1:D:/notes.txt'
$ assh @laptop                       # a shell there
```

- `*` marks the computer of this shell, which `assh` without `@` uses. `assh list --json` prints `port`, `name`, `fingerprint`, `host_key` and `current`.
- The name is the computer's host name, or that of `--name`. It is only a label and proves nothing: two computers can have the same one. The host key identifies a computer, and each call verifies the one that its tunnel published.
- An unknown name, or one that several computers have, is an error (exit code 255) that lists the candidates. No call goes to another computer instead.
- Nothing is stored for this on the relay. The helpers read name, port and host key from the environment of your tunnels' session processes, so it needs `/proc`. A computer with an older assh appears as `?` and cannot be addressed from elsewhere.
- A computer that went to sleep stays in the list until the relay's sshd gives its connection up. Calls to it give up after 20 seconds, a transfer after 40.
- `asscp` takes a local path that starts with `@` as `./@path`. PowerShell source such as `assh '@(1,2)'` is still source.

### Tools

| Command | Purpose |
| --- | --- |
| `assh run [--timeout 30s] [--json] [--cwd DIR] 'script'` | Run a script: PowerShell on Windows, bash on Linux and macOS |
| `assh < FILE` | Run a script from a file on the relay, up to 16 MiB |
| `assh bash [-lc 'script']` | Git Bash on Windows (never the WSL `bash.exe` shim), native bash elsewhere |
| `assh wsl [-d DISTRO] [-u USER] [--cwd DIR] -- ARGS` | Run inside WSL (Windows only) |
| `assh put SRC DEST` / `assh get SRC DEST` | Verified, resumable file or directory transfer |
| `assh sync SRC DEST [--exclude PATTERN]` | Upload only changed 1 MiB blocks; extra target files are kept |
| `assh fs ls\|stat\|hash\|find PATH --json` | Structured filesystem queries |
| `assh watch DIR` | Recursive change events as JSON lines |
| `assh session new\|send\|read\|attach\|close` | A long-lived shell that keeps cwd, variables and modules |
| `assh job start\|log\|wait\|kill\|list` | Background jobs that survive the calling SSH connection |
| `assh info`, `assh ps`, `assh ports` | Environment, processes and listening ports as JSON |
| `assh status` | Name, tunnel phase, reconnects, uptime, last error, metrics, live sessions and jobs |
| `assh list [--json]` | The computers connected to this relay account; `assh @NAME ...` addresses [another one](#several-computers) |
| `assh clip get\|set` | Plain-text clipboard (Windows only; needs `--allow-clipboard`) |
| `assh mcp` | MCP server over SSH stdio |
| `assh dry-run OP ...` / `--dry-run` | Show what an operation would do without doing it |
| `assh help`, `assh capabilities --json` | Discovery |
| `asscp SRC DEST` | `scp` with the right port, host key and drive-path conversion |

On the relay, `assh -N -L 127.0.0.1:8080:127.0.0.1:3000` and `assh -N -R ...` forward ports to and from your computer. To end one that a script started in the background by its `$!`, start it as `eval "exec $ASSH_SSH_COMMAND -N ..." &`: `assh` is a shell function, and `$!` would be the shell around `ssh`. Any other first argument is passed to `ssh` as is, so `assh 'Get-Process'` runs a plain exec. Plain `ssh host < script` opens a terminal, as OpenSSH asks for a login shell; end such a script with `exit`, or use `assh < script`.

### Execution

On every system:

- **One argument.** `run` and `job start` take the script as one quoted argument. Separate arguments have lost their quoting, so they are joined only when all of them are plain words (`assh run git status`); anything else is refused.
- **Script length.** One relay argument holds about 96 KB of script. Pipe a longer one: `assh < FILE`.
- **Exit code.** It is that of the script. A script ended by a signal gives 128 plus the signal number, a timeout 124.
- **Background processes.** A command ends with its script. A process the script leaves behind does not change the exit code, and it is ended about 2 seconds later; use `job start` for one that should stay.
- **Closed output.** `assh run ... | head -1` stops the script once `head` is done.

On Linux and macOS, scripts run as `bash -c`, and process groups end whole trees. The rest of this section describes Windows.

- **PowerShell setup.** Scripts run as a fresh `pwsh -NoProfile -NonInteractive` with UTF-8 I/O and `$ErrorActionPreference='Stop'`. The script travels in a temporary file that is deleted once read, so the Windows command-line limit does not apply, and syntax errors report your own line and column. Standard input is for programs in the script and `[Console]::In`; `$input` is empty.
- **Exit code.** An explicit `exit N` wins. Otherwise the last statement decides: a failing native command passes its `$LASTEXITCODE`, a failing cmdlet gives 1, and success gives 0. Codes are signed, so `exit -1` is -1.
- **`--json`.** Returns `stdout`, `stderr`, `exit_code`, `duration`, `timed_out` and `truncated`, keeping the last 4 MiB per stream. Non-UTF-8 output adds `binary` and a byte-exact `stdout_base64`.
- **Timeouts and kills.** `--timeout`, `job kill`, `session close` and a dropped client end the whole process tree. That includes processes started by a Microsoft Store `pwsh.exe`, which escape the job object. If assh itself is killed, the next start ends the processes it recorded in `processes.json`, matched by PID and creation time.
- **Sessions.** A multi-line `session send` gets the blank line that PowerShell needs to run the block. `session read` returns the whole retained output; `--offset N` starts at a position, and `--new` returns only what earlier `--new` reads have not, for example `assh session read ID --new --wait 2s`.
- **No translation.** Scripts are not translated between PowerShell and Bash.

### Files and paths

- **Tool paths.** On Windows, `put/get/sync/fs` accept `D:/x`, `/D:/x` and `/d/x`. Relative paths start at `--workdir`, which defaults to the directory assh was started in.
- **SFTP paths.** For a Windows computer, plain SFTP and `scp` understand drives only as `/D:/x`. `asscp` converts `D:/x`, `D:\x` and `/d/x` for you; raw `scp`, `sftp` and `$ASSH_SCP_COMMAND` do not.
- **How transfers work.** Files move in 1 MiB SHA256-checked blocks through a `.assh-part` file next to the target, which is renamed once the whole file verifies. Small files go in one request, and a directory's small changed files in one tar stream. An identical target is left untouched. All requests of one transfer share one SSH connection.
- **Interruptions.** A transfer waits up to 2 minutes for the tunnel to reconnect and continues with the blocks it has. An upload whose client is gone gives its target free after 10 seconds without a request, so running the same command again resumes it.
- **Targets.** A replaced file keeps its permissions and, where possible, its owner; a new one gets the permissions of the source. An upload follows a symbolic link at its target, as `cp` and `scp` do; a download refuses one. Directory transfers refuse trees that contain symbolic links, unless they are excluded.
- **Names Windows would mangle are refused:** a `:` (alternate data stream), `*?"<>|`, a trailing dot or space, and device names such as `CON` or `nul.txt`.
- **`sync`.** It honours the source `.gitignore` and `--exclude` patterns, including `*`, `?`, `**`, `!`, anchors, character classes and escapes. `--text` converts CRLF to LF; otherwise bytes are kept exactly.

### MCP

`assh mcp` speaks newline-delimited JSON-RPC on stdout, with no banner. It offers the tools `command`, `run`, `put`, `get`, `ls`, `hash`, `info`, `fs`, `session`, `job`, `ps`, `ports`, `clip` and `status`.

- **Concurrency:** calls run concurrently.
- **Output:** each stream is capped at 8 MiB and flagged `truncated`. `stdout_base64` is present only for binary output.
- **Arguments:** names a tool does not list in its schema are refused, not ignored. Command options such as `--timeout` or `--cwd` go in `argv`.
- **`put`:** requires `stdin_base64`.
- **Cancellation:** a cancelled call is killed and, per the spec, not answered.

```json
{"mcpServers":{"my-pc":{"command":"bash","args":["-c","assh mcp"]}}}
```

## On your computer

```powershell
assh [options] SSH-ARGS                # tunnel + interactive login, one process
assh start  [options] SSH-ARGS         # background service only
assh run    [options] SSH-ARGS         # service in the foreground (Ctrl+C stops)
assh status [--json]                   # state, metrics, relay_command
assh stop
assh login  SSH-ARGS                   # plain ssh SSH-ARGS, e.g. to accept the host key
assh authorize [FILE]                  # trust extra agent keys (default ~/.ssh/authorized_keys)
assh init                              # create the profile and host key ahead of time (optional)
assh exec [--json] 'script'            # run a tool locally
assh --version
```

`SSH-ARGS` is the relay destination plus any ssh options, before or after it; see [OpenSSH arguments](#openssh-arguments). assh's own options are long names:

| Option | Meaning |
| --- | --- |
| `--remote-port N` | Fixed relay port; `0` (default) picks 22222-22285 |
| `--workdir DIR` | Initial directory for commands and relative paths |
| `--shell PATH` | Default shell (pwsh/powershell on Windows, bash on Linux and macOS) |
| `--ssh PATH` | OpenSSH client to use (default `ssh` from PATH) |
| `--name NAME` | Label of this computer on the relay (default its host name): up to 63 letters, digits, `.`, `_` and `-`, with at least one letter |
| `--no-shell` | With `assh user@relay`: start the tunnel detached, like `start` |
| `--pty` | Begin with the [PTY fallback](#how-it-works) instead of the normal connection |
| `--state-dir DIR` | Profile directory; one connection per profile |
| `--allow-clipboard` | Enable `clip get/set` |
| `--no-audit` | Do not write `audit.jsonl` |
| `--events-file PATH`, `--event-webhook URL` | Where connection events go |
| `--connect-timeout N` | OpenSSH connect timeout in seconds |

### OpenSSH arguments

assh takes only its own long options (above; `--workdir` or `-workdir`). Every other argument goes to `ssh` unchanged and in its original order: `-J`, `-L`, `-R`, `-D`, `-A`, `-v`, `-p`, `-i`, `-F`, `-o` and any option a future OpenSSH adds. assh does not check them. Before connecting, it lets `ssh -G` evaluate them, so a mistake stops assh at once with OpenSSH's own message. Everything after `--` also goes to OpenSSH.

assh runs two `ssh` processes, and they receive these arguments differently:

- **Interactive login: all of them.** So `-L`/`-R`/`-D` forwards live as long as the login, `-A` forwards your own agent to the relay shell, and `-v` shows OpenSSH's debug output. assh only adds `-tt` and its session command, which it passes as `RemoteCommand`. A remote command given after the destination is therefore rejected by OpenSSH.
- **Background tunnel: the connection options only**, such as jump host, port, user, identity, config, ciphers, `-o` options, `-v`. Options that belong to a session are skipped: forwards, `-A`/`-a`, `-N`, `-f`, `-t`/`-T`, `-W`, `-O`, `-M`/`-S`, `-q`, `-E`/`-y`, X11, and session-level `-o` options such as `LocalForward` or `RequestTTY`. Options assh does not know are passed on. The tunnel always forwards assh's in-memory agent, never yours.
- **Without a login** (`start`, `run`, `--no-shell`), the tunnel is the only connection, so it also takes the `-L`/`-R`/`-D` forwards (and the matching `-o` options).

One limit comes from OpenSSH itself: forwards written in `~/.ssh/config` cannot be removed for a single connection (`ClearAllForwardings` would also remove assh's own `-R`). The background tunnel opens them too, and the login then reports `Address already in use` for those ports. The forwards still work, through the tunnel. To give them to the login alone, put them on the command line or under a separate `Host` alias.

The profile lives in `%APPDATA%\agent_ssh` on Windows, `~/.config/agent_ssh` on Linux, and `~/Library/Application Support/agent_ssh` on macOS. It holds:

- the persistent host key, which is your device identity
- extra `authorized_keys`
- `assh.log`
- `events.jsonl` with connection state changes
- `audit.jsonl`
- `processes.json`
- `relay_session.json`, the last connection's port and ID on the relay
- `pty_fallback.json`, the PTY fallback that worked instead of a normal connection
- job logs under `jobs/`

`assh.log` and `events.jsonl` are rotated at start once they exceed 10 MiB. Every remote operation is appended to `audit.jsonl`, rotated beyond the same size:

- connects and disconnects
- each tool call with its arguments truncated to 512 bytes
- each plain exec with its script

Each entry carries the exit code, error and duration. Input data is never logged. SFTP, scp and port forwards appear only as their connection's connect and disconnect.

## Security notes

- Agents act as **your** local user with your full permissions. `--workdir` is a starting directory, not a sandbox, and the SSH user name is only a label.
- Only the relay account that holds the forwarded agent (or a key you `authorize`) can connect, and only through the relay's loopback interface.
- Nothing persistent is written on the relay; only a Bash 3 relay briefly holds the self-deleting rcfile. The relay still keeps its normal SSH logs and shell history.
- The temporary agent socket disappears with the session. `assh connection --write FILE` writes an explicit snapshot when you want one. It is not a credential and goes stale after a reconnect.

## Limits

- No Windows service, start-at-boot or self-update. A crashed or logged-off session does not restart itself.
- Jobs and sessions end with the service that owns them and are not resumed after a restart.
- Directory transfers are committed file by file, not atomically. ACLs and the source's owners are not transferred.
- Legacy `scp -O` is not supported. Use the default SFTP mode.

## Development

```sh
go build ./... && go vet ./... && go test -timeout 90s ./...
GOOS=windows go build -o bin/assh.exe ./cmd/assh
tests/integration/linux.sh           # end to end, on Linux with Docker
```

CI runs all of these on every push, and the unit tests also with the race detector (`GORACE=atexit_sleep_ms=0 go test -race ./...`).

`tests/integration/linux.sh` builds assh, starts a computer and a relay as two containers and takes about half a minute. It covers the interactive login with all tools over SSH and MCP, reconnection after a cut connection and after a restart of sshd, the repeated login with its return to `screen` or `tmux` and with a terminal in order, the PTY fallback on a network that drops low-priority packets, and that no process is left. When a check fails it prints the logs. Give it a binary to test that one, and set `ASSH_E2E_PREFIX` to run it twice at a time. It removes its containers.

`tests/integration/windows.ps1`, run in PowerShell 7 on Windows, builds everything and starts a disposable Docker OpenSSH relay. It then exercises the real path **Windows client → relay → embedded SSH**:

- PowerShell 7 and 5.1, exit codes and process-tree cleanup
- SCP/SFTP, forwards, reconnection after a relay restart
- the native login (MOTD, profile loaded once, no bootstrap leaking)
- the tools over SSH and MCP

It uses only credentials under `work/integration` and removes its container afterwards.

| Package | Role |
| --- | --- |
| `internal/app` | CLI, service lifecycle, local control API |
| `internal/tunnel` | OpenSSH arguments, readiness, reconnects, relay login rcfile and helpers |
| `internal/localssh` | Embedded SSH server (sshd-lite), exec, audit hooks |
| `internal/reverseagent` | In-memory agent over a unix socket or a per-user named pipe |
| `internal/execsvc` | Execution, PowerShell wrapper, PTY/ConPTY, sessions, jobs |
| `internal/filesvc` | File tools, block transfer, tar, sync, watch, Python relay client |
| `internal/tools`, `internal/toolrpc` | Tool dispatch, argv protocol, MCP |
| `internal/platform` | Job objects, process-tree kill and tracking, profile lock |
| `internal/state`, `internal/audit`, `internal/sysinfo`, `internal/telemetry` | Keys and state files, audit log, system queries, events and metrics |

Dependencies: `github.com/jpillora/sshd-lite` at commit `42b505a0cdf50f782210060f9d836974d291dcc3` (MIT), and upstream `github.com/jpillora/sftp` v1.13.15 (BSD), unpatched. The terminal output uses `charm.land/lipgloss/v2` (MIT) and `github.com/briandowns/spinner` (Apache-2.0).
