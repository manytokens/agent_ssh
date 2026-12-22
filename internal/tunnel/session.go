package tunnel

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"fmt"
	"io"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"

	"agent_ssh/internal/filesvc"
	"agent_ssh/internal/toolrpc"
)

func shellQuote(value string) string { return "'" + strings.ReplaceAll(value, "'", "'\"'\"'") + "'" }

// Env is the environment of the tunnel process. The login keeps
// the caller's environment, since it does not forward assh's agent.
func (c Config) Env() []string {
	env := os.Environ()
	if c.ForwardAgent == "" {
		return env
	}
	for i := len(env) - 1; i >= 0; i-- {
		if strings.HasPrefix(strings.ToUpper(env[i]), "ASSH_REVERSE_AGENT=") {
			env = append(env[:i], env[i+1:]...)
		}
	}
	// OpenSSH 10.3 checks SSH_AUTH_SOCK before enabling forwarding even when
	// ForwardAgent names a different socket. Headless Unix sessions may have
	// no user agent. Supply our own only in that case; preserve an existing
	// user agent for outbound authentication and all IdentityAgent settings.
	if runtime.GOOS != "windows" && os.Getenv("SSH_AUTH_SOCK") == "" {
		for i := len(env) - 1; i >= 0; i-- {
			if strings.HasPrefix(env[i], "SSH_AUTH_SOCK=") {
				env = append(env[:i], env[i+1:]...)
			}
		}
		env = append(env, "SSH_AUTH_SOCK="+c.ForwardAgent)
	}
	return append(env, "ASSH_REVERSE_AGENT="+c.ForwardAgent)
}

// ReverseOptions verifies the local host from the key delivered through the
// authenticated outer SSH connection. KnownHostsCommand emits it from memory;
// neither known_hosts nor a temporary configuration file is written remotely.
// Keepalives end a command whose tunnel is gone instead of leaving it to hang;
// ConnectTimeout ends one for a computer that sleeps while the relay still
// holds its connection.
func ReverseOptions(port int, hostKey string) []string {
	fields := strings.Fields(hostKey)
	if len(fields) < 2 {
		return nil
	}
	return reverseOptions(strconv.Itoa(port), fields[0]+" "+fields[1])
}

func reverseOptions(port, hostKey string) []string {
	known := "/bin/echo [127.0.0.1]:" + port + " " + hostKey
	return []string{"-F", "/dev/null", "-o", "IdentityFile=none", "-o", "BatchMode=yes", "-o", "UserKnownHostsFile=/dev/null",
		"-o", "GlobalKnownHostsFile=/dev/null", "-o", "StrictHostKeyChecking=yes",
		"-o", "UpdateHostKeys=no", "-o", "ServerAliveInterval=20", "-o", "ConnectTimeout=20", "-o", "KnownHostsCommand=" + known}
}

// ReadyCommand verifies the reverse path before the tunnel counts as online.
// Each round trip crosses the relay link twice (often 0.1-1s), so the check
// avoids a full login: ssh-keyscan proves the relay port reaches this
// computer's server (its host key must match), while ssh-add -l proves the
// forwarded agent answers; both run in parallel, about three round trips.
// Without ssh-keyscan, a full login runs the in-process ping tool instead (a
// shell command such as "exit 0" would start PowerShell, itself 1-3 seconds).
func (c Config) ReadyCommand() string {
	// The ID is in the environment of this session's processes from the start,
	// so that release finds a connection whose answers never arrived.
	return fmt.Sprintf("export ASSH_TUNNEL_ID=%s.%d; exec sh -c %s", c.ID, c.RemotePort, shellQuote(c.readyScript()))
}

func (c Config) readyScript() string {
	login := "ssh -T " + quotedArgs(ReverseOptions(c.RemotePort, c.HostKey)) + fmt.Sprintf(" -p %d agent@127.0.0.1 '%s' >/dev/null", c.RemotePort, toolrpc.Encode([]string{"ping"}))
	probe := login
	if fields := strings.Fields(c.HostKey); len(fields) >= 2 && fields[0] == "ssh-ed25519" {
		scan := fmt.Sprintf("ssh-keyscan -T 5 -t ed25519 -p %d 127.0.0.1 2>/dev/null | while read -r h t k r; do [ \"$h\" = '[127.0.0.1]:%d' ] && printf '%%s %%s' \"$t\" \"$k\"; done", c.RemotePort, c.RemotePort)
		probe = "if command -v ssh-keyscan >/dev/null; then { ssh-add -l >/dev/null 2>&1 & a=$!; [ \"$(" + scan + ")\" = " + shellQuote(fields[0]+" "+fields[1]) + " ]; s=$?; wait $a && [ $s -eq 0 ]; }; else " + login + "; fi"
	}
	return "test -S \"$SSH_AUTH_SOCK\" || { echo 'assh: SSH agent forwarding unavailable' >&2; exit 1; }; " +
		"ok=0; n=0; while [ $n -lt 20 ]; do " + probe + " </dev/null && { ok=1; break; }; n=$((n+1)); sleep 0.1; done; " +
		"[ $ok -eq 1 ] || { echo 'assh: reverse SSH verification failed' >&2; exit 1; }; " +
		"printf 'ASSH_AGENT_SOCKET %s\\n' \"$SSH_AUTH_SOCK\"; printf '" + readyMarker + "\\n'; " +
		// The relay helpers find this session, and so its agent, by these variables.
		fmt.Sprintf("export ASSH_TUNNEL_PORT=%d ASSH_TUNNEL_NAME=%s ASSH_TUNNEL_OS=%s ASSH_TUNNEL_HOST_KEY=%s; exec cat",
			c.RemotePort, shellQuote(c.Name), runtime.GOOS, shellQuote(strings.TrimSpace(c.HostKey)))
}

func quotedArgs(args []string) string {
	var quoted []string
	for _, arg := range args {
		quoted = append(quoted, shellQuote(arg))
	}
	return strings.Join(quoted, " ")
}

// RelayShellScript defines the assh helpers and ASSH_* environment in a Bash
// session. The interactive login runs it from LoginRC; tests source it.
func (c Config) RelayShellScript() string {
	// The login may forward the user's own agent (-A), so the helpers name
	// the tunnel's agent explicitly; OpenSSH reads it from this variable.
	// __assh_use fills in the port and the host key.
	opts := quotedArgs(append(reverseOptions("$1", "$2"), "-o", `IdentityAgent=\$ASSH_AGENT_SOCKET`))
	return withoutComments(fmt.Sprintf(`assh() {
  local IFS=$' \t\n'
  case "${1-}" in
    list) shift; __assh_list "$@"; return;;
    # PowerShell source, not a name.
    @[\(\{\"\']*) ;;
    @*) %s;;
  esac
  case "${1-}" in '') [ "$#" -gt 0 ] || set -- shell;; -h|--help) set -- help;; esac
  if [ "${1-}" = connection ] && [ "${2-}" = --write ]; then
    [ "$#" -eq 3 ] || { printf 'usage: assh connection --write PATH\n' >&2; return 2; }
    command -v python3 >/dev/null 2>&1 || { printf 'assh: python3 is required to write connection metadata\n' >&2; return 127; }
    __assh_agent
    command python3 -I -c %s "$3"
    return
  fi
  local -a __assh_original=("$@") __assh_file_flags=()
  local __assh_file_timeout=0
  while [ "$#" -gt 0 ]; do
    case "$1" in
      dry-run|--dry-run) __assh_file_flags+=(--dry-run); shift;;
      --json) shift;;
      --timeout) __assh_file_timeout=1; if [ "$#" -lt 2 ]; then break; fi; shift 2;;
      --timeout=*) __assh_file_timeout=1; shift;;
      *) break;;
    esac
  done
  case "${1-}" in
    @[\(\{\"\']*) ;;
    @*) printf 'assh: give %%s first, before any option\n' "$1" >&2; return 2;;
    put|get|sync)
      [ "$__assh_file_timeout" -eq 0 ] || { printf 'assh: --timeout applies to command execution; relay file transfers do not support it\n' >&2; return 2; }
      command -v python3 >/dev/null 2>&1 || { printf 'assh: python3 is required on the relay for file transfer\n' >&2; return 127; }
      [ -n "${ASSH_FILE_CLIENT-}" ] || { printf 'assh: file transfer helper is unavailable\n' >&2; return 1; }
      __assh_agent
      command python3 -I -c "$ASSH_FILE_CLIENT" "$@" ${__assh_file_flags[@]+"${__assh_file_flags[@]}"}
      return;;
  esac
  # Queries leave the caller's stdin alone, as in "while read f; do assh fs stat ...".
  local -a __assh_tty=(-T)
  case "${1-} ${2-}" in
    info\ *|ps\ *|ports\ *|status\ *|help\ *|capabilities\ *|connection\ *|watch\ *|job\ *|session\ new|session\ list|session\ read|session\ close|clip\ get|fs\ ls|fs\ stat|fs\ hash|fs\ find|fs\ mkdir|fs\ abort) __assh_tty=(-T -n);;
  esac
  set -- "${__assh_original[@]}"
  __assh_agent
  local -a __assh_ssh
  eval "__assh_ssh=($ASSH_SSH_COMMAND)"
  case "${1-}" in
    shell|run|exec|bash|wsl|fs|info|ps|ports|clip|session|job|watch|help|capabilities|mcp|dry-run|connection|status|--timeout|--timeout=*|--json|--dry-run)
      local __assh_args
      # Without a terminal on stdin, a shell runs the script it reads there.
      if [ -t 0 ]; then
        case "$#:$1" in 1:shell|1:bash|1:wsl) __assh_tty=(-tt); set -- "$@" --pty;; esac
        # A session without a terminal of its own takes whole lines, and Ctrl+C or Ctrl+D detach.
        if [ "$1 ${2-}" = "session attach" ] && [[ $(assh session read "${3-}" --offset 999999999999999 2>/dev/null) == *'"pty":true'* ]]; then __assh_tty=(-tt); fi
      fi
      local __assh_arg
      for __assh_arg in "$@"; do
        case "$1:$__assh_arg" in *:--) break;; *:--dry-run) __assh_file_flags+=("$__assh_arg");; session:*|job:*) ;; *:--pty) __assh_tty=(-tt);; esac
      done
      # A preview runs nothing, so it needs neither input nor a terminal.
      [ "${#__assh_file_flags[@]}" -eq 0 ] || __assh_tty=(-T -n)
      __assh_args=$(printf '%%s\0' "$@" | command base64 | command tr -d '\r\n') || return
      # Linux passes at most 128 KiB in one argument.
      if [ "${#__assh_args}" -gt 131000 ]; then printf 'assh: the command is too long for one argument; pipe a long script instead: assh < FILE\n' >&2; return 126; fi
      command ssh "${__assh_tty[@]}" $(__assh_mux) "${__assh_ssh[@]:1}" "__assh_rpc_v1 $__assh_args";;
    *) command ssh $(__assh_mux) "${__assh_ssh[@]:1}" "$@";;
  esac
}
# SFTP takes Windows drives only as /D:/path. Remote arguments written as
# D:/path, d:\path or /d/path are rewritten; local paths are left alone.
__assh_drive() {
  local p=$1 rest drive
  if [[ $p =~ ^/?([A-Za-z]):([/\\].*)?$ ]] || [[ $p =~ ^/([A-Za-z])(/.*)?$ ]]; then
    rest=${BASH_REMATCH[2]}
    rest=${rest//\\//}
    drive=$(printf '%%s' "${BASH_REMATCH[1]}" | command tr '[:lower:]' '[:upper:]')
    p="/$drive:${rest:-/}"
  fi
  printf '%%s' "$p"
}
asscp() {
  local IFS=$' \t\n'
  case "${1-}" in @*/*) ;; @*) %s;; esac
  local -a __assh_scp
  local __assh_a __assh_p
  eval "__assh_scp=($ASSH_SCP_COMMAND)"
  for __assh_a in "$@"; do
    case "$__assh_a" in
      *@127.0.0.1:*|127.0.0.1:*)
        __assh_p=${__assh_a#*:}
        __assh_a="${__assh_a:0:${#__assh_a}-${#__assh_p}}$(__assh_drive "$__assh_p")";;
      @*/*) ;;
      @*) printf 'asscp: give @NAME first; a local path is ./%%s\n' "$__assh_a" >&2; return 2;;
    esac
    __assh_scp+=("$__assh_a")
  done
  __assh_agent
  command scp $(__assh_mux) "${__assh_scp[@]:1}"
}
# Calls share one SSH connection (OpenSSH ControlMaster) instead of a full
# handshake each. The control socket needs a private directory, so this only
# happens with a user-owned XDG_RUNTIME_DIR; the master exits 60s after the
# last call and removes its socket. ASSH_NO_MUX=1 disables it. Unix socket
# paths are limited to 107 bytes and ssh adds a 17-byte suffix while binding,
# so a runtime directory longer than 40 bytes is not used (ssh would fail).
# A shared connection checks no host key again, so its name contains the key:
# another device may have taken over the port.
__assh_mux() {
  [ -z "${ASSH_NO_MUX-}" ] && [ -d "${XDG_RUNTIME_DIR-}" ] && [ -O "$XDG_RUNTIME_DIR" ] && [ "${#XDG_RUNTIME_DIR}" -le 40 ] || return 0
  local k=${ASSH_HOST_KEY//\//_}
  printf '%%s\n' -o ControlMaster=auto -o "ControlPath=$XDG_RUNTIME_DIR/assh-$ASSH_PORT-${k: -20}" -o ControlPersist=60
}
# Runs "$@" for each tunnel of this user until it succeeds, with these set:
# p (port), n (name), k (host key), o (system) and s (agent socket). They are in
# the environment of the tunnel's session process, a cat; only the user's own
# processes count, for root as well. An older assh gives no name and no key.
__assh_tunnels() {
  local f v s p n k o
  for f in /proc/[0-9]*/comm; do
    { read -r v <"$f"; } 2>/dev/null && [ "$v" = cat ] && [ -O "$f" ] || continue
    s='' p='' n='' k='' o=''
    while IFS= read -r -d '' v; do
      case "$v" in
        SSH_AUTH_SOCK=*) s=${v#*=};;
        ASSH_TUNNEL_PORT=*) p=${v#*=};;
        ASSH_TUNNEL_NAME=*) n=${v#*=};;
        ASSH_TUNNEL_HOST_KEY=*) k=${v#*=};;
        ASSH_TUNNEL_OS=*) o=${v#*=};;
      esac
    done 2>/dev/null <"${f%%comm}environ"
    [ -S "$s" ] && [ -O "$s" ] && [[ $p =~ ^[0-9]+$ && $n$o =~ ^[A-Za-z0-9._-]*$ && $k =~ ^[A-Za-z0-9+/=\ -]*$ ]] || continue
    "$@" && return
  done
  return 1
}
# The tunnel's forwarded agent socket changes when it reconnects, so it is
# looked up before each call. Without /proc, keep the last known socket.
__assh_agent() {
  __assh_tunnels eval '[ "$p" = "$ASSH_PORT" ] && export ASSH_AGENT_SOCKET="$s"' || :
}
# Prints the tunnels, or with $2 those of that name.
__assh_list() {
  case "$#:${1-}" in 0:|1:--json|2:) ;; *) printf 'usage: assh list [--json]\n' >&2; return 2;; esac
  [ -r /proc/self/environ ] || { printf 'assh: finding the tunnels needs /proc on the relay\n' >&2; return 1; }
  local __assh_only=${2-}
  # The calling script may have pipefail or errexit on.
  { __assh_tunnels eval '[ "$n" = "${__assh_only:-$n}" ] && printf "%%s %%s %%s\n" "$p" "${n:-?}" "$k"; false' || :; } | command sort -n | {
    local p n k f c j=[
    [ -n "${1-}" ] || printf '  %%-5s  %%-20s  %%s\n' PORT NAME 'HOST KEY'
    while read -r p n k; do
      f=$(printf '%%s\n' "$k" | command ssh-keygen -lf - 2>/dev/null) || :
      f=${f#* } f=${f%%%% *} c=' '
      [ "$p" != "$ASSH_PORT" ] || [ "${k:-$ASSH_HOST_KEY}" != "$ASSH_HOST_KEY" ] || c='*'
      if [ -z "${1-}" ]; then printf '%%s %%-5s  %%-20s  %%s\n' "$c" "$p" "$n" "${f:-${k:-?}}"; continue; fi
      n=${n#\?} n=${n:+\"$n\"} f=${f:+\"$f\"} k=${k:+\"$k\"} c=${c# }
      printf '%%s{"port":%%s,"name":%%s,"fingerprint":%%s,"host_key":%%s,"current":%%s}' "$j" "$p" "${n:-null}" "${f:-null}" "${k:-null}" "$([ -n "$c" ] && echo true || echo false)"
      j=,
    done
    [ -z "${1-}" ] || printf '%%s]\n' "${j#,}"
  }
}
# Points ASSH_* at the tunnel that $1 means, @NAME or @PORT; the caller has made
# them local. Several devices can have one name, and then none of them is chosen.
__assh_select() {
  local t=${1#@} c=0 P='' K='' S='' O=''
  __assh_tunnels eval 'case "$t" in "") ;; "$n"|"$p") c=$((c+1)) P=$p K=$k S=$s O=$o;; esac; false' || :
  case "$c:$K" in
    1:?*) __assh_use "$P" "$K" "$S" "$O"; return;;
    1:) printf 'assh: the device on port %%s has an older assh, which does not publish the host key to verify\n' "$P" >&2;;
    0:) printf 'assh: no device %%s here; connected devices:\n' "$1" >&2; __assh_list >&2;;
    *) printf 'assh: %%s devices have the name %%s; give the port instead, as in @%%s:\n' "$c" "$t" "$P" >&2; __assh_list '' "$t" >&2;;
  esac
  return 255
}
# Sets ASSH_* for one tunnel: port, host key, agent socket, system.
__assh_use() {
  local o="%s"
  export ASSH_PORT="$1" ASSH_HOST_KEY="$2" ASSH_AGENT_SOCKET="$3" ASSH_TARGET_OS="$4"
  export ASSH_SSH_COMMAND="ssh $o -p $1 agent@127.0.0.1" ASSH_SCP_COMMAND="scp $o -P $1"
  export ASSH_CONNECTION_JSON="{\"host\":\"127.0.0.1\",\"port\":$1,\"user\":\"agent\",\"host_key\":\"$2\",\"target_os\":\"$4\"}"
}
export -f assh asscp __assh_mux __assh_drive __assh_agent __assh_tunnels __assh_list __assh_select __assh_use
__assh_use %d %s %s %s
export ASSH_HOST=127.0.0.1 ASSH_USER=agent
export ASSH_AGENT_HELP=%s
export ASSH_FILE_CLIENT=%s`, selectDevice, shellQuote(connectionWriter), selectDevice, opts, c.RemotePort, shellQuote(strings.TrimSpace(c.HostKey)), shellQuote(c.AgentSocket), runtime.GOOS,
		shellQuote(c.AgentHint()), shellQuote(filesvc.ClientScript)))
}

// selectDevice makes the rest of a helper reach the device that its first
// argument names; ASSH_* have their old values again when the helper returns.
const selectDevice = `local -x ASSH_PORT="$ASSH_PORT" ASSH_HOST_KEY="$ASSH_HOST_KEY" ASSH_AGENT_SOCKET ASSH_SSH_COMMAND ASSH_SCP_COMMAND ASSH_CONNECTION_JSON ASSH_TARGET_OS; __assh_select "$1" || return; shift`

// withoutComments drops comment lines, which the relay does not need: the whole
// script travels in one command line. No string in it has a line starting with #.
func withoutComments(script string) string {
	var b strings.Builder
	for line := range strings.Lines(script) {
		if !strings.HasPrefix(strings.TrimLeft(line, " \t"), "#") {
			b.WriteString(line)
		}
	}
	return b.String()
}

const connectionWriter = `import json,os,sys,tempfile
path=os.path.abspath(os.path.expanduser(sys.argv[1]))
data=json.loads(os.environ['ASSH_CONNECTION_JSON'])
sock=os.environ.get('ASSH_AGENT_SOCKET','')
# The snapshot names the socket itself; its readers lack this shell's variables.
data.update(ssh_auth_sock=sock,ssh_command=os.environ.get('ASSH_SSH_COMMAND','').replace('$ASSH_AGENT_SOCKET',sock),socket_ephemeral=True)
if os.path.isdir(path): sys.exit('assh: %s is a directory; give a file path' % path)
if not os.path.isdir(os.path.dirname(path)): sys.exit('assh: directory %s does not exist' % os.path.dirname(path))
fd,tmp=tempfile.mkstemp(prefix='.assh-connection-',dir=os.path.dirname(path))
try:
 with os.fdopen(fd,'w',encoding='utf-8') as f:
  json.dump(data,f,ensure_ascii=False,indent=2);f.write('\n');f.flush();os.fsync(f.fileno())
 os.chmod(tmp,0o600)
 os.replace(tmp,path)
except BaseException:
 try: os.unlink(tmp)
 except FileNotFoundError: pass
 raise
print(path)
print('assh: saved connection snapshot; the forwarded agent socket expires when this connection closes',file=sys.stderr)`

// AgentHint is printed at the end of the interactive login, if there is no
// Welcome. It stays in the environment for agents.
func (c Config) AgentHint() string {
	shell := "Commands run in Bash."
	if runtime.GOOS == "windows" {
		shell = "Commands run in PowerShell."
	}
	return fmt.Sprintf("assh: connected to %s at agent@127.0.0.1:%d\nUse assh help or assh capabilities --json to discover enabled tools.\nassh info --json reports the actual local user and working directory.\n%s Files: assh put/get/sync; MCP: assh mcp.\nUse assh dry-run before an operation to preview its plan.\n", runtime.GOOS, c.RemotePort, shell)
}

// LoginArgs runs native ssh on the caller's own terminal with the user's
// OpenSSH arguments unchanged, so agent forwarding (-A), port forwards, jump
// hosts and verbosity mean exactly what they mean to ssh. The session command
// starts an interactive Bash whose rcfile is LoginRC, carried compressed
// inside the command. Bash 3 needs a regular rcfile; that temporary file
// deletes itself before profiles or prompts run. A login that can be repeated
// (LoginID) also gets the tunnel's timeouts where the user has set none.
func (c Config) LoginArgs() []string {
	if c.LoginID != "" {
		c.ConnectTimeout *= 2 // the relay is there, and nothing else is tried
	}
	args := append([]string{"-tt"}, remoteCommand(c.LoginCommand())...)
	args = append(args, c.proxyArgs()...)
	user, open := c.without(isJump)
	if c.Fallback == "" {
		user = c.SSHArgs
	}
	if c.LoginID == "" {
		return append(args, user...)
	}
	// Only a login that notices the loss of its connection can be repeated.
	defaults := []string{"-o", fmt.Sprintf("ConnectTimeout=%d", c.connectTimeout())}
	if !c.KeepAlive {
		defaults = append(defaults, "-o", "ServerAliveInterval=15")
	}
	if !open {
		return append(append(args, defaults...), user...)
	}
	return append(append(args, user...), defaults...)
}

// loginProfile makes the rcfile behave like a login: sshd shows no MOTD for a
// session that runs a command, so the files pam_motd and sshd read are shown
// here; the profiles then load once, in Bash's login order.
const loginProfile = `# Bash 4+ reads this file from fd 9; close it so the session's commands
# do not inherit it. Bash has read the whole rcfile before running it.
exec 9<&-
for __assh_f in /run/motd.dynamic /etc/motd; do [ -r "$__assh_f" ] && cat "$__assh_f"; done
[ -r /etc/profile ] && . /etc/profile
for __assh_f in ~/.bash_profile ~/.bash_login ~/.profile; do if [ -r "$__assh_f" ]; then . "$__assh_f"; break; fi; done
unset __assh_f
# A non-login shell has no logout builtin and skips ~/.bash_logout.
logout() { exit "$@"; }
[ -n "$(trap -p EXIT)" ] || trap '[ -r ~/.bash_logout ] && . ~/.bash_logout' EXIT
`

// LoginRC is the rcfile of the interactive login Bash.
func (c Config) LoginRC() string {
	welcome := `"$ASSH_AGENT_HELP"`
	if c.Welcome != "" {
		welcome = shellQuote(c.Welcome)
	}
	rc := loginProfile + c.RelayShellScript() + "\nprintf %s " + welcome + "\n"
	if c.Return != nil {
		rc += withoutComments(returnScript) + fmt.Sprintf("__assh_return %d %d\nunset -f __assh_return __assh_tmux\n", int(c.Return.Lost.Seconds()), int(c.Return.Began.Seconds()))
	}
	return rc
}

// Return tells how long ago the last login lost its connection, at least, and
// how long ago it began.
type Return struct{ Lost, Began time.Duration }

// returnScript attaches the session of screen or tmux in which the last login
// was when its connection was lost.
const returnScript = `__assh_tmux() { echo 'assh: returning to your tmux session'; tmux attach -t "$1"; }
__assh_return() {
  local f g t n s v tty id='' now since old='' tries=1
  printf -v now '%(%s)T' -1 2>/dev/null || now=$(date +%s)
  since=$((now-$1))
  # The relay may not have noticed the loss. Then the last login is still there,
  # and its terminal tells the session. That program is detached, not ended.
  for f in /proc/[0-9]*; do
    [ -O "$f" ] && [ "$f" != "/proc/$$" ] && { read -r v v v s v v t v <"$f/stat" && read -r v <"/proc/$s/comm"; } 2>/dev/null && [[ $v == sshd* ]] || continue
    while IFS= read -r -d '' v; do
      [ "$v" != "ASSH_LOGIN_ID=$ASSH_LOGIN_ID" ] || old+=" $t:$(readlink "$f/fd/0")"
    done 2>/dev/null <"$f/environ"
  done
  if [ -n "$old" ]; then
    since=$((now-1)) n=0 tries=20
    for v in $old; do
      t=${v%%:*} tty=${v#*:}
      while read -r s g; do
        [ "$s" != "$tty" ] || { tmux detach-client -t "$tty"; id=$g; }
      done < <(tmux list-clients -F '#{client_tty} #{session_id}' 2>/dev/null)
      for g in /proc/[0-9]*/stat; do
        { read -r s f v v v v v <"$g"; } 2>/dev/null && [ "$f" = '(screen)' ] && [ "${v%% *}" = "$t" ] && kill -HUP "$s" && n=1
      done
    done
    [ -z "$id" ] || { __assh_tmux "$id"; return; }
    [ $n = 1 ] || return
  fi
  # The socket of a session of screen is executable while somebody is in it, and
  # its time is that of the last change of this.
  g=$(screen -ls 2>/dev/null | tr -d '\r' | sed -n 's/.* Sockets\{0,1\} in \(.*\)\.$/\1/p')
  while [ -n "$g" ] && [ $tries -gt 0 ]; do
    for f in "$g"/*; do
      [ -S "$f" ] && [ ! -x "$f" ] && t=$(stat -c %Y "$f" 2>/dev/null) && [ "$t" -ge "$since" ] && since=$t id=${f##*/}
    done
    [ -z "$id" ] || { printf 'assh: returning to your screen session %s\n' "${id#*.}"; screen -r "$id"; return; }
    tries=$((tries-1))
    [ $tries = 0 ] || sleep 0.1
  done
  [ -z "$old" ] || return
  # tmux does not tell when a session was left, only when it was entered.
  since=$((now-$2))
  while read -r n t s; do
    [ "$n" = 0 ] && [ "$t" -ge "$since" ] && since=$t id=$s
  done < <(tmux list-sessions -F '#{session_attached} #{session_last_attached} #{session_id}' 2>/dev/null)
  [ -z "$id" ] || __assh_tmux "$id"
}
`

// LoginCommand is the remote command of the interactive login. The relay's
// login shell may be any POSIX sh; Bash itself provides <(...). Without the
// needed tools the user still gets a plain login shell.
func (c Config) LoginCommand() string {
	var b bytes.Buffer
	z, _ := gzip.NewWriterLevel(&b, gzip.BestCompression)
	_, _ = io.WriteString(z, c.LoginRC())
	_ = z.Close()
	payload := base64.StdEncoding.EncodeToString(b.Bytes())
	bootstrap := "__assh_decode() { printf %s " + payload + " | base64 -d | gzip -dc; }; " + `
if [ "${BASH_VERSINFO[0]}" -lt 4 ]; then
  umask 077
  rc=$(mktemp "${TMPDIR:-/tmp}/assh-rc.XXXXXXXX") || exit 1
  trap 'command rm -f -- "$rc"' EXIT HUP INT TERM
  { printf 'command rm -f -- %q\n' "$rc"; __assh_decode; } >"$rc" || exit 1
  exec bash --rcfile "$rc" -i
else
  exec 9< <(__assh_decode)
  exec bash --rcfile /dev/fd/9 -i
fi`
	id := ""
	if c.LoginID != "" {
		id = "export ASSH_LOGIN_ID=" + c.LoginID + "; "
	}
	return id + "command -v bash >/dev/null && command -v base64 >/dev/null && command -v gzip >/dev/null || " +
		"{ echo 'assh: the relay needs bash, base64 and gzip for the assh environment; starting a plain shell' >&2; exec \"${SHELL:-/bin/sh}\" -l; }; " +
		"exec bash -c " + shellQuote(bootstrap)
}

// RelayCommand is useful to a process outside the interactive SSH session: it
// supplies that tunnel's agent socket and host verification entirely in argv.
func RelayCommand(port int, hostKey, socket string) string {
	return "SSH_AUTH_SOCK=" + shellQuote(socket) + " ssh " + quotedArgs(ReverseOptions(port, hostKey)) + fmt.Sprintf(" -p %d agent@127.0.0.1", port)
}
