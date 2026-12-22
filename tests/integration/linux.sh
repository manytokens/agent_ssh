#!/usr/bin/env bash
# End-to-end tests on Linux: the real assh and OpenSSH in two containers, the
# computer and the relay.
#   tests/integration/linux.sh [ASSH-BINARY]    default: build it, with Docker if Go is not installed
# ASSH_E2E_PREFIX (default assh-e2e) names the containers, so that two runs can
# share a machine. Removes only what it has created. Needs Docker and Bash 4.4+.
set -Eeuo pipefail
shopt -s inherit_errexit
fixtures=/workspace/work/integration checks=/workspace/tests/integration

# Repeats COMMAND until it succeeds, for at most SECONDS.
within() { # SECONDS WHAT COMMAND...
  local end=$((SECONDS + $1)) what=$2
  shift 2
  until "$@"; do
    [ $SECONDS -lt $end ] || { echo "timed out waiting for $what" >&2; return 1; }
    sleep 0.3
  done
}

# In the relay shell of a login, which types "linux.sh on-relay CHECK ...".
on_relay_tools() {
  local check failed=0 names=() pids=()
  for check in env_checks.py tool_exec_checks.py tool_file_checks.py tool_mcp_checks.py \
    "agent_checks.py --state tools --agent-socket $ASSH_AGENT_SOCKET --port $ASSH_PORT"; do
    # shellcheck disable=SC2086 # the check and its options
    python3 $checks/$check >"/tmp/${check%% *}.log" 2>&1 & pids+=($!) names+=("${check%% *}")
  done
  for check in "${!pids[@]}"; do
    if wait "${pids[check]}"; then echo "PASS ${names[check]}"; else
      failed=1
      echo "FAILED ${names[check]}"
      cat "/tmp/${names[check]}.log"
    fi
  done
  return $failed
}
on_relay_fallback() { # KIND
  local file=/tmp/$1.bin
  [ "$(assh run 'echo $((6 * 7))')" = 42 ]
  assh status | grep "\"pty_fallback\": *\"$1\""
  assh list | grep "^\* $ASSH_PORT  *fallback-$1 "
  [ "$(cd / && assh "@fallback-$1" run 'echo $((6 * 7))')" = 42 ]
  head -c 5000000 /dev/urandom >"$file"
  assh put "$file" "$1.bin"
  assh get "$1.bin" "$file.back"
  cmp "$file" "$file.back"
}
trap 'echo "failed: $BASH_COMMAND (line $LINENO)" >&2' ERR
if [ "${1-}" = on-relay ]; then "on_relay_$2" "${@:3}"; exit; fi

root=$(cd "$(dirname "$0")/../.." && pwd)
prefix=${ASSH_E2E_PREFIX:-assh-e2e}
run=$(date +%s)-$$ out=$(mktemp -d)
label=assh-e2e-run=$run
image=$prefix:$run
cleanup() {
  trap - ERR
  # shellcheck disable=SC2046 # lists of IDs
  {
    kill $(jobs -p)
    docker rm -fv $(docker ps -aq --filter "label=$label")
    docker network rm $(docker network ls -q --filter "label=$label")
    docker image rm "$image"
    rm -rf "$out"
  } >/dev/null 2>&1 || true
}
trap cleanup EXIT
trap 'exit 130' INT TERM

computer() { timeout 150 docker exec -i -u dev -e TERM=xterm -w $fixtures "$prefix-computer" "$@"; }
relay() { timeout 60 docker exec -i -u dev "$prefix-relay" "$@"; }
# The checks run in parallel, each with a profile of its own.
status() { computer assh status --state-dir $fixtures/"$1" --json; }
field() { status "$1" | sed -n "s/^  \"$2\": \"\{0,1\}\([^\",]*\).*/\1/p"; }
stop() { computer assh stop --state-dir $fixtures/"$1"; }
# assh as a user starts it, on a terminal. Its input is typed there.
login() { # NAME ARGS...
  computer python3 -c 'import os, pty, sys; sys.exit(os.waitstatus_to_exitcode(pty.spawn(sys.argv[1:])))' \
    assh --state-dir $fixtures/"$1" --workdir $fixtures "${@:2}"
}

test_tools() {
  login tools dev@relay <<<"assh run 'echo HELPER_\$((6 * 7))'; asscp agent@127.0.0.1:relay.pub /tmp/copy && cmp /tmp/copy $fixtures/relay.pub && bash $checks/linux.sh on-relay tools; exit" | tee "$out/tools.login"
  grep -q HELPER_42 "$out/tools.login"
  # The login shows the banner and loads the profile once, and nothing of its own setup.
  [ "$(grep -c ASSH_TEST_REAL_MOTD "$out/tools.login")" = 1 ]
  [ "$(grep -c ASSH_TEST_PROFILE_ONCE "$out/tools.login")" = 1 ]
  [ "$(grep -cE '__assh_|ASSH_READY_' "$out/tools.login")" = 0 ]
  [ "$(field tools phase)" = stopped ]
}

login_done() { grep -q 'result [0-9]' "$1" || ! kill -0 "$2" 2>/dev/null; }
test_fallback() { # KIND MESSAGE ARGS...
  local name=fallback-$1 text login args
  text=$out/$name.login args=(--name "$name" --connect-timeout 5 -o ServerAliveInterval=2 -o ServerAliveCountMax=3 "${@:3}")
  login "$name" "${args[@]}" \
    <<<"bash $checks/linux.sh on-relay fallback $1; echo result \$?" >"$text" 2>&1 &
  login=$!
  within 120 "the checks in the login" login_done "$text" $login || true
  cat "$text"
  grep -q "falling back to a PTY connection $2" "$text"
  grep -q 'result 0' "$text"
  # This ends the login as well.
  stop "$name"
  wait $login || true
  # The next start does not wait for the timeout again.
  computer assh start --state-dir $fixtures/"$name" "${args[@]}" | tee "$text"
  grep -q "starting with the PTY connection $2 that worked last time" "$text"
  [ "$(grep -c 'falling back' "$text")" = 0 ]
  stop "$name"
}

# As after a change of network, no packet of the present connections arrives any
# more. The relay's sshd does not notice, and goes on holding the port for them.
cut_connections() { # PORT
  docker exec -i "$prefix-computer" sh -ec '
    ports=$(netstat -tn | sed -n "s/.*:\([0-9]*\) .*:$1 .*ESTABLISHED.*/\1/p"); [ -n "$ports" ]
    for p in $ports; do nft "add rule ip e2e in tcp dport $p drop; add rule ip e2e out tcp sport $p drop"; done' sh "$1"
}

online_again() { [ "$(field reconnect phase)" = online ] && [ "$(field reconnect attempt)" -gt "$1" ]; }
test_reconnect() {
  local before port
  computer assh start --state-dir $fixtures/reconnect -p 2201 -o ServerAliveInterval=2 -o ServerAliveCountMax=2 dev@relay
  port=$(field reconnect remote_port) before=$(field reconnect attempt)
  cut_connections 2201
  within 60 "the tunnel after the cut" online_again "$before"
  computer grep 'ended the lost connection that still held the relay port' reconnect/assh.log
  before=$(field reconnect attempt)
  docker exec "$prefix-relay" sh -ec 'p=$(cat /run/sshd-2201.pid); pkill -P $p; kill $p'
  within 10 "the end of sshd" docker exec "$prefix-relay" test ! -e /run/sshd-2201.pid
  start_sshd 2201
  within 60 "the tunnel after the restart of sshd" online_again "$before"
  [ "$(field reconnect remote_port)" = "$port" ]
  [ "$(relay sh -c "$(field reconnect relay_command) 'echo \$((6 * 7))'")" = 42 ]
  stop reconnect
}

# An sshd of its own, whose restart does not disturb the other checks.
start_sshd() { # PORT
  docker exec "$prefix-relay" /usr/sbin/sshd -p "$1" -o "PidFile=/run/sshd-$1.pid" -E "/var/log/sshd-$1.log"
  within 10 "sshd on port $1" computer nc -z relay "$1"
}

# A login that loses its connection is repeated, in the same session of screen
# or tmux, whether the relay's sshd has noticed the loss or not. If it has, assh
# takes the session that was left last, so each check has an account of its own.
test_login_again() { # PROGRAM PORT ACCOUNT COMMAND
  local text=$out/again-$1.login keys=$out/again-$1.keys login lost=0
  shows() { grep -qE -- "$1" "$text"; }
  types() { printf '%s\r' "$1" >&3; }
  losses() { [ "$(grep -c 'onnection lost; connecting and logging in again' "$text")" = "$1" ]; }
  returns() { [ "$(grep -c "returning to your $1 session" "$text")" = "$2" ]; }
  mkfifo "$keys"
  # shellcheck disable=SC2064 # the present name
  trap "cat '$text'" EXIT
  login "again-$1" -p "$2" -o ServerAliveInterval=1 -o ServerAliveCountMax=2 "$3@relay" <"$keys" >"$text" 2>&1 &
  login=$!
  exec 3>"$keys"
  within 30 "the login" shows 'ASSH_TEST_PROMPT> '
  types "$4"
  sleep 1
  types 'kept=$((6 * 7)); echo "STARTED_$kept"'
  within 10 "the session of $1" shows STARTED_42
  for how in unnoticed noticed; do
    if [ $how = unnoticed ]; then cut_connections "$2"; else docker exec "$prefix-relay" sh -ec 'pkill -P $(cat "/run/sshd-$1.pid")' sh "$2"; fi
    lost=$((lost + 1))
    within 20 "the end of the login" losses $lost
    types 'echo "TYPED_$kept"' # in vain
    within 30 "the return to the session of $1 ($how)" returns "$1" $lost
    sleep 1
    types "echo \"AGAIN_${how}_\$kept\""
    within 10 "the session of $1 ($how)" shows "AGAIN_${how}_42"
  done
  ! shows TYPED_42
  types exit # the session
  sleep 1
  types 'exit 255' # the login, which is not a loss either
  exec 3>&-
  local status=0
  wait $login || status=$?
  [ $status = 1 ]
  trap - EXIT
}

# A program that is cut off leaves the terminal in order, here that of tmux.
test_terminal() {
  local before after
  mux() { computer tmux -L terminal "$@"; }
  modes() { mux display -p -t w '#{alternate_on} #{mouse_any_flag} #{mouse_sgr_flag} #{keypad_flag} #{keypad_cursor_flag} #{insert_flag} #{wrap_flag} #{origin_flag} #{scroll_region_upper}-#{scroll_region_lower}'; }
  screen_shows() { [[ $(mux capture-pane -p -t w) =~ $1 ]]; }
  in_program() { [ "$(mux display -p -t w '#{alternate_on}')" = 1 ]; }
  mux new-session -d -s w -x 100 -y 30 "assh --state-dir $fixtures/terminal --workdir $fixtures -p 2204 -o ServerAliveInterval=1 -o ServerAliveCountMax=2 dev@relay"
  within 30 "the login" screen_shows 'TEST_PROMPT>$'
  before=$(modes)
  # The last sequence is incomplete.
  mux send-keys -t w "printf '\\033[?1049h\\033[?25l\\033[?1h\\033=\\033[?1003;1006;1004;2004h\\033[5;12r\\033[?6h\\033[?7l\\033[4h\\033(0\\033[1;31m\\033]0;title'; sleep 99" Enter
  within 10 "the program" in_program
  [ "$(modes)" != "$before" ]
  cut_connections 2204
  within 40 "the next login" screen_shows 'is ready again.*TEST_PROMPT>$'
  after=$(modes)
  echo "before $before, after $after"
  [ "$after" = "$before" ]
  mux send-keys -t w 'echo lqk_$((6 * 7))' Enter
  within 10 "readable text" screen_shows 'lqk_42'
  mux send-keys -t w exit Enter
  # The relay has not noticed the loss, so the program would go on there.
  docker exec "$prefix-relay" sh -c 'pkill -P $(cat /run/sshd-2204.pid)'
}

setup() { # [BINARY]
  docker build -q -t "$image" - <"$root/.devcontainer/Dockerfile" &
  if [ -n "${1-}" ]; then
    cp "$1" "$out/assh"
  elif command -v go >/dev/null; then
    (cd "$root" && CGO_ENABLED=0 go build -o "$out/assh" ./cmd/assh)
  fi
  wait $!
  if [ ! -e "$out/assh" ]; then
    docker run --rm --label "$label" --cpus "$(nproc --ignore=1)" --memory 3g --pids-limit 2048 -v "$root:/workspace:ro" "$image" \
      sh -c 'CGO_ENABLED=0 go build -buildvcs=false -o /tmp/assh ./cmd/assh && cat /tmp/assh' >"$out/assh"
  fi
  chmod 755 "$out/assh"
  # Docker refuses names that are in use, so nobody else's containers are touched.
  docker network create --label "$label" "$prefix"
  local limits=(-d --init --label "$label" --network "$prefix" --cpus 2 --memory 1g --pids-limit 1024)
  docker run "${limits[@]}" --name "$prefix-computer" --hostname computer --cap-add NET_ADMIN -v "$root/tests:/workspace/tests:ro" -v $fixtures "$image"
  docker cp "$out/assh" "$prefix-computer:/usr/local/bin/assh"
  # Connections to port 2200 cross a network that drops low priority packets.
  # nftables needs no kernel module but nf_tables, which Docker uses itself.
  docker exec -i "$prefix-computer" sh -ec "adduser -D dev; chown dev $fixtures; nft -f -" <<'END'
table ip e2e {
  chain in { type filter hook input priority 0; tcp sport 2200 ip dscp cs1 drop; }
  chain out { type filter hook output priority 0; tcp dport 2200 ip dscp cs1 drop; }
}
END
  computer sh -ec 'for key in relay agent; do ssh-keygen -q -t ed25519 -N "" -f $key; done; mkdir -m 700 ~/.ssh; echo "IdentityFile $PWD/relay" >~/.ssh/config'
  # Ports 22222 and 22223 are taken, so that assh has to choose others. With this
  # IPQoS, a default until OpenSSH 10.1, sshd marks low priority packets with cs1.
  docker run "${limits[@]}" --name "$prefix-relay" --hostname relay --network-alias relay --volumes-from "$prefix-computer" -e ASSH_TEST_USER=dev "$image" \
    sh $checks/relay-entrypoint.sh -p 22 -p 2200 -p 22222 -p 22223 -o 'IPQoS af21 cs1'
  within 30 "the relay's sshd" computer nc -z relay 2200
  start_sshd 2201
  start_sshd 2202
  start_sshd 2203
  start_sshd 2204
  docker exec "$prefix-relay" sh -ec 'adduser -D -s /bin/bash other; passwd -u other 2>/dev/null; cp -r ~dev/.ssh ~other/; chown -R other ~other/.ssh'
  computer sh -c 'cat >~/.ssh/known_hosts' <<<"* $(docker exec "$prefix-relay" cat /etc/ssh/ssh_host_ed25519_key.pub)"
}

leftovers() { for c in computer relay; do docker exec "$prefix-$c" ps -o user,pid,args | sed -n "s/^\(dev\|other\) /$c: /p"; done; }
nothing_left() { [ -z "$(leftovers)" ]; }

failed=() parts=() pids=()
start() { # PART FUNCTION ARGS...
  (SECONDS=0; "${@:2}"; echo "PASS $1 (${SECONDS}s)") >"$out/$1.log" 2>&1 </dev/null &
  parts+=("$1") pids+=($!)
}
finish() {
  local i
  for i in "${!pids[@]}"; do
    if wait "${pids[i]}"; then tail -n 1 "$out/${parts[i]}.log"; else failed+=("${parts[i]}"); fi
  done
  parts=() pids=()
  [ ${#failed[@]} != 0 ] || return 0
  # The cause is probably in the last of these logs, that of the check itself.
  {
    echo "== sshd"
    docker logs "$prefix-relay" 2>&1 | grep -vE 'Postponed|Accepted key|Transferred|rexec|User child|Closing' | tail -n 150
    docker exec "$prefix-relay" sh -c 'tail -n 100 /var/log/sshd-*.log'
    computer sh -c 'tail -n 100 */assh.log'
    leftovers
  } 2>&1 || true
  for i in "${failed[@]}"; do echo "== FAILED: $i"; cat "$out/$i.log"; done
  exit 1
}

start setup setup "$@"
finish
start tools test_tools
start fallback-relay test_fallback relay "to the relay" -p 2200 dev@relay
start fallback-jump test_fallback jump "through the jump host" -J dev@relay:2200 dev@127.0.0.1
start reconnect test_reconnect
start terminal test_terminal
start again-screen test_login_again screen 2202 dev 'screen -S work'
start again-tmux test_login_again tmux 2203 other 'tmux new -s work'
finish
start no-processes-left within 15 "the end of all processes" nothing_left
finish
echo "finished in ${SECONDS}s"
