#!/bin/sh
# ASSH_TEST_USER is the relay account (default root); arguments go to sshd.
set -eu
user=${ASSH_TEST_USER:-root}
id "$user" >/dev/null 2>&1 || adduser -D "$user"
home=$(getent passwd "$user" | cut -d: -f6)
ssh-keygen -A
mkdir -p "$home/.ssh" /run/sshd
cp /workspace/work/integration/relay.pub "$home/.ssh/authorized_keys"
chmod 700 "$home/.ssh"
chmod 600 "$home/.ssh/authorized_keys"
chown -R "$user" "$home/.ssh"
cat >/etc/ssh/sshd_config <<'EOF'
Port 22
ListenAddress 0.0.0.0
HostKey /etc/ssh/ssh_host_ed25519_key
PermitRootLogin prohibit-password
PubkeyAuthentication yes
PasswordAuthentication no
KbdInteractiveAuthentication no
AllowTcpForwarding yes
GatewayPorts no
PermitTTY yes
PrintMotd yes
PrintLastLog yes
Subsystem sftp internal-sftp
LogLevel VERBOSE
EOF
printf 'ASSH_TEST_REAL_MOTD\n' >/etc/motd
printf "printf 'ASSH_TEST_PROFILE_ONCE\\n'\nPS1='ASSH_TEST_PROMPT> '\n" >/etc/profile.d/assh-test.sh
sed -i "/^$user:/s#:/bin/[^:]*\$#:/bin/bash#" /etc/passwd
# Alpine accounts start locked; public-key-only access remains required by sshd.
passwd -u "$user" >/dev/null 2>&1 || true
exec /usr/sbin/sshd -D -e "$@"
