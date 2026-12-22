package app

import (
	"flag"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"testing"

	"agent_ssh/internal/tunnel"
)

func testFlags() *flag.FlagSet {
	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.String("workdir", "", "")
	fs.Int("remote-port", 0, "")
	fs.Bool("no-shell", false, "")
	fs.Bool("json", false, "")
	return fs
}

// Everything that is not one of assh's own options reaches OpenSSH unchanged
// and in order, wherever it appears; assh does not judge it.
func TestOpenSSHArgumentsPassThrough(t *testing.T) {
	for _, tc := range []struct{ in, own, ssh []string }{
		{[]string{"-J", "jump", "-A", "user@relay", "-L", "8080:localhost:80", "-vvv"}, nil, []string{"-J", "jump", "-A", "user@relay", "-L", "8080:localhost:80", "-vvv"}},
		{[]string{"--workdir", `D:\My Projects`, "-p2022", "relay", "--no-shell", "-oUser=me", "--remote-port=22300"},
			[]string{"--workdir", `D:\My Projects`, "--no-shell", "--remote-port=22300"}, []string{"-p2022", "relay", "-oUser=me"}},
		{[]string{"-json", "relay", "-Z", "--typo", "-o"}, []string{"-json"}, []string{"relay", "-Z", "--typo", "-o"}},
		{[]string{"relay", "--", "--json", "-N"}, nil, []string{"relay", "--", "--json", "-N"}},
		{[]string{"-h"}, []string{"-h"}, nil},
	} {
		own, ssh, err := splitArgs(testFlags(), tc.in)
		if err != nil || !reflect.DeepEqual(own, tc.own) || !reflect.DeepEqual(ssh, tc.ssh) {
			t.Errorf("%v: own=%q ssh=%q err=%v", tc.in, own, ssh, err)
		}
	}
}

func TestOwnOptionValuesAndErrors(t *testing.T) {
	fs := testFlags()
	own, ssh, err := splitArgs(fs, []string{"host", "--workdir", "-not-a-flag", "--json"})
	if err != nil || fs.Parse(own) != nil || fs.Lookup("workdir").Value.String() != "-not-a-flag" || !reflect.DeepEqual(ssh, []string{"host"}) {
		t.Fatalf("own=%q ssh=%q err=%v", own, ssh, err)
	}
	if _, _, err := splitArgs(testFlags(), []string{"host", "--workdir"}); err == nil {
		t.Fatal("accepted --workdir without a value")
	}
}

func TestDescribeDestination(t *testing.T) {
	program, err := exec.LookPath("ssh")
	if err != nil {
		t.Skip("OpenSSH unavailable")
	}
	config := filepath.Join(t.TempDir(), "config")
	if err := os.WriteFile(config, []byte("Host alive\n ServerAliveInterval 60\n ProxyJump a,b\nHost *\n HostName relay.example\n User u\n Port 2022\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for host, want := range map[string]tunnel.Config{
		"alive": {Destination: "u@relay.example:2022", Jump: "a,b", KeepAlive: true},
		"plain": {Destination: "u@relay.example:2022"},
	} {
		got, err := describeDestination(program, []string{"-F", config, host})
		if err != nil || got.Effective == "" || got.Destination != want.Destination || got.Jump != want.Jump || got.KeepAlive != want.KeepAlive {
			t.Errorf("%s: %+v %v", host, got, err)
		}
	}
	if _, err := describeDestination(program, []string{"-F", config, "-o", "NoSuchOption=1", "plain"}); err == nil {
		t.Error("a wrong option is accepted")
	}
}
