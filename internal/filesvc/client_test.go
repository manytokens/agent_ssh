package filesvc

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// The Go and Python implementations of the ignore rules must agree, and both
// with git for paths that git tracks.
func TestIgnoreRulesMatchClient(t *testing.T) {
	python := findPython(t)
	type probe struct {
		Patterns []string
		Rel      string
		Dir      bool
		Excluded bool
		Prunable bool
	}
	patterns := [][]string{
		{"*.log"}, {"build/"}, {"/build"}, {"a/b"}, {"a/*/c"}, {"**/x"}, {"a/**"}, {"a/**/c"}, {"*"}, {"[ab]"}, {"[!a-z]"}, {"[^a-c]x"}, {"[]a]"}, {"[a"}, {"[+-9]"}, {"a[/]b"},
		{`\#x`}, {`\!x`}, {"#x"}, {"x "}, {`x\ `}, {"\ufeffx"}, {"x\r"}, {"", " "}, {"/"}, {"?"}, {"文?"}, {"文*"}, {`\*`}, {"a.b"}, {"*.py[co]"},
		{"build", "!build/keep"}, {"!build/keep", "build"}, {"build", "!keep"}, {"build/", "!/build/*/keep"}, {"build", "!other/keep"}, {"a", "!a/b/**"}, {"a/*", "!a/b"}, {"*", "!*/", "!*.c"},
	}
	paths := []string{"a", "b", "c", "x", "x ", "/", "ax", "dx", "]", "[a", "+", "5", "#x", "!x", "*", "文", "文件", "文件夹", "a/b", "a/x", "a/b/c", "a/x/c", "a/x/y/c", "build", "build/keep", "build/x/keep", "build/other", "src/build", "src/build/x", "x.log", "d/x.log", "aXb", "a.b", "m.pyc", "m.py", "keep", "main.c", "d/main.c"}
	var probes []probe
	for _, ps := range patterns {
		rules := parseIgnore(ps)
		for _, rel := range paths {
			for _, dir := range []bool{false, true} {
				if rel != "/" {
					probes = append(probes, probe{ps, rel, dir, rules.excluded(rel, dir), dir && rules.excluded(rel, dir) && rules.prunable(rel)})
				}
			}
		}
	}
	data, _ := json.Marshal(probes)
	cmd := exec.Command(python, "-c", ClientScript[:strings.Index(ClientScript, "if __name__")]+`
bad=0
for p in json.load(sys.stdin):
    out=ignored(p['Rel'],p['Dir'],p['Patterns']);got=(out,bool(p['Dir'] and out and prunable(p['Rel'],p['Patterns'])))
    if got!=(p['Excluded'],p['Prunable']): bad+=1;print(p,'python:',got)
sys.exit(bad>0)
`)
	cmd.Stdin = bytes.NewReader(data)
	cmd.Env = append(os.Environ(), "PYTHONIOENCODING=utf-8", "PYTHONUTF8=1")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	git, err := exec.LookPath("git")
	if err != nil || runtime.GOOS == "windows" {
		return
	}
	// git never re-includes a file below an excluded directory; assh does.
	repo := t.TempDir()
	if out, err := exec.Command(git, "init", "-q", repo).CombinedOutput(); err != nil {
		t.Skip(string(out))
	}
	for _, ps := range patterns {
		if len(ps) > 1 && strings.Contains(strings.Join(ps, ""), "!") {
			continue
		}
		os.WriteFile(filepath.Join(repo, ".gitignore"), []byte(strings.Join(ps, "\n")), 0600)
		for _, rel := range paths {
			if rel == "/" {
				continue
			}
			if (strings.Contains(ps[0], "?") || strings.HasPrefix(ps[0], "[!")) && rel[0] >= 0x80 {
				continue // git matches bytes here, assh characters
			}
			err := exec.Command(git, "-C", repo, "check-ignore", "-q", "--no-index", "--", rel).Run()
			if got := excluded(rel, false, ps); got != (err == nil) {
				t.Errorf("%q %q: assh %v, git %v", ps, rel, got, err == nil)
			}
		}
	}
}

func findPython(t *testing.T) string {
	t.Helper()
	for _, name := range []string{"python3", "python"} {
		if path, err := exec.LookPath(name); err == nil && exec.Command(path, "-c", "").Run() == nil {
			return path
		}
	}
	t.Skip("python unavailable")
	return ""
}

func TestRPCBridge(t *testing.T) {
	if os.Getenv("ASSH_FILE_TEST_BRIDGE") != "1" {
		return
	}
	arg := os.Args[len(os.Args)-1]
	decoded, e := base64.StdEncoding.DecodeString(arg)
	if e != nil {
		os.Exit(2)
	}
	argv := strings.Split(strings.TrimSuffix(string(decoded), "\x00"), "\x00")
	data, _ := io.ReadAll(os.Stdin)
	body, _ := json.Marshal(struct {
		Args []string
		Data []byte
	}{argv, data})
	response, e := http.Post(os.Getenv("ASSH_FILE_TEST_URL"), "application/json", bytes.NewReader(body))
	if e == nil {
		defer response.Body.Close()
		if response.StatusCode != http.StatusOK {
			io.Copy(os.Stderr, response.Body)
			os.Exit(1)
		}
		_, e = io.Copy(os.Stdout, response.Body)
	}
	if e != nil {
		os.Stderr.WriteString(e.Error())
		os.Exit(1)
	}
	os.Exit(0)
}

func TestPythonDownloadSafetyAndResumePlan(t *testing.T) {
	python := findPython(t)
	dir := t.TempDir()
	client := filepath.Join(dir, "client.py")
	if err := os.WriteFile(client, []byte(ClientScript), 0600); err != nil {
		t.Fatal(err)
	}
	const script = `
import importlib.util, pathlib, tempfile, os, io, hashlib, tarfile
spec=importlib.util.spec_from_file_location('client',os.environ['ASSH_QA_CLIENT'])
c=importlib.util.module_from_spec(spec);spec.loader.exec_module(c)
with tempfile.TemporaryDirectory() as tmp:
    root=pathlib.Path(tmp);target=root/'download';part=root/'download.assh-part'
    data=b'new';digest=hashlib.sha256(data).hexdigest()
    def rpc(args,data_arg=None,raw=False):
        if args[:2]==['fs','blocks']:return dict(exists=True,size=len(data),blocks=[digest],sha256=digest,mode='0644')
        return data
    c.rpc=rpc
    for existing in [b'new',b'new trailing',b'n',b'bad']:
        target.write_bytes(b'old');part.write_bytes(existing)
        before=part.read_bytes();plan=c.get('remote',str(target),True)
        assert part.read_bytes()==before
        actual=c.get('remote',str(target))
        assert plan['changed_blocks']==actual['changed_blocks'],(existing,plan,actual)
        assert target.read_bytes()==data
    # Interrupted downloads retain staging bytes without changing the target.
    target.write_bytes(b'old')
    def broken_rpc(args,data_arg=None,raw=False):
        return rpc(args,data_arg,raw) if args[:2]==['fs','blocks'] else b'bad'
    c.rpc=broken_rpc
    try:c.get('remote',str(target))
    except RuntimeError:pass
    else:raise AssertionError('corrupt download accepted')
    assert target.read_bytes()==b'old' and part.exists()
    c.rpc=rpc;c.get('remote',str(target));assert target.read_bytes()==data
    victim=root/'victim';victim.write_bytes(b'precious');target.write_bytes(b'old')
    os.link(victim,part)
    try:c.get('remote',str(target))
    except RuntimeError:pass
    else:raise AssertionError('hardlinked part accepted')
    assert victim.read_bytes()==b'precious';part.unlink()
    legacy=root/'download.part.text';os.link(victim,legacy)
    c.get('remote',str(target),text=True);target.write_bytes(b'old')
    assert victim.read_bytes()==b'precious';legacy.unlink()
    try:os.symlink(victim,part)
    except OSError:pass
    else:
        try:c.get('remote',str(target))
        except RuntimeError:pass
        else:raise AssertionError('symlink part accepted')
        assert victim.read_bytes()==b'precious';part.unlink()
        target.unlink();os.symlink(victim,target)
        try:c.get('remote',str(target))
        except RuntimeError:pass
        else:raise AssertionError('symlink target accepted')
        assert victim.read_bytes()==b'precious';target.unlink()
    tree=root/'tree';tree.mkdir();os.link(victim,tree/'entry.assh-part')
    archive=io.BytesIO()
    with tarfile.open(fileobj=archive,mode='w') as tar:
        info=tarfile.TarInfo('entry');info.size=len(data);info.pax_headers={'ASSH.sha256':digest}
        tar.addfile(info,io.BytesIO(data))
    class Process:
        def __init__(self):self.stdout=io.BytesIO(archive.getvalue())
        returncode=0
        def wait(self):return 0
        def poll(self):return 0
    c.ssh_args=lambda args:args;c.subprocess.Popen=lambda *a,**k:Process()
    c.tar_get('remote',str(tree))
    assert (tree/'entry').read_bytes()==data and victim.read_bytes()==b'precious'
    assert not list(root.rglob('.assh-download-*'))
print('SAFE_DOWNLOAD_OK')
`
	cmd := exec.Command(python, "-c", script)
	cmd.Env = append(os.Environ(), "ASSH_QA_CLIENT="+client)
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("Python download safety: %v\n%s", err, output)
	}
	if !bytes.Contains(output, []byte("SAFE_DOWNLOAD_OK")) {
		t.Fatal(string(output))
	}
}

func TestPythonClientRealRoundtrip(t *testing.T) {
	python := findPython(t)
	exe, _ := os.Executable()
	dir := t.TempDir()
	svc := New(dir)
	defer svc.Close()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var request struct {
			Args []string
			Data []byte
		}
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		var out bytes.Buffer
		if err := svc.Handle(r.Context(), request.Args, bytes.NewReader(request.Data), &out, io.Discard); err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		w.Write(out.Bytes())
	}))
	defer server.Close()
	client := filepath.Join(dir, "client.py")
	if e := os.WriteFile(client, []byte(ClientScript), 0600); e != nil {
		t.Fatal(e)
	}
	const harness = `
import base64, importlib.util, json, os, pathlib, subprocess, tempfile
spec=importlib.util.spec_from_file_location('assh_client',os.environ['ASSH_FILE_CLIENT_PATH'])
c=importlib.util.module_from_spec(spec);spec.loader.exec_module(c)
def rpc(args,data=None,raw=False):
    encoded=base64.b64encode(b'\0'.join(a.encode() for a in args)+b'\0').decode()
    p=subprocess.run([os.environ['ASSH_FILE_TEST_EXE'],'-test.run=^TestRPCBridge$','--',encoded],input=data,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
    if p.returncode: raise RuntimeError(p.stderr.decode())
    return p.stdout if raw else json.loads(p.stdout)
c.rpc=rpc
# Ignore rules: character classes, escapes and escaped trailing spaces.
for rel,pats,want in [('a.cfg',['[ab].cfg'],True),('c.cfg',['[ab].cfg'],False),('x.pyc',['*.py[co]'],True),('x.py',['*.py[co]'],False),('#n',['\\#n'],True),('#n',['#n'],False),('bx',['[!a]x'],True),('ax',['[!a]x'],False),('t ',['t\\ '],True),('t',['t   '],True),('a/b',['a[/]b'],False)]:
    assert c.ignored(rel,False,pats)==want,(rel,pats)
# Exercise argv framing independently of the bridge.
os.environ['ASSH_SSH_COMMAND']='ssh -p 1234 agent@127.0.0.1'
assert base64.b64decode(c.ssh_args(['get','a b',''])[-1].split()[-1])==b'get\0a b\0\0'
def bridge_args(args):
    encoded=base64.b64encode(b'\0'.join(a.encode() for a in args)+b'\0').decode()
    return [os.environ['ASSH_FILE_TEST_EXE'],'-test.run=^TestRPCBridge$','--',encoded]
c.ssh_args=bridge_args
root=pathlib.Path(os.environ['ASSH_FILE_TEST_WORKDIR']);relay=root/'relay';relay.mkdir()
data=b'a'*c.BLOCK+b'b'*c.BLOCK+b'\x00\xfftail';src=relay/'中文.bin';src.write_bytes(data)
plan=c.put(str(src),'remote/data.bin',True);assert plan['changed_blocks']==3 and not (root/'remote').exists()
first=c.put(str(src),'remote/data.bin');assert first['changed_blocks']==3
assert c.put(str(src),'remote/data.bin')['transferred_bytes']==0
data=data[:c.BLOCK]+b'c'*c.BLOCK+data[c.BLOCK*2:];src.write_bytes(data)
assert c.put(str(src),'remote/data.bin')['changed_blocks']==1
# An identical target is neither copied nor renamed, and a stale .part goes.
target=root/'remote/data.bin';before=target.stat().st_mtime_ns
stale=root/'remote/data.bin.assh-part';stale.write_bytes(b'stale')
same=c.put(str(src),'remote/data.bin');assert same['unchanged'] and same['transferred_bytes']==0
assert target.stat().st_mtime_ns==before and not stale.exists()
assert c.put(str(src),'remote/data.bin',True)['changed_blocks']==0
# Corrupt interrupted part; actual per-block hashes force only the bad block back.
data=data[:c.BLOCK*2]+b'\x01\xfetail2';src.write_bytes(data)
part=root/'remote/data.bin.assh-part';part.write_bytes(b'z'*c.BLOCK+data[c.BLOCK:])
# The plan resumes from the retained part, as the real transfer does.
assert c.put(str(src),'remote/data.bin',True)['changed_blocks']==1
assert c.put(str(src),'remote/data.bin')['changed_blocks']==1
assert target.read_bytes()==data
download=relay/'download.bin';assert c.get('remote/data.bin',str(download))['changed_blocks']==3
assert download.read_bytes()==data
assert c.get('remote/data.bin',str(download))['transferred_bytes']==0
download.write_bytes(b'other')
part=pathlib.Path(str(download)+'.assh-part');part.write_bytes(data[:c.BLOCK]+b'x'*c.BLOCK+data[c.BLOCK*2:])
assert c.get('remote/data.bin',str(download))['changed_blocks']==1
text=relay/'text';text.write_bytes('中文\r\na\r\n'.encode())
import tempfile
original_tempfile=tempfile.TemporaryFile
def forbidden_tempfile(*args,**kwargs): raise RuntimeError('dry-run allocated a temporary file')
tempfile.TemporaryFile=forbidden_tempfile
assert c.put(str(text),'remote/dry-text',dry=True,text=True)['sha256']==c.hashlib.sha256('中文\na\n'.encode()).hexdigest()
assert not (root/'remote/dry-text').exists()
tempfile.TemporaryFile=original_tempfile
c.put(str(text),'remote/text',text=True);assert (root/'remote/text').read_bytes()=='中文\na\n'.encode()
c.get('remote/text',str(relay/'normalized'),text=True)
tree=relay/'tree';(tree/'build').mkdir(parents=True);(tree/'build'/'omit').write_text('omit');(tree/'keep').write_bytes(data)
(tree/'.gitignore').write_text('build/\n')
sync=c.sync(str(tree),'synced',True);assert not (root/'synced').exists()
c.sync(str(tree),'synced');assert not (root/'synced/build').exists()
assert c.sync(str(tree),'synced')['transferred_bytes']==0
(tree/'empty').mkdir()
c.tar_put(str(tree),'tar-upload')
c.tar_get('tar-upload',str(relay/'tar-download'))
assert (relay/'tar-download/keep').read_bytes()==data
assert (relay/'tar-download/empty').is_dir()
assert c.tar_put(str(tree),'drytar',True)['dry_run'] and not (root/'drytar').exists()
empty=relay/'empty-root';empty.mkdir()
c.tar_put(str(empty),'empty-upload')
assert (root/'empty-upload').is_dir()
assert c.tar_get('empty-upload',str(relay/'empty-download'))['files']==0
assert (relay/'empty-download').is_dir()
c.tar_get('empty-upload',str(relay/'dry-empty-download'),True)
assert not (relay/'dry-empty-download').exists()
# CLI --tar must reject a regular source before touching the destination,
# including dry-run, instead of accepting an empty archive.
for flags in [[],['--dry-run']]:
    original_argv=c.sys.argv
    c.sys.argv=['assh','get','remote/data.bin',str(relay/'invalid-tar'), '--tar',*flags]
    try:
        try: c.main()
        except NotADirectoryError: pass
        else: raise AssertionError('get --tar accepted a regular file')
    finally: c.sys.argv=original_argv
    assert not (relay/'invalid-tar').exists()
# Permissions: an existing target keeps its own, a new one gets the source's.
if os.name!='nt':
    mode=lambda p: p.stat().st_mode&0o777
    script=relay/'run.sh';script.write_text('echo 1\n');script.chmod(0o750)
    big=relay/'big';big.write_bytes(b'q'*(c.BLOCK+5));big.chmod(0o640)
    old=os.umask(0);os.umask(old)
    for text in (False,True): c.put(str(script),'modes/run%d.sh'%text,text=text)
    c.put(str(big),'modes/big')
    assert mode(root/'modes/run0.sh')==mode(root/'modes/run1.sh')==0o750&~old and mode(root/'modes/big')==0o640&~old
    (root/'modes/big').chmod(0o604);(root/'modes/run0.sh').chmod(0o711)
    script.write_text('echo 2\n');big.write_bytes(b'r'*(c.BLOCK+5))
    c.put(str(script),'modes/run0.sh');c.put(str(big),'modes/big')
    assert mode(root/'modes/big')==0o604 and mode(root/'modes/run0.sh')==0o711
    c.get('modes/run0.sh',str(relay/'got'));assert mode(relay/'got')==0o711&~old
    (relay/'got').chmod(0o600);script.write_text('echo 3\n');c.put(str(script),'modes/run0.sh')
    c.get('modes/run0.sh',str(relay/'got'));assert mode(relay/'got')==0o600 and (relay/'got').read_text()=='echo 3\n'
    # Another assh-part, planted as a link, and a symlinked target.
    (root/'modes/real').write_text('old');os.symlink('real',root/'modes/link')
    c.put(str(script),'modes/link');assert (root/'modes/link').is_symlink() and (root/'modes/real').read_text()=='echo 3\n'
# The user's own file with a .part name survives next to the target.
own=root/'remote/keep.bin.part';own.write_bytes(b'mine');src2=relay/'keep.bin';src2.write_bytes(b'k'*(c.BLOCK*2))
c.put(str(src2),'remote/keep.bin');assert own.read_bytes()==b'mine'
# Names near the 255 byte limit still have room for staging.
# (Windows needs a short directory for that.)
longname='n'*(251 if os.name!='nt' else 60);long=relay/longname;long.write_bytes(b'l'*(c.BLOCK+1))
c.put(str(long),'remote/'+longname);assert (root/'remote'/longname).stat().st_size==c.BLOCK+1
shortname='m'*(255 if os.name!='nt' else 60);c.get('remote/'+longname,str(relay/shortname));assert (relay/shortname).stat().st_size==c.BLOCK+1
# A directory is compared in one request; only changes travel.
calls=[];real=c.rpc
def counted(args,*rest,**kw): calls.append(args[:2]);return real(args,*rest,**kw)
c.rpc=counted
many=relay/'many';(many/'sub').mkdir(parents=True)
for i in range(30): (many/'sub'/('f%d'%i)).write_text('x%d'%i)
(many/'huge').write_bytes(b'h'*(c.STREAM+1))
first=c.sync(str(many),'many');assert first['files']==31 and first['changed_files']==31
assert len(calls)<20,calls
assert (root/'many/sub/f29').read_text()=='x29' and (root/'many/huge').stat().st_size==c.STREAM+1
calls.clear();(many/'sub/f3').write_text('changed')
again=c.sync(str(many),'many');assert again['changed_files']==1 and again['transferred_bytes']==7 and calls==[['fs','compare']],(again,calls)
assert c.sync(str(many),'many',True)['changed_files']==0 and [x['path'] for x in again['results']]==['many/sub/f3']
# Links in excluded directories do not matter; others are named in the error.
links=relay/'links';(links/'venv/real').mkdir(parents=True);(links/'a').write_text('a')
try: os.symlink('real',links/'venv/lib64')
except OSError: pass
else:
    os.symlink('/etc/hostname',links/'venv/file')
    assert c.sync(str(links),'links',excludes=['venv'])['files']==1
    (links/'.gitignore').write_text('venv/\n!venv/keep\n');assert c.sync(str(links),'links')['files']==2
    os.symlink('venv',links/'bad')
    try: c.sync(str(links),'links')
    except RuntimeError as e: assert os.path.join('links','bad') in str(e),e
    else: raise AssertionError('followed a symlink')
# Unreadable directories are an error, not silently missing.
if os.name!='nt' and os.geteuid():
    locked=relay/'locked';(locked/'no').mkdir(parents=True);(locked/'no').chmod(0)
    try:
        assert c.sync(str(locked),'locked',excludes=['no/'])['files']==0
        try: c.sync(str(locked),'locked')
        except PermissionError: pass
        else: raise AssertionError('unreadable directory skipped silently')
    finally: (locked/'no').chmod(0o700)
# A download honours --exclude and leaves identical files alone.
got=relay/'got-tree';assert c.tar_get('many',str(got),excludes=['huge','f1*'])['files']==19
stamp=(got/'sub/f2').stat().st_mtime_ns;assert c.tar_get('many',str(got),excludes=['huge'])['changed_files']==11
assert (got/'sub/f2').stat().st_mtime_ns==stamp
# A directory download continues where the connection was lost, and fetches
# large files in blocks.
receive=c.receive_tar;starts=[]
def cut(src,root,done,large,after,excludes):
    starts.append(after)
    for i,name in enumerate(receive(src,root,done,large,after,excludes)):
        yield name
        if len(starts)<3 and i==9: raise c.Disconnected('gone')
c.receive_tar=cut;c.time.sleep=lambda s:None
resumed=c.tar_get('many',str(relay/'resumed'));c.receive_tar=receive
assert resumed['files']==resumed['changed_files']==31 and len(starts)==3 and None not in starts[1:],(resumed,starts)
for f in (root/'many').rglob('*'):
    if f.is_file(): assert (relay/'resumed'/f.relative_to(root/'many')).read_bytes()==f.read_bytes(),f
assert c.tar_get('many',str(relay/'resumed'))['changed_files']==0
# What a bash without the helper prints is no socket. That of Windows without a
# WSL distribution prints a message in UTF-16.
run=subprocess.run;os.environ['ASSH_AGENT_SOCKET']='before'
for code,out,want in ((1,b'W\0S\0L\0','before'),(0,b'W\0S\0L\0','before'),(1,b'text','before'),(0,b'/tmp/after','/tmp/after')):
    subprocess.run=lambda *a,**k:subprocess.CompletedProcess(a,code,out)
    c.Patience().wait(c.Disconnected('gone'));assert os.environ['ASSH_AGENT_SOCKET']==want,(code,out)
subprocess.run=run
# Pipes can be read once.
if os.name!='nt':
    for size in (5,c.BLOCK*2):
        r,w=os.pipe();feeder=subprocess.Popen(['head','-c',str(size),'/dev/zero'],stdout=w);os.close(w)
        c.put('/dev/fd/%d'%r,'piped%d'%size);os.close(r);feeder.wait()
        assert (root/('piped%d'%size)).read_bytes()==bytes(size)
for wrong in ('newdir/','remote'):
    try: c.put(str(src2),wrong)
    except RuntimeError as e: assert 'director' in str(e)
    else: raise AssertionError('uploaded a file over a directory')
for wrong in (str(relay)+'/','.'):
    try: c.get('remote/data.bin',wrong)
    except IsADirectoryError: pass
    else: raise AssertionError('downloaded a file over a directory')
# A lost connection: the upload starts over from what is staged.
lost=[1]
def flaky(args,*rest,**kw):
    if args[:2]==['fs','commit'] and lost: lost.pop();raise c.Disconnected('gone')
    return real(args,*rest,**kw)
c.rpc=flaky;c.time.sleep=lambda s:None
src2.write_bytes(b'j'*(c.BLOCK*2));again=c.put(str(src2),'remote/keep.bin')
assert not lost and again['transferred_bytes']==0 and (root/'remote/keep.bin').read_bytes()==src2.read_bytes()
assert not list(root.rglob('*.assh-part'))
print('PYTHON_TRANSFER_OK')
`
	cmd := exec.Command(python, "-c", harness)
	cmd.Env = append(os.Environ(), "ASSH_FILE_TEST_BRIDGE=1", "ASSH_FILE_TEST_EXE="+exe, "ASSH_FILE_TEST_WORKDIR="+dir, "ASSH_FILE_CLIENT_PATH="+client, "ASSH_FILE_TEST_URL="+server.URL)
	output, e := cmd.CombinedOutput()
	if e != nil {
		t.Fatalf("Python transfer integration: %v\n%s", e, output)
	}
	if !bytes.Contains(output, []byte("PYTHON_TRANSFER_OK")) {
		t.Fatal(string(output))
	}
}
