"""In-memory relay client. No persistent helper, credentials or config required."""
import argparse, atexit, base64, functools, hashlib, io, json, os, pathlib, re, shlex, shutil, signal, stat, subprocess, sys, tarfile, tempfile, time, uuid

BLOCK = 1024 * 1024
SMALL = 64 * 1024   # sent whole, in one request
STREAM = 8 * BLOCK  # new files up to this size share one tar stream; it cannot resume
STAGED = '.assh-part'

class Disconnected(RuntimeError):
    """ssh itself failed (exit 255); the request may or may not have been carried out."""

_mux_dir = None

def _mux_options():
    # Every RPC is one ssh invocation; sharing one connection avoids a full
    # handshake (signed through the forwarded agent) per 1 MiB block.
    global _mux_dir
    if os.environ.get('ASSH_NO_MUX') or os.name == 'nt': return []
    if _mux_dir is None:
        # Short /tmp path: unix socket paths are limited to about 104 bytes.
        _mux_dir = tempfile.mkdtemp(prefix='assh-', dir='/tmp' if os.path.isdir('/tmp') else None)
        atexit.register(_close_mux)
    return ['-o', 'ControlMaster=auto', '-o', 'ControlPath=' + os.path.join(_mux_dir, 'c'), '-o', 'ControlPersist=60']

def _close_mux():
    base = shlex.split(os.environ.get('ASSH_SSH_COMMAND', ''))
    if base and os.path.exists(os.path.join(_mux_dir, 'c')):
        subprocess.run([base[0], *_mux_options(), '-O', 'exit', *base[1:]], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    shutil.rmtree(_mux_dir, ignore_errors=True)

def ssh_args(args):
    encoded = base64.b64encode(b'\0'.join(a.encode('utf-8') for a in args)+b'\0').decode('ascii')
    base = shlex.split(os.environ['ASSH_SSH_COMMAND'])
    # ssh uses the first value of an option, so mux options precede the user's.
    return base[:1] + _mux_options() + base[1:] + ['__assh_rpc_v1 ' + encoded]

# Requests that are safe to repeat, even if only their reply was lost. A lost
# commit reply is settled by staging again: the target is then identical.
RETRYABLE = {'blocks', 'stat', 'hash', 'ls', 'find', 'mkdir', 'compare', 'stage', 'write', 'put', 'get'}

def failure(code, errors):
    """The message of ssh or of the server, as an exception."""
    errors.seek(0)
    lines = [l[6:] if l.startswith('assh: ') else l for l in errors.read().decode('utf-8', 'replace').strip().splitlines()]
    return (Disconnected if code == 255 else RuntimeError)('\n'.join(lines) or 'assh file RPC failed (exit %s)' % code)

_connected = False

class Patience:
    """Waits out a tunnel that is reconnecting, then gives up with the error."""
    def __init__(self): self.start = None
    def wait(self, error):
        now = time.monotonic()
        if self.start is None:
            self.start = now; self.pause = 1
            if _connected: print('assh: connection lost, waiting for the tunnel to come back', file=sys.stderr)
        # Without any success so far, the tunnel is more likely absent than reconnecting.
        # A plain error, which the caller does not take for another reason to wait.
        if 'Host key verification failed' in str(error) or now - self.start > (120 if _connected else 8): raise RuntimeError(str(error))
        time.sleep(self.pause); self.pause = min(self.pause * 2, 5)
        # The forwarded agent has a new socket after a reconnect; the shell's
        # own helper knows how to find it.
        try:
            found = subprocess.run(['bash', '-c', '__assh_agent && printf %s "$ASSH_AGENT_SOCKET"'], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
            if not found.returncode and found.stdout: os.environ['ASSH_AGENT_SOCKET'] = os.fsdecode(found.stdout)
        except (OSError, ValueError): pass  # no bash, or one that prints something else

def rpc(args, data=None, raw=False):
    global _connected
    op = args[1] if args[0] == 'fs' else args[0]
    patience = Patience()
    while True:
        # A file, not a pipe: the shared connection's process keeps stderr open.
        # Without data the caller's stdin stays untouched ("while read" loops).
        with tempfile.TemporaryFile() as errors:
            p = subprocess.run(ssh_args(args), stdout=subprocess.PIPE, stderr=errors, **(dict(stdin=subprocess.DEVNULL) if data is None else dict(input=data)))
            if not p.returncode:
                _connected = True
                return p.stdout if raw else json.loads(p.stdout)
            error = failure(p.returncode, errors)
        if op not in RETRYABLE or not isinstance(error, Disconnected): raise error
        patience.wait(error)

def sha(data): return hashlib.sha256(data).hexdigest()

def normalized_chunks(f, size=BLOCK):
    tail = b''
    while True:
        b = f.read(size)
        if not b:
            if tail: yield tail
            return
        b = tail + b; tail = b''
        if b.endswith(b'\r'): b, tail = b[:-1], b'\r'
        yield b.replace(b'\r\n', b'\n')

def read_blocks(path, text=False):
    """The content to send in blocks, with text converted from CRLF to LF."""
    with open(path, 'rb') as f:
        if not text:
            while True:
                b = f.read(BLOCK)
                if not b: return
                yield b
        pending = b''
        for b in normalized_chunks(f):
            pending += b
            while len(pending) >= BLOCK: yield pending[:BLOCK]; pending = pending[BLOCK:]
        if pending: yield pending

def describe(path, text=False):
    mode = os.stat(path).st_mode; size = 0; full = hashlib.sha256(); blocks = []
    for b in read_blocks(path, text): size += len(b); full.update(b); blocks.append(sha(b))
    return dict(size=size, sha256=full.hexdigest(), blocks=blocks, mode='%o' % (mode & 0o777))

def put(src, dst, dry=False, text=False):
    if not stat.S_ISREG(os.stat(src).st_mode):
        # A pipe, as in "assh put <(command) DEST", can be read only once.
        with tempfile.TemporaryDirectory(prefix='assh-') as private:
            copy = os.path.join(private, 'data')
            with open(src, 'rb') as f, open(copy, 'wb') as out: shutil.copyfileobj(f, out, BLOCK)
            return put(copy, dst, dry, text)
    patience = Patience()
    for attempt in range(4):
        try: return _put(src, dst, dry, text)
        except RuntimeError as e:
            # The connection dropped, or assh restarted and forgot the upload.
            # Starting over resumes from the staged blocks.
            if attempt == 3 or not (isinstance(e, Disconnected) or 'upload is not staged' in str(e)): raise
            patience.wait(e)

def _put(src, dst, dry, text):
    d = describe(src, text)
    about = ['--size', str(d['size']), '--sha256', d['sha256'], '--mode', d['mode']]
    def result(sizes, **more): return dict(path=dst, dry_run=dry, size=d['size'], sha256=d['sha256'], changed_blocks=len(sizes), transferred_bytes=sum(sizes), committed=not dry, **more)
    if d['size'] <= SMALL and not dry:
        same = rpc(['put', dst, *about], b''.join(read_blocks(src, text))).get('unchanged')
        return result([], unchanged=True) if same else result([d['size']] if d['size'] else [])
    owner = ['--transfer-id', uuid.uuid4().hex]
    have = rpc(['fs', 'stage', dst, *about, '--block-size', str(BLOCK), *owner, *(['--dry-run'] if dry else [])])
    if have.get('unchanged'): return result([], unchanged=True)
    sizes = []
    try:
        for i, b in enumerate(read_blocks(src, text)):
            if d['blocks'][i:i+1] != [sha(b)]: raise RuntimeError('source changed during the transfer: ' + str(src))
            if have['blocks'][i:i+1] == d['blocks'][i:i+1]: continue
            sizes.append(len(b))
            if not dry: rpc(['fs', 'write', dst, '--offset', str(i*BLOCK), '--size', str(len(b)), '--sha256', d['blocks'][i], *owner], b)
        if not dry: rpc(['fs', 'commit', dst, '--sha256', d['sha256'], '--mode', d['mode'], *owner])
    except Disconnected: raise
    except BaseException:
        # Let the next upload start at once; what arrived stays staged.
        if not dry: subprocess.run(ssh_args(['fs', 'abort', dst, *owner]), stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        raise
    return result(sizes)

def staged(target):
    # As on the server: assh's own suffix, hashed when the name gets too long.
    name = target.name if len(os.fsencode(target.name)) + len(STAGED) <= 255 else '.' + sha(os.fsencode(target.name))[:32]
    return target.with_name(name + STAGED)

def download_source(path, links=False):
    # Read existing data through a checked handle. Never open a user-controlled
    # staging pathname for writing, even on platforms without O_NOFOLLOW.
    before = os.lstat(path)
    if not stat.S_ISREG(before.st_mode): raise RuntimeError('not a regular file: ' + str(path))
    f = os.fdopen(os.open(path, os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0) | getattr(os, 'O_BINARY', 0)), 'rb')
    actual = os.fstat(f.fileno())
    if (actual.st_nlink != 1 and not links) or (before.st_dev, before.st_ino) != (actual.st_dev, actual.st_ino):
        f.close(); raise RuntimeError('staged file has other links, or changed: ' + str(path))
    return f

def download_hashes(f, size):
    # Mirror truncate(size) without changing the source during a dry run.
    f.seek(0); values = []; full = hashlib.sha256(); remaining = size
    while remaining:
        n = min(BLOCK, remaining); b = f.read(n)
        if len(b) < n: b += b'\0' * (n - len(b))
        values.append(sha(b)); full.update(b); remaining -= n
    return dict(blocks=values, sha256=full.hexdigest())

_umask = os.umask(0); os.umask(_umask)

class Stage:
    """Collects a download in a private temporary file beside its target. The
    target is replaced only by commit; an interrupted transfer that can resume
    leaves its data in the staged file."""
    def __init__(self, target, resume=False):
        self.target = target; self.resume = resume
        target.parent.mkdir(parents=True, exist_ok=True)
        fd, name = tempfile.mkstemp(prefix='.assh-download-', dir=target.parent)
        self.path = pathlib.Path(name); self.file = os.fdopen(fd, 'w+b')
    def __enter__(self): return self
    def commit(self, mode):
        """Replaces the target. It keeps its permissions and owner; a new file gets the source's."""
        f = self.file; f.flush(); os.fsync(f.fileno())
        try:
            old = os.stat(self.target); mode = stat.S_IMODE(old.st_mode)
            if hasattr(os, 'fchown') and old.st_uid != os.geteuid(): os.fchown(f.fileno(), old.st_uid, old.st_gid)
        except FileNotFoundError: mode &= ~_umask
        except OSError: pass
        try: os.chmod(self.path, mode)
        except OSError: pass
        f.close(); os.replace(self.path, self.target)
    def __exit__(self, kind, *_):
        self.file.close()
        # Replace the staged pathname itself; never follow a planted symlink.
        if kind and self.resume and self.path.exists(): os.replace(self.path, staged(self.target))
        self.path.unlink(missing_ok=True)

def local_target(dst):
    target = pathlib.Path(dst)
    if dst.endswith('/') or target.is_dir(): raise IsADirectoryError('%s names a directory; give the file path inside it' % dst)
    if target.is_symlink(): raise RuntimeError('download target must not be a symlink: ' + dst)
    return target

def get(src, dst, dry=False, text=False):
    target = local_target(dst); part = staged(target)
    remote = rpc(['fs', 'blocks', src, '--block-size', str(BLOCK)])
    if not remote['exists']: raise FileNotFoundError('not found on the connected computer: ' + src)
    size = remote['size']
    def result(sizes, **more): return dict(path=str(target), dry_run=dry, sha256=remote['sha256'], changed_blocks=len(sizes), transferred_bytes=sum(sizes), committed=not dry, **more)
    if target.exists() and target.stat().st_size == size and not text:
        with download_source(target, True) as old: same = download_hashes(old, size)['sha256'] == remote['sha256']
        if same:
            if not dry: part.unlink(missing_ok=True)
            return result([], unchanged=True)
    # Continue an interrupted download, or start from the existing target.
    old = download_source(part) if os.path.lexists(part) else download_source(target, True) if target.exists() else io.BytesIO()
    def missing(have):
        for i, expected in enumerate(remote['blocks']):
            if have['blocks'][i] != expected: yield i, min(BLOCK, size - i*BLOCK), expected
    if dry:
        with old: return result([n for _, n, _ in missing(download_hashes(old, size))])
    with Stage(target, True) as new:
        f = new.file
        with old: shutil.copyfileobj(old, f, BLOCK)
        f.truncate(size); sizes = []
        for i, n, expected in missing(download_hashes(f, size)):
            b = rpc(['get', src, '--offset', str(i*BLOCK), '--size', str(n)], raw=True)
            if sha(b) != expected: raise RuntimeError('source changed during the transfer: ' + src)
            sizes.append(n); f.seek(i*BLOCK); f.write(b); f.flush()
        if download_hashes(f, size)['sha256'] != remote['sha256']: raise RuntimeError('download SHA256 mismatch; the staged data is kept')
        mode = int(remote['mode'], 8)
        if text:
            with Stage(target) as converted:
                f.seek(0)
                for b in normalized_chunks(f): converted.file.write(b)
                converted.commit(mode)
        else: new.commit(mode)
    part.unlink(missing_ok=True)
    return result(sizes)

@functools.lru_cache(None)
def glob_expression(pattern):
    expr = ''; i = 0
    while i < len(pattern):
        c = pattern[i]; i += 1
        if c == '\\' and i < len(pattern): expr += re.escape(pattern[i]); i += 1
        elif c == '[':
            j = i + (pattern[i:i+1] in ('!', '^'))
            end = pattern.find(']', j + 1)
            if end < 0: return re.compile('(?!)')
            body = re.sub(r'([\\\[\]^&~|])', r'\\\1', pattern[j:end])
            # A class never matches the path separator.
            expr += '(?!/)[' + ('^' if j > i else '') + body + ']'; i = end + 1
        elif c == '*' and pattern[i:i+1] == '*':
            i += 1
            if pattern[i:i+1] == '/': i += 1; expr += '(?:.*/)?'
            else: expr += '.*'
        else: expr += {'*': '[^/]*', '?': '[^/]'}.get(c) or re.escape(c)
    try: return re.compile(expr, re.S)
    except re.error: return re.compile('(?!)')

@functools.lru_cache(None)
def ignore_rule(p):
    """(pattern, negated, directories only, anchored), or None for a comment."""
    p = p.lstrip('\ufeff').rstrip('\r\n')
    # As in git: trailing spaces are dropped unless escaped; \# and \! are literal.
    while p.endswith(' ') and not p.endswith('\\ '): p = p[:-1]
    if not p.strip() or p.startswith('#'): return None
    negated = p.startswith('!'); p = p[negated:]
    return p.strip('/'), negated, p.endswith('/'), '/' in p.rstrip('/')

def covers(rule, rel, directory):
    pattern, _, dirs, anchored = rule; expr = glob_expression(pattern); parts = rel.split('/')
    return any(expr.fullmatch('/'.join(parts[:i+1]) if anchored else part)
               for i, part in enumerate(parts) if directory or not dirs or i < len(parts) - 1)

def reaches(rule, rel):
    """Whether the pattern could match something below the directory rel."""
    if not rule[3]: return True
    parts, names = rule[0].split('/'), rel.split('/')
    for part, name in zip(parts, names):
        if '**' in part: return True
        if not glob_expression(part).fullmatch(name): return False
    return len(parts) > len(names)

def ignored(rel, directory, patterns):
    for rule in filter(None, map(ignore_rule, reversed(patterns))):
        if covers(rule, rel, directory): return not rule[1]
    return False

def prunable(rel, patterns):
    """No later "!" pattern can re-include anything below the excluded directory."""
    for rule in filter(None, map(ignore_rule, reversed(patterns))):
        if rule[1] and reaches(rule, rel): return False
        if not rule[1] and covers(rule, rel, True): return True
    return False

def scan(src, patterns):
    """The directories and files to send, relative to src and sorted."""
    dirs = []; files = []
    def relative(path): return pathlib.Path(path).relative_to(src).as_posix()
    def unreadable(e):
        rel = relative(e.filename)
        if rel == '.' or not ignored(rel, True, patterns): raise e
    if not os.path.isdir(src): raise NotADirectoryError('source is not a directory: %s' % src)
    for root, names, others in os.walk(src, onerror=unreadable):
        names.sort(); below = []
        for name in names:
            path = os.path.join(root, name); rel = relative(path); link = os.path.islink(path)
            if not ignored(rel, True, patterns):
                if link: raise RuntimeError('directory transfers do not follow symlinks; exclude it or transfer what it points to: ' + path)
                dirs.append(rel); below.append(name)
            elif not link and not prunable(rel, patterns): below.append(name)
        names[:] = below
        for name in sorted(others):
            path = os.path.join(root, name); rel = relative(path)
            if ignored(rel, False, patterns): continue
            kind = os.lstat(path).st_mode
            if stat.S_ISLNK(kind): raise RuntimeError('directory transfers do not follow symlinks; exclude it or transfer what it points to: ' + path)
            if not stat.S_ISREG(kind): raise RuntimeError('not a regular file: ' + path)
            files.append(rel)
    return dirs, files

def tar_process(args, stdin=None):
    errors = tempfile.TemporaryFile()
    return subprocess.Popen(ssh_args(args), stdin=stdin or subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=errors), errors

def send_tar(src, dst, items, text):
    """Sends directories and files, each small enough for memory, in one stream."""
    p, errors = tar_process(['put', dst, '--tar'], subprocess.PIPE)
    try:
        try:
            with tarfile.open(fileobj=p.stdin, mode='w|', format=tarfile.PAX_FORMAT) as archive:
                for rel, directory in items:
                    path = os.path.join(src, rel); info = tarfile.TarInfo(rel); info.mode = os.stat(path).st_mode & 0o777; data = b''
                    if directory: info.type = tarfile.DIRTYPE
                    else: data = b''.join(read_blocks(path, text)); info.size = len(data); info.pax_headers = {'ASSH.sha256': sha(data)}
                    archive.addfile(info, io.BytesIO(data))
            p.stdin.close()
        except BrokenPipeError: pass  # The server stopped reading; its message says why.
        p.stdout.read()
        if p.wait(): raise failure(p.returncode, errors)
    finally:
        if p.poll() is None: p.kill(); p.wait()

def put_tree(src, dst, dry=False, text=False, patterns=()):
    """Sends what the destination lacks. One request compares everything, small
    files travel together, and large ones as resumable blocks."""
    dirs, files = scan(src, patterns); base = dst.rstrip('/\\') + '/'
    about = {rel: describe(os.path.join(src, rel), text) for rel in files}
    manifest = [dict(path=rel, directory=True) for rel in ['.', *dirs]] + [dict(path=rel, size=d['size'], sha256=d['sha256']) for rel, d in about.items()]
    manifest = '\n'.join(map(json.dumps, manifest)).encode()
    results = {}; before = None
    while True:
        needed = rpc(['fs', 'compare', dst], manifest)['needed']
        # Any progress since the connection dropped renews the patience.
        if before is None or len(needed) < before: patience = Patience(); before = len(needed)
        stream = []; large = []
        for item in needed:
            rel = item['path']; directory = bool(item.get('directory'))
            if not directory:
                d = about[rel]
                results.setdefault(rel, dict(path=base+rel, dry_run=dry, size=d['size'], sha256=d['sha256'], changed_blocks=len(d['blocks']), transferred_bytes=d['size'], committed=not dry))
                if d['size'] > (BLOCK if item['exists'] else STREAM): large.append(rel); continue
            stream.append((rel, directory))
        try:
            if stream and not dry: send_tar(src, dst, stream, text)
            for rel in large: results[rel] = put(os.path.join(src, rel), base+rel, dry, text)
            break
        # What arrived before the connection dropped is not sent again.
        except Disconnected as e: patience.wait(e)
    done = [results[rel] for rel in files if rel in results]
    return dict(path=dst, dry_run=dry, files=len(files), directories=len(dirs), changed_files=len(done), changed_blocks=sum(x['changed_blocks'] for x in done), transferred_bytes=sum(x['transferred_bytes'] for x in done), results=done)

def sync(src, dst, dry=False, text=False, excludes=()):
    ignore = pathlib.Path(src)/'.gitignore'
    patterns = ignore.read_text(encoding='utf-8', errors='surrogateescape').split('\n') if ignore.is_file() else []
    return put_tree(src, dst, dry, text, [*patterns, *excludes])

def tar_put(src, dst, dry=False, excludes=()): return put_tree(src, dst, dry, False, list(excludes))

def tar_get(src, dst, dry=False, excludes=()):
    if dry: return dict(dry_run=True, operation='get-directory', source=src, path=dst)
    root = pathlib.Path(dst).resolve(); done = dict(files=0, changed_files=0); large = []; last = None; patience = Patience()
    while True:
        before = last
        # The stream continues after the last entry that arrived.
        try:
            for last in receive_tar(src, root, done, large, last, excludes): pass
            break
        except Disconnected as e:
            if last != before: patience = Patience()
            patience.wait(e)
    for rel in large:
        done['files'] += 1; done['changed_files'] += not get(src.rstrip('/\\') + '/' + rel, str(root/rel)).get('unchanged')
    return dict(path=dst, **done)

def receive_tar(src, root, done, large, after, excludes):
    """Writes the entries of one stream, yielding the name of each finished one."""
    p, errors = tar_process(['get', src, '--tar', '--inline', str(STREAM), *(['--after', after] if after else []), *(x for e in excludes for x in ('--exclude', e))])
    try:
        try:
            with tarfile.open(fileobj=p.stdout, mode='r|') as archive:
                root.mkdir(parents=True, exist_ok=True)
                for member in archive:
                    name = member.name.rstrip('/'); path = root/name
                    if name.startswith('/') or '..' in pathlib.PurePosixPath(name).parts or not path.parent.resolve().is_relative_to(root): raise RuntimeError('unsafe tar path')
                    if member.isdir():
                        if not path.is_dir(): path.mkdir(parents=True); os.chmod(path, (member.mode & 0o777 & ~_umask) | 0o700)
                    elif not member.isfile(): raise RuntimeError('unsupported tar entry')
                    elif path.is_symlink(): raise RuntimeError('download target must not be a symlink: ' + str(path))
                    elif 'ASSH.large' in member.pax_headers: large.append(name)
                    else:
                        expected = member.pax_headers.get('ASSH.sha256')
                        if not path.is_file() or path.stat().st_size != member.size or describe(path)['sha256'] != expected:
                            with Stage(path) as new:
                                h = hashlib.sha256()
                                with archive.extractfile(member) as inp:
                                    for b in iter(lambda: inp.read(BLOCK), b''): new.file.write(b); h.update(b)
                                if h.hexdigest() != expected:
                                    if new.file.tell() < member.size: raise tarfile.ReadError
                                    raise RuntimeError('tar entry SHA256 mismatch')
                                new.commit(member.mode & 0o777); done['changed_files'] += 1
                        done['files'] += 1
                    yield name
        except tarfile.TarError:
            if p.wait(): raise failure(p.returncode, errors)
            raise RuntimeError('directory download was cut short')
        p.stdout.read()
        if p.wait(): raise failure(p.returncode, errors)
        global _connected; _connected = True
    finally:
        if p.poll() is None: p.kill(); p.wait()

def main():
    parser = argparse.ArgumentParser(prog='assh', allow_abbrev=False)
    parser.add_argument('command', choices=['put', 'get', 'sync']); parser.add_argument('source'); parser.add_argument('destination')
    for flag in ('--dry-run', '--text', '--tar', '--json'): parser.add_argument(flag, action='store_true')
    parser.add_argument('--exclude', action='append', default=[])
    a = parser.parse_args()
    tree = a.command == 'sync'
    if a.command == 'put':
        if not os.path.exists(a.source): raise FileNotFoundError('source not found: %s' % a.source)
        if a.tar and not os.path.isdir(a.source): raise NotADirectoryError('--tar source is not a directory: %s' % a.source)
        tree = os.path.isdir(a.source)
    if a.command == 'get':
        tree = rpc(['fs', 'stat', a.source])['directory']
        if a.tar and not tree: raise NotADirectoryError('--tar source is not a directory: %s' % a.source)
    if tree and a.text and a.command != 'sync': parser.error('--text is only supported for individual files and sync')
    if a.exclude and not tree: parser.error('--exclude is only supported for directories')
    if a.command == 'sync': result = sync(a.source, a.destination, a.dry_run, a.text, a.exclude)
    elif tree: result = (tar_put if a.command == 'put' else tar_get)(a.source, a.destination, a.dry_run, a.exclude)
    else: result = (put if a.command == 'put' else get)(a.source, a.destination, a.dry_run, a.text)
    print(json.dumps(result, ensure_ascii=False))

if __name__ == '__main__':
    # Exit normally on a signal, so that temporary files and the shared connection go.
    for name in ('SIGTERM', 'SIGHUP'):
        n = getattr(signal, name, None)
        if n and signal.getsignal(n) != signal.SIG_IGN: signal.signal(n, lambda n, _: sys.exit(128 + n))
    try: main(); sys.stdout.flush()
    except BrokenPipeError: os.dup2(os.open(os.devnull, os.O_WRONLY), 1)  # "| head" has seen enough; the transfer is done
    except KeyboardInterrupt: sys.exit(130)
    except (OSError, RuntimeError, ValueError) as e: print('assh: ' + str(e), file=sys.stderr); sys.exit(1)
