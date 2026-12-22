"""Use named entries in a dedicated Strongbox/KeePass database."""
import argparse
from datetime import timedelta
import fcntl
import getpass
import http.client
import json
import os
from pathlib import Path
import re
import stat
import sys
import tempfile
import time
from urllib.parse import urlsplit
import warnings

from pykeepass import PyKeePass

from merge import merge, snapshot


class Problem(Exception):
    pass


def paths():
    if 'CREDS_DB' in os.environ or 'CREDS_KEYFILE' in os.environ:
        return Path(os.environ['CREDS_DB']), Path(os.environ['CREDS_KEYFILE'])
    config = Path.home() / '.config/creds/vault.json'
    if not config.exists():
        raise Problem('configure the dedicated vault with install.sh first')
    data = json.loads(config.read_text())
    return Path(data['database']), Path(data['keyfile'])


def open_vault(db, key):
    try:
        return PyKeePass(str(db), keyfile=str(key))
    except Exception:
        raise Problem('cannot unlock vault; check database and keyfile') from None


def entries(vault):
    trash = vault.recyclebin_group
    for entry in vault.entries:
        group = entry.parentgroup
        while group is not None and group != trash:
            group = group.parentgroup
        if group is None and entry.title:
            yield '/'.join(entry.path), entry


def lookup(vault, name):
    matches = [entry for path, entry in entries(vault) if path == name]
    if len(matches) > 1:
        raise Problem('ambiguous entry path; rename duplicates in Strongbox')
    return matches[0] if matches else None


def state(entry):
    if entry is None:
        return 'missing'
    if entry.expired:
        return 'expired'
    return 'ready' if entry.password else 'pending'


def ready(vault, name):
    entry = lookup(vault, name)
    status = state(entry)
    if status != 'ready':
        raise Problem(f'entry is {status}')
    return entry


def origin(url):
    if not url or not re.fullmatch(r'https://[a-zA-Z0-9.-]+(?::[0-9]+)?/?', url):
        raise Problem('set the Strongbox URL to an HTTPS origin only (no path or credentials)')
    return urlsplit(url)


def env_name(name):
    if not re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]*', name):
        raise Problem('expected an environment variable name')
    return name


def imported(name, file):
    env_name(name)
    if not file:
        return os.environ.get(name)
    # Parse one literal assignment. Never source the file or expand shell syntax.
    assignment = re.compile(rf'^\s*(?:export\s+)?{name}\s*=\s*(.*)$')
    values = []
    with open(file) as stream:
        for line in stream:
            match = assignment.match(line)
            if match:
                literal = re.fullmatch(r'''(?:'([^']*)'|"([^"$`\\]*)"|([a-zA-Z0-9_./+=:@%-]+))(?:\s+#.*)?\s*''', match[1])
                if not literal:
                    raise Problem('expected a literal assignment, not a shell expression')
                values.append(next(v for v in literal.groups() if v is not None))
    if len(values) != 1:
        raise Problem('expected exactly one matching assignment')
    return values[0]


def rewrite(db, key, change, new_key=None):
    # Lock other creds writers. Strongbox is independent: detect external saves
    # during the read-modify-write and replace only a verified encrypted file.
    db, key = db.resolve(strict=True), key.resolve(strict=True)
    with db.with_suffix('.creds.lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        before = db.stat()
        try:
            vault = open_vault(db, key)
        except Problem:
            if new_key is None:
                raise
            # An earlier change of keyfile stopped after replacing the vault.
            vault = open_vault(db, new_key)
        if change(vault) is False and new_key is None:
            return False
        with (tempfile.TemporaryDirectory(dir=db.parent) as tmp,
              tempfile.TemporaryDirectory(dir=key.parent) as key_tmp):
            out = Path(tmp) / 'new.kdbx'
            key_out = Path(key_tmp) / 'new.key'
            if new_key is not None:
                with key_out.open('xb') as stream:
                    os.fchmod(stream.fileno(), stat.S_IRUSR | stat.S_IWUSR)
                    stream.write(new_key.read_bytes())
                    stream.flush()
                    os.fsync(stream.fileno())
                vault.keyfile = str(key_out)
            with out.open('xb') as stream:
                vault.save(stream)
                stream.flush()
                os.fsync(stream.fileno())
            out.chmod(stat.S_IRUSR | stat.S_IWUSR)
            if snapshot(open_vault(out, key if new_key is None else key_out)) != snapshot(vault):
                raise Problem('failed to verify the saved vault')
            now = db.stat()
            if before.st_ino != now.st_ino or before.st_mtime_ns != now.st_mtime_ns:
                raise Problem('vault changed during save; retry')
            os.replace(out, db)
            if new_key is not None:
                os.replace(key_out, key)
    return True


def combine(db, key, other, new_key=None):
    try:
        changed = rewrite(db, key, lambda vault: merge(vault, open_vault(other, new_key or key)), new_key)
    except ValueError as error:
        raise Problem(str(error)) from None
    print('merged' if changed else 'unchanged')


def store(db, key, name, url, password, replace=False):
    parts = name.split('/')
    if any(not p.isprintable() or not p.strip() or p in ('.', '..') for p in parts):
        raise Problem('use Group/Title or Title')
    if url:
        origin(url)

    def change(vault):
        entry = lookup(vault, name)
        if entry is None:
            group = vault.root_group
            for part in parts[:-1]:
                # Two members can each create a group before they meet. Use one.
                groups = [g for g in group.subgroups if g.name == part and g != vault.recyclebin_group]
                group = min(groups, key=lambda g: str(g.uuid)) if groups else vault.add_group(group, part)
            vault.add_entry(group, parts[-1], '', password, url=url)
            return
        if not password or not replace and (state(entry) != 'pending' or (url and url != entry.url)):
            raise Problem('entry exists; pass --replace to change it, or edit it in Strongbox')
        previous = entry.mtime
        if entry.password:
            entry.save_history()
        entry.password = password
        if url:
            entry.url = url
        entry.touch(modify=True)
        # Times count whole seconds. An edit must be newer than what it replaces.
        entry.mtime = max(entry.mtime, previous + timedelta(seconds=1))

    rewrite(db, key, change)
    print('ready' if password else 'pending: fill the Password field in Strongbox and save')


def wait_for(db, key, name, timeout):
    deadline = time.monotonic() + timeout
    previous = None
    while True:
        info = db.stat()
        revision = (info.st_ino, info.st_mtime_ns)
        if revision != previous:
            status = state(lookup(open_vault(db, key), name))
            if status == 'ready':
                print('ready')
                return
            previous = revision
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise Problem(f'timed out: entry is {status}')
        time.sleep(min(2, remaining))


def run(vault, assignments, command):
    if not command or command[0] != '--' or len(command) < 2:
        raise Problem('expected -- followed by a trusted command')
    values = {}
    for assignment in assignments:
        variable, sep, path = assignment.partition('=')
        if not sep or variable in values:
            raise Problem('use one --env VARIABLE=Group/Title per variable')
        values[env_name(variable)] = ready(vault, path).password
    os.execvpe(command[1], command[1:], os.environ | values)


def request(entry, method, path, body):
    destination = origin(entry.url)
    if not re.fullmatch(r'/(?!/)[!-~]*', path) or '\\' in path or '#' in path:
        raise Problem('use a relative request target beginning with a single /')
    if not re.fullmatch(r'[!-~]+', entry.password):
        raise Problem('expected a single bearer token')
    headers = {'Authorization': 'Bearer ' + entry.password, 'Accept': 'application/json'}
    if body is not None:
        headers['Content-Type'] = 'application/json'
    # Direct TLS to the entry's origin. No proxy lookup, redirects or error bodies.
    client = http.client.HTTPSConnection(destination.hostname, destination.port, timeout=20)
    try:
        client.request(method, path, body, headers)
        response = client.getresponse()
        if not 200 <= response.status < 300:
            raise Problem(f'HTTP {response.status}')
        data = response.read(8 * 1024 * 1024 + 1)
        if len(data) > 8 * 1024 * 1024:
            raise Problem('response exceeds 8 MiB')
        if entry.password.encode() in data:
            raise Problem('service echoed the credential; response withheld')
        sys.stdout.buffer.write(data)
    finally:
        client.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='action', required=True)
    commands.add_parser('list', help='show group/title and readiness only')
    commands.add_parser('search', help='match group/title, tags or service host').add_argument('query')
    p = commands.add_parser('merge', help='bring in another copy of this vault')
    p.add_argument('file', type=Path)
    p.add_argument('--keyfile', type=Path, help='the keyfile that copy uses; it replaces yours')
    for action in ('add', 'import', 'wait', 'request'):
        p = commands.add_parser(action)
        p.add_argument('name')
        if action in ('add', 'import'):
            p.add_argument('--url', help='HTTPS service origin for bearer requests')
            p.add_argument('--replace', action='store_true', help='change an existing entry, keeping the old value in its history')
        if action == 'add':
            p.add_argument('--prepare', action='store_true', help='leave password blank for Strongbox')
        if action == 'import':
            p.add_argument('--env', required=True)
            p.add_argument('--file', help='read one literal assignment instead of the environment')
        if action == 'wait':
            p.add_argument('--timeout', type=int, default=300, help='seconds; 0 checks once')
        if action == 'request':
            p.add_argument('method', choices=['GET', 'POST', 'PUT', 'PATCH', 'DELETE'])
            p.add_argument('path')
            p.add_argument('--json-stdin', action='store_true')
    child = commands.add_parser('run', help='inject into a trusted process; its output is not filtered')
    child.add_argument('--env', action='append', required=True, metavar='VAR=Group/Title')
    child.add_argument('command', nargs=argparse.REMAINDER)
    args = parser.parse_args()
    db, key = paths()
    if args.action == 'wait':
        return wait_for(db, key, args.name, args.timeout)
    if args.action == 'merge':
        return combine(db, key, args.file, args.keyfile)
    if args.action in ('add', 'import'):
        if args.action == 'import':
            password = imported(args.env, args.file)
        elif args.prepare:
            return store(db, key, args.name, args.url, '')
        else:
            with warnings.catch_warnings():
                warnings.simplefilter('error', getpass.GetPassWarning)
                password = getpass.getpass('Password or API key: ')
        if not password:
            raise Problem('empty or missing credential')
        return store(db, key, args.name, args.url, password, args.replace)
    vault = open_vault(db, key)
    if args.action == 'run':
        return run(vault, args.env, args.command)
    if args.action == 'request':
        return request(ready(vault, args.name), args.method, args.path,
                       sys.stdin.buffer.read() if args.json_stdin else None)
    for path, entry in sorted(entries(vault), key=lambda pair: pair[0].casefold()):
        if args.action == 'search':
            fields = [path, *(entry.tags or [])]
            if entry.url:
                try:
                    fields.append(urlsplit(entry.url).hostname or '')
                except ValueError:
                    pass
            if not any(args.query.casefold() in field.casefold() for field in fields):
                continue
        print(''.join(c if c.isprintable() else '?' for c in path), state(entry), sep='\t')


if __name__ == '__main__':
    try:
        main()
    except Problem as error:
        sys.exit(f'creds: {error}')
    except (OSError, ValueError, KeyError, EOFError, http.client.HTTPException, getpass.GetPassWarning) as error:
        sys.exit(f'creds: operation failed ({type(error).__name__})')
