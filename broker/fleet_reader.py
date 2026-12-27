"""Private, read-only catalog and scoped field lookup for the approval verifier."""
import json
import os
from pathlib import Path
import re
import stat
import sys


SNAPSHOT = Path('/var/lib/fleet-approvals/vault.kdbx')
_ITEM_ID = re.compile(r'[A-Za-z0-9_-]+')
# Private stdin also carries up to 256 leases, each up to 200 UTF-8 bytes
# before Go's JSON escaping. The broker bounds the public request separately.
_MAX_REQUEST = 320 * 1024
_MAX_SECRET = 1024 * 1024


def _name(text):
    # A broker JSON decoder can replace unpaired surrogates with U+FFFD.
    return (isinstance(text, str) and text.isprintable() and bool(text.strip())
            and '\ufffd' not in text and '"' not in text and '\\' not in text
            and len(text.encode()) <= 200)


def _reference(ref):
    prefix = 'backup://'
    if not _name(ref) or not ref.startswith(prefix):
        raise ValueError
    vault, _, path = ref[len(prefix):].partition('/')
    title, _, field = path.rpartition('/')
    if not vault.strip() or not title.strip() or not field.strip():
        raise ValueError
    return vault, path


def _vaults(db):
    # Reject a snapshot containing its own unlock password before filtering
    # by vault, state or grant. Include custom fields, history and trash.
    password = db.password
    if not password or any(field.text == password for field in db.tree.iterfind('.//Entry/String/Value')):
        raise ValueError

    # Only direct children of the root are vaults.
    groups = {}
    recycle = db.recyclebin_group
    for group in db.root_group.subgroups:
        name = group.name
        if _name(name) and '/' not in name:
            groups[name] = None if name in groups or group == recycle else group
    return {name: group for name, group in groups.items() if group is not None}


def _values(entry):
    # Never use notes, URLs, exporter metadata or a value as a field name.
    custom = entry.custom_properties
    if 'username' not in custom:
        yield 'username', entry.username
    if 'password' not in custom:
        yield 'password', entry.password
    for key, value in custom.items():
        if not _name(key):
            continue
        label = key.strip().casefold()
        if label.startswith('1password ') or label in ('username', 'password', 'notes', 'url'):
            continue
        yield key, value


class _Vault:
    def __init__(self, group):
        self.prefix = f'backup://{group.name}/'
        self.titles = {}
        self.items = {}
        for entry in group.entries:
            if entry.expired or entry.get_custom_property('1Password State') not in ('active', 'ACTIVE'):
                continue
            # Count collisions before filtering display names or applying grants.
            title = entry.title
            if title:
                self.titles.setdefault(title, []).append(entry)
            item_id = entry.get_custom_property('1Password ID')
            if item_id and _ITEM_ID.fullmatch(item_id):
                self.items[item_id] = None if item_id in self.items else entry

    def _item(self, item_id):
        entry = self.items.get(item_id)
        selector = 'id:' + item_id
        if entry is None or selector in self.titles:
            return None
        title = entry.title
        if not _name(title) or not _name(self.prefix + title) or not _name(self.prefix + selector):
            return None
        return entry

    def _fields(self, entry, selector, wanted=None):
        for key, value in _values(entry):
            if wanted is not None and key != wanted:
                continue
            if not value or '\0' in value or not key.rpartition('/')[2].strip():
                continue
            path = selector + '/' + key
            # A literal title such as "id:abc/section" can shadow part of a key.
            if not _name(self.prefix + path) or any(
                    path[:i] in self.titles for i, c in enumerate(path) if c == '/'):
                continue
            # Cataloging ordinary fields doesn't require copying secret bytes.
            if wanted is None and len(value) <= _MAX_SECRET // 4:
                yield key, None
            elif len(value) <= _MAX_SECRET:
                data = value.encode()
                if len(data) <= _MAX_SECRET:
                    yield key, data

    def catalog(self):
        for item_id in self.items:
            entry = self._item(item_id)
            if entry is None:
                continue
            selector = 'id:' + item_id
            fields = [key for key, _ in self._fields(entry, selector)]
            if fields:
                yield {'ref': self.prefix + selector, 'title': entry.title, 'fields': fields}

    def _matches(self, path):
        # Titles and exported keys may both contain '/'. Resolve the full path
        # before checking scope, even if only one possible item was approved.
        for i, c in enumerate(path):
            if c != '/':
                continue
            entries = self.titles.get(path[:i])
            if not entries:
                continue
            key = path[i + 1:]
            if key in ('username', 'password') or any(key in e.custom_properties for e in entries):
                entry, = entries
                yield entry, key

    def secret(self, path, allowed):
        if path.startswith('id:'):
            selector, _, key = path.partition('/')
            item_id = selector[3:]
        else:
            (entry, key), = self._matches(path)
            item_id = entry.get_custom_property('1Password ID')
            if not item_id:
                raise ValueError
            selector = 'id:' + item_id
        entry = self._item(item_id)
        if entry is None or self.prefix + selector not in allowed:
            raise ValueError
        (_, data), = self._fields(entry, selector, key)
        return data


def _catalog(db):
    return [row for group in _vaults(db).values() for row in _Vault(group).catalog()]


def _secret(db, ref, allowed):
    vault, path = _reference(ref)
    group = _vaults(db).get(vault)
    if group is None or not isinstance(allowed, list):
        raise ValueError
    return _Vault(group).secret(path, allowed)


def _open_snapshot():
    from pykeepass import PyKeePass

    credential = Path(os.environ['CREDENTIALS_DIRECTORY']) / 'backup-password'
    password = credential.read_bytes().decode()
    if not password:
        raise ValueError
    with SNAPSHOT.open('rb') as stream:
        return PyKeePass(stream, password=password)


def _object(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError
    return obj


def _query(raw):
    if len(raw) > _MAX_REQUEST:
        raise ValueError
    request = json.loads(raw.decode('utf-8'), object_pairs_hook=_object)
    if request == {'op': 'catalog'}:
        return json.dumps(_catalog(_open_snapshot()), ensure_ascii=False, separators=(',', ':')).encode()
    if (not isinstance(request, dict) or request.keys() != {'op', 'ref', 'allowed'}
            or request['op'] != 'read'):
        raise ValueError
    allowed = request['allowed']
    if not isinstance(allowed, list) or not 1 <= len(allowed) <= 256:
        raise ValueError
    for item in allowed:
        if not _name(item) or not item.startswith('backup://'):
            raise ValueError
        vault, _, selector = item.removeprefix('backup://').partition('/')
        if not vault.strip() or not selector.startswith('id:') or not _ITEM_ID.fullmatch(selector[3:]):
            raise ValueError
    return _secret(_open_snapshot(), request['ref'], allowed)


def main():
    try:
        mode = os.fstat(1).st_mode
        if len(sys.argv) != 1 or not (stat.S_ISFIFO(mode) or stat.S_ISSOCK(mode)):
            return 1
        data = _query(sys.stdin.buffer.read(_MAX_REQUEST + 1))
        sys.stdout.buffer.write(data)
        sys.stdout.buffer.flush()
    except Exception:
        # The verifier only needs failure status. Library exceptions may contain secrets.
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
