"""Private, read-only catalog and scoped field lookup for the approval verifier."""
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
from urllib.parse import quote


SNAPSHOT = Path('/var/lib/fleet-approvals/vault.kdbx')
_FLEET = Path('/var/lib/fleet-approvals/Fleet.kdbx')
_ITEM_ID = re.compile(r'[A-Za-z0-9_-]+')
# Private stdin also carries up to 256 leases, each up to 200 UTF-8 bytes
# before Go's JSON escaping. The broker bounds the public request separately.
_MAX_REQUEST = 320 * 1024
_MAX_SECRET = 1024 * 1024
_ATTACHMENT = 'attachment-base64:'
_PART = 'attachment-part:'
_PART_SIZE = _MAX_SECRET - 40  # total bytes (uint64), SHA-256, then raw data


def _name(text):
    # A broker JSON decoder can replace unpaired surrogates with U+FFFD.
    return (isinstance(text, str) and text.isprintable() and bool(text.strip())
            and '\ufffd' not in text and '"' not in text and '\\' not in text
            and len(text.encode()) <= 200)


def _reference(ref, prefix='backup://'):
    if not _name(ref) or not ref.startswith(prefix):
        raise ValueError
    vault, _, path = ref[len(prefix):].partition('/')
    title, _, field = path.rpartition('/')
    if not vault.strip() or not title.strip() or not field.strip():
        raise ValueError
    return vault, path


def _check_unlock(db):
    # Reject a database containing its own unlock password before filtering
    # by vault, state or grant. Include custom fields, history and trash.
    password = db.password
    if not password or any(field.text == password for field in db.tree.iterfind('.//Entry/String/Value')):
        raise ValueError


def _vaults(db):
    _check_unlock(db)
    # Only direct children of the root are vaults.
    groups = {}
    recycle = db.recyclebin_group
    for group in db.root_group.subgroups:
        name = group.name
        if _name(name) and '/' not in name:
            groups[name] = None if name in groups or group == recycle else group
    return {name: group for name, group in groups.items() if group is not None}


def _values(entry, native):
    # Never use notes, URLs, exporter metadata or a value as a field name.
    custom = entry.custom_properties
    if native or 'username' not in custom:
        yield 'username', entry.username
    if native or 'password' not in custom:
        yield 'password', entry.password
    for key, value in custom.items():
        if not _name(key) or key.startswith((_ATTACHMENT, _PART)):
            continue
        label = key.strip().casefold()
        if label.startswith('1password ') or label in ('username', 'password', 'notes', 'url'):
            continue
        yield key, value


def _attachments(entry, ref):
    # Inspect names only for the catalog. Never treat the exporter's copy of
    # the entire item (including excluded fields) as an ordinary file.
    files = {}
    for attachment in entry.attachments:
        name = attachment.filename
        if not name or name.casefold() == '1password-item.json':
            continue
        token = quote(name, safe=' ')
        # Leave space for a part number under the same reference limit.
        if not _name(ref + '/attachment-part:4294967295:' + token):
            token = 'sha256-' + hashlib.sha256(name.encode()).hexdigest()
            if not _name(ref + '/attachment-part:4294967295:' + token):
                continue
        files[token] = None if token in files else attachment
    return files


def _attachment(entry, ref, key):
    if key.startswith(_PART):
        number, sep, token = key[len(_PART):].partition(':')
        if not sep or not re.fullmatch(r'0|[1-9][0-9]{0,9}', number):
            raise FieldUnavailable
        offset = int(number) * _PART_SIZE
    else:
        token = key[len(_ATTACHMENT):]
        offset = None
    file = _attachments(entry, ref).get(token)
    if file is None:
        raise FieldUnavailable
    data = file.data
    if offset is None:
        if not data or len(data) > _MAX_SECRET // 4 * 3:
            raise FieldUnavailable
        return base64.b64encode(data)
    if offset and offset >= len(data):
        raise FieldUnavailable
    header = len(data).to_bytes(8, 'big') + hashlib.sha256(data).digest()
    return header + memoryview(data)[offset:offset + _PART_SIZE]


def _source(entry, automatic):
    attachment, = (a for a in entry.attachments if a.filename == '1password-item.json')
    item = json.loads(attachment.data, object_pairs_hook=_object)
    if (item.get('id') != entry.get_custom_property('1Password ID')
            or item.get('vault', {}).get('id') != automatic
            # Connect omits state on active items. _Vault independently
            # requires the exporter's explicit active property.
            or item.get('state', 'active') not in ('active', 'ACTIVE')
            or item.get('trashed', False) is not False):
        raise ValueError
    return item


def _aliases(obj):
    return {obj.get(k) for k in ('id', 'label', 'name') if obj.get(k)}


def _exported_keys(item, section, wanted):
    # Use the attachment only as an index. Values still come from the same
    # restricted KeePass fields as a literal backup reference.
    for index, field in enumerate(item['fields']):
        purpose = field.get('purpose')
        if purpose == 'NOTES' or field.get('type') == 'FILE' or 'value' not in field:
            continue
        aliases = _aliases(field)
        if purpose in ('USERNAME', 'PASSWORD'):
            aliases.add(purpose.lower())
        if wanted not in aliases:
            continue
        group = field.get('section', {})
        if section is not None:
            names = _aliases(group)
            if group.get('id'):
                for candidate in item.get('sections', []):
                    if candidate.get('id') == group['id']:
                        names.update(_aliases(candidate))
            if section not in names:
                continue
        if purpose in ('USERNAME', 'PASSWORD'):
            # The exporter stores only the first occurrence of each purpose.
            if sum(f.get('purpose') == purpose for f in item['fields']) != 1:
                raise ValueError
            yield purpose.lower()
        else:
            label = (group.get('label', '') + ' / ' + field.get('label', field['id'])).strip(' /')
            yield f'{index} {label}'


class FieldUnavailable(ValueError):
    """The item was authorized but no single eligible field matched."""


def _unimported(entry):
    # A partial export must not reappear under the KeePass UUID.
    return (not any(key.strip().casefold().startswith('1password ') for key in entry.custom_properties)
            and not any(a.filename == '1password-item.json' for a in entry.attachments))


class _Vault:
    def __init__(self, group, native_source=None):
        self.prefix = f'backup://{group.name}/'
        self.native_source = native_source
        self.titles = {}
        self.items = {}
        for entry in group.entries:
            if entry.expired:
                continue
            item_id = entry.get_custom_property('1Password ID')
            if native_source is not None and not item_id and _unimported(entry):
                item_id = entry.uuid.hex
            elif entry.get_custom_property('1Password State') not in ('active', 'ACTIVE'):
                continue
            # Count collisions before filtering display names or applying grants.
            title = entry.title
            if title:
                self.titles.setdefault(title, []).append((entry, item_id))
            if item_id and _ITEM_ID.fullmatch(item_id):
                self.items[item_id] = None if item_id in self.items else entry

    def _check_source(self, entry, automatic=None):
        if self.native_source is not None:
            if automatic is not None and automatic != self.native_source:
                raise ValueError
            if not entry.get_custom_property('1Password ID'):
                # KeePass-created items are grant-only, even on a title match.
                if automatic is not None:
                    raise ValueError
                return
            return _source(entry, self.native_source)
        if automatic is not None:
            return _source(entry, automatic)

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
        for key, value in _values(entry, self.native_source is not None):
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

    def _read_field(self, entry, selector, key):
        values = self._fields(entry, selector, key)
        match = next(values, None)
        if match is None or next(values, None) is not None:
            raise FieldUnavailable
        return match[1]

    def catalog(self):
        for item_id in self.items:
            entry = self._item(item_id)
            if entry is None:
                continue
            self._check_source(entry)
            selector = 'id:' + item_id
            fields = [key for key, _ in self._fields(entry, selector)]
            fields.extend(_ATTACHMENT + token for token, file in
                          _attachments(entry, self.prefix + selector).items() if file is not None)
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
            if key in ('username', 'password') or any(key in e.custom_properties for e, _ in entries):
                (_, item_id), = entries
                yield item_id, key

    def op_secret(self, path, automatic):
        parts = path.split('/')
        if len(parts) not in (2, 3) or not all(p.strip() for p in parts):
            raise ValueError
        title, wanted = parts[0], parts[-1]
        if wanted.casefold().startswith('1password ') or wanted.casefold() in (
                'notes', 'notesplain', 'url', '1password-item.json'):
            raise ValueError
        if re.fullmatch('[a-z0-9]{26}', title):
            item_id = title
        else:
            (_, item_id), = self.titles.get(title, ())
        entry = self._item(item_id) if item_id else None
        if entry is None:
            raise ValueError
        item = self._check_source(entry, automatic)
        section = parts[1] if len(parts) == 3 else None
        keys = _exported_keys(item, section, wanted)
        key = next(keys, None)
        if key is None or next(keys, None) is not None:
            raise FieldUnavailable
        return self._read_field(entry, 'id:' + item_id, key)

    def secret(self, path, allowed, automatic=None):
        if path.startswith('id:'):
            selector, _, key = path.partition('/')
            item_id = selector[3:]
        else:
            (item_id, key), = self._matches(path)
            if not item_id:
                raise ValueError
            selector = 'id:' + item_id
        entry = self._item(item_id)
        if entry is None:
            raise ValueError
        if automatic is None and self.prefix + selector not in allowed:
            raise ValueError
        self._check_source(entry, automatic)
        if key.startswith((_ATTACHMENT, _PART)):
            # Neither whole-vault access, automatic pins, services nor title
            # aliases confer file access. Only this exact granted item does.
            if automatic is not None or not path.startswith('id:'):
                raise FieldUnavailable
            return _attachment(entry, self.prefix + selector, key)
        return self._read_field(entry, selector, key)


def _catalog(db, native_source=None):
    groups = _vaults(db)
    if native_source is not None:
        groups.pop('Fleet', None)
    rows = [row for group in groups.values() for row in _Vault(group).catalog()]
    if native_source is not None:
        rows.extend(_native_vault(_open_fleet(), native_source).catalog())
    return rows


def _reader(vault):
    # Decide before opening either database. Other vaults never need Fleet.
    if vault == 'Fleet':
        source = _native_source()
        if source is not None:
            return _native_vault(_open_fleet(), source)
    group = _vaults(_open_snapshot()).get(vault)
    if group is None:
        raise ValueError
    return _Vault(group)


def _secret(ref, allowed):
    vault, path = _reference(ref)
    if not isinstance(allowed, list):
        raise ValueError
    return _reader(vault).secret(path, allowed)


def _automatic(ref, automatic):
    if not _name(automatic) or not _ITEM_ID.fullmatch(automatic):
        raise ValueError
    op = isinstance(ref, str) and ref.startswith('op://')
    vault, path = _reference(ref, 'op://' if op else 'backup://')
    reader = _reader(vault)
    if op:
        return reader.op_secret(path, automatic)
    return reader.secret(path, None, automatic)


def _regular(path):
    # A dangling link isn't absence; don't block on a FIFO in place of a file.
    stream = open(path, 'rb', opener=lambda p, flags: os.open(p, flags | os.O_NOFOLLOW | os.O_NONBLOCK))
    if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
        stream.close()
        raise ValueError
    return stream


def _native_source():
    marker = Path(os.environ['CREDENTIALS_DIRECTORY']) / 'native-fleet'
    try:
        stream = _regular(marker)
    except FileNotFoundError:
        return None
    with stream:
        raw = stream.read(28)
    if not re.fullmatch(rb'[a-z0-9]{26}\n', raw):
        raise ValueError
    return raw[:-1].decode('ascii')


def _open_fleet():
    from pykeepass import PyKeePass

    with _regular(Path(os.environ['CREDENTIALS_DIRECTORY']) / 'fleet-password') as credential:
        password = credential.read().decode()
    if not password:
        raise ValueError
    with _regular(_FLEET) as stream:
        return PyKeePass(stream, password=password)


def _native_vault(db, source_id):
    if not isinstance(source_id, str) or not re.fullmatch('[a-z0-9]{26}', source_id):
        raise ValueError
    _check_unlock(db)
    root = db.root_group
    recycle = db.recyclebin_group
    group, = (g for g in root.subgroups if g != recycle)
    if group.name != 'Fleet' or root.entries or any(g != recycle for g in group.subgroups):
        raise ValueError
    return _Vault(group, source_id)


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
        rows = _catalog(_open_snapshot(), _native_source())
        return json.dumps(rows, ensure_ascii=False, separators=(',', ':')).encode()
    if not isinstance(request, dict) or request.get('op') != 'read':
        raise ValueError
    if request.keys() == {'op', 'ref', 'automatic'}:
        return _automatic(request['ref'], request['automatic'])
    if request.keys() != {'op', 'ref', 'allowed'}:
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
    return _secret(request['ref'], allowed)


def main():
    try:
        mode = os.fstat(1).st_mode
        if len(sys.argv) != 1 or not (stat.S_ISFIFO(mode) or stat.S_ISSOCK(mode)):
            return 1
        data = _query(sys.stdin.buffer.read(_MAX_REQUEST + 1))
        sys.stdout.buffer.write(data)
        sys.stdout.buffer.flush()
    except FieldUnavailable:
        return 73
    except Exception:
        # The verifier only needs failure status. Library exceptions may contain secrets.
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
