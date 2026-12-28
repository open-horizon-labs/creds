"""One-time, offline Fleet import or restored-copy check. Requires pykeepass 4.2.0."""
import argparse
from copy import deepcopy
from importlib.metadata import version
import json
import logging
import os
from pathlib import Path
import re
import stat
import sys
import tempfile
from uuid import uuid4


_ID = re.compile(r'[A-Za-z0-9_-]+')


def _open(path):
    return open(path, 'rb', opener=lambda p, flags: os.open(p, flags | os.O_NOFOLLOW | os.O_NONBLOCK))


def _password(path):
    with _open(path) as stream:
        mode = os.fstat(stream.fileno()).st_mode
        # Permit a reader group, as for the broker's 0440 credential.
        if not stat.S_ISREG(mode) or mode & 0o027:
            raise ValueError
        password = stream.read().decode('utf-8')  # verbatim, including any newline
        if not password:
            raise ValueError
        return password


def _database(path, password):
    from pykeepass import PyKeePass

    with _open(path) as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise ValueError
        db = PyKeePass(stream, password=password)
    if db.version[0] != 4:
        raise ValueError
    return db


def _object(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError
    return obj


def _binary_id(value):
    ref = value.get('Ref')
    if not ref or not ref.isascii() or not ref.isdecimal() or value.text or len(value):
        raise ValueError
    return int(ref)


def _fleet(db, vault_id):
    root, = db.tree.findall('Root/Group')
    group, = root.findall("Group[Name='Fleet']")
    name, = group.findall('Name')
    if (name.text != 'Fleet' or group.findtext('UUID') == db.tree.findtext('Meta/RecycleBinUUID')
            or group.find('.//Group') is not None or group.find('.//History') is not None
            or group.find('.//CustomIconUUID') is not None):
        raise ValueError

    # Check every entry, including inactive and expired ones. The export's
    # string fields and original JSON are independent records of identity.
    ids = set()
    binaries = db.payload.inner_header.binary
    used = set()
    for entry in group.iter('Entry'):
        if entry.getparent() is not group:
            raise ValueError
        fields = {}
        for field in entry.findall('String'):
            key, = field.findall('Key')
            value, = field.findall('Value')
            if not key.text or key.text in fields:
                raise ValueError
            fields[key.text] = value.text
        item_id = fields['1Password ID']
        state = fields['1Password State']
        if not _ID.fullmatch(item_id) or item_id in ids or not state:
            raise ValueError
        ids.add(item_id)
        metadata = None
        for attachment in entry.findall('Binary'):
            key, = attachment.findall('Key')
            value, = attachment.findall('Value')
            index = _binary_id(value)
            raw = binaries[index].data  # includes the KDBX4 protection flag
            if not key.text or not raw or raw[0] not in (0, 1):
                raise ValueError
            used.add(index)
            if key.text == '1password-item.json':
                if metadata is not None:
                    raise ValueError
                metadata = json.loads(raw[1:], object_pairs_hook=_object)
                if not isinstance(metadata, dict):
                    raise ValueError
        if (metadata is None or metadata['id'] != item_id or metadata['vault']['id'] != vault_id
                or ('title' in metadata and metadata['title'] != fields['Title'])
                or ('state' in metadata and metadata['state'].lower() != state.lower())
                or (state.lower() == 'active' and metadata.get('trashed', False) is not False)):
            raise ValueError
    if not ids or any(node.getparent().tag != 'Entry' for node in group.iter('Binary')):
        raise ValueError
    return group, used


def _seeds(db):
    header = db.kdbx.header.value.dynamic_header
    return (header.master_seed.data, header.encryption_iv.data,
            header.kdf_parameters.data.dict['S'].value,
            db.payload.inner_header.protected_stream_key.data)


def _write(stream, blank, source, group, password):
    # Start from the library's empty template, never a pruned copy of the
    # export. 4.2.0 rotates the master seed, IV, KDF salt and inner key on save.
    blank.password = password
    blank.root_group.uuid = uuid4()
    fleet = deepcopy(group)
    fleet.tail = None
    blank.tree.find('Root/Group').append(fleet)
    remap = {}
    binaries = blank.payload.inner_header.binary
    for value in fleet.iterfind('Entry/Binary/Value'):
        index = _binary_id(value)
        if index not in remap:
            remap[index] = len(binaries)
            binaries.append(source.payload.inner_header.binary[index])
        value.set('Ref', str(remap[index]))
    blank.save(stream)


def _compare_xml(left, right):
    for a, b in zip(left.iter(), right.iter(), strict=True):
        if (a.tag != b.tag or len(a) != len(b) or a.attrib != b.attrib or a.text != b.text
                or (a is not left and a.tail != b.tail)):
            raise ValueError


def _verify(path, password, vault_id, source, original):
    restored = _database(path, password)
    template = _blank()
    for seed, old, default in zip(_seeds(restored), _seeds(source), _seeds(template), strict=True):
        if not seed or seed in (old, default):
            raise ValueError
    if restored.root_group.uuid in (source.root_group.uuid, template.root_group.uuid):
        raise ValueError
    group, used = _fleet(restored, vault_id)
    binaries = restored.payload.inner_header.binary
    if len(used) != len(binaries):
        raise ValueError  # even an orphan binary would leak across vaults

    # Resolve each side's references independently before comparing all XML,
    # including UUIDs, state, OTP, field protection, timestamps and expiry.
    refs = 'Entry/Binary/Value'
    for a, b in zip(original.iterfind(refs), group.iterfind(refs), strict=True):
        if source.payload.inner_header.binary[_binary_id(a)].data != binaries[_binary_id(b)].data:
            raise ValueError
        b.set('Ref', a.get('Ref'))
    _compare_xml(original, group)

    # Apart from Fleet, only the clean template with a fresh root and password
    # change date is allowed. Reject other XML, even outside the group tree.
    group.getparent().remove(group)
    template.root_group.uuid = restored.root_group.uuid
    template.credchange_date = restored.credchange_date
    _compare_xml(template.tree.getroot(), restored.tree.getroot())
    return sum(1 for _ in group.iter('Entry'))


def _blank():
    from pykeepass.pykeepass import BLANK_DATABASE_LOCATION, BLANK_DATABASE_PASSWORD, PyKeePass

    return PyKeePass(BLANK_DATABASE_LOCATION, password=BLANK_DATABASE_PASSWORD)


def _run(args):
    if version('pykeepass') != '4.2.0' or not _ID.fullmatch(args.vault_id):
        raise ValueError
    old = _password(args.source_password)
    new = _password(args.fleet_password)
    if old == new:
        raise ValueError
    source = _database(args.source, old)
    if any(v.text in (old, new) for v in source.tree.iterfind('.//Entry/String/Value')):
        raise ValueError
    group, _ = _fleet(source, args.vault_id)
    if args.operation == 'verify':
        return _verify(args.fleet, new, args.vault_id, source, group)

    directory = os.open(args.fleet.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        if os.fstat(directory).st_mode & 0o022:
            raise ValueError
        fd, temporary = tempfile.mkstemp(dir=args.fleet.parent, prefix='.fleet-')
        try:
            with os.fdopen(fd, 'wb') as stream:
                _write(stream, _blank(), source, group, new)
                stream.flush()
                os.fsync(stream.fileno())
            count = _verify(temporary, new, args.vault_id, source, group)
            # link(2) publishes without a check-then-replace race.
            os.link(temporary, args.fleet.name, dst_dir_fd=directory, follow_symlinks=False)
        finally:
            os.unlink(temporary)
        os.fsync(directory)
    finally:
        os.close(directory)
    return count


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        raise ValueError  # argparse normally echoes untrusted arguments


class _RejectLog(logging.Handler):
    # pykeepass can log a failed protected-field decode and continue.
    def emit(self, record):
        raise ValueError


def main():
    try:
        logging.basicConfig(level=logging.WARNING, handlers=[_RejectLog()], force=True)
        parser = _Parser(add_help=False, allow_abbrev=False)
        parser.add_argument('operation', choices=('import', 'verify'))
        for name in ('source', 'source-password', 'fleet', 'fleet-password'):
            parser.add_argument('--' + name, type=Path, required=True)
        parser.add_argument('--vault-id', required=True)
        count = _run(parser.parse_args())
    except (Exception, KeyboardInterrupt):
        print('success=0 failure=1')
        return 1
    print(f'success={count} failure=0')
    return 0


if __name__ == '__main__':
    sys.exit(main())
