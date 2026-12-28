import base64
import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from pykeepass import PyKeePass, create_database

import fleet_reader as reader


class AttachmentTest(unittest.TestCase):
    ref = 'backup://Personal/id:watch'
    payload = b'\x00\xffsynthetic\x00\x01'

    @classmethod
    def setUpClass(cls):
        tmp = TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        path = str(Path(tmp.name) / 'attachments.kdbx')
        db = create_database(path, password='fixture only')
        group = db.add_group(db.root_group, 'Personal')
        entry = db.add_entry(group, 'Watch', '', '')
        entry.set_custom_property('1Password ID', 'watch')
        entry.set_custom_property('1Password State', 'active')
        entry.set_custom_property('attachment-part:0:key.der', 'not a file')
        item = {'id': 'watch', 'vault': {'id': 'src'}}
        cls.large = b'\0' * reader._PART_SIZE + b'tail'
        for name, data in [('1password-item.json', json.dumps(item).encode()), ('key.der', cls.payload),
                           ('duplicate', b'first'), ('duplicate', b'second'), ('dir/file', b'raw'),
                           ('empty', b''), ('payload', cls.large), ('x' * 250, b'long')]:
            entry.add_attachment(db.add_binary(data), name)
        db.save()
        cls.db = PyKeePass(path, password='fixture only')

    def setUp(self):
        opened = patch.object(reader, '_open_snapshot', return_value=self.db)
        opened.start()
        self.addCleanup(opened.stop)

    def read(self, key):
        return reader._secret(self.ref + '/' + key, [self.ref])

    def test_binary_only_entry_catalog_and_read(self):
        row, = reader._catalog(self.db)
        self.assertEqual(row['ref'], self.ref)
        self.assertEqual(set(row['fields']), {'attachment-base64:' + name for name in
                         ('dir%2Ffile', 'empty', 'payload', 'key.der', 'sha256-' + hashlib.sha256(b'x'*250).hexdigest())})
        self.assertEqual(self.read('attachment-base64:key.der'), base64.b64encode(self.payload))
        self.assertEqual(base64.b64decode(self.read('attachment-base64:dir%2Ffile')), b'raw')

    def test_authority_and_reserved_fields(self):
        with self.assertRaises(ValueError):
            reader._secret(self.ref + '/attachment-base64:key.der', ['backup://Personal/id:other'])
        with self.assertRaises(ValueError):
            reader._secret('backup://Personal/Watch/attachment-base64:key.der', [self.ref])
        with self.assertRaises(ValueError):
            reader._automatic(self.ref + '/attachment-base64:key.der', 'src')
        for key in ('attachment-base64:1password-item.json', 'attachment-part:0:1password-item.json',
                    'attachment-base64:duplicate', 'attachment-part:0:duplicate', 'attachment-part:-1:key.der',
                    'attachment-part:00:key.der', 'attachment-part:1:key.der', 'attachment-base64:payload'):
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.read(key)

    def test_large_and_empty_parts(self):
        prefix = len(self.large).to_bytes(8, 'big') + hashlib.sha256(self.large).digest()
        self.assertEqual(self.read('attachment-part:0:payload'), prefix + self.large[:-4])
        self.assertEqual(self.read('attachment-part:1:payload'), prefix + b'tail')
        self.assertEqual(self.read('attachment-part:0:empty'), bytes(8) + hashlib.sha256(b'').digest())
        with self.assertRaises(ValueError):
            self.read('attachment-part:1:empty')

    def test_native_keepass_attachment(self):
        with TemporaryDirectory() as directory:
            db = create_database(str(Path(directory) / 'native.kdbx'), password='test only')
            entry = db.add_entry(db.add_group(db.root_group, 'Fleet'), 'Native', '', '')
            entry.add_attachment(db.add_binary(self.payload), 'key.der')
            vault = reader._native_vault(db, 'a' * 26)
            ref = 'backup://Fleet/id:' + entry.uuid.hex
            self.assertEqual(next(vault.catalog())['ref'], ref)
            path = 'id:' + entry.uuid.hex + '/attachment-base64:key.der'
            self.assertEqual(vault.secret(path, [ref]), base64.b64encode(self.payload))
            with self.assertRaises(ValueError):
                vault.secret(path, [], 'a' * 26)
