import json
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest

from pykeepass import PyKeePass, create_database

import fleet_migrate


class MigrationTest(unittest.TestCase):
    old = 'synthetic source\n'
    new = 'synthetic destination\n'
    vault = 'fleet-source'

    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.folder = Path(tmp.name)
        cls.source = cls.folder / 'export.kdbx'
        cls.old_file = cls.folder / 'old'
        cls.new_file = cls.folder / 'new'
        for path, password in ((cls.old_file, cls.old), (cls.new_file, cls.new)):
            path.write_bytes(password.encode())
            path.chmod(0o600)
        db = create_database(str(cls.source), password=cls.old)
        db.tree.find('Meta/DatabaseName').text = 'outside Fleet'
        other = db.add_group(db.root_group, 'Personal')
        private = db.add_entry(other, 'private item', 'unrelated', 'unrelated')
        private.add_attachment(db.add_binary(b'private attachment'), 'private')
        private.save_history()
        db.add_binary(b'unreferenced')
        group = db.add_group(db.root_group, 'Fleet')
        cls.group_id = group.uuid
        shared = db.add_binary(b'\x00document\xff', protected=False)
        cls.entries = []
        cls.documents = []
        for item_id, state in (('one', 'ACTIVE'), ('two', 'archived')):
            entry = db.add_entry(group, 'Same title', 'user', 'synthetic field',
                                 notes='two\nlines', url='https://example.test',
                                 otp='otpauth://totp/example?secret=TEST', force_creation=True)
            entry.set_custom_property('1Password ID', item_id)
            entry.set_custom_property('1Password State', state)
            entry.set_custom_property('0 Service / Token', 'value\n', protect=True)
            item = {'id': item_id, 'vault': {'id': cls.vault}, 'title': entry.title,
                    'fields': [{'id': 'key', 'label': 'Token', 'value': 'value\n'}]}
            if state == 'archived':
                item['state'] = 'ARCHIVED'
            payload = json.dumps(item).encode()
            entry.add_attachment(db.add_binary(payload), '1password-item.json')
            entry.add_attachment(shared, 'file')
            cls.documents.append(payload)
            cls.entries.append(entry.uuid)
        db.save()
        cls.original = cls.source.read_bytes()

    def cli(self, operation, target, *extra, success=True):
        result = subprocess.run([sys.executable, '-I', fleet_migrate.__file__, operation,
                                 '--source', self.source, '--source-password', self.old_file,
                                 '--fleet', target, '--fleet-password', self.new_file,
                                 '--vault-id', self.vault, *extra], capture_output=True)
        self.assertEqual(result.stderr, b'')
        self.assertEqual(result.returncode, 0 if success else 1)
        self.assertEqual(result.stdout, b'success=2 failure=0\n' if success else b'success=0 failure=1\n')

    def test_import_and_separately_restored_copy(self):
        fleet = self.folder / 'Fleet.kdbx'
        self.cli('import', fleet)
        self.assertEqual(stat.S_IMODE(fleet.stat().st_mode), 0o600)
        self.assertEqual(self.source.read_bytes(), self.original)
        restored = self.folder / 'restored.kdbx'
        shutil.copyfile(fleet, restored)
        self.cli('verify', restored)
        db = PyKeePass(str(restored), password=self.new)
        self.assertEqual(db.version[0], 4)
        group, = db.root_group.subgroups
        self.assertEqual((group.name, group.uuid), ('Fleet', self.group_id))
        self.assertFalse(group.subgroups or db.root_group.entries)
        self.assertNotIn(b'outside Fleet', db.xml())
        self.assertNotIn(b'private item', db.xml())
        self.assertCountEqual(db.binaries, [*self.documents, b'\x00document\xff'])
        self.assertEqual([entry.uuid for entry in group.entries], self.entries)
        for i, entry in enumerate(group.entries):
            self.assertEqual(entry.title, 'Same title')
            self.assertEqual((entry.username, entry.password), ('user', 'synthetic field'))
            self.assertEqual(entry.notes, 'two\nlines')
            self.assertEqual(entry.url, 'https://example.test')
            self.assertEqual(entry.otp, 'otpauth://totp/example?secret=TEST')
            self.assertEqual(entry.get_custom_property('1Password ID'), ('one', 'two')[i])
            self.assertEqual(entry.get_custom_property('1Password State'), ('ACTIVE', 'archived')[i])
            self.assertEqual(entry.get_custom_property('0 Service / Token'), 'value\n')
            self.assertEqual({a.filename: a.data for a in entry.attachments},
                             {'file': b'\x00document\xff', '1password-item.json': self.documents[i]})

        # A readable, authenticated KDBX with the same item IDs is not enough.
        group.entries[1].otp = 'changed'
        db.save()
        self.cli('verify', restored, success=False)
        self.assertNotEqual(fleet.read_bytes(), restored.read_bytes())

        group.entries[1].otp = group.entries[0].otp
        record = db.payload.inner_header.binary[group.entries[0].attachments[1].id]
        original = record.data
        record.data = original[:-1] + b'X'
        db.save()
        self.cli('verify', restored, success=False)
        record.data = original
        db.add_binary(b'orphaned private data')
        db.save()
        self.cli('verify', restored, success=False)

    def test_no_clobber_or_partial_publication(self):
        existing = self.folder / 'existing'
        existing.write_bytes(b'keep me')
        self.cli('import', existing, success=False)
        self.assertEqual(existing.read_bytes(), b'keep me')
        missing = self.folder / 'not-created'
        self.cli('import', missing, '--vault-id', 'wrong-id', success=False)
        self.cli('import', missing, '--fleet-password', self.old_file, success=False)
        self.cli('import', missing, '--unrecognized-sensitive-argument', success=False)
        self.assertFalse(missing.exists())
        self.assertFalse(list(self.folder.glob('.fleet-*')))

    def test_bad_provenance_and_unsupported_structure(self):
        db = PyKeePass(str(self.source), password=self.old)
        group = db.find_groups(name='Fleet', first=True)
        entry = group.entries[1]
        record = db.payload.inner_header.binary[entry.attachments[0].id]
        original = record.data
        for payload in (b'{"id":"one","id":"two","vault":{"id":"fleet-source"}}',
                        b'{"id":"two","vault":{"id":"other"}}',
                        b'{"id":"one","vault":{"id":"fleet-source"}}'):
            with self.subTest(payload=payload), self.assertRaises(ValueError):
                record.data = original[:1] + payload
                fleet_migrate._fleet(db, self.vault)
        record.data = original
        entry.set_custom_property('1Password ID', 'one')
        with self.assertRaises(ValueError):
            fleet_migrate._fleet(db, self.vault)
        entry.set_custom_property('1Password ID', 'two')
        child = db.add_group(group, 'nested')
        with self.assertRaises(ValueError):
            fleet_migrate._fleet(db, self.vault)
        db.delete_group(child)
        entry.save_history()
        with self.assertRaises(ValueError):
            fleet_migrate._fleet(db, self.vault)
