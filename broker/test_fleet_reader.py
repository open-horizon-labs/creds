from datetime import datetime, timezone
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from pykeepass import create_database, PyKeePass

import fleet_reader


class AutomaticTest(unittest.TestCase):
    item_id = 'a' * 26

    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        path = str(Path(temp.name) / 'automatic.kdbx')
        db = create_database(path, password='synthetic fixture')
        group = db.add_group(db.root_group, 'Automation')

        def add(title, item_id, copies=1, **override):
            entry = db.add_entry(group, title, 'alice', 'example', notes='private', force_creation=True)
            entry.set_custom_property('1Password ID', item_id)
            entry.set_custom_property('1Password State', 'active')
            fields = [
                {'id': 'user', 'purpose': 'USERNAME', 'value': 'alice'},
                {'id': 'pass', 'purpose': 'PASSWORD', 'value': 'example'},
                {'id': 'memo', 'purpose': 'NOTES', 'value': 'private'},
                {'id': 'credential', 'label': 'API Token', 'value': 'token\n',
                 'section': {'id': 's', 'label': 'Some Section'}},
                {'id': 'ssh', 'name': 'key', 'label': 'private key', 'value': 'fixture key'},
                {'id': 'another', 'label': 'key', 'value': 'other'},
            ]
            entry.set_custom_property('3 Some Section / API Token', 'token\n')
            entry.set_custom_property('4 private key', 'fixture key')
            entry.set_custom_property('5 key', 'other')
            item = dict(id=item_id, vault={'id': 'source'}, fields=fields,
                        sections=[{'id': 's', 'name': 'Section'}])
            item.update(override)
            for _ in range(copies):
                entry.add_attachment(db.add_binary(json.dumps(item).encode()), '1password-item.json')

        add('App', cls.item_id)
        add(cls.item_id, 'shadow', copies=0)
        add('Missing', 'missing', copies=0)
        add('Duplicate', 'duplicate', copies=2)
        add('Wrong', 'wrong', vault={'id': 'other'})
        add('Inactive', 'inactive', state='archived')
        add('Trashed', 'trashed', trashed=True)
        add('Null', 'null', state=None)
        add('Mismatch', 'mismatch', id='other')
        add('Repeated', 'repeated', fields=[
            {'id': 'first', 'purpose': 'PASSWORD', 'value': 'example'},
            {'id': 'second', 'purpose': 'PASSWORD', 'value': 'different'},
        ])
        add('Same', 'one')
        add('Same', 'two')
        db.save()
        cls.db = PyKeePass(path, password='synthetic fixture')

    def query(self, ref, **extra):
        request = {'op': 'read', 'ref': ref, 'automatic': 'source', **extra}
        with patch.object(fleet_reader, '_open_snapshot', return_value=self.db):
            return fleet_reader._query(json.dumps(request).encode())

    def test_missing_field_is_not_a_missing_grant(self):
        ref = 'backup://Automation/id:' + self.item_id
        with self.assertRaises(fleet_reader.FieldUnavailable):
            self.query(ref + '/private key')
        self.assertEqual(self.query(ref + '/4 private key'), b'fixture key')
        with self.assertRaises(fleet_reader.FieldUnavailable):
            self.query('op://Automation/App/key')
        for read in (lambda: self.query(ref + '/private key', automatic='wrong'),
                     lambda: fleet_reader._secret(self.db, ref + '/private key', ['backup://Automation/id:other'])):
            with self.assertRaises(ValueError) as caught:
                read()
            self.assertNotIsInstance(caught.exception, fleet_reader.FieldUnavailable)

    def test_aliases_and_exact_export_keys(self):
        for name in ('credential', 's/credential', 'Some Section/API Token', 'Section/API Token'):
            self.assertEqual(self.query('op://Automation/App/' + name), b'token\n')
        prefix = 'op://Automation/' + self.item_id + '/'
        self.assertEqual(self.query(prefix + 'username'), b'alice')
        self.assertEqual(self.query(prefix + 'password'), b'example')
        self.assertEqual(self.query(prefix + 'private key'), b'fixture key')
        self.assertEqual(self.query('backup://Automation/id:' + self.item_id +
                                    '/3 Some Section / API Token'), b'token\n')

    def test_fail_closed(self):
        for title in ('Missing', 'Duplicate', 'Wrong', 'Inactive', 'Trashed', 'Null', 'Mismatch', 'Same'):
            for scheme in ('op', 'backup'):
                with self.subTest(title=title, scheme=scheme), self.assertRaises(ValueError):
                    self.query(f'{scheme}://Automation/{title}/password')
        for path in ('Repeated/second', 'App/key', 'App/notes', 'App/memo', 'App/1password-item.json',
                     'App/1Password ID', 'App/Other/credential', 'App//password', 'App/a/b/c'):
            with self.subTest(path=path), self.assertRaises(ValueError):
                self.query('op://Automation/' + path)
        with self.assertRaises(ValueError):
            self.query('backup://Automation/App/credential')
        with self.assertRaises(ValueError):
            self.query('op://Automation/App/password', automatic='other')
        with self.assertRaises(ValueError):
            self.query('op://Automation/App/password', allowed=['backup://Automation/id:one'])


class SnapshotTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.directory = Path(temp.name)
        cls.snapshot = cls.directory / 'fixture.kdbx'
        password = ' synthetic snapshot passphrase\n'
        (cls.directory / 'backup-password').write_bytes(password.encode())
        db = create_database(str(cls.snapshot), password=password)
        vault = db.add_group(db.root_group, 'Démo')
        cls.allowed = []

        def add(title, item_id, secret='fixture', state='active'):
            cls.allowed.append('backup://Démo/id:' + item_id)
            entry = db.add_entry(vault, title, 'User', secret, notes='not a field', force_creation=True)
            entry.set_custom_property('1Password ID', item_id)
            if state:
                entry.set_custom_property('1Password State', state)
            return entry

        app = add('AC/DC', 'app', ' sęcret\n\n', 'ACTIVE')
        app.url = 'https://fixture.invalid/'
        app.set_custom_property('1Password Vault', 'metadata')
        app.set_custom_property('hidden\u202elabel', 'control')
        app.set_custom_property('hidden\nlabel', 'newline')
        app.set_custom_property('missing field/', 'no field')
        app.set_custom_property('3 API / Token', 'token\n', protect=True)
        add('Twin', 'a', 'first').set_custom_property('3 Key', 'unique property', protect=True)
        add('Twin', 'b', 'second')
        add('One', 'one').set_custom_property('2 Section /password', 'custom', protect=True)
        add('One/2 Section ', 'two')
        add('Collision', 'clash')
        add('id:clash', 'other')
        add('First', 'reused')
        add('Second', 'reused')
        add('Clean', 'clean')
        add('Past', 'clean', state='ARCHIVED')
        add('Visible', 'shared')
        add('Hidden\u200b', 'shared')
        add('Bad\u2028Title', 'badtitle')
        add('Bad ID', 'bad/id')
        add('Long', 'long').set_custom_property('é' * 100, 'too long')
        add('Partition', 'part').set_custom_property('section/password', 'shadowed')
        add('id:part/section', 'shadow')
        add('Archived', 'archive', state='ARCHIVED')
        add('Deleted', 'deleted', state='deleted')
        add('Unknown', 'unknown', state=None)
        add('Empty', 'blank', '')
        expired = add('Expired', 'expired')
        expired.expiry_time = datetime(2000, 1, 1, tzinfo=timezone.utc)
        expired.expires = True
        db.trash_entry(add('Trash', 'trash'))
        cls.trash = db.recyclebin_group.name
        db.save()
        cls.db = PyKeePass(str(cls.snapshot), password=password)

    def read(self, ref):
        return fleet_reader._secret(self.db, ref, self.allowed)

    def test_catalog_contains_only_usable_names(self):
        rows = fleet_reader._catalog(self.db)
        items = {row['ref']: row for row in rows}
        self.assertEqual(len(items), len(rows))
        self.assertEqual(items['backup://Démo/id:app'], {
            'ref': 'backup://Démo/id:app', 'title': 'AC/DC',
            'fields': ['username', 'password', '3 API / Token']})
        self.assertEqual(items['backup://Démo/id:blank']['fields'], ['username'])
        self.assertEqual(items['backup://Démo/id:long']['fields'], ['username', 'password'])
        self.assertEqual(items['backup://Démo/id:part']['fields'], ['username', 'password'])
        self.assertEqual(items['backup://Démo/id:clean']['title'], 'Clean')
        self.assertEqual([row['title'] for row in rows].count('Twin'), 2)
        for excluded in ('archive', 'deleted', 'unknown', 'expired', 'trash', 'clash',
                         'reused', 'shared', 'badtitle', 'bad/id'):
            self.assertNotIn('backup://Démo/id:' + excluded, items)
        for row in rows:
            for key in row['fields']:
                ref = row['ref'] + '/' + key
                with self.subTest(ref=ref):
                    self.assertTrue(fleet_reader._secret(self.db, ref, [row['ref']]))

    def test_scope_is_exact_vault_and_id_after_resolution(self):
        ref = 'backup://Démo/AC/DC/password'
        for allowed in ([], ['backup://Démo/AC/DC'], ['backup://Other/id:app'],
                        ['backup://Démo/id:application'], ['backup://Démo/id:b'],
                        'backup://Démo/id:app'):
            with self.subTest(allowed=allowed), self.assertRaises(ValueError):
                fleet_reader._secret(self.db, ref, allowed)
        allowed = ['backup://Démo/id:b', 'backup://Démo/id:app']
        self.assertEqual(fleet_reader._secret(self.db, ref, allowed), ' sęcret\n\n'.encode())
        self.assertEqual(fleet_reader._secret(self.db, 'backup://Démo/id:b/password', allowed), b'second')
        for path, item in [('Twin/password', 'b'), ('Twin/3 Key', 'a'),
                           ('One/2 Section /password', 'one'), ('id:clash/password', 'clash'),
                           ('id:part/section/password', 'part')]:
            with self.subTest(path=path), self.assertRaises(ValueError):
                fleet_reader._secret(self.db, 'backup://Démo/' + path, ['backup://Démo/id:' + item])

    def test_literal_fields_and_duplicate_disambiguation(self):
        self.assertEqual(self.read('backup://Démo/AC/DC/username'), b'User')
        self.assertEqual(self.read('backup://Démo/AC/DC/3 API / Token'), b'token\n')
        self.assertEqual(self.read('backup://Démo/id:b/password'), b'second')
        self.assertEqual(self.read('backup://Démo/id:clean/password'), b'fixture')

    def test_ambiguous_or_unavailable(self):
        for path in ('Twin/password', 'Twin/3 Key', 'One/2 Section /password', 'id:clash/password',
                     'id:missing/password', 'Archived/password', 'Deleted/password', 'Unknown/password',
                     'Expired/password', 'Empty/password', 'Trash/password', 'AC/DC/notes',
                     'AC/DC/url', 'AC/DC/1Password State', 'AC/DC/1Password Vault',
                     'First/password', 'Second/password', 'id:reused/password', 'Visible/password',
                     'id:badtitle/password', 'Bad ID/password', 'Collision/password',
                     'AC/DC/Token', 'AC/DC/3 API / token', 'ac/DC/password', 'AC/DC/Password'):
            with self.subTest(path=path), self.assertRaises(ValueError):
                self.read('backup://Démo/' + path)
        with self.assertRaises(ValueError):
            self.read(f'backup://{self.trash}/Trash/password')

    def test_duplicate_vault_is_not_addressable(self):
        duplicate = self.db.add_group(self.db.root_group, 'Other')
        try:
            duplicate.name = 'Démo'
            self.assertEqual(fleet_reader._catalog(self.db), [])
            with self.assertRaises(ValueError):
                self.read('backup://Démo/id:app/password')
        finally:
            self.db.delete_group(duplicate)

    def test_refuse_self_unlocking_snapshot_across_vaults(self):
        group = self.db.add_group(self.db.root_group, 'Other')
        try:
            entry = self.db.add_entry(group, 'Unrelated title', 'user', self.db.password)
            entry.set_custom_property('1Password State', 'ARCHIVED')
            with self.assertRaises(ValueError):
                fleet_reader._catalog(self.db)
            with self.assertRaises(ValueError):
                self.read('backup://Démo/AC/DC/password')

            entry.password = 'different'
            self.assertEqual(self.read('backup://Démo/id:b/password'), b'second')
            entry.set_custom_property('Private field', self.db.password, protect=True)
            with self.assertRaises(ValueError):
                self.read('backup://Démo/id:b/password')
        finally:
            self.db.delete_group(group)

    def test_invalid_references(self):
        for ref in ('op://Démo/AC/DC/password', 'backup:///AC/DC/password', 'backup://Démo//password',
                    'backup://Démo/AC/DC/', 'backup://Démo/AC/DC/password\n',
                    'backup://Démo/AC/DC/\ud800', 'backup://Démo/AC/DC/\u202e',
                    'backup://Démo/AC/DC/\ufffd',
                    'backup://Démo/AC/DC/\x00', 'backup://Démo/AC/DC/\u200b',
                    'backup://Démo/AC/DC/"', 'backup://Démo/AC/DC/\\',
                    'backup://Démo/' + 'é' * 100 + '/password'):
            with self.subTest(ref=ref), self.assertRaises(ValueError):
                fleet_reader._reference(ref)

    def test_invalid_queries_fail_closed(self):
        for raw in (b'', b'{"op":"catalog"}{}', b'{"op":"read","op":"catalog"}',
                    b'{"op":"catalog","allowed":[]}', b'{"op":"grant"}',
                    b'{"op":"read","ref":"backup://A/B/password"}',
                    b'{"op":"read","ref":"backup://A/B/password","allowed":"backup://A/id:b"}',
                    b'{"op":"read","ref":"backup://A/B/password","allowed":["backup://A/B"]}',
                    b'{"op":"catalog"}' + b' ' * fleet_reader._MAX_REQUEST, b'\xff'):
            with self.subTest(raw=raw[:100]), self.assertRaises(ValueError):
                fleet_reader._query(raw)

    def test_private_pipe_and_bad_credentials(self):
        # Override the fixed snapshot only inside the child test process.
        program = ('import fleet_reader as r, sys; from pathlib import Path; '
                   'r.SNAPSHOT = Path(sys.argv.pop(1)); sys.exit(r.main())')

        def invoke(directory, request, *args):
            return subprocess.run(
                [sys.executable, '-c', program, str(self.snapshot), *args],
                input=json.dumps(request).encode(), cwd=Path(__file__).parent, capture_output=True,
                env={**os.environ, 'CREDENTIALS_DIRECTORY': str(directory)})

        before = self.snapshot.read_bytes()
        request = {'op': 'read', 'ref': 'backup://Démo/AC/DC/password', 'allowed': ['backup://Démo/id:app']}
        catalog = invoke(self.directory, {'op': 'catalog'})
        self.assertEqual((catalog.returncode, catalog.stderr), (0, b''))
        self.assertEqual(json.loads(catalog.stdout), fleet_reader._catalog(self.db))
        for denied in (invoke(self.directory, request, request['ref']),
                       invoke(self.directory, {**request, 'allowed': ['backup://Démo/id:b']})):
            self.assertNotEqual(denied.returncode, 0)
            self.assertEqual((denied.stdout, denied.stderr), (b'', b''))
        # Several independent grants can exceed the size of one public request.
        request['allowed'].extend('backup://Démo/id:' + 'a' * 100 + str(i) for i in range(255))
        result = invoke(self.directory, request)
        self.assertEqual((result.returncode, result.stdout, result.stderr), (0, ' sęcret\n\n'.encode(), b''))
        self.assertEqual(self.snapshot.read_bytes(), before)
        with tempfile.TemporaryDirectory() as other:
            (Path(other) / 'backup-password').write_bytes(b'wrong credential')
            denied = invoke(other, request)
            self.assertNotEqual(denied.returncode, 0)
            self.assertEqual((denied.stdout, denied.stderr), (b'', b''))


if __name__ == '__main__':
    unittest.main()
