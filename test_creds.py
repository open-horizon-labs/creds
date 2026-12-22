from datetime import datetime, timedelta, timezone
import hashlib
import http.server
import ssl
import threading
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from pykeepass import create_database, PyKeePass

import creds
import merge


class Copies(unittest.TestCase):
    """Two members, each writing to its own copy."""
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.key = self.root / 'key'
        self.key.write_bytes(os.urandom(32))
        self.now = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(days=1)
        vault = create_database(str(self.root / 'a'), keyfile=str(self.key))
        models = vault.add_group(vault.root_group, 'Models')
        for title in 'One', 'Two':
            self.stamp(vault.add_entry(models, title, '', 'old ' + title), 0)
        self.stamp(models, 0)
        vault.save()
        (self.root / 'b').write_bytes((self.root / 'a').read_bytes())

    def stamp(self, node, minutes, *fields):
        for field in fields or ('LastModificationTime', 'LocationChanged'):
            node._set_times_property(field, self.now + timedelta(minutes=minutes))

    def edit(self, name, change):
        vault = self.open(name)
        change(vault)
        vault.save()

    def open(self, name):
        return PyKeePass(str(self.root / name), keyfile=str(self.key))

    def entry(self, vault, title):
        return vault.find_entries(title=title, first=True)

    def password(self, title, value, minutes):
        def change(vault):
            entry = self.entry(vault, title)
            entry.save_history()
            entry.password = value
            self.stamp(entry, minutes, 'LastModificationTime')
        return change

    def settle(self):
        """Merge both ways from the same starting copies, and return one."""
        old = self.root / 'old'
        old.write_bytes((self.root / 'a').read_bytes())
        creds.combine(self.root / 'a', self.key, self.root / 'b')
        creds.combine(self.root / 'b', self.key, old)
        a, b = self.open('a'), self.open('b')
        self.assertEqual(merge.snapshot(a), merge.snapshot(b))
        written = (self.root / 'a').read_bytes()
        creds.combine(self.root / 'a', self.key, self.root / 'b')
        self.assertEqual((self.root / 'a').read_bytes(), written, 'settled copies must not rewrite each other')
        return a

    def test_edits_and_additions_on_both_sides_survive(self):
        self.edit('a', self.password('One', 'from a', 5))
        self.edit('b', self.password('Two', 'from b', 6))
        creds.store(self.root / 'a', self.key, 'New/A', None, 'added a')
        creds.store(self.root / 'b', self.key, 'New/B', None, 'added b')
        vault = self.settle()
        for path, value in {'Models/One': 'from a', 'Models/Two': 'from b', 'New/A': 'added a', 'New/B': 'added b'}.items():
            self.assertEqual(creds.lookup(vault, path).password, value)
        # Each side made its own New group. Both stay usable.
        creds.store(self.root / 'a', self.key, 'New/C', None, 'third')

    def test_the_newer_edit_wins_and_the_older_is_kept(self):
        self.edit('a', self.password('One', 'newer', 9))
        self.edit('b', self.password('One', 'older', 5))
        entry = self.entry(self.settle(), 'One')
        self.assertEqual(entry.password, 'newer')
        self.assertEqual([old.password for old in entry.history], ['old One', 'older'])

    def test_edits_in_the_same_second_agree(self):
        self.edit('a', self.password('One', 'x', 5))
        self.edit('b', self.password('One', 'y', 5))
        entry = self.entry(self.settle(), 'One')
        self.assertEqual({entry.password, *(old.password for old in entry.history)}, {'old One', 'x', 'y'})

    def test_recycling_and_deleting_spread_but_a_later_edit_survives(self):
        def recycle(vault):
            entry = self.entry(vault, 'One')
            vault.trash_entry(entry)
            self.stamp(entry, 5, 'LocationChanged')
            changed = vault.tree.getroot().find(merge.BIN_CHANGED)
            changed.text = vault._encode_time(self.now + timedelta(minutes=5))
        self.edit('a', recycle)
        self.edit('b', self.password('Two', 'edited later', 9))

        def delete(vault):
            entry = self.entry(vault, 'Two')
            merge.bury(vault, {entry.uuid: self.now + timedelta(minutes=7)})
        self.edit('a', delete)
        self.assertIsNone(self.entry(self.open('a'), 'Two'))
        vault = self.settle()
        self.assertEqual([path for path, _ in creds.entries(vault)], ['Models/Two'])
        self.assertEqual(self.entry(vault, 'Two').password, 'edited later')

        def purge(vault):
            for node in vault.entries + [vault.find_groups(name='Models', first=True)]:
                merge.bury(vault, {node.uuid: self.now + timedelta(days=2)})
        self.edit('b', purge)
        vault = self.settle()
        self.assertEqual(vault.entries, [])
        self.assertIsNone(vault.find_groups(name='Models', first=True))

    def test_moves_renames_and_attachments(self):
        def move(vault):
            entry = self.entry(vault, 'One')
            vault.move_entry(entry, vault.add_group(vault.root_group, 'Other'))
            self.stamp(entry, 5, 'LocationChanged')
            vault.add_binary(b'unrelated')
        self.edit('a', move)

        def rename(vault):
            group = vault.find_groups(name='Models', first=True)
            group.name = 'Providers'
            self.stamp(group, 6, 'LastModificationTime')
            entry = self.entry(vault, 'One')
            entry.add_attachment(vault.add_binary(b'certificate'), 'cert')
            self.stamp(entry, 6, 'LastModificationTime')
        self.edit('b', rename)
        vault = self.settle()
        self.assertEqual(sorted(path for path, _ in creds.entries(vault)), ['Other/One', 'Providers/Two'])
        self.assertEqual([a.data for a in self.entry(vault, 'One').attachments], [b'certificate'])

    def test_a_new_keyfile_is_taken_over_with_both_sides_entries(self):
        new = self.root / 'new'
        new.write_bytes(os.urandom(32))
        mine = self.root / 'mine'
        mine.write_bytes(self.key.read_bytes())
        self.edit('a', self.password('One', 'from a', 5))
        self.edit('b', self.password('Two', 'from b', 6))
        before = (self.root / 'a').read_bytes()

        # The keyfile must open the other copy, or nothing changes.
        with self.assertRaises(creds.Problem):
            creds.combine(self.root / 'a', mine, self.root / 'b', new)
        self.assertEqual((self.root / 'a').read_bytes(), before)
        self.assertEqual(mine.read_bytes(), self.key.read_bytes())

        other = self.open('b')
        other.keyfile = str(new)
        other.save()
        creds.combine(self.root / 'a', mine, self.root / 'b', new)
        self.assertEqual(mine.read_bytes(), new.read_bytes())
        self.assertEqual(mine.stat().st_mode & 0o777, 0o600)
        vault = creds.open_vault(self.root / 'a', mine)
        self.assertEqual([self.entry(vault, t).password for t in ('One', 'Two')], ['from a', 'from b'])
        with self.assertRaises(creds.Problem):
            creds.open_vault(self.root / 'a', self.key)

        # Stopped between the two replacements: the vault is new, the keyfile old.
        mine.write_bytes(self.key.read_bytes())
        creds.combine(self.root / 'a', mine, self.root / 'b', new)
        self.assertEqual(mine.read_bytes(), new.read_bytes())
        self.assertEqual(self.entry(creds.open_vault(self.root / 'a', mine), 'One').password, 'from a')

    def test_another_vault_is_refused(self):
        # pykeepass starts every vault from one template. Apps give each its own ID.
        other = create_database(str(self.root / 'b'), keyfile=str(self.key))
        other.root_group._element.find('UUID').text = 'AAAAAAAAAAAAAAAAAAAAAA=='
        other.save()
        before = (self.root / 'a').read_bytes()
        with self.assertRaises(creds.Problem):
            creds.combine(self.root / 'a', self.key, self.root / 'b')
        self.assertEqual((self.root / 'a').read_bytes(), before)


class Credentials(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.key = self.root / 'test.key'
        self.key.write_bytes(os.urandom(32))
        self.db = self.root / 'test.kdbx'
        self.env = dict(os.environ, CREDS_DB=str(self.db), CREDS_KEYFILE=str(self.key))
        self.token = os.urandom(20).hex()
        vault = create_database(str(self.db), keyfile=str(self.key))
        models = vault.add_group(vault.root_group, 'Models')
        vault.add_entry(models, 'Demo', 'private-user', self.token,
                        url='https://example.org', notes='private-note')
        vault.save()

    def cli(self, *args, status=0):
        result = subprocess.run([sys.executable, creds.__file__, *args], env=self.env,
                                capture_output=True, text=True, timeout=15)
        self.assertNotIn(self.token, result.stdout + result.stderr)
        self.assertEqual(result.returncode, status, result.stderr)
        return result.stdout

    def test_exact_lookup_and_child_status(self):
        self.assertEqual(self.cli('search', 'demo'), 'Models/Demo\tready\n')
        self.cli('run', '--env', 'API_KEY=Models/Demo', '--', sys.executable, '-c',
                 'import hashlib,os,sys;sys.exit(23 if hashlib.sha256(os.environ["API_KEY"].encode()).hexdigest()==sys.argv[1] else 1)',
                 hashlib.sha256(self.token.encode()).hexdigest(), status=23)
        self.cli('run', '--env', 'API_KEY=Demo', '--', 'true', status=1)

    def test_pending_and_import(self):
        self.cli('add', 'Models/New', '--prepare')
        self.cli('wait', 'Models/New', '--timeout', '0', status=1)
        source = self.root / '.env'
        source.write_text(f'export TEST_KEY="{self.token}"\n')
        self.cli('import', 'Models/New', '--env', 'TEST_KEY', '--file', str(source))
        self.cli('wait', 'Models/New', '--timeout', '0')
        self.cli('import', 'Models/New', '--env', 'TEST_KEY', '--file', str(source), status=1)
        source.write_text('TEST_KEY=rotated\n')
        self.cli('import', 'Models/New', '--env', 'TEST_KEY', '--file', str(source), '--replace')
        entry = PyKeePass(str(self.db), keyfile=str(self.key)).find_entries(title='New', first=True)
        self.assertEqual(entry.password, 'rotated')
        self.assertTrue([old.password for old in entry.history] == [self.token])
        source.write_text(f'export TEST_KEY="{self.token}"\n')
        self.cli('import', 'Models/New', '--env', 'TEST_KEY', '--file', str(source), '--replace')
        vault = PyKeePass(str(self.db), keyfile=str(self.key))
        self.assertTrue(vault.find_entries(title='New', first=True).password == self.token)
        self.assertTrue(vault.find_entries(title='Demo', first=True).password == self.token)
        self.assertEqual(self.db.stat().st_mode & 0o777, 0o600)

    def test_never_source_shell_or_pick_duplicate(self):
        source = self.root / '.env'
        marker = self.root / 'executed'
        source.write_text(f'KEY=$(touch {marker})\n')
        self.cli('import', 'New', '--env', 'KEY', '--file', str(source), status=1)
        self.assertFalse(marker.exists())
        vault = PyKeePass(str(self.db), keyfile=str(self.key))
        group = vault.find_groups(name='Models', first=True)
        vault.add_entry(group, 'Demo', 'another', 'different')
        vault.save()
        self.cli('wait', 'Models/Demo', '--timeout', '0', status=1)
        vault.trash_entry(vault.find_entries(username='another', first=True))
        vault.save()
        self.assertEqual(self.cli('list'), 'Models/Demo\tready\n')

    def test_https_bearer_redirect_and_echo(self):
        cert, key = self.root / 'cert.pem', self.root / 'key.pem'
        config = self.root / 'openssl.cnf'
        config.write_text('[req]\ndistinguished_name=dn\nx509_extensions=ext\n'
                          '[dn]\n[ext]\nsubjectAltName=IP:127.0.0.1\n')
        subprocess.run(['openssl', 'req', '-newkey', 'rsa:2048', '-nodes', '-x509',
                        '-config', config, '-subj', '/CN=localhost', '-days', '1',
                        '-keyout', key, '-out', cert], check=True, capture_output=True)
        self.env['SSL_CERT_FILE'] = str(cert)
        token = self.token
        seen = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                seen.append(self.path)
                if self.headers.get('Authorization') != 'Bearer ' + token:
                    self.send_error(401)
                    return
                self.send_response(302 if self.path == '/redirect' else 200)
                self.send_header('Location', '/wrong')
                self.end_headers()
                self.wfile.write(token.encode() if self.path == '/echo' else b'ok')

        with http.server.HTTPServer(('127.0.0.1', 0), Handler) as server:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(cert, key)
            server.socket = context.wrap_socket(server.socket, server_side=True)
            vault = PyKeePass(str(self.db), keyfile=str(self.key))
            vault.find_entries(title='Demo', first=True).url = f'https://127.0.0.1:{server.server_port}'
            vault.save()
            thread = threading.Thread(target=server.serve_forever)
            thread.start()
            try:
                self.assertEqual(self.cli('request', 'Models/Demo', 'GET', '/models'), 'ok')
                self.cli('request', 'Models/Demo', 'GET', '/redirect', status=1)
                self.cli('request', 'Models/Demo', 'GET', '/echo', status=1)
            finally:
                server.shutdown()
                thread.join()
        self.assertEqual(seen, ['/models', '/redirect', '/echo'])

    def test_no_destination_override(self):
        for path in ['//evil.invalid', 'https://evil.invalid', '/x\r\nX: 1', '/\\evil']:
            self.cli('request', 'Models/Demo', 'GET', path, status=1)


if __name__ == '__main__':
    unittest.main()
