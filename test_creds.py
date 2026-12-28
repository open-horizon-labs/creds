import base64
from datetime import datetime, timedelta, timezone
import errno
import hashlib
import http.server
import io
import json
import os
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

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

    def test_vault_removal_beats_old_copies_even_after_rapid_edits_or_a_move(self):
        def moved(vault):
            self.stamp(self.entry(vault, 'One'), 3000, 'LocationChanged')
        self.edit('a', moved)
        db = self.root / 'a'
        for name in ('Models/One', 'Models/Two'):
            for value in ('first', 'second'):
                creds.store(db, self.key, name, None, value, replace=True)
        (self.root / 'b').write_bytes(db.read_bytes())
        for item in creds.vault_action(db, self.key, {'action': 'list'})['entries']:
            creds.vault_action(db, self.key, dict(action='remove', name=item['name'], revision=item['revision']))
        settled = self.settle()
        self.assertEqual(settled.entries, [])
        self.assertEqual(len(merge.tombstones(settled)), 2)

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


class RunSources(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.dict(os.environ, HOME=str(self.root), PATH=str(self.root), clear=True))
        self.execute = self.enterContext(patch.object(os, 'execvpe'))
        self.config = self.root / '.config/creds'
        self.config.mkdir(parents=True)
        self.address = str(self.root / 'approvals.sock')
        self.enterContext(patch.object(creds, '_APPROVAL_SOCKET', self.address))

    def cli(self, *assignments):
        args = ['creds', 'run']
        for assignment in assignments:
            args.extend(['--env', assignment])
        with patch.object(sys, 'argv', args + ['--', 'trusted', 'arg']):
            creds.main()

    def control(self, *args):
        with patch.object(sys, 'argv', ['creds', *args]), patch.object(sys, 'stdout', io.StringIO()) as out:
            creds.main()
            return out.getvalue()

    def op(self, status=0, *, remote=False):
        (self.config / 'connect-vault').write_text('Automation\n')
        if remote:
            (self.config / 'fleet-ssh').write_text('reader@example.org\n')
        else:
            os.environ.update(OP_CONNECT_HOST='https://connect.example.org', OP_CONNECT_TOKEN='synthetic')
        reader = self.root / 'op'
        reader.write_text(f'''#!{sys.executable}
import os, sys
if sys.argv[1:] != ["read", "--no-newline", "op://Automation/My Item/password"] or "LOCAL" in os.environ:
    sys.exit(2)
sys.stderr.write("private diagnostic")
sys.stdout.write(" synthetic key ")
sys.exit({status})
''')
        reader.chmod(0o700)

    @staticmethod
    def frame(value):
        return b'+' + len(value).to_bytes(4, 'big') + value

    def serve(self, *values):
        listener = self.enterContext(socket.socket(socket.AF_UNIX, socket.SOCK_STREAM))
        listener.bind(self.address)
        listener.listen()
        listener.settimeout(5)

        def exchange():
            requests = []
            for value in values:
                with listener.accept()[0] as client:
                    client.settimeout(5)
                    with client.makefile('rb') as stream:
                        requests.append(json.load(stream))
                    client.sendall(self.frame(value))
            return requests

        return self.enterContext(ThreadPoolExecutor(max_workers=1)).submit(exchange)

    def test_connect_without_local_vault_or_approval(self):
        self.op()
        self.cli('KEY=op://Automation/My Item/password')
        child = self.execute.call_args.args[2]
        self.assertEqual(child['KEY'], ' synthetic key ')
        self.assertNotIn('OP_CONNECT_TOKEN', child)

    def test_broker_aliases_preserve_the_literal_reference_and_use_only_the_socket(self):
        (self.config / 'broker-vault').write_text('Automation\n')
        (self.config / 'fleet-ssh').write_text('reader@example.org\n')
        os.environ.update(OP_CONNECT_HOST='https://connect.example.org', OP_CONNECT_TOKEN='synthetic')
        section = 'op://Automation/My Item/Some Section/API Token'
        prefix = 'op://Automation/'
        suffix = '/password'
        boundary = prefix + 'é' * ((200 - len(prefix + suffix)) // 2) + 'x' + suffix
        backup = 'backup://Automation/id:abc/3 API / Token'
        requests = self.serve(b'one', b'two', b'three')
        with patch.object(subprocess, 'run') as invoke:
            self.cli('FIRST=' + section, 'SECOND=' + boundary, 'THIRD=' + backup)
            invoke.assert_not_called()
        self.assertEqual(requests.result(), [{'op': 'read', 'ref': ref} for ref in (section, boundary, backup)])
        child = self.execute.call_args.args[2]
        self.assertEqual((child['FIRST'], child['SECOND'], child['THIRD']), ('one', 'two', 'three'))
        self.assertNotIn('OP_CONNECT_TOKEN', child)

    def test_protected_aliases_use_one_catalog_and_exact_backup_fields(self):
        (self.config / 'protected-broker-vault').write_text('Automation\n')
        (self.config / 'fleet-ssh').write_text('reader@example.org\n')
        os.environ.update(OP_CONNECT_HOST='https://connect.example.org', OP_CONNECT_TOKEN='synthetic')
        item = 'backup://Automation/id:abc'
        rows = [{'ref': 'backup://Other/id:abc', 'title': 'App', 'fields': ['password']},
                {'ref': item, 'title': 'App', 'fields': ['password', '3 API / Token', '4 private key']}]
        requests = self.serve(json.dumps(rows).encode(), b'one', b'two', b'three', b'four')
        with patch.object(subprocess, 'run') as invoke:
            self.cli('FIRST=op://Automation/App/password', 'SECOND=op://Automation/App/API/Token',
                     'THIRD=op://Automation/App/private key', 'FOURTH=op://Automation/App/password')
            invoke.assert_not_called()
        self.assertEqual(requests.result(), [{'op': 'catalog'}] +
                         [{'op': 'read', 'ref': item + '/' + field}
                          for field in ('password', '3 API / Token', '4 private key', 'password')])
        child = self.execute.call_args.args[2]
        self.assertEqual([child[k] for k in ('FIRST', 'SECOND', 'THIRD', 'FOURTH')], ['one', 'two', 'three', 'four'])
        self.assertNotIn('OP_CONNECT_TOKEN', child)

    def test_protected_batch_rejects_ambiguous_or_unsupported_fields_before_any_read(self):
        (self.config / 'protected-broker-vault').write_text('Automation')
        row = {'ref': 'backup://Automation/id:a', 'title': 'App', 'fields': ['password', '3 API / Token']}
        for path, rows in (
            ('App/password', [row, row | {'ref': 'backup://Automation/id:b', 'fields': ['username']}]),
            ('App/password', [row, row | {'title': 'Other'}]),
            ('App/password', [row | {'fields': ['password', '2 password']}]),
            ('App/API/Token', [row | {'fields': row['fields'] + ['7 API / Token']}]),
            ('App/Token', [row | {'fields': row['fields'] + ['4 Other / Token']}]),
            ('App/API/token', [row]), ('App/Other/Token', [row]), ('app/password', [row]),
            ('App/notes', [row | {'fields': ['password', '4 notes']}]),
            ('App/URL', [row | {'fields': ['password', '2 URL']}]),
            ('App/1Password ID', [row | {'fields': ['password', '1Password ID']}]),
        ):
            with self.subTest(path=path), patch.object(creds, '_exchange', return_value=json.dumps(rows).encode()) as broker, \
                    patch.object(creds, 'paths') as local, patch.object(subprocess, 'run') as invoke:
                with self.assertRaises(creds.Problem):
                    self.cli('LOCAL=Demo', 'GOOD=op://Automation/App/password', 'BAD=op://Automation/' + path)
                self.assertTrue(all(call.args == ('catalog',) for call in broker.call_args_list))
                local.assert_not_called()
                invoke.assert_not_called()
        self.execute.assert_not_called()

    def test_protected_config_errors_never_use_another_route(self):
        selector = self.config / 'protected-broker-vault'
        with patch.object(creds, '_exchange') as broker, patch.object(subprocess, 'run') as invoke:
            for other in ('connect-vault', 'broker-vault', None):
                if other:
                    (self.config / other).write_text('Automation')
                for value in (b'', b'Automation\nOther', b'\xff', b'Other', b'Automation' if other else b' Bad'):
                    selector.write_bytes(value)
                    with self.subTest(other=other, value=value), self.assertRaises(creds.Problem):
                        self.cli('KEY=op://Automation/App/password')
                    if other or value != b'Other':
                        with self.assertRaisesRegex(creds.Problem, '^preflight: CONFIG:'):
                            self.control('preflight', 'backup://Automation/id:a')
                if other:
                    (self.config / other).unlink()
            broker.assert_not_called()
            invoke.assert_not_called()
        self.execute.assert_not_called()

    def test_protected_selector_allows_preflight_and_only_pinned_public_key_checks(self):
        (self.config / 'protected-broker-vault').write_text('Automation')
        ref = 'backup://Automation/id:abc'
        pin = {'fingerprint': 'SHA256:' + 'A' * 43}
        with patch.object(creds, '_exchange') as broker, self.assertRaisesRegex(creds.Problem, 'explicit pin'):
            self.control('ssh-key', pin['fingerprint'])
        broker.assert_not_called()
        row = {'ref': ref, 'title': 'Host', 'fields': ['0 public key', '1 private key']}
        catalog = self.frame(json.dumps([row]).encode())
        with patch.object(socket, 'socket') as sock:
            peer = sock.return_value.__enter__.return_value
            peer.recv.side_effect = [catalog, b''] + [catalog, b'', b'-NEED', b''] * 2
            self.assertEqual(self.control('preflight', ref), ref + '\tHost\t0 public key\t1 private key\n')
            for key in ('item', 'protected_item'):
                (self.config / 'ssh-keys.json').write_text(json.dumps({'deploy@worker': pin | {key: ref}}))
                result = json.loads(self.control('ssh-key', 'deploy@worker'))
                self.assertEqual(result['item'], ref)
                self.assertFalse(result['verified'])
                self.assertNotIn('reference', result)
            self.assertEqual([json.loads(call.args[0]) for call in peer.sendall.call_args_list],
                             [{'op': 'catalog'}] + [{'op': 'catalog'}, {'op': 'read', 'ref': ref + '/0 public key'}] * 2)

    def test_observe_emits_only_the_broker_json_object(self):
        name = 'a' + '1-' * 23 + 'b'
        requests = self.serve(b'{"ok": true, "count": 4}', b'{"status":"\\u001b[31m"}')
        self.assertEqual(self.control('observe', 'job-health'), '{"ok":true,"count":4}\n')
        self.assertEqual(self.control('observe', name), '{"status":"\\u001b[31m"}\n')
        self.assertEqual(requests.result(), [{'op': 'observe', 'ref': key} for key in ('job-health', name)])

    def test_transcript_scope_and_paging(self):
        requests = self.serve(b'{"results":"17: meeting"}', b'{"text":"page","next":12}')
        self.assertEqual(json.loads(self.control('transcript', 'search', 'meeting')), {'results': '17: meeting'})
        self.assertEqual(json.loads(self.control('transcript', 'read', '17', '--offset', '5')),
                         {'text': 'page', 'next': 12})
        self.assertEqual(requests.result(), [
            {'op': 'observe', 'ref': 'speakr-search', 'reason': 'meeting'},
            {'op': 'observe', 'ref': 'speakr-read', 'reason': '17:5'}])
        with patch.object(creds, '_exchange') as broker:
            for argv in [('search', 'a'), ('read', '1/notes'), ('read', '2', '--offset', '-1')]:
                with self.assertRaises(creds.Problem):
                    self.control('transcript', *argv)
            broker.assert_not_called()

    def test_catalog_automatic_excludes_other_fields(self):
        row = {'ref': 'backup://Team/id:abc', 'title': 'Mixed', 'fields': ['token', 'password'], 'automatic': ['token']}
        self.serve(json.dumps([row, dict(row, ref='backup://Team/id:def', automatic=[])]).encode())
        self.assertEqual(self.control('catalog', '--automatic'), 'backup://Team/id:abc\tMixed\ttoken\n')

    def test_observe_rejects_arbitrary_targets_and_hides_denials_or_invalid_results(self):
        with patch.object(creds, '_exchange') as broker:
            for name in ('', 'A', '3test', 'x' * 49, 'a\n', 'a_b', 'https://example.org', 'a;id'):
                with self.subTest(name=name), self.assertRaises(creds.Problem):
                    self.control('observe', name)
            broker.assert_not_called()
        for response in (b'-DENY', b'-NEED', b'-private diagnostic', self.frame(b'private'),
                         self.frame(b'["private"]'), self.frame(b'{"private":NaN}')):
            with self.subTest(response=response), patch.object(socket, 'socket') as sock, \
                    patch.object(sys, 'stdout', io.StringIO()) as out, patch.object(sys, 'argv', ['creds', 'observe', 'a']):
                peer = sock.return_value.__enter__.return_value
                peer.recv.side_effect = [response, b'']
                with self.assertRaisesRegex(creds.Problem, 'Stop; do not retry') as caught:
                    creds.main()
                self.assertNotIn('private', str(caught.exception))
                self.assertEqual(out.getvalue(), '')
                peer.sendall.assert_called_once()

    def test_broker_selector_is_exclusive_even_if_connect_would_work(self):
        self.op()
        selector = self.config / 'broker-vault'
        with patch.object(subprocess, 'run') as invoke, patch.object(creds, '_exchange') as exchange:
            for name in ('Automation', 'Other', '', 'Automation\nOther', ' Automation', 'Automation/Bad'):
                selector.write_text(name)
                with self.subTest(name=name), self.assertRaises(creds.Problem):
                    self.cli('KEY=op://Automation/My Item/password')
            selector.unlink()
            selector.symlink_to(self.root / 'missing')
            with self.assertRaises(creds.Problem):
                self.cli('KEY=op://Automation/My Item/password')
            invoke.assert_not_called()
            exchange.assert_not_called()
        self.execute.assert_not_called()

    def test_broker_validates_entire_batch_before_any_read(self):
        (self.config / 'broker-vault').write_text('Automation')
        with patch.object(creds, 'paths') as local, patch.object(creds, '_exchange') as exchange, \
                patch.object(subprocess, 'run') as invoke:
            for bad in ('automation/a/b', 'Automation2/a/b', 'Automation/x', 'Automation//password',
                        'Automation/x/ /field', 'Automation/x/section/', 'Automation/x/y/z/w',
                        'Automation/x\n/y', 'Automation/"x"/y', 'Automation/x\\y/z', 'Automation/x/\ufffd',
                        'Automation/' + 'é' * 90 + '/password'):
                with self.subTest(bad=bad), self.assertRaises(creds.Problem):
                    self.cli('LOCAL=Demo', 'FIRST=op://Automation/My Item/password',
                             'BACKUP=backup://Team/id:abc/password', 'LAST=op://' + bad)
            local.assert_not_called()
            exchange.assert_not_called()
            invoke.assert_not_called()
        self.execute.assert_not_called()

    def test_ssh_metadata_reads_only_public_fields_and_skips_protected_duplicates(self):
        (self.config / 'broker-vault').write_text('Automation')
        def public(byte):
            blob = b'\0\0\0\x0bssh-ed25519\0\0\0\x20' + byte * 32
            return (b'ssh-ed25519 ' + base64.b64encode(blob) + b' untrusted comment',
                    'SHA256:' + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip('='))
        first, fingerprint = public(b'a')
        other, _ = public(b'b')
        refs = ['backup://Automation/id:a', 'backup://Human/id:a', 'backup://Automation/id:b']
        rows = [{'ref': ref, 'title': 'Same title', 'fields': ['0 public key', '2 private key']} for ref in refs]
        catalog = json.dumps(rows).encode()
        requests = self.serve(catalog, first, other, catalog, first, first, catalog, other, other,
                              catalog, first, catalog, other, catalog, first, catalog, first, catalog, other)
        self.assertEqual(json.loads(self.control('ssh-key', fingerprint)),
                         {'reference': refs[0] + '/2 private key', 'fingerprint': fingerprint, 'access': 'automatic'})
        with self.assertRaisesRegex(creds.Problem, 'multiple automatic'):
            self.control('ssh-key', fingerprint)
        with self.assertRaisesRegex(creds.Problem, 'no matching'):
            self.control('ssh-key', fingerprint)
        pin = {'fingerprint': fingerprint, 'item': refs[2]}
        (self.config / 'ssh-keys.json').write_text(json.dumps({'deploy@worker': pin}))
        self.assertEqual(json.loads(self.control('ssh-key', 'deploy@worker'))['reference'], refs[2] + '/2 private key')
        with self.assertRaisesRegex(creds.Problem, 'fingerprint changed'):
            self.control('ssh-key', 'deploy@worker')
        self.assertEqual(json.loads(self.control('ssh-key', fingerprint))['reference'], refs[2] + '/2 private key')
        pin['item'] = refs[1]
        (self.config / 'ssh-keys.json').write_text(json.dumps({'deploy@worker': pin}))
        with self.assertRaisesRegex(creds.Problem, 'invalid SSH pin'):
            self.control('ssh-key', 'deploy@worker')
        pin['protected_item'] = pin.pop('item')
        (self.config / 'ssh-keys.json').write_text(json.dumps({'deploy@worker': pin}))
        self.assertEqual(json.loads(self.control('ssh-key', 'deploy@worker')),
                         {'reference': refs[1] + '/2 private key', 'fingerprint': fingerprint, 'access': 'protected'})
        with self.assertRaisesRegex(creds.Problem, 'fingerprint changed'):
            self.control('ssh-key', fingerprint)
        self.assertEqual(requests.result(), [{'op': 'catalog'},
                                             {'op': 'read', 'ref': refs[0] + '/0 public key'},
                                             {'op': 'read', 'ref': refs[2] + '/0 public key'}] * 3 +
                         [{'op': 'catalog'}, {'op': 'read', 'ref': refs[2] + '/0 public key'}] * 3 +
                         [{'op': 'catalog'}, {'op': 'read', 'ref': refs[1] + '/0 public key'}] * 2)

    def test_protected_pin_reports_only_scope_until_approved(self):
        (self.config / 'broker-vault').write_text('Automation')
        ref = 'backup://Team/id:protected'
        pin = {'protected_item': ref, 'fingerprint': 'SHA256:' + 'A' * 43}
        (self.config / 'ssh-keys.json').write_text(json.dumps({'root@node': pin}))
        rows = [{'ref': ref, 'title': 'Host', 'fields': ['0 public key', '2 private key']}]
        with patch.object(socket, 'socket') as sock:
            peer = sock.return_value.__enter__.return_value
            peer.recv.side_effect = [self.frame(json.dumps(rows).encode()), b'', b'-NEED', b'']
            result = json.loads(self.control('ssh-key', 'root@node'))
            self.assertFalse(result['verified'])
            self.assertEqual(result['item'], ref)
            self.assertNotIn('reference', result)
            self.assertNotIn('fingerprint', result)
            self.assertEqual([json.loads(call.args[0]) for call in peer.sendall.call_args_list],
                             [{'op': 'catalog'}, {'op': 'read', 'ref': ref + '/0 public key'}])

    def test_broker_denial_never_tries_connect(self):
        (self.config / 'broker-vault').write_text('Automation')
        os.environ.update(OP_CONNECT_HOST='https://connect.example.org', OP_CONNECT_TOKEN='synthetic')
        requests = self.serve(b'')
        ref = 'op://Automation/My Item/password'
        with patch.object(subprocess, 'run') as invoke, self.assertRaises(creds.Problem):
            self.cli('KEY=' + ref)
        self.assertEqual(requests.result(), [{'op': 'read', 'ref': ref}])
        invoke.assert_not_called()
        self.execute.assert_not_called()

    def test_no_desktop_login_or_unconfigured_vault(self):
        ref = 'KEY=op://Automation/My Item/password'
        vault = self.config / 'connect-vault'
        with patch.object(subprocess, 'run') as invoke:
            os.environ.update(OP_CONNECT_HOST='https://connect.example.org', OP_CONNECT_TOKEN='synthetic')
            with self.assertRaises(creds.Problem):
                self.cli(ref)
            for name in ('', 'Automation\nOther', 'Auto', 'automation', 'Other'):
                vault.write_text(name)
                with self.subTest(name=name), self.assertRaises(creds.Problem):
                    self.cli(ref)
            vault.write_text('Automation')
            for key in ('OP_CONNECT_HOST', 'OP_CONNECT_TOKEN'):
                with patch.dict(os.environ, {key: ''}), self.assertRaises(creds.Problem):
                    self.cli(ref)
            remote = self.config / 'fleet-ssh'
            for name in ('', '-oProxyCommand=invalid', 'one\ntwo'):
                remote.write_text(name)
                with self.subTest(host=name), self.assertRaises(creds.Problem):
                    self.cli(ref)
            remote.unlink()
            remote.symlink_to(self.root / 'missing')
            with self.assertRaises(creds.Problem):
                self.cli(ref)
            invoke.assert_not_called()
        self.execute.assert_not_called()

    def test_remote_connect_keeps_reference_literal_and_never_falls_back(self):
        self.op(remote=True)
        ssh = self.root / 'ssh'
        ssh.write_text(f'''#!{sys.executable}
import os, sys, subprocess
if sys.argv[-2] != 'reader@example.org':
    sys.exit(1)
sys.exit(subprocess.run(sys.argv[-1], shell=True, cwd=os.environ['HOME']).returncode)
''')
        ssh.chmod(0o700)
        self.cli('KEY=op://Automation/My Item/password')
        self.assertEqual(self.execute.call_args.args[2]['KEY'], ' synthetic key ')
        marker = self.root / 'unexpected'
        with self.assertRaises(creds.Problem):
            self.cli(f'KEY=op://Automation/$(echo bad >{marker.name})/password')
        self.assertFalse(marker.exists())
        ssh.unlink()
        os.environ.update(OP_CONNECT_HOST='https://connect.example.org', OP_CONNECT_TOKEN='synthetic')
        with self.assertRaises(creds.Problem):
            self.cli('KEY=op://Automation/My Item/password')
        self.execute.assert_called_once()

    def test_catalog_matches_only_names_and_never_shows_values(self):
        ref = 'backup://Team/id:abc'
        catalog = json.dumps([
            {'ref': ref, 'title': 'Straße', 'fields': ['password', '3 API / Token'], 'value': 'private'},
            {'ref': 'backup://Home/id:xyz', 'title': 'Other', 'fields': ['username']},
        ]).encode()
        requests = self.serve(*([catalog] * 5))
        first = ref + '\tStraße\tpassword\t3 API / Token\n'
        for term in ('STRASSE', 'ID:ABC', 'token'):
            self.assertEqual(self.control('catalog', term), first)
        self.assertEqual(self.control('catalog', 'private'), '')
        self.assertEqual(self.control('catalog'), first + 'backup://Home/id:xyz\tOther\tusername\n')
        self.assertEqual(requests.result(), [{'op': 'catalog'}] * 5)

    def test_catalog_refuses_invalid_names_or_unusable_refs(self):
        row = {'ref': 'backup://Team/id:abc', 'title': 'Name', 'fields': ['password']}
        with patch.object(sys, 'stdout', io.StringIO()) as out:
            for change in ({'title': '\x1b[31m'}, {'ref': 'backup://Team/Title'},
                           {'fields': ['line\nbreak']}, {'fields': [{'value': 'private'}]}):
                with patch.object(creds, '_exchange', return_value=json.dumps([row | change]).encode()):
                    with self.assertRaises(creds.Problem):
                        creds._catalog('')
            self.assertEqual(out.getvalue(), '')

    def test_preflight_only_returns_exact_rows_in_request_order(self):
        item, other = 'backup://Team/id:abc', 'backup://Team/id:abcd'
        rows = [{'ref': ref, 'title': 'Example', 'fields': ['password', '3 API / Token'], 'value': 'private'}
                for ref in (item, other, 'backup://Team/id:xyz')]
        requests = self.serve(json.dumps(rows).encode())
        self.assertEqual(self.control('preflight', '--', other, item),
                         f'{other}\tExample\tpassword\t3 API / Token\n{item}\tExample\tpassword\t3 API / Token\n')
        self.assertEqual(requests.result(), [{'op': 'catalog'}])

    def test_preflight_rejects_bad_scope_before_contacting_broker(self):
        item = 'backup://Team/id:abc'
        config = self.config / 'broker-vault'
        config.write_text('Automation\n')
        with patch.object(creds, '_exchange') as broker:
            for args, code in (([], 'INVALID'), ([item] * 33, 'INVALID'), ([item, item], 'DUPLICATE'),
                               ([item + '/password'], 'INVALID'), (['backup://Team/Title'], 'INVALID'),
                               (['--private'], 'INVALID'), ([item, 'backup://Automation/id:abc'], 'AUTO')):
                with self.subTest(args=args), self.assertRaisesRegex(creds.Problem, '^preflight: ' + code + ':'):
                    self.control('preflight', '--', *args)
            config.write_text('private\ninvalid')
            with self.assertRaisesRegex(creds.Problem, '^preflight: CONFIG:'):
                self.control('preflight', '--', item)
            broker.assert_not_called()

    def test_preflight_no_partial_or_untrusted_output_on_failure(self):
        item = 'backup://Team/id:abc'
        row = {'ref': item, 'title': 'private', 'fields': ['password']}
        for rows, code in (([row], 'UNKNOWN'), ([row, row], 'CATALOG'), ([row, None], 'CATALOG')):
            with self.subTest(rows=rows), patch.object(sys, 'stdout', io.StringIO()) as out, \
                    patch.object(creds, '_exchange', return_value=json.dumps(rows).encode()), \
                    patch.object(sys, 'argv', ['creds', 'preflight', '--', item, 'backup://Team/id:ABC']):
                with self.assertRaisesRegex(creds.Problem, '^preflight: ' + code + ':') as caught:
                    creds.main()
                self.assertNotIn('private', str(caught.exception))
                self.assertNotIn(item, str(caught.exception))
                self.assertEqual(out.getvalue(), '')

    def test_unverified_title_never_advises_approval(self):
        with patch.object(socket, 'socket') as sock:
            peer = sock.return_value.__enter__.return_value
            peer.recv.side_effect = [b'-NEED', b'']
            with self.assertRaisesRegex(creds.Problem, 'protected item.*Do not request') as caught:
                self.cli('TOKEN=backup://Team/Shared Title/password')
            self.assertNotIn('entitlement_request', str(caught.exception))
            peer.sendall.assert_called_once()

    def test_failed_read_checks_one_catalog_without_retry_or_value_disclosure(self):
        item = 'backup://Team/id:privateID'
        for refusal in (b'-NEED', b'-FLDS'):
            for fields, expected in ((['3 API / Token'], '"3 API / Token"'),
                                     (['3 API / Token', '12 API / Token'], 'Field not found'),
                                     (['3 API / token'], 'Field not found'),
                                     (['API / Token'], 'review and request' if refusal == b'-NEED' else 'Exact lookup'),
                                     ([], 'Item not found'), (None, 'Cannot verify')):
                rows = [{'ref': item, 'fields': fields, 'title': 'privateTitle', 'value': 'privateValue'}]
                catalog = self.frame(json.dumps(rows if fields else []).encode()) if fields is not None else b'-FAIL'
                with self.subTest(refusal=refusal, fields=fields), patch.object(socket, 'socket') as sock:
                    peer = sock.return_value.__enter__.return_value
                    peer.recv.side_effect = [refusal, b'', catalog, b'']
                    ref = item + '/API / Token'
                    with self.assertRaises(creds.Problem) as caught:
                        self.cli('TOKEN=' + ref)
                    message = str(caught.exception)
                    self.assertIn(expected, message)
                    self.assertNotIn('private', message)
                    if expected != 'review and request':
                        self.assertNotIn('entitlement_request', message)
                    if expected.startswith('"'):
                        self.assertIn('untrusted', message)
                    else:
                        self.assertNotIn('3 API', message)
                    self.assertEqual([json.loads(call.args[0]) for call in peer.sendall.call_args_list],
                                     [{'op': 'read', 'ref': ref}, {'op': 'catalog'}])
        self.execute.assert_not_called()

    def test_targets_lists_only_ready_options_without_changing_default(self):
        requests = self.serve(b'phone', b'phone\nlaptop', b'approved', b'approved')
        self.assertEqual(self.control('targets'), 'phone\n')
        self.assertEqual(self.control('targets'), 'phone\nlaptop\n')
        item = 'backup://Team/id:abc'
        self.control('grant', item, '--reason', 'Deploy')
        self.control('grant', item, '--reason', 'Deploy', '--via', 'laptop')
        self.assertEqual(requests.result(), [
            {'op': 'targets'}, {'op': 'targets'},
            {'op': 'grant', 'items': [item], 'reason': 'Deploy', 'minutes': 15, 'method': 'phone'},
            {'op': 'grant', 'items': [item], 'reason': 'Deploy', 'minutes': 15, 'method': 'laptop'},
        ])

    def test_targets_rejects_malformed_or_unknown_options(self):
        for payload in (b'', b'laptop', b'phone\ndesktop', b'phone\nlaptop\n', b'phone\nlaptop\nother',
                        b'phone\r\nlaptop', b'phone\nlaptop\xff', b'phone\nphone'):
            with self.subTest(payload=payload), patch.object(socket, 'socket') as sock:
                peer = sock.return_value.__enter__.return_value
                peer.recv.side_effect = [self.frame(payload), b'']
                with self.assertRaisesRegex(creds.Problem, 'targets'):
                    self.control('targets')
                peer.sendall.assert_called_once()

    def test_grant_scope_and_controls(self):
        requests = self.serve(b'granted\n', b'active', b'revoked', b'approved')
        items = ['backup://Team/id:ab_c', 'backup://Home/My Account']
        self.assertEqual(self.control('grant', *items, '--reason', 'Rotate keys'), 'granted\n')
        self.assertEqual(self.control('grants'), 'active\n')
        self.assertEqual(self.control('revoke'), 'revoked\n')
        self.assertEqual(self.control('grant', items[0], '--reason', 'Deploy Δ', '--minutes', '240',
                                      '--via', 'phone'), 'approved\n')
        self.assertEqual(requests.result(), [
            {'op': 'grant', 'items': items, 'reason': 'Rotate keys', 'minutes': 15, 'method': 'phone'},
            {'op': 'status'}, {'op': 'revoke'},
            {'op': 'grant', 'items': items[:1], 'reason': 'Deploy Δ', 'minutes': 240, 'method': 'phone'},
        ])
        self.execute.assert_not_called()

    def test_only_exact_size_refusal_means_not_sent(self):
        for reply in (b'-SIZE', b'-SIZ', b'-SIZE+', b'', b'-FAIL'):
            with self.subTest(reply=reply), patch.object(socket, 'socket') as sock:
                peer = sock.return_value.__enter__.return_value
                peer.recv.side_effect = [reply, b'']
                with self.assertRaises(creds.Problem) as caught:
                    self.control('grant', 'backup://Team/id:abc', '--reason', 'Check staging')
                message = str(caught.exception)
                self.assertEqual('Not sent to Flux' in message, reply == b'-SIZE')
                self.assertEqual('256' in message, reply == b'-SIZE')
                peer.sendall.assert_called_once()

    def test_only_exact_auto_grant_refusal_directs_to_automatic_reads(self):
        for reply in (b'-AUTO', b'-AUT', b'-AUTO!', b'-FAIL'):
            with self.subTest(reply=reply), patch.object(socket, 'socket') as sock:
                peer = sock.return_value.__enter__.return_value
                peer.recv.side_effect = [reply, b'']
                with self.assertRaises(creds.Problem) as caught:
                    self.control('grant', 'backup://Automation/id:abc', 'backup://Team/id:def',
                                 '--reason', 'Check staging')
                message = str(caught.exception)
                self.assertEqual('read automatic vault items directly' in message, reply == b'-AUTO')
                self.assertEqual('protected items only' in message, reply == b'-AUTO')
                peer.sendall.assert_called_once()

    def test_refusal_guidance_requires_exact_frame_and_operation(self):
        for operation, frame, guidance in (
            ('read', b'-FLDS', 'numeric prefixes'),
            ('read', b'-NEED', 'review and request the exact item now'),
            ('grant', b'-PREP', 'Not sent to Flux'),
            ('grant', b'-WAKE', 'could not connect'),
            ('grant', b'-DENY', 'explicitly denied'),
            ('grant', b'-TIME', 'approval timed out'),
            ('grant', b'-OFFL', 'Laptop unavailable.*Stop; do not retry or switch approval methods'),
            ('grant', b'-NOPE', 'Laptop approval declined.*Stop; do not retry or switch approval methods'),
            ('grant', b'-LATE', 'Laptop approval timed out.*Stop; do not retry or switch approval methods'),
        ):
            other = 'grant' if operation == 'read' else 'read'
            for op, reply in ((operation, frame), (operation, frame + b'!'), (other, frame)):
                with self.subTest(op=op, reply=reply), patch.object(socket, 'socket') as sock:
                    peer = sock.return_value.__enter__.return_value
                    check_catalog = op == operation == 'read' and reply == frame
                    replies = [reply[:3], reply[3:], b'']
                    if check_catalog:
                        replies.extend([self.frame(b'[{"ref":"backup://Team/id:abc","title":"Example",'
                                                   b'"fields":["password"]}]'), b''])
                    peer.recv.side_effect = replies
                    expected = guidance if op == operation and reply == frame else 'outcome unknown'
                    with self.assertRaisesRegex(creds.Problem, expected):
                        if op == 'read':
                            self.cli('TOKEN=backup://Team/id:abc/password')
                        else:
                            method = 'laptop' if frame in (b'-OFFL', b'-NOPE', b'-LATE') else 'phone'
                            self.control('grant', 'backup://Team/id:abc', '--reason', 'Check staging', '--via', method)
                    self.assertEqual(peer.sendall.call_count, 2 if check_catalog else 1)
        self.execute.assert_not_called()

    def test_unverified_session_is_not_a_denial_or_an_empty_grant_list(self):
        with patch.object(socket, 'socket') as sock:
            client = sock.return_value.__enter__.return_value
            client.recv.return_value = b''
            with self.assertRaisesRegex(creds.Problem, 'direct foreground bash.*same saved agent session'):
                self.control('grants')
            with self.assertRaisesRegex(creds.Problem, 'Stop; do not retry'):
                self.control('grant', 'backup://Team/id:abc', '--reason', 'Read staging status', '--via', 'phone')
            self.assertEqual(client.sendall.call_count, 2)
        self.execute.assert_not_called()

    def test_desktop_grant_is_not_redirected(self):
        for method in ('desktop', 'Laptop', 'laptop ', 'lap', 'phone\nlaptop'):
            with self.subTest(method=method), patch.object(socket, 'socket') as sock, \
                    patch.object(sys, 'stderr', io.StringIO()) as err:
                with self.assertRaises(SystemExit) as rejected:
                    self.control('grant', 'backup://Team/id:abc', '--reason', 'Deploy', '--via', method)
                self.assertEqual(rejected.exception.code, 2)
                self.assertIn('omp ask', err.getvalue())
                self.assertIn('--via phone', err.getvalue())
                sock.assert_not_called()

    def test_invalid_grant_never_contacts_service(self):
        item = 'backup://Home/id:abc'
        with patch.object(socket, 'socket') as sock:
            for items, reason, minutes in (([item], ' ', 1), ([item], 'x\ny', 15), ([item], 'é' * 257, 1),
                                           ([item], 'test', 0), ([item], 'test', 241), ([item] * 33, 'test', 1),
                                           ([item, item + '/password'], 'test', 1), (['op://Automation/x'], 'test', 1)):
                with self.assertRaises(creds.Problem):
                    self.control('grant', *items, '--reason', reason, '--minutes', str(minutes))
            sock.assert_not_called()

    attachment = 'backup://Team/id:abc/attachment-base64:Δ key:1'

    def test_attachment_binary_and_empty(self):
        content = b'\xff' * (1024 * 1024 - 40) + b'\0\n'
        header = len(content).to_bytes(8, 'big') + hashlib.sha256(content).digest()
        requests = self.serve(header + content[:-2], header + content[-2:],
                              bytes(8) + hashlib.sha256(b'').digest())
        for filename, expected in [('binary', content), ('empty', b'')]:
            out = self.root / filename
            self.assertEqual(self.control('attachment', self.attachment, '--out', str(out)), '')
            self.assertEqual(out.read_bytes(), expected)
            self.assertEqual(out.stat().st_mode & 0o777, 0o600)
        self.assertEqual(requests.result(), [
            {'op': 'read', 'ref': f'backup://Team/id:abc/attachment-part:{i}:Δ key:1'}
            for i in (0, 1, 0)])
        self.execute.assert_not_called()

    def test_attachment_failed_transfer_leaves_nothing(self):
        chunk = bytes(1024 * 1024 - 40)
        size = (len(chunk) + 1).to_bytes(8, 'big')
        digest = hashlib.sha256(chunk + b'x').digest()
        first = size + digest + chunk
        before = set(self.root.iterdir())
        for packets in ([bytes(39)], [first[:-1]], [first + b'x'], [first, size + digest],
                        [first, size + digest + b'y'], [first, size + bytes(32) + b'x'],
                        [first, bytes(8) + digest + b'x'], [first, creds.Problem('expired')]):
            with patch.object(creds, '_exchange', side_effect=packets), self.assertRaises(creds.Problem):
                self.control('attachment', self.attachment, '--out', str(self.root / 'out'))
            self.assertEqual(set(self.root.iterdir()), before)

    def test_attachment_requires_canonical_reference_and_new_path(self):
        out = self.root / 'out'
        with patch.object(creds, '_exchange') as exchange:
            for ref in ('op://Team/id:abc/attachment-base64:file', 'backup://Team/id:abc/password',
                        'backup://Team/title/attachment-base64:file', self.attachment + '/more',
                        'backup://Team/id:abc/attachment-base64:'):
                with self.assertRaises(creds.Problem):
                    self.control('attachment', ref, '--out', str(out))
            out.write_bytes(b'keep')
            link = self.root / 'link'
            link.symlink_to(self.root / 'missing')
            for path in (out, link):
                with self.assertRaises(creds.Problem):
                    self.control('attachment', self.attachment, '--out', str(path))
            exchange.assert_not_called()
            self.assertEqual(out.read_bytes(), b'keep')
            self.assertTrue(link.is_symlink())
            self.assertFalse(link.exists())

    def test_attachment_environment_and_size_error(self):
        value = base64.b64encode(b'\0\xff')
        requests = self.serve(value, value)
        self.cli('DATA=' + self.attachment)
        self.assertEqual(self.execute.call_args.args[2]['DATA'], value.decode())
        self.execute.side_effect = OSError(errno.E2BIG, 'private diagnostic')
        with self.assertRaisesRegex(creds.Problem, 'creds attachment') as error:
            self.cli('DATA=' + self.attachment)
        self.assertNotIn('private', str(error.exception))
        self.assertEqual(requests.result(), [{'op': 'read', 'ref': self.attachment}] * 2)

    def test_backup_matching_connect_vault_only_sends_reads(self):
        self.op()
        requests = self.serve(' café\n'.encode(), b'other')
        ref = 'backup://Automation/Δ/Account/API key'
        self.cli('FIRST=' + ref, 'SECOND=backup://Automation/id:abc/password')
        self.assertEqual(requests.result(), [{'op': 'read', 'ref': ref},
                                             {'op': 'read', 'ref': 'backup://Automation/id:abc/password'}])
        self.execute.assert_called_once_with('trusted', ['trusted', 'arg'],
                                             os.environ | {'FIRST': ' café\n', 'SECOND': 'other'})

    def test_mixed_sources(self):
        self.op()
        key, db = self.root / 'key', self.root / 'local.kdbx'
        key.write_bytes(os.urandom(32))
        vault = create_database(str(db), keyfile=str(key))
        vault.add_entry(vault.root_group, 'Demo', 'user', 'local key')
        vault.save()
        os.environ.update(CREDS_DB=str(db), CREDS_KEYFILE=str(key))
        requests = self.serve(b'recovery')
        self.cli('RECOVERY=backup://Team/Example/password', 'LOCAL=Demo', 'KEY=op://Automation/My Item/password')
        self.assertEqual(requests.result(), [{'op': 'read', 'ref': 'backup://Team/Example/password'}])
        expected = os.environ | {'LOCAL': 'local key', 'KEY': ' synthetic key ', 'RECOVERY': 'recovery'}
        del expected['OP_CONNECT_TOKEN']
        self.execute.assert_called_once_with('trusted', ['trusted', 'arg'], expected)

    def test_validate_every_assignment_before_any_read(self):
        self.op()
        with patch.object(creds, '_broker_read') as approve, patch.object(creds, '_op_read') as connect:
            for bad in ('A=Demo', '1bad=Demo', 'B=', 'B', 'B=op://Private/x/y', 'B=op://Automation/x',
                        'B=other://Team/token', 'B=op://Automation2/x/y',
                        'B=backup://Home/title', 'B=backup://Home//password', 'B=backup://Home/x\n/y',
                        'B=backup://Home/id:/field', 'B=backup://Home/id:not valid/field',
                        'B=backup://Home/"x"/y', 'B=backup://Home/x\\y/z', 'B=backup://Home/' + 'é' * 100 + '/z'):
                with self.subTest(bad=bad), self.assertRaises(creds.Problem):
                    self.cli('A=backup://Home/x/y', 'C=op://Automation/x/y', bad)
            approve.assert_not_called()
            connect.assert_not_called()
        self.execute.assert_not_called()

    def test_op_failure_hides_both_streams(self):
        self.op(status=1)
        result = subprocess.run([sys.executable, creds.__file__, 'run', '--env',
                                 'KEY=op://Automation/My Item/password', '--', 'trusted'],
                                capture_output=True, timeout=5)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, b'')
        self.assertEqual(result.stderr, b'creds: 1Password read failed\n')

    def test_denied_invalid_or_incomplete_never_falls_back(self):
        good = self.frame(b'private')
        with patch.object(creds, 'paths') as local, patch.object(creds, '_op_read') as connect, \
                patch.object(socket, 'socket') as sock:
            client = sock.return_value.__enter__.return_value
            for response in (b'', b'-private', self.frame(b''), good[:-1], good + b'x',
                             self.frame(b'\xff'), self.frame(b'private\0'), TimeoutError('private'),
                             self.frame(b'x' * (1024 * 1024 + 1))):
                client.recv.side_effect = [response, b'']
                with self.assertRaises(creds.Problem) as error:
                    self.cli('KEY=backup://Automation/My Item/password')
                self.assertNotIn('private', str(error.exception))
                client.sendall.assert_called_once()
                self.assertEqual(json.loads(client.sendall.call_args.args[0]),
                                 {'op': 'read', 'ref': 'backup://Automation/My Item/password'})
                client.sendall.reset_mock()
            local.assert_not_called()
            connect.assert_not_called()
        self.execute.assert_not_called()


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

    def vault(self, action, status=0, **fields):
        # Tether keeps the input pipe open until creds replies.
        line = json.dumps(dict(action=action, **fields), ensure_ascii=False).encode() + b'\n'
        r, w = os.pipe()
        with os.fdopen(r, 'rb') as reader, os.fdopen(w, 'wb') as writer:
            writer.write(line)
            writer.flush()
            result = subprocess.run([sys.executable, creds.__file__, 'vault'], env=self.env,
                                    stdin=reader, capture_output=True, timeout=15)
        self.assertFalse(self.token.encode() in result.stdout + result.stderr)
        self.assertFalse(result.stderr)
        self.assertEqual(result.returncode, status)
        response = json.loads(result.stdout)
        if status:
            self.assertEqual(set(response), {'error'})
            self.assertTrue(response['error'])
        return response

    def test_vault_add_rotate_and_remove(self):
        name = 'Tools/Clé'
        secret = '  ' + self.token + '\nsecond line  '
        origin = 'https://api.example.org:8443'
        self.assertEqual(self.vault('add', name=name, secret=secret, url=origin), {'name': name})
        self.vault('add', name=name, secret='another', status=1)
        demo, added = self.vault('list')['entries']
        self.assertEqual(demo, dict(name='Models/Demo', url='https://example.org', ready=True, revision=demo['revision']))
        self.assertEqual(added, dict(name=name, url=origin, ready=True, revision=added['revision']))
        old = added['revision']
        self.vault('replace', name=name, secret='another', revision=demo['revision'], status=1)
        self.assertEqual(self.vault('replace', name=name, secret='new', revision=old), {'name': name})
        entry = creds.lookup(creds.open_vault(self.db, self.key), name)
        self.assertEqual((entry.password, entry.url), ('new', origin))
        self.assertTrue([item.password for item in entry.history] == [secret])
        self.vault('remove', name=name, revision=old, status=1)
        current = self.vault('list')['entries'][1]['revision']
        self.vault('replace', name=name, revision=current, secret=self.token, url='')
        updated = self.vault('list')['entries'][1]
        self.assertEqual(updated['url'], '')
        self.assertEqual(self.vault('remove', name=name, revision=updated['revision']), {'name': name})
        self.assertEqual(self.vault('list')['entries'], [demo])

    def test_vault_detects_external_edit_without_timestamp_change(self):
        item, = self.vault('list')['entries']
        vault = creds.open_vault(self.db, self.key)
        entry = creds.lookup(vault, item['name'])
        entry.password = 'changed elsewhere'
        vault.save()
        before = self.db.read_bytes()
        self.vault('replace', name=item['name'], secret=self.token, revision=item['revision'], status=1)
        self.vault('remove', name=item['name'], revision=item['revision'], status=1)
        self.assertEqual(self.db.read_bytes(), before)

    def test_vault_only_returns_safe_unambiguous_metadata(self):
        vault = creds.open_vault(self.db, self.key)
        vault.add_entry(vault.root_group, 'Blank', '', '', url='https://example.org/?token=' + self.token)
        vault.add_entry(vault.root_group, 'Malformed\nTitle', '', self.token)
        vault.add_entry(vault.root_group, 'Duplicate', 'a', self.token)
        vault.add_entry(vault.root_group, 'Duplicate', 'b', self.token)
        vault.trash_entry(creds.lookup(vault, 'Models/Demo'))
        vault.save()
        blank, = self.vault('list')['entries']
        self.assertEqual(blank, dict(name='Blank', url='', ready=False, revision=blank['revision']))
        self.vault('add', name='Blank', secret=self.token, status=1)

    def test_vault_rejects_bad_requests_without_echo_or_writes(self):
        before = self.db.read_bytes()
        self.vault('add', name='New', secret=self.token, url='https://' + self.token + '@example.org', status=1)
        self.vault('remove', name='Models/Demo', status=1)
        for name in ('', 'Bad//Title', 'Bad/../Name', 'Bad/ Name', 'Bad\nName', 'a' * 257):
            with self.assertRaises(creds.Problem):
                creds.vault_action(self.db, self.key, dict(action='add', name=name, secret=self.token))
        for url in ('http://example.org', 'https://example.org:0', 'https://example.org:65536',
                    'https://example.org/token', 'https://bad..example', 'https://-bad.example'):
            with self.assertRaises(creds.Problem):
                creds.vault_action(self.db, self.key, dict(action='add', name='New', secret=self.token, url=url))
        for payload in ([], {'action': 'list', 'secret': self.token}, dict(action='add', name='New', secret=''),
                        dict(action='add', name='New', secret=123), dict(action='replace', name='Models/Demo', secret=self.token)):
            with self.assertRaises(creds.Problem):
                creds.vault_action(self.db, self.key, payload)
        self.assertEqual(self.db.read_bytes(), before)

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
