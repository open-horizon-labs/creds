import hashlib
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from pykeepass import create_database, PyKeePass

import fleet_reader as reader
import fleet_publish as writer


class PublishTest(unittest.TestCase):
    def test_native_save(self):
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, CREDENTIALS_DIRECTORY=tmp):
            root = Path(tmp)
            source = 'a' * 26
            secret = 'test master'
            target = root / 'Fleet.kdbx'
            ref = 'backup://Fleet/id:original'
            (root / 'native-fleet').write_text(source + '\n')
            (root / 'fleet-password').write_text(secret)
            (root / 'vault-policy.json').write_text(json.dumps(dict(
                services={'Fleet': source}, protected=['Fleet'], automaticFields=[ref + '/password'])))
            (root / 'services').mkdir()
            (root / 'services/app').write_text(ref + '/username\n')
            (root / 'transcript.policy').write_text('delegated\ndescription\nscope\n' + ref + '/key\n')
            db = create_database(str(target), password=secret)
            group = db.add_group(db.root_group, 'Fleet')
            entry = db.add_entry(group, 'Tool', 'service', 'before')
            entry.set_custom_property('1Password ID', 'original')
            entry.set_custom_property('1Password State', 'active')
            entry.set_custom_property('key', 'token')
            item = {'id': 'original', 'vault': {'id': source}, 'fields': [
                {'id': 'password', 'purpose': 'PASSWORD', 'value': 'before'}]}
            entry.add_attachment(db.add_binary(json.dumps(item).encode()), '1password-item.json')
            db.save()
            base = hashlib.sha256(target.read_bytes()).hexdigest()

            def save(edit):
                candidate = io.BytesIO()
                edit.save(candidate)
                candidate.seek(0)
                return writer.publish(candidate, base, target, root, root)

            for field in ('username', 'password', 'key'):
                with self.subTest(field=field):
                    edit = PyKeePass(str(target), password=secret)
                    if field == 'key':
                        edit.entries[0].delete_custom_property('key')
                    else:
                        setattr(edit.entries[0], field, '')
                    with self.assertRaises(ValueError):
                        save(edit)
                    self.assertEqual(hashlib.sha256(target.read_bytes()).hexdigest(), base)
            entry.password = 'after'
            added = db.add_entry(group, 'Private', '', 'new')
            revision = save(db)
            with self.assertRaises(writer.Conflict):
                save(db)
            self.assertEqual(hashlib.sha256(target.read_bytes()).hexdigest(), revision)
            self.assertEqual(target.stat().st_mode & 0o777, 0o440)
            with patch.object(reader, '_FLEET', target):
                self.assertEqual(reader._automatic(ref + '/password', source), b'after')
                self.assertEqual(reader._automatic('op://Fleet/Tool/password', source), b'after')
                native = 'backup://Fleet/id:' + added.uuid.hex
                self.assertEqual(reader._secret(native + '/password', [native]), b'new')
                with self.assertRaises(ValueError):
                    reader._automatic(native + '/password', source)
