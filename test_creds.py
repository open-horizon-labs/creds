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
