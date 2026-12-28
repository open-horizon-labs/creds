"""Owner-only compare-and-swap of a native Fleet KDBX. Not a broker endpoint."""
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import sys
import tempfile

# With -I, only import the installed, administrator-controlled reader.
sys.path.insert(0, str(Path(__file__).resolve().parent))
import fleet_reader as reader


class Conflict(Exception):
    pass


def bindings(config, observers, source):
    policy = json.loads((config / 'vault-policy.json').read_bytes(), object_pairs_hook=reader._object)
    if ('Fleet' not in policy['protected'] or 'Fleet' in policy.get('automatic', {})
            or policy['services']['Fleet'] != source):
        raise ValueError
    refs = set(policy.get('automaticFields', []))
    services = config / 'services'
    if services.exists():
        refs.update(file.read_text().removesuffix('\n') for file in services.iterdir())
    if observers.exists():
        for path in observers.iterdir():
            if path.suffix == '.policy':
                lines = path.read_text().splitlines()
                if len(lines) == 4:
                    refs.add(lines[3])
    return {ref for ref in refs if ref.startswith('backup://Fleet/')}


def check(stream, source, password, refs):
    from pykeepass import PyKeePass
    vault = reader._native_vault(PyKeePass(stream, password=password), source)
    # Validate provenance even for unpinned protected items.
    for _ in vault.catalog():
        pass
    for ref in refs:
        _, path = reader._reference(ref)
        if not path.startswith('id:') or not vault.secret(path, None, source):
            raise ValueError


def publish(candidate, base, target, config, observers):
    source = reader._native_source()
    if not source:
        raise ValueError
    refs = bindings(config, observers, source)
    password = (config / 'fleet-password').read_bytes().decode()
    if not password:
        raise ValueError
    # Serialize on the directory: the target inode changes on every successful save.
    directory = os.open(target.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(directory, fcntl.LOCK_EX)
        with reader._regular(target) as current:
            if hashlib.file_digest(current, 'sha256').hexdigest() != base:
                raise Conflict
            owner = os.fstat(current.fileno())
        with tempfile.NamedTemporaryFile(dir=target.parent, delete=False) as staged:
            path = Path(staged.name)
            try:
                shutil.copyfileobj(candidate, staged)
                staged.seek(0)
                check(staged, source, password, refs)
                staged.seek(0)
                revision = hashlib.file_digest(staged, 'sha256').hexdigest()
                if revision != base:
                    os.fchown(staged.fileno(), owner.st_uid, owner.st_gid)
                    os.fchmod(staged.fileno(), 0o440)
                    os.fsync(staged.fileno())
                    os.replace(path, target)
                    os.fsync(directory)
                return revision
            finally:
                path.unlink(missing_ok=True)
    finally:
        os.close(directory)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('base', help='SHA-256 of the encrypted file before editing')
    args = parser.parse_args()
    if os.geteuid() != 0 or not re.fullmatch('[a-f0-9]{64}', args.base):
        parser.error('Run as the owner administrator with the original encrypted file digest.')
    config = Path('/etc/fleet-approvals')
    os.environ['CREDENTIALS_DIRECTORY'] = str(config)
    try:
        print(publish(sys.stdin.buffer, args.base, Path('/var/lib/fleet-approvals/Fleet.kdbx'),
                      config, Path('/etc/fleet-observe')))
    except Conflict:
        sys.exit('Fleet changed. Reopen the current copy and reconcile your edits.')
    except Exception:
        sys.exit('Fleet save failed. Check the database, policy, required fields and current revision.')


if __name__ == '__main__':
    main()
