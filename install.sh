#!/bin/sh
# Install independently of Tether. No vault contents or credentials are read.
set -eu
umask 077
cd "$(dirname "$0")"
# Without paths: keep the configured vault, or let a wm³ swarm deliver it.
if [ "$#" -ne 0 ] && { [ "$#" -ne 2 ] || [ ! -f "$1" ] || [ ! -f "$2" ]; }; then
    echo 'Usage: sh install.sh [/absolute/path/database.kdbx /absolute/path/keyfile]' >&2
    exit 2
fi
lib=$HOME/.local/lib/creds
bin=$HOME/.local/bin
config=$HOME/.config/creds
skill=$HOME/.agents/skills/creds
mkdir -p "$lib" "$bin" "$config" "$skill"
if [ -e "$bin/creds" ] && [ ! -f "$lib/creds.py" ]; then
    echo 'A different creds is installed' >&2
    exit 1
fi
if [ ! -x "$lib/venv/bin/python" ]; then
    uv venv --python '>=3.11' "$lib/venv"
fi
python=$lib/venv/bin/python
uv pip install --python "$python" 'pykeepass==4.2.0'
[ "$#" -eq 0 ] || "$python" -I - "$config/vault.json" "$1" "$2" <<'PY'
import json, sys
from pathlib import Path
config, db, key = map(Path, sys.argv[1:])
if not (db.is_absolute() and key.is_absolute()) or db.samefile(key):
    sys.exit('Supply separate absolute database and keyfile paths')
settings = dict(database=str(db), keyfile=str(key))
if config.exists():
    if json.loads(config.read_text()) != settings:
        sys.exit('Existing vault configuration differs; refusing to replace it')
else:
    with config.open('x') as out:
        json.dump(settings, out)
PY
install -m 600 creds.py merge.py omp_key.py "$lib/"
install -m 600 SKILL.md "$skill/SKILL.md"
for target in "$bin/creds" "$lib/omp-key"; do
    script=creds.py
    if [ "$target" = "$lib/omp-key" ]; then script=omp_key.py; fi
    printf '%s\n' '#!/bin/sh' "exec \"\$HOME/.local/lib/creds/venv/bin/python\" -E -s \"\$HOME/.local/lib/creds/$script\" \"\$@\"" > "$target"
    chmod 700 "$target"
done
