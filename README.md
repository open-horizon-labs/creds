# creds

Use a credential by name instead of pasting it into a chat, a shell command or a project file. Manage entries in Strongbox or another KeePass client. A local command reads and writes the same KDBX file; no daemon, cloud account or agent runtime required.

```sh
creds search openai
creds request Models/OpenAI GET /v1/models
creds run --env OPENAI_API_KEY=Models/OpenAI -- python eval.py
```

## Set up

1. Create a **dedicated keyfile-only** KDBX database for unattended use. Do not use your personal password database. Keep both files private, outside your checkout, and back them up securely. The keyfile alone unlocks every entry in this database.
2. Install [uv](https://docs.astral.sh/uv/) and put `~/.local/bin` on PATH. From a reviewed checkout run:

```sh
sh install.sh "$HOME/Vault/Agents.kdbx" "$HOME/Keys/Agents.key"
creds list
```

Run `sh install.sh` without paths to update an existing install, or on a [wm³](https://github.com/open-horizon-labs/wm3) member, where the swarm delivers the vault and writes the configuration.

The installer creates a Python environment under `~/.local/lib/creds`, writes file paths to `~/.config/creds/vault.json`, and installs [the agent skill](SKILL.md) under `~/.agents/skills/creds`. Restart your agent to discover the skill. For an isolated vault set **both** `CREDS_DB` and `CREDS_KEYFILE` to absolute paths. Never let an untrusted project choose your configuration.

## Add an API key

Use one of these alternatives. Keep names and tags non-sensitive. Paths are exact, case-sensitive group names separated by `/`, followed by the entry title. Avoid slashes in titles and duplicate paths. Search matches paths, tags and URL hosts, not passwords or notes.

```sh
# Have the agent prepare a blank entry, then fill Password in Strongbox and save.
creds add Models/OpenAI --prepare --url https://api.openai.com
creds wait Models/OpenAI --timeout 300

# Or enter it directly in a private terminal (hidden prompt).
creds add Models/OpenAI --url https://api.openai.com

# Or copy one literal assignment without executing the file or changing it.
creds import Models/OpenAI --env OPENAI_API_KEY --file .env --url https://api.openai.com
```

Omit `--file` to import from the environment. Importing does not remove existing plaintext copies. `wait --timeout 0` checks once. Ready means the password is populated and not expired, not that the service accepted it. Add `--replace` to `add` or `import` to rotate a populated entry; the old value stays in its history. The CLI locks its own writers and checks for external saves before replacing the encrypted file, but cannot coordinate unsaved edits with other apps.

## Keep several copies

`creds merge OTHER.kdbx` brings another copy of the same vault, with the same keyfile, into yours. The newest edit of an entry wins and the other version goes to its history. Moves and deletions carry over; an entry edited after it was deleted elsewhere survives. Merging in both directions gives both copies the same entries, and merging again writes nothing. If the other copy has a new keyfile, `creds merge OTHER.kdbx --keyfile OTHER.key` merges it and replaces your keyfile with that one. This tool doesn't transport files. wm³ does, and runs the merge on every member.

## Choose the narrowest consumer

- Prefer existing sign-ins and service clients. For bearer APIs set the entry URL to a trusted HTTPS origin only. `request` accepts GET, POST, PUT, PATCH and DELETE and a path beginning with `/`. Add `--json-stdin` for a JSON body. No redirects. Successful bodies up to 8 MiB go to stdout; error bodies and literal token echoes are withheld. Other sensitive content can still appear.
- `run` passes variables to a trusted command and its descendants. Repeat `--env` for multiple entries. It preserves the rest of the environment, output and exit status. Never use a command that logs its environment.
- For omp, use its command credential support in a provider's `models.yml` entry: `apiKey: "!$HOME/.local/lib/creds/omp-key Models/OpenAI"`. The private adapter sends the raw value to the provider process over stdout. Do not run it in a chat or log its output. Use fixed, shell-safe names. Restart the consumer after rotating a key because providers may cache it.

This reduces accidental disclosure. It is not a sandbox, an authorization policy, or protection against hostile software running as your user. The vault is decrypted in process memory. Do not give untrusted programs access to the keyfile.

## Test

`~/.local/lib/creds/venv/bin/python test_creds.py` uses temporary databases and a loopback HTTPS server. Requires `openssl`. No provider account or real key needed.
