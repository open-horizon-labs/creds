# Optional session-scoped credentials

Use this when you need human approval before an agent can read from an exported KeePass snapshot. For an unattended, dedicated agent vault, use [the normal installer](../README.md) instead. It installs none of these services.

Choose **one role per socket**. A Linux broker reads a local snapshot and verifies the chosen approval: phone by default, or an enrolled Linux laptop. A worker relay verifies the local caller and forwards requests over a pinned SSH connection to a Linux broker. A worker does not need the snapshot, reader, signing keys or a copy of the broker's unlock password.

## What is trusted

- The account on the socket can list item IDs, titles and available field names without a grant. Treat that metadata as private. Only give this account access if that is acceptable.
- The broker, its administrators, the reader and the source of the snapshot must be trusted. Root on an enrolled worker can claim sessions for that worker. A grant is **not** a sandbox against malicious software that can control the authorized process, read its memory or inspect the environment of a consumer running as the same user. Use separate OS users or machines for mutually untrusted workloads.
- A session is more than a supplied ID. The verifier checks the live process tree, UID, process start time and open session journal. On supported omp and pi versions it also checks the direct child's pending tool call on entry. Linux also supports Codex rollout journals; macOS supports a pinned omp executable. Unrecognized sessions fail closed. The socket peer must remain connected through approval.
- Grants cover **all exposed fields** of the selected item IDs, including updates to those IDs, for 1–240 minutes, not just the reason or a particular command. Grants do not slide on use. Remote scope also binds the worker and boot. Revoke in the same session when finished. Rebooting the broker clears grants. A chat review or reminder cannot authorize a grant.

## Optional omp grant controls on Linux

A trusted omp extension can show and end its session's grants while no tool
call is pending. This works on the local broker or a Linux worker relay.
Only the socket host needs the update: the relay never sends the proof or
a new operation to the remote broker.

- During a pending tool call, send `{"op":"controls"}` on its own socket,
  without the review prefix. The ordinary live omp and pending journal checks
  must pass. The normal success frame contains 32 fresh random bytes encoded
  as 64 lowercase hex characters.
- Keep that proof in the owning extension's memory only. Never put it in chat,
  logs, command arguments, the environment or a UI response. On a new socket,
  send `{"op":"control-status","ref":"PROOF"}` or
  `{"op":"control-revoke","ref":"PROOF"}` with no other fields. The caller
  must still be a child or descendant of the same live omp (UID, PID and
  start time), with the same open journal session. A session ID alone is
  insufficient. Replies are ordinary status or revoke replies; revoke ends
  **all** grants for that session and cannot recover already released values.
- Issuing a new proof replaces the previous one for that session. The socket
  host keeps only the most recent 1,024 session bindings and proof digests in
  its root-only runtime directory. Reboot, eviction or loss of the proof
  requires a new pending tool call to enroll again. Losing controls does not
  revoke a grant. Ordinary status and revoke still require the usual checks.

Controls cannot authorize a read, review, approval or extension of access.
The device signature and the ordinary tool and relay checks are unchanged.

## Build on Linux

Use Go 1.26 or later, GNU Make and Linux with `SO_PEERPIDFD` (6.5 or later). Build without root. From this directory, stage **one** package into an empty absolute path for review, then install its contents with root ownership through your system package manager:

```sh
make test
make install-broker DESTDIR="$PWD/../broker-stage"  # on a broker
# OR
make install-relay DESTDIR="$PWD/../relay-stage"    # on a worker
```

The socket and account names are protocol defaults, not a requirement to run a particular orchestrator. Before starting a local broker or relay, set `SocketUser=` in a `[Socket]` drop-in for `fleet-approvals.socket` to the enrolled non-root user. The packaged socket defaults to root only and the verifier refuses root clients. Run `systemctl daemon-reload` and `systemctl enable --now fleet-approvals.socket` after provisioning. Remote-only brokers need no listening credential socket.

## Provision a broker

1. Create a non-login `fleet-approvals` user and group. Provide a root-owned Python 3.11+ environment at `/opt/fleet-approvals/venv` with `pykeepass==4.2.0`. The reader runs as that user, not as root. Run `python -m unittest test_fleet_reader` here in a development environment with the same dependency to check the snapshot rules.
2. Provision `/var/lib/fleet-approvals/vault.kdbx` and `/etc/fleet-approvals/backup-password` out of band. The password is UTF-8 **verbatim**, including any newline. Use root-owned parent directories (0750) and files (0440), group `fleet-approvals`. Do not give the agent account or the reader write access. Keep the password out of the snapshot. The reader refuses a snapshot containing that password as an entry field.
3. Supply an export with one direct group per vault and direct entries with unique `1Password ID` and `1Password State` (`active` or `ACTIVE`) custom properties. The reader skips expired, ambiguous or inactive entries. It exposes available username, password and eligible named fields, not notes, URLs or exporter metadata. This is a read-only export adapter, not a writer for arbitrary KeePass databases.
4. Install [flux-ios-approve](https://github.com/muness/flux-ios-approve) with the root-only `request USER` interface at `/usr/bin/flux-ios-approve`. Pair and enroll the local user (or the dedicated remote approver) and ensure their Flux daemon is reachable. The broker passes a single JSON object with `service` and `source` over stdin. Only exit status zero after verification of those signed fields counts as approval. Each signed field is limited to 256 UTF-8 bytes. The broker shortens only the purpose shown on the phone, marking it with `…`; the digest covers the complete request. A list that cannot fit with a visible purpose is refused before contacting Flux. No PAM or sudo policy change is required. Review notifications are optional and require the verifier's `review-alert USER ID` interface and administrator-configured destination.

## Automatic reads and service keys

Without a policy all agent reads require approval. To restrict the catalog and enable automatic reads, install `/etc/fleet-approvals/vault-policy.json` (root-owned, 0600) on every **broker**, not the relays. For example:

```json
{"automatic":{"Automation":"upstreamVaultId"},"protected":["Personal"]}
```

Use the immutable upstream vault ID, never its title, as the value. The reader requires a matching active source item in the export's `1password-item.json` attachment. Missing or ambiguous metadata denies access. The agent still needs a verified session; it does not request a lease for automatic items. Use `backup://` for protected grants. Vaults omitted from an explicit policy are denied. To disable all access, use an empty map and list, not a missing policy.

For a noninteractive consumer, bind a separate key to **one field**, not to a worker. Use the same SSH restrictions as below with `restrict,command="/usr/bin/timeout -k 2s 28s /usr/bin/creds-broker service build"` instead. In a root-owned 0700 `/etc/fleet-approvals/services`, create `build` (0600) containing exactly one `backup://Automation/id:ITEM_ID/FIELD` from the catalog. No command, reference or other input from the client selects the field.

Existing `automatic` vaults continue to support both sessions and services. To authorize enrolled services without granting ordinary sessions any automatic reads, move the vault pin to `services` and list the vault in `protected`:

```json
{"automatic":{},"protected":["Automation","Personal"],"services":{"Automation":"upstreamVaultId"}}
```

To let **every verified agent session** read specific fields without approval, keep the vault in `protected`, pin it in `services` and add `automaticFields`:

```json
{"automatic":{},"protected":["Automation","Personal"],"services":{"Automation":"upstreamVaultId"},"automaticFields":["backup://Automation/id:ITEM_ID/3 API / Token"]}
```

Copy each `backup://` item ID and full field name from the catalog, preserving case, spaces, numbering and section separators. Use unique references of at most 200 UTF-8 bytes, with no wildcards (`*`, `?`, `[` or `]`) or empty path components. Omit `automaticFields` rather than supplying an empty array to remove these exceptions. A pin alone does not authorize a session. The reader checks the source on each automatic read; a failed check does not fall back to a grant. Other fields, even on the same item, still require an item grant. Revoking grants does not remove policy access.

Use `protected-broker-vault` in place of `broker-vault` on clients that need protected `op://` aliases. Upgrade brokers before switching policies. A malformed policy fails closed. This configuration does not affect standalone KeePass installations.

Install `creds-service` at `/usr/local/bin/creds-service` on the consumer. In root-controlled `/etc/creds-service` put `host`, a `known_hosts` pin for the alias `creds-service` and the client key `build` readable only by its service account. Run `creds-service build --env API_TOKEN -- PROGRAM` or capture `creds-service build` directly into a trusted process. Anyone with access to that key can get its field without approval. Use separate Unix accounts for independent trust boundaries; revoke by removing the authorized key.

## Optional status operations

`creds observe NAME` returns a status or counts, never a credential. Install only reviewed, fixed-target read-only Python adapters in `/usr/local/libexec/creds-observe/NAME` and a root-owned `/etc/fleet-observe/NAME.policy` containing exactly three lines: mode, complete effect and operator-approved objective. No policy means no access. Use a dedicated unprivileged `fleet-observe` account; keep programs, parents and configuration root-controlled. Adapters receive only `NAME`, no user arguments or environment. Do not install generic HTTP or command adapters.

- `any`: any verified session can run the observation. No model call.
- `shadow`: same permission as `any`; record the independent verdict without enforcing it. Use **only** on already-safe observations.
- `delegated`: only `allow` permits the exact observation. Cache for five minutes from the original decision window, bound to the rule and session; `creds revoke` clears it. Unknown, timeout or denial is not a request for a credential.

**Optional transcript reads.** `speakr-search` and `speakr-read` are reserved for
`creds transcript`. Leave both policies absent to disable them. Install a
reviewed, read-only adapter as `/usr/local/libexec/speakr-read`, running under
a separate unprivileged `fleet-transcript` account. Each policy must use
`delegated` and add a fourth line: the canonical reference to the API token
in a protected vault pinned in `services`. Do not add that token to
`automaticFields`. Use a dedicated read token, not a password or session secret.

The reviewer authorizes the **operation** for this session, not individual
recordings or search terms. It sees the fixed effect and objective only.
A search may return private excerpts; a read may page through a transcript.
Enable this only where the owner allows that access to all recordings visible
to the service. The token and validated request are delivered to the adapter
over stdin, not to the caller. Never log adapter input or transcript contents.
Upgrade Linux relays as well as brokers before enabling these commands.

For review, install `creds-review` at `/usr/local/libexec/creds-review` with a separate unprivileged `fleet-review` account. Set `/etc/fleet-observe/review.json` to `{"url":"http://127.0.0.1:8080/v1/chat/completions","model":"local-model"}`. Optional `token_file` must be under `/etc/fleet-observe/`. Files must be root-owned, readable only by root and the review group. Use a trusted network or authenticated tunnel. Only the fixed policy text is sent; the reviewer does not see the conversation, agent claims, results, or vault. This assesses an operator-defined objective, not inferred user intent. Check `journalctl -t creds-observe` before enabling delegation. No review can issue a vault grant.

## Protected attachments

`creds catalog` and the item review include `attachment-base64:` fields.
Use the exact canonical item ID and selector. The broker excludes its
`1password-item.json` metadata, skips ambiguous duplicate filenames and
escapes separators in names. Overlong names use a SHA-256 filename selector.
Only a session grant for that item permits file reads; automatic, service
and title-based lookups cannot fetch attachments.

For a small file use `creds run --env 'KEY_B64=backup://Team/id:ITEM/attachment-base64:sign.der' -- trusted-command`.
For raw bytes, empty files or files too large for the environment, use
`creds attachment 'backup://Team/id:ITEM/attachment-base64:sign.der' --out /private/new-file`.
Every part needs a live grant. Remove the file as soon as the consumer exits;
revocation cannot retract a file already written.

## Optional native Fleet database

Only on an enrolled, tiered broker. Keep `Fleet` in `protected`, its original
vault ID in `services`, and the existing exact field and service pins. Do not
give workers the database password, deployment account or permission to run
these administrator commands.

1. Freeze edits and verify the latest export against the upstream revision.
   Escrow a fresh, independent random password outside both databases and
   provision it as `/etc/fleet-approvals/fleet-password` (same permissions as
   `backup-password`). Use a private staging directory. The source path for
   the offline tools must be a regular file, not a symlink.
2. With the broker's Python environment and pykeepass 4.2.0, run
   `python -I fleet_migrate.py import --source "$export" --source-password "$old" --fleet "$staging/Fleet.kdbx" --fleet-password "$new" --vault-id "$id"`.
   Password arguments are **file paths**. Back up that encrypted file to
   independent versioned storage, retrieve a separate copy and run the same
   command with `verify` and `--fleet "$restored"`. Verify service and agent
   references before switching. Do not import over an existing database.
3. Install `Fleet.kdbx` in `/var/lib/fleet-approvals` (root, group
   `fleet-approvals`, 0440). Install `/etc/fleet-approvals/native-fleet` with
   identical ownership and permissions **last**. Its contents are the original
   26-character lowercase vault ID and one newline. Provision replicas from
   the same encrypted file, never by importing a second time. In this mode
   no Fleet read uses the old export, even when the native store is broken.
   Verify every reader before excluding Fleet from the Personal exporter.
   Before edits, rollback requires the full original export and removal of
   the marker; after edits restore the native store instead.

Edit a private copy in KeePassXC or another KeePass client. Record the
encrypted file's SHA-256 **before** opening it. Add entries directly under
`Fleet`; their KeePass UUIDs identify new, protected entries. Retain the IDs,
state, numbered field names and source attachments of imported entries. Edit
the live fields, not the historical JSON. As the trusted administrator, send
the encrypted file to the **one** writer and run
`python -I fleet_publish.py "$original_sha256" < edited.kdbx` there. This
checks automatic, service and transcript bindings and atomically replaces the
database. On conflict, reopen the latest copy and reconcile; never substitute
a newer digest for the original one. Readers see the new revision on their
next request. Replicate only the committed encrypted file, one way, to
versioned storage and read-only replicas. Do not sync credentials or staging
directories. Never enable the marker on an ordinary standalone installation.

On a systemd writer with a `vault-receiver` sync account, one optional setup
is to create `/var/lib/fleet-publication`, `current` beneath it and the
`current/.stfolder` marker as root, group `vault-receiver`, mode 0750.
Share only `current` send-only. Enable and start `creds-fleet-publish.path`
and `creds-fleet-publish.service` after activation. The path watches atomic
replacements; the service also republishes at boot. Use the sync receiver's
versioning and settling delay to keep independent recovery copies. Verify
delivery and restore independently; a successful save only commits locally.

## Optional laptop approval

`creds targets` lists `laptop` only when the broker can reach the enrolled, unlocked graphical session. The ordinary review still shows the purpose, requesting session, items, fields and duration. Choosing the laptop asks the seat owner to authenticate through the system's Polkit/PAM stack. **Check the request on the laptop before authenticating.** The system prompt summarizes the request, not every field. PAM decides which factors are available, including any phone integration already installed for system prompts. This option does not change PAM or sudo. A failed request never switches targets.

On the laptop, stage `make install-laptop DESTDIR="$PWD/../laptop-stage"` and install those files as root. Keep `/etc/creds-laptop` and each broker's `/etc/fleet-approvals/laptop` root-owned, mode 0700. Generate keys on the machine that uses them, with `umask 077`. Never transfer a private key. Example in `/etc/creds-laptop`:

```sh
openssl req -x509 -newkey ed25519 -noenc -days 365 -subj /CN=creds-laptop \
  -addext basicConstraints=critical,CA:FALSE -addext keyUsage=critical,digitalSignature \
  -addext extendedKeyUsage=serverAuth -addext subjectAltName=DNS:creds-laptop \
  -keyout server.key -out server.crt
```

Write the local non-root account name in `user`. Pin `server.crt` in each broker's laptop directory via an authenticated administrative channel. On the laptop's own broker write `local` in `endpoint` for the root-only Unix socket. For an additional remote broker:

1. In the remote broker's laptop directory, generate its own pair with the command above, using `-subj /CN=creds-broker`, `extendedKeyUsage=clientAuth`, no `subjectAltName`, and filenames `client.key` and `client.crt`. Pin **only** `client.crt` in `/etc/creds-laptop` on the laptop.
2. Write the laptop's private network IP and port as `IP:PORT` in the remote broker's `endpoint`. Add a `[Socket]` drop-in to `creds-laptop.socket` with that additional `ListenStream=IP:PORT`. Bind only to the private interface's address and limit inbound connections to the broker. No TCP listener is enabled by default.
3. Run `systemctl daemon-reload` and `systemctl enable --now creds-laptop.socket` on the laptop. Restart that socket after changing listeners. Upgrade relays and clients too. Check `creds targets` both locally and from a worker, including while the laptop is locked.

The remote connection uses mutually pinned TLS. Both transports require a fresh signed decision bound to the whole scope. Availability is not consent. Remove the broker's `endpoint` to disable selection, or stop the laptop socket to disable all new challenges. Renew certificates and exchange their public pins before expiry; existing grants still require explicit revocation or expiry.

## Enroll a worker

Use a distinct, root-only SSH key per worker and pin the broker's host key out of band. On the worker, `/etc/fleet-relay` is root-owned and private (0700): `host` contains a single hostname or IP, `known_hosts` pins the alias `fleet-approvals`, and `id_ed25519` is the worker key (0600). Do not enable agent forwarding.

On the broker, put the enrolled non-root Flux username in `/etc/fleet-approvals/approver` (root-owned, 0600). Use a restricted, forced command with a different fixed name per worker. For example, prefix that worker's public key in the broker's root authorized keys with:

```text
restrict,command="/usr/bin/timeout -k 2s 155s /usr/bin/creds-broker remote worker-a"
```

Allow only forced commands for this login, not a shell, forwarding or user-controlled environment. Removing a worker's key stops new connections. Do not reuse worker names or keys. No inbound connection to a worker is required.

For macOS, use `make -C relay/darwin` from the repository root. Put the absolute path to the managed omp executable in `/etc/fleet-relay/omp-path` (root-owned, 0600). Set `peer` to the local user, then run `sudo make -C relay/darwin install PEER_UID="$(id -u "$peer")"` and load the installed launch daemon. For an existing service with the same socket owner, `install-helper` replaces only the executable.

## Verify without disclosing a secret

Use `creds catalog` with a narrow non-secret search term. `creds grants` from an unrelated shell must fail. From a saved agent session, review a disposable item, deny the phone request, and verify no grant appeared. Approve only a disposable item for a short interval; confirm another session cannot use it and that revocation ends access. Never print values during a smoke test.
