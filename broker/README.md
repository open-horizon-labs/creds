# Optional session-scoped credentials

Use this when you need human approval before an agent can read from an exported KeePass snapshot. For an unattended, dedicated agent vault, use [the normal installer](../README.md) instead. It installs none of these services.

Choose **one role per socket**. A Linux broker reads a local snapshot and verifies a signed phone decision. A worker relay verifies the local caller and forwards requests over a pinned SSH connection to a Linux broker. A worker does not need the snapshot, reader, phone enrollment or a copy of the broker's unlock password.

## What is trusted

- The account on the socket can list item IDs, titles and available field names without a grant. Treat that metadata as private. Only give this account access if that is acceptable.
- The broker, its administrators, the reader and the source of the snapshot must be trusted. Root on an enrolled worker can claim sessions for that worker. A grant is **not** a sandbox against malicious software that can control the authorized process, read its memory or inspect the environment of a consumer running as the same user. Use separate OS users or machines for mutually untrusted workloads.
- A session is more than a supplied ID. The verifier checks the live process tree, UID, process start time and open session journal. On supported omp and pi versions it also checks the direct child's pending tool call on entry. Linux also supports Codex rollout journals; macOS supports a pinned omp executable. Unrecognized sessions fail closed. The socket peer must remain connected through approval.
- Grants cover **all exposed fields** of the selected item IDs, including updates to those IDs, for 1–240 minutes, not just the reason or a particular command. Grants do not slide on use. Remote scope also binds the worker and boot. Revoke in the same session when finished. Rebooting the broker clears grants. A chat review or reminder cannot authorize a grant.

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

For a noninteractive consumer, bind a separate key to **one field**, not to a worker. Use the same SSH restrictions as below with `restrict,command="/usr/bin/timeout -k 2s 28s /usr/bin/creds-broker service build"` instead. In a root-owned 0700 `/etc/fleet-approvals/services`, create `build` (0600) containing exactly one `backup://Automation/id:ITEM_ID/FIELD` from the catalog. Only automatic vaults qualify. No command, reference or other input from the client selects the field.

Install `creds-service` at `/usr/local/bin/creds-service` on the consumer. In root-controlled `/etc/creds-service` put `host`, a `known_hosts` pin for the alias `creds-service` and the client key `build` readable only by its service account. Run `creds-service build --env API_TOKEN -- PROGRAM` or capture `creds-service build` directly into a trusted process. Anyone with access to that key can get its field without approval. Use separate Unix accounts for independent trust boundaries; revoke by removing the authorized key.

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
