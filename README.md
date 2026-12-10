# APEX Vault

Import chats from a local browser portal, encrypt them on your computer, and search encrypted indexes on your own Railway service. This MIT-licensed project supports one owner per deployment.

The public repository contains the software. The private Railway project stores ciphertext on a persistent volume. The browser and a local Python process handle your plaintext, passphrase, search queries and decryption keys. A search sends freshly encrypted terms to the cloud. Only your client reads which comparisons matched.

**Use test data first.** This prototype assumes an honest storage service. It has not undergone independent security review. See [SECURITY.md](SECURITY.md) for the threat model, information visible to the server and limits of the homomorphic circuit.

## Open your local portal

If you have a working private connection file, install Python 3.12 with a supported SEAL-Python wheel. On Linux or macOS, clone this repository once and open the portal. To host your own instance, first follow [Deploy an independent instance](#deploy-an-independent-instance).

```sh
git clone https://github.com/nathansenn/apex-vault.git
cd apex-vault
sh portal.sh
```

For later launches, or if you downloaded the source ZIP, run `sh portal.sh` from the project folder. On Windows use `portal.cmd` with the Python launcher installed. Linux x86-64 and Chromium were tested. The launcher installs binary dependencies into a project-local virtual environment. A Python process listens on 127.0.0.1 and opens a private browser link. For manual browser launch use `sh portal.sh --no-browser`. Keep the printed link private. Stop the portal with Ctrl+C.

1. Click **Choose connection file**. Check that the displayed HTTPS address matches your Railway domain, then click **Connect**. Pairing checks access to an empty vault. Do this only on first setup.
2. Create a long, unique passphrase of 14–512 characters. Click **Back up key** and store that backup separately from your passphrase. Keep your connection file private. Anyone with its token can delete the stored ciphertext.
3. Click **Import chats**. Choose a ChatGPT export ZIP, a conversation JSON file, or a UTF-8 TXT or Markdown transcript. Filter and select the chats to save. Confirm the destination and index budget. Click **Encrypt & upload**.
4. Search for one or more words. Open a result to read the decrypted chat. Use **Add files** for ordinary documents, or **Save chat** to paste text.
5. Click **Lock vault** before leaving. The portal locks after 15 minutes without a successful vault operation. Closing a tab alone leaves the local process running.

The next launch only requires your passphrase. The cloud key is stored at `~/.apex-vault/cloud/apex-vault.key`. The portal authenticates the saved service address when unlocking. It never stores the connection token or passphrase in browser storage. A separate per-launch session capability lives in the current browser tab.

### What an import sends

During preview the local client reads the export in memory and fetches the encrypted catalog to check available space. Only the selected conversations get encrypted and uploaded after confirmation. The original archive and attachments stay on your device. The importer includes visible user and assistant text from the active branch of each supported conversation. It skips hidden messages, tool calls and non-text attachment objects. It does not synchronize an account.

ZIP archives may contain a single `conversations.json` or numbered shards such as `conversations-000.json` in the same directory. The file and combined conversation JSON must each be at most 64 MiB. For larger exports, select a smaller JSON shard directly. Up to 10,000 chats can be previewed. Capacity depends on the selected chats. A repeated import creates another copy. If a connection breaks, refresh the list before retrying.

## Deploy an independent instance

Each owner can fork the project and connect their own private Railway service. Railway bills for its resources. No shared application operator or central key service is required. If you already received a working connection file, skip this section.

1. Fork the repository on GitHub. Protect the deployment branch and limit who can push to it. In Railway, create a private project with an empty service. Keep pull-request environments disabled for this service.
2. Attach a new dedicated persistent volume to the service at `/data`. A 2 GB volume allows headroom for the 1 GiB encrypted payload quota. Use one replica. Generate a Railway HTTPS domain targeting port 8080 and set `PORT=8080`.
3. Run the following **on the trusted client** with your own generated domain. This command uses only Python's standard library. It writes a private file to your home directory and prints a credential digest for Railway. It refuses to overwrite an existing file.

```sh
python3.12 scripts/connection.py https://your-service.up.railway.app
```

4. Set the printed `VAULT_TOKEN_SHA256` variable on the Railway service. Keep the private `.connection` file off GitHub. Railway injects `RAILWAY_VOLUME_MOUNT_PATH` when the volume is attached. Never supply a decryption key, raw token or passphrase as a deployment variable.
5. In the service source settings connect the GitHub fork, select `main` and enable automatic deployments. Use the repository root and the default Dockerfile. No GitHub Actions deployment token is needed. Connect the branch without pinning a commit. Pushes to that branch trigger Railway builds. Check the build and `/health` before pairing.
6. Verify that the domain returns the expected health response and refuses unauthenticated access to the catalog. Substitute your origin below. A 200 health response and a 401 catalog response are expected.

```sh
curl -fsS https://your-service.up.railway.app/health
curl -sS -o /dev/null -w '%{http_code}\\n' https://your-service.up.railway.app/v1/items
```

The [Dockerfile](Dockerfile) copies only the storage process, the BFV evaluator, the cloud launcher and their dependencies. The image has no local portal, export parser or key-management module. [railway.json](railway.json) specifies a single replica, the Dockerfile build and a health check. The launcher checks for a real writable volume, initializes an empty volume, drops privileges and refuses incomplete state or credential changes on restart. The deployment branch controls the code that handles storage credentials. Review updates before merging.

The initial source connection is a Railway project setting. Committing a configuration file by itself cannot grant Railway access to a GitHub repository. See [Railway GitHub autodeploys](https://docs.railway.com/deployments/github-autodeploys) and [persistent volumes](https://docs.railway.com/volumes).

### Back up and recover a cloud vault

Keep three things separate. You need the passphrase, the encrypted client key and the original storage database. Configure and test Railway volume backups. A full volume restore must preserve the marker `/data/.apex-vault-v1`, the `/data/vault` directory, and the original service credential digest. Losing the key or passphrase can permanently prevent recovery. Deleting an item does not erase historical backups. The connection file only grants API access. It cannot decrypt existing records.

On a replacement computer, install the client dependencies and restore the encrypted backup into a new directory. The saved key authenticates its original HTTPS storage address. If the domain has changed, restore the original domain before recovery.

```sh
python3.12 -m venv .venv
.venv/bin/python -m pip install --only-binary=:all: -r requirements.txt
.venv/bin/python -m vault restore-key /private/apex-vault.key --directory "$HOME/.apex-vault/cloud"
sh portal.sh
```

Verify recovery with a known chat and a file whose contents you can compare. Never initialize a second independent key against a lost or replaced database.

## What search covers

| Item | Indexed material |
| --- | --- |
| Chat | Title and pasted or imported transcript |
| Text file | Filename and printable UTF-8 body, including Markdown, code and JSON |
| Binary or non-UTF-8 file | Filename only, including most PDFs, Office files, images and models |
| Partial text | Title and the terms that fit the limits. The full payload is retained. |

Search supports 1–8 distinct whole words, with up to 512 query characters. Unicode NFKC normalization and case folding are applied before splitting on punctuation, spaces and underscores. This version has no stemming, substring matching, semantic search, OCR or PDF parser. A 128-bit term fingerprint makes accidental matches very unlikely. Check the source before relying on a result.

The maximum size is 16 MiB per item. Each item uses at least one 512-word encrypted block. The service allows 512 blocks in total and up to 1 GiB of encrypted payloads, so it holds at most 512 small records or fewer large ones. Each item's index stops at 16,384 distinct terms or 2,097,152 normalized term characters. Extremely long words and pathological combining runs can also produce partial coverage. The index size does not change the stored file.

## Offline mode on one computer

Use CPython 3.12 and an environment with a compatible seal-python 4.4.0 binary wheel. Linux x86-64 was tested. From the extracted folder on Linux or macOS, run `sh start.sh`. It creates a project-local virtual environment, installs pinned binary dependencies on first use and starts both services. If no compatible wheel exists, use a supported environment. Do not swap out the pinned SEAL binding for an existing vault.

To perform the same setup manually, run these commands.

```sh
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install --only-binary=:all: -r requirements.txt
python -m vault start
```

The launcher binds two loopback ports, 8765 for the local app and 8766 for storage. It prints a **private link**. Open that complete link in a trusted browser on the same computer. Keep it private. It grants access to this running client when unlocked. A new launch gives you a new link. Stop with Ctrl+C.

1. Create a unique, long passphrase of 14–512 characters. Save it in a separate password manager.
2. Click **Back up key**. Store the encrypted key offline and separately from the passphrase. The key backup does not include your files.
3. Click **Save chat** and paste a conversation. Use **Add files** or drag files into the window.
4. Try a search such as `motor bearing`. Both words must occur in the same record. Open a chat to read it, or use the download icon to save a decrypted copy.
5. Select **Lock vault** before leaving the device. The session expires after 15 minutes without a successful vault operation. Closing a tab alone leaves the client running.

For later sessions, activate the virtual environment and run `python -m vault start` again. Use `--home /path/to/private-folder` for a different vault, or `--port 9005 --storage-port 9006` if the defaults are busy. Run `python -m vault --help` for every command.

## Offline command-line import

Use an extracted UTF-8 JSON file up to 64 MiB. Start the vault, finish setup, and in a second terminal with the virtual environment active run the following. The dry run reads the file locally and reports capacity without opening your key.

```sh
python -m vault import-chats conversations.json --dry-run
python -m vault import-chats conversations.json
```

The importer accepts a conversation object or a list. For exports with `mapping` and `current_node`, it follows the active branch, includes visible user and assistant text, and skips system messages, hidden content, non-final channels, tool calls and attachment objects. It also accepts simple transcripts like this one.

```json
[{"title":"Design log","messages":[{"role":"user","content":"Check the motor bearing."},{"role":"assistant","content":"Recorded."}]}]
```

The importer saves one transcript per nonempty conversation. It validates the file and checks capacity before writing. Each save commits separately. A repeated import creates duplicates. After an interrupted run, check the vault and import only the missing threads. The original export stays on your device. There is no automatic account connection or background sync.

## Offline recovery

You need all three pieces. Keep the passphrase, the encrypted key and a recent storage snapshot separately. The default client key is `~/.apex-vault/client/apex-vault.key`. To create a consistent snapshot while the service is running or stopped, choose a destination that does not exist.

```sh
python -m vault backup-server /private/backups/vault-snapshot
```

The snapshot contains the SQLite database and the API credential digest. To rehearse recovery, use a new private location. Replace the paths below with your own. Stop the original launcher before starting the replacement on the same ports.

```sh
mkdir -m 700 /private/recovered
cp -R /private/backups/vault-snapshot /private/recovered/server
python -m vault restore-key /private/backups/apex-vault.key --directory /private/recovered/client
python -m vault start --home /private/recovered
```

Unlock, search for a known item, and compare a downloaded file with its original. The restore command checks your passphrase and refuses to replace an existing key. There is no reset service. Losing the key or passphrase can permanently prevent decryption. Deleting an item from the live database does not erase snapshots or existing downloads.

## Advanced self-hosting without Railway

Local mode is convenient for evaluation. Both processes run under your OS account. For a stronger boundary, use separate machines, and keep the local client and its directory on the trusted device.

1. For a fresh vault, run `python -m vault init` on the trusted device. Skip initialization for an existing vault. Provisioning creates a client setup credential and an empty server database. For an existing vault, take a fresh server snapshot first.
2. Install the package on the storage host. Transfer only the new server directory or verified server snapshot to a private service directory on that host. Leave the client directory, key and passphrase on the trusted device. On POSIX use mode 0700 for private directories and a dedicated service account.
3. On the host, run `python -m vault server --directory /private/vault-server`. The API binds to 127.0.0.1 on port 8766. Use a secured private tunnel or a restricted HTTPS reverse proxy. Keep access logs and request-body tracing disabled. Allow binary uploads of at least 21 MiB. Disable response compression and buffering for the API. Avoid exposing this prototype to the public internet.
4. On the trusted device use `python -m vault client --server https://vault.example.org`, substituting the actual HTTPS origin. Use the same `--server` option for imports. For an authenticated tunnel terminating on local port 8766, use `python -m vault client` with its default loopback address. Never forward or publish port 8765.
5. Run **backup-server** on the storage machine with its actual `--directory`. Keep a single authoritative database. Starting separate copies of the same vault can produce conflicting histories.

Only the storage API belongs on the remote host. The local application sees plaintext, so do not host it with the remote service. A bearer credential authorizes reading ciphertext, adding records and deleting them. Remote mode requires a trusted endpoint and a protected channel. Remote proxy configuration and hostile service behavior have not been validated in this release.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for the test and privacy checks. Use synthetic exports in bug reports.

## Verification and performance

```sh
python -m pip install -r requirements-dev.txt
python -m pytest -q
python -m tests.bench
```

The test suite covers the two-process launcher and restart, BFV comparisons, normalization, import filtering, cross-block queries, encrypted round trips, tamper rejection, request limits, credential and origin checks, lock revocation, deletion and recovery. The benchmark creates and removes an isolated synthetic vault.

Five-run medians from a Linux x86-64 loopback test are shown below. Times include catalog retrieval, encrypted search and client processing. The byte counts are for the binary response to the search request, excluding the catalog and HTTP headers.

| Small records | Words | Hits | Median | Response bytes |
| ---: | ---: | ---: | ---: | ---: |
| 10 | 1 | 10 | 18.4 ms | 656,690 |
| 10 | 2 | 1 | 30.3 ms | 1,313,180 |
| 100 | 1 | 100 | 100.7 ms | 6,566,900 |
| 100 | 1 | 0 | 97.6 ms | 6,566,900 |
| 100 | 2 | 10 | 172.4 ms | 13,131,800 |

Each query term adds 131,185 request bytes and 65,649 response bytes per scanned block. Each record adds 20 response bytes. At maximum capacity, eight terms produce roughly 257 MiB of search output. The server and client each buffer the result. Real network performance depends heavily on available bandwidth. The service accepts one concurrent search per process.

See [SECURITY.md](SECURITY.md) for the circuit, API contract, leakage and deployment assumptions.
