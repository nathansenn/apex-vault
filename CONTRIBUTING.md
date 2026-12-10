# Contributing to APEX Vault

Use a branch on your fork and submit a pull request. Keep changes to the trust boundary, serialization format and storage schema easy to review. The production branch can deploy directly to a real vault.

## Local checks

Use a Python 3.12 virtual environment with a supported SEAL-Python wheel. Run the following from the repository root.

```sh
python3.12 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements-dev.txt
python -m pytest -q
python -m tests.bench
```

Run `sh start.sh --home /path/to/a/new/private/test-folder` for an isolated browser test. Use newly generated test data. The local test mode has no Railway dependency.

## Before opening a pull request

- Test locked access, an invalid credential, a positive search, a miss, and a restart. For changes to the importer, verify that preview never writes a record and that selecting a subset saves only those records.
- Keep all decryption operations, transcript parsing, title rendering and key generation in the local application. Never log a bearer token, request body, decrypted comparison, private launch link or search term.
- Keep the cloud image limited to the evaluator and storage modules. An image build must not require production credentials or volume contents.
- Preserve existing backups or include an explicit migration and recovery test. A code rollback cannot undo a data migration.
- Review the staged diff and run `git diff --cached --check`. Never commit connection files, exports, real user conversations, databases, logs, credentials or keys.

For a security issue, use a private vulnerability-reporting channel if one is available. Never post sensitive data, exploit details or working credentials to a public issue. Include a minimal synthetic reproduction when reporting a non-sensitive bug.
