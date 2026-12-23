# Lost Teddy | Privilege Change Receipt (v0.1.0-alpha)
**Who it helps:** a developer reviewing an AI-generated PostgreSQL migration before release. Instead of asking whether the migration text looks safe, compare the effective permissions measured in a disposable database before and after applying the migration.

This tool is an offline, standard-library-only receipt generator. It reads two JSON manifests and issues exact role-by-role before/after evidence with an input hash and an expiring exception fingerprint. It does not connect to PostgreSQL, execute code or SQL, read customer rows or require credentials. It does not prove a leak, verify exposed HTTP paths or certify data security.

## Quick use
```sh
python3 receipt.py example-before.json example-after.json
python3 receipt.py example-before.json example-after.json --json --strict
python3 receipt.py example-before.json example-after.json --exceptions exceptions.json --strict
```
Strict mode exits 1 on unapproved NEW or CHANGED signals. Add --all to also gate pre-existing unchanged signals. Invalid or mismatched input exits 2. Reports distinguish NEW, CHANGED, UNCHANGED and RESOLVED. An exception has fingerprint, reason, expires (inclusive UTC date); any change to the recorded transition invalidates the fingerprint. Exceptions are documentation, not authentication: protect exception files and manifests through the normal branch approval process. Never use receipt hashes as a signature or proof of origin.

## Export
Edit the explicit role/schema scope in export.sql. Run the identical read-only metadata query before and after a migration on isolated PostgreSQL 15+ rehearsal databases. The example exports catalog object identifiers, owner names, effective privilege flags and function search path configuration; it does not select application rows, definitions or credentials. The server's native privilege functions include implicit PUBLIC privileges and inherited effective privileges. SQL client connection settings are your responsibility; the Python CLI does not connect.
The exporter attempts to reject missing/duplicate role or schema names by returning null. Use the exact same scope for both captures. The exporter has passed a disposable in-memory PostgreSQL 18.3 test via PGlite 0.5.8, including native PUBLIC grants, inherited column grants, schema USAGE changes, view owner/invoker modes, overloaded functions and search-path metadata. The optional test requires Node and PGlite; PostgreSQL 15–17 and a real psql client have not been directly tested. Treat the exporter as experimental on these versions.

## Limits
Only ordinary views and ordinary functions in declared schemas are evaluated; view access means SELECT at table or any column. It is not a full RLS policy diff, function body audit, default ACL forecast, role-switch analysis, or API exposure scan. A function with a pinned but named search path still requires review; catalog metadata cannot prove schema trust. Owner-privileged view semantics do not necessarily bypass RLS; function accessibility does not prove unsafe behavior. A missing object could be absent in the source or omitted by a dishonest/incomplete manifest. Capture integrity, actual deployment and behavior remain the reviewer’s responsibility. Prefer a protected rehearsal pipeline and avoid publishing internal object and role names.

## GitHub Action (Linux)
After checking out your repository, use the composite action pinned to its reviewed commit SHA:
```yaml
- uses: Pkthunder419/lost-teddy-privilege-change-receipt@<reviewed-commit-sha>
  with:
    before: path/to/rehearsal-before.json
    after: path/to/rehearsal-after.json
    gate: delta
```
The action does not create snapshots and does not require secrets. Keep internal snapshots private; the report displays object/role names. Do not run untrusted pull-request workflows with privileged credentials.

## Verification
```sh
python3 -B -m unittest -v
# Optional isolated synthetic exporter rehearsal; requires npm package download:
npm install --no-save --package-lock=false @electric-sql/pglite@0.5.8
node test_export.mjs
```
MIT-licensed alpha by Lost Teddy Productions. No claim of certification, proof of origin, or comprehensive security coverage.
