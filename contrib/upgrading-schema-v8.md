# Upgrading to schema v8

Schema v8 adds storage for successor generations: the review of a later commit
that builds on the previous generation instead of starting over. It adds
columns and one table, which review campaigns write as successors are
prepared, carried, surveyed for impact and activated (see ARCH.md, *Successor
generations*). Production triggers remain legacy, so no campaign is opened by
the upgrade, and the migration changes no existing value apart from one
backfill described below.

The new server applies pending migrations automatically when opening the
database. Schema v8 comes with the coordinated
[protocol-4 rollout](upgrading-protocol-v4.md). Update server, workers, CLI and
web together in the same stop; there is no mixed-version window.

## Offline upgrade

1. Disable new submissions and let in-flight work finish where practical.
   Stop workers and their automatic restarts.
2. Stop the old server and every other database user, including shells and
   backup readers. Take and verify a consistent SQLCipher backup with your
   existing tooling. Retain its matching master key securely and the original
   coordinated binary/image set. Follow the backup tool's WAL/checkpoint
   requirements; copying only the main database file may be incomplete.
   Loupe does not create or validate the backup for you.
3. Keep exclusive operational ownership of the database throughout migration.
   Allow startup time for admission validation, which reads every stored row.
4. Start the new server with the existing database and key. Confirm successful
   startup, schema version 8 and protocol 4 before restarting matching workers
   and web/CLI clients. Keep production campaign triggers disabled.
5. Smoke-test legacy scan and verification work and CLI/web access before
   resuming submissions.

A database older than v7 also receives the v7 migration in the same startup.
Its requirements apply then, in particular that no job may be leased: follow
the [schema-v7 runbook](upgrading-schema-v7.md) as well. From v7, the v8
migration itself only adds columns and a table and does not refuse leased
jobs.

## Preserved data and new state

Existing rows keep every stored value. The new columns record successor
generations: how a generation relates to its predecessor and why it was or was
not built on it; where a carried review result or lead came from, its carry
depth and its original creation time; the impact decision for a review unit; a
campaign's fresh-review reason and pending follow-up; and, per repository, a
fresh-review interval and the time of the last fresh review. A new table,
`generation_path_changes`, holds the paths changed between a generation and
its predecessor.

Existing rows take the neutral value for each new column: unset, or a carry
depth of zero. Nothing is recorded as carried, and the new table starts empty.
The one backfill is a repository's last fresh review, set to the activation
time of its active generation; a repository without one keeps it unset. The
fresh-review interval stays unset, which means the server default.

Upgrade admission validates the new columns like the existing ones. A closed
value outside its vocabulary, a malformed reference list or a path outside its
bounds causes refusal, never silent correction.

## Refusals and recovery

All pending migrations share one transaction, including data admission, both
schema markers, foreign-key checks and restoration. Failure before commit
leaves the original schema and rows unchanged, even when upgrading from an
earlier version. For admission errors, preserve the backup and use the
reported closed table/column/row identifiers to investigate the data. Do not
edit schema markers to bypass refusal.

Both schema markers advance to 8 only when the complete upgrade commits. After
an interrupted startup, inspect the logged schema version rather than assuming
which side of commit was reached.

After a successful v8 migration, older binaries cannot reopen the database.
Rollback requires restoring the verified pre-upgrade backup, matching key and
original coordinated binary set. Restoration loses writes accepted since that
backup: make that an explicit operator decision, and prefer a forward fix when
possible. Binary-only rollback is not supported.

The [operator reset](upgrading-schema-v7.md#incompatible-derived-review-state)
of an incompatible derived generation is unchanged; the path changes of a
discarded generation are discarded with it.
