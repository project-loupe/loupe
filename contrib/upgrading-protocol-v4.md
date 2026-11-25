# Protocol 4 rollout

Protocol 4 changes the HTTP wire version of loupe-server, loupe-worker,
loupectl and loupe-web. Request and response shapes are the same as in
protocol 3. The clients require an exact protocol version and the server
refuses a version 3 peer, so all of them must be updated together. There is no
protocol-3/4 compatibility window.

The rollout enables no review phase and opens no campaign. Production triggers
remain legacy, and the review phase advertisements and gates described in the
[protocol-3 runbook](upgrading-protocol-v3.md) are unchanged. The version of
the agent-facing MCP tool catalogs is separate and does not change.

Protocol 4 pairs with the
[schema-v8 upgrade](upgrading-schema-v8.md). Perform both in the same stop.

## Upgrade procedure

1. Disable scheduled/manual submissions and let in-flight work finish, or
   cancel it using the old deployment. Queued legacy work may remain. Stop
   workers before stopping the old server.
2. Follow the [schema-v8 offline procedure](upgrading-schema-v8.md), including
   stopping all database users and verifying a recoverable SQLCipher backup
   with its matching master key.
3. Update server, workers, CLI and web together. Do not run protocol-3 clients
   against a protocol-4 server or vice versa.
4. Start the server and confirm its health response/header reports protocol 4.
   Start the matching web and workers.
5. Smoke-test a legacy scan, finding ingestion and legacy verification using
   the deployment's normal test repository. Confirm CLI/web access and that
   no survey, drilldown or campaign verification is leased: without a
   campaign there is none.
6. Resume legacy submissions. Keep production campaign triggers disabled.

## Peers and stored work

A protocol-3 worker or CLI that is still running gets `400 Bad Request` from
every version-checked request and stops making progress; update it. Unrelated
legacy routes retain their optional request-header behavior, while
version-bearing bodies and supplied headers require the exact version. Phase
routes require one exact version header as well as the version-bearing body
where applicable.

Checkpoint receipts stored before the upgrade keep their storage format and
stay readable. The identity of a keyed checkpoint request covers the protocol
version, however. A phase job retried after the upgrade cannot replay a key it
submitted under protocol 3: reusing that key is refused as
`checkpoint_conflict`, while the accepted work behind it is retained. Settling
phase jobs before the stop avoids this; deployments without campaigns are not
affected.

If smoke tests fail, stop the new processes. Rollback requires the matching
protocol-3 binary set for server, workers, CLI and web, together with the
database handling described in the
[schema-v8 runbook](upgrading-schema-v8.md).
