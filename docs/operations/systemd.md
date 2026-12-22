# Bare metal with systemd

## Service account and directories {#directories}

Install the verified binary at `/usr/local/bin/trajectdb`. Provision a non-login system user and group named `trajectdb`. Place the server certificate, private key and [keys file](../getting-started/authentication.md) under `/etc/trajectdb` with read access restricted to the service account and administrators. Issue the certificate for the address clients use.

The unit uses systemd’s `StateDirectory` for writable data. Keep the data mount persistent, monitor free space and store [backups](backup-restore-pitr.md) separately. Reserve enough descriptors for concurrent sockets, open segments and index sidecars.

## Example unit {#unit}

Save this template as `/etc/systemd/system/trajectdb.service` after provisioning its inputs. The descriptor limit is an illustrative capacity choice.

<!-- illustrative -->
```ini
[Unit]
Description=TrajectDB storage node
After=network-online.target
Wants=network-online.target
RequiresMountsFor=/var/lib/trajectdb

[Service]
User=trajectdb
Group=trajectdb
StateDirectory=trajectdb
WorkingDirectory=/var/lib/trajectdb
ExecStart=/usr/local/bin/trajectdb serve --data-dir /var/lib/trajectdb --bind 127.0.0.1:4318 --tls-cert /etc/trajectdb/server.pem --tls-key /etc/trajectdb/server.key --api-keys-file /etc/trajectdb/keys
UMask=0077
LimitNOFILE=65536
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
Restart=on-failure
TimeoutStopSec=120

[Install]
WantedBy=multi-user.target
```

## Verification and upgrades {#verify}

Verify the unit with `systemd-analyze verify`, reload the service manager and start it under supervision. Check the journal, effective `LimitNOFILE`, certificate identity and an authenticated query. Confirm service ownership of newly written state and a clean restart before enabling automatic startup.

For [upgrades](upgrades.md), drain clients and stop the service before replacing the binary. Preserve the previous version, unit file and verified backup. Check startup logs and repeat the same query after restart.

## Graceful shutdown bound {#shutdown}

On `SIGTERM`, `trajectdb serve` drains active listeners for `--drain-secs` (default `2` seconds), then activates cooperative shutdown cancellation for in-flight SQL statements (`SELECT` scans, `COPY FROM`, and `OPTIMIZE TABLE` including `OPTIMIZE TABLE ... FINAL` read, collapse, sort, rewrite, and segment-compaction phases) so they abort between checkpoints, roll back uncommitted work cleanly, return a definitive error (`57P01` over PGwire, HTTP `503` with `reason = "server_shutdown"` over HTTP) to clients, and release locks before the final memtable/WAL/object-store flush. Setting `TimeoutStopSec=120` in the unit file covers `--drain-secs`, cooperative statement cancellation, and final flush I/O so `systemctl stop` completes with `Result=success` and logs `shutdown complete.`.
