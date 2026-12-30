# custom-v0.5.7.4

The server and client report version `0.5.7-custom.4`. This release adds optional systemd management on Linux. Existing clients need no configuration changes.

## Graceful restarts on Linux

With a managed installation, run `sudo ./anytls-server-systemd restart` from the installation directory. The manager starts a new worker with the configured service identity and credentials, verifies a new TLS connection, and returns once the handover completes. Existing connections drain in the old worker.

- The old worker exits when its last connection closes or after one hour, whichever comes first. The deadline closes any remaining connections. Use `--timeout 4h` or `--timeout infinity` for a longer drain. Unlimited draining can leave multiple generations running.
- Existing sessions can open new streams, and connections accepted before the handover can still authenticate with the old password. To revoke access immediately, stop the whole service, confirm all workers have exited, change the password, and start it again.
- Native `systemctl restart` still stops the service before starting it. Ordinary shutdown keeps the default 30-second drain timeout.

## Installation and upgrades

Managed deployments require systemd 249 or later, Python 3.10 or later, and administrator access. Follow the [installation and certificate guide](https://github.com/zhu/anytls-rs/blob/custom-v0.5.7.4/docs/SYSTEMD.md) (in Chinese).

- Existing single-instance services can keep using their current units and updater. Installing a new binary alone does not enable graceful restarts. To adopt a supported service, unpack the release in a separate trusted directory and schedule a maintenance window for the initial port handover. Custom startup scripts require manual setup.
- Managed installations use `update` and `rollback` for graceful version changes. Rollback preserves the current configuration, password and external certificates. Successful upgrades keep the three most recently used versions by default and protect versions still in use or needed for rollback. Run `prune` to preview cleanup.
- Renewing a shared certificate can replace the private key and remove file ACLs. Ensure the service account can read the replacement files before running `reload`. The manager checks the worker's reload result and verifies the certificate on a new TLS connection.
