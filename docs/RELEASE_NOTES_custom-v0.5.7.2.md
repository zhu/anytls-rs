# custom-v0.5.7.2

The server and client report version `0.5.7-custom.2`.

## Changes for server operators

- The server now admits up to 16 concurrent proxy streams per TLS session and 256 across the server. Use `--max-streams-per-session` and `--max-streams` to adjust these limits for your deployment.
- A stalled target can no longer block incoming data for every stream in its session. At 512 KiB of queued data, a stream has five seconds to make forwarding progress. The server closes the affected stream if that deadline expires or accepting another frame would exceed the 1 MiB per-stream or 64 MiB server-wide buffer limit.
- On Unix, SIGTERM and SIGINT stop the listener and give existing streams up to 30 seconds to drain. Configure the deadline with `--drain-timeout`. Set the service manager's stop timeout above that value.
- The server rejects an empty password at startup. Use `--password-file PATH` to read the shared password from a protected file. Existing nonempty `-p` passwords continue to work.
- Certificate watching now waits for file changes to settle before reloading the certificate and key. If validation fails, the server continues using the previous pair.

## Linux installation and updates

The example systemd unit reads ordinary arguments from `/etc/anytls/server.env` and supplies the password as a systemd credential. The updater checks the public GitHub Releases API, verifies the downloaded archive, and restarts the configured service after installation. Run it with `--check` to compare versions without installing.

- [Download the updater](https://raw.githubusercontent.com/zhu/anytls-rs/custom-v0.5.7.2/scripts/update-server.py)
- [systemd unit](https://github.com/zhu/anytls-rs/blob/custom-v0.5.7.2/examples/systemd/anytls-server.service) and [server.env](https://github.com/zhu/anytls-rs/blob/custom-v0.5.7.2/examples/systemd/server.env)
- [Deployment and upgrade instructions](https://github.com/zhu/anytls-rs/blob/custom-v0.5.7.2/docs/TLS_CERT_RELOAD_GUIDE.md)
