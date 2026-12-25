# custom-v0.5.7.3

The server and client report version `0.5.7-custom.3`. Existing client configurations and the default stream limits of 16 per session and 256 per server remain unchanged.

## Server changes

- The server releases queued output when a stream is aborted or the peer sends FIN. TCP and UDP forwarding use less buffer memory, and large unpadded frames avoid an extra payload copy.
- UoT v2 clients can still delay their first request indefinitely by default. Set `--udp-init-timeout SECONDS` to limit that wait. Once the first byte arrives, the client has 15 seconds to finish the header. A timeout closes that stream.
- Custom DNS caching respects the resolver's expiry, up to 60 seconds. Certificate reloads now publish the TLS configuration and certificate metadata together.
- Shutdown closes idle sessions once their admitted streams finish. Session I/O errors include the client peer address. Routine debug logs omit payload previews and per-frame success messages.
- Updated locked dependencies include Tokio 1.55.0, rustls 0.23.49 and Hickory Resolver 0.26.4.

The dae and anytls-go interoperability suites passed on Linux. Large UDP datagrams remain subject to host limits. On the tested macOS host, `net.inet.udp.maxdgram` was 9,216 bytes, so the 60,000-byte dae cases failed.

## Local monitoring and Linux upgrades

The server keeps counters in memory and logs pressure transitions and a final shutdown summary. Set `RUST_LOG=warn,anytls_metrics=info` to include recovery and shutdown events. Counters reset on restart. A crash or forced process kill can prevent the final log.

On Unix, enable read-only queries with `--metrics-socket /run/anytls/metrics.sock` in a private directory owned by the service account (mode `0700`). Run `anytls-server metric` as that account, or add `--format prometheus` for collection. For detailed idle-stream reuse samples, enable `--observe-uot-pressure` and run `anytls-server metric uot`. Sampling never closes idle streams.

The new systemd example enables local queries and uses `/opt/anytls/anytls-server`. The updater preserves your installed unit and environment file. If upgrading an existing installation, keep your actual binary path and apply the [metrics configuration](https://github.com/zhu/anytls-rs/blob/custom-v0.5.7.3/docs/LOGGING_GUIDE.md#本地指标) before restarting to enable queries. See the [Linux installation and update guide](https://github.com/zhu/anytls-rs/blob/custom-v0.5.7.3/docs/TLS_CERT_RELOAD_GUIDE.md).
