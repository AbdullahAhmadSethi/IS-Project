# Known Limitations — SafeVoice

SafeVoice is an undergraduate Information Security semester project designed to demonstrate practical security controls clearly and reliably. The following limitations are documented honestly:

1. **Application-Level Anonymity Only**: SafeVoice does not collect names, emails, or registration numbers, and does not log reporter IP addresses in audit records. However, it does not provide network-level anonymity (such as Tor); web servers, reverse proxies (e.g., Render), or campus networks may still log connection metadata.
2. **Bearer Tracking Codes**: Anyone who possesses a valid tracking code can view that complaint and reply anonymously. Reporters must store their tracking code securely; lost codes cannot be recovered because only their SHA-256 hash is stored.
3. **Server-Held Encryption Key**: `SAFEVOICE_AES_KEY` is held by the application server so authorized committee members can decrypt complaints. Full compromise of the application server host exposes the key and allows decryption.
4. **Tamper-Evident, Not Tamper-Proof Audit Log**: HMAC-SHA256 verification is performed by the application using `SAFEVOICE_AUDIT_HMAC_KEY`. This detects unauthorized database edits or deletions, but an attacker who controls both the database and the server's HMAC key could recompute a valid chain.
5. **Cloud Ephemeral Filesystem (Render)**: Locally on Windows, `SAFEVOICE_CHECKPOINT_FILE` (`secrets/audit_checkpoint.json`) lives outside SQLite and survives restarts. On Render's free tier, local container storage is ephemeral across redeploys, so the external checkpoint file resets on redeploy unless backed by external persistent storage.
6. **Single-Process / Small-Scale Rate Limiting**: Rate limiting uses a relational database table (`RateLimitEntry`), which is simple and works across workers without Redis, but is not intended for high-volume DDoS mitigation (which belongs at the CDN/WAF layer).
