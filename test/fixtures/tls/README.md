# TLS test fixtures

Throw-away certificates for `test/tls.test.ts`. **Their private keys are public on purpose** (they are in this repository)
and protect nothing: never use them anywhere except in tests. Valid for 100 years so the tests never expire.

- `ca.pem` signs `server.pem` (localhost, 127.0.0.1) and `client.pem` (client authentication).
- `other-ca.pem` signs `intruder.pem`: a client the signer must refuse because its CA is not the trusted one.

Regenerate with openssl if you ever need to; nothing else depends on the bytes.

- `client-next.pem` is a second leaf signed by the same fixture CA for controlled overlap/rotation.
- `revoked-client.crl.pem` revokes the original `client.pem` but not the replacement.
  Both private keys and the CA are public disposable test fixtures.
