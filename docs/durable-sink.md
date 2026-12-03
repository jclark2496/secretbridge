# Durable sink configuration

To connect a storage provider in your fork, pass an importable adapter class as
`--sink module:Class` to `secure_storage.production serve`. It needs a
zero-argument constructor that requires no secrets from environment variables,
`durable = True`, and a `store` method accepting the keyword arguments
`destination`, `value`, and `request_id`. Use the request ID as an idempotency
key. Return a structured receipt after the provider has acknowledged durable
storage of the exact value. [Adapter contract](../secure_storage/sinks.py)

Browser clients cannot choose the destination. Request creation binds `--destination-label` locally, with optional `--destination-id` if the operator adapter needs a stable opaque destination identifier.

Example protected request creation:

```bash
python -m secure_storage.production create \
  --state ~/.hermes/hermes-handoff/secure-handoff.sqlite3 \
  --origin https://handoff-mac.example-tailnet.ts.net:9443 \
  --allowed-origin https://handoff-mac.example-tailnet.ts.net:9443 \
  --destination-label REVIEWED_DESTINATION_NAME \
  --ttl-seconds 300
```

Example protected collector startup with an operator-supplied durable adapter:

```bash
python -m secure_storage.production serve \
  --state ~/.hermes/hermes-handoff/secure-handoff.sqlite3 \
  --host 127.0.0.1 \
  --port 9127 \
  --external-origin https://handoff-mac.example-tailnet.ts.net:9443 \
  --allowed-origin https://handoff-mac.example-tailnet.ts.net:9443 \
  --tailscale-user-login operator@example.com \
  --sink your_package.your_sink:YourDurableSink \
  --log ~/.hermes/hermes-handoff/secure-handoff.log
```

For local demonstrations only, `secure_storage.production serve --allow-ephemeral-demo-sink` uses non-durable in-memory storage and must not be treated as real secret storage.

## Sample placeholder values

Checked-in docs/tests use coherent placeholders only:

- Origin: `https://handoff-mac.example-tailnet.ts.net:9443`
- Operator identity: `operator@example.com`
- Example destination ID: `11111111-1111-4111-8111-111111111111`

Replace placeholders with private values outside git when deploying.

The Mac-hosted runbook has template settings for private HTTPS and the
protected collector, plus examples of issuing requests and reading their
receipts. [Mac-hosted runbook](../deploy/mac-hosted/RUNBOOK.md)
