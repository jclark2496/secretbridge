<h1 id="secretbridge">
  <picture>
    <source media="(max-width: 650px) and (prefers-color-scheme: dark)" srcset="docs/readme/cover-mobile-dark.jpg">
    <source media="(max-width: 650px)" srcset="docs/readme/cover-mobile-light.jpg">
    <source media="(prefers-color-scheme: dark)" srcset="docs/readme/cover-dark.jpg">
    <img src="docs/readme/cover-light.jpg" alt="SecretBridge: give an agent an API key through a one-use browser form, beside the empty credential form with its fixed destination">
  </picture>
</h1>

**SecretBridge gives your agent a credential through a one-use browser form and keeps its value out of the chat.** The operator chooses where the value goes, and the person who submitted it gets a receipt.

After seeing credential-entry experiences in Grok Bot and Instinct, I wanted a
similar interaction in my own Hermes workflow. When an agent needs a key, I
want a dedicated place to enter it. SecretBridge explores that interaction as a
provider-neutral reference implementation. Entering a value and confirming
storage are separate from activating the credential later. The inspiration was
the interaction itself. The underlying architecture and security guarantees of
those products are their own.

| Stage | Runs on | Tested | License |
| --- | --- | --- | --- |
| Proof, a reference implementation, not audited | Python 3.12+, browser WebCrypto, macOS Keychain for request keys | 42 offline tests and a headless Chromium demo in CI | MIT |

**[Run the local browser demo](#quickstart)** · [Durable sink configuration](docs/durable-sink.md) · [Build note on forkthis](https://forkthis.ai/secretbridge/)

<a id="what-is-included"></a>

## What it can do

- **Issue a request.** The local operator picks a destination and an expiry,
  then shares a one-use handoff URL. The form shows the destination before the
  visitor enters anything.
- **Collect the value as typed.** The browser warns about leading or trailing
  whitespace and preserves it when the visitor confirms. WebCrypto encrypts
  the submission before it goes to the loopback collector.
- **Check the result.** The submitter sees a receipt without the value. The
  operator can use the [operator helper](secure_storage/operator_helper.py)
  `status` command to see whether the request is pending, expired, stored,
  or fulfilled by the ephemeral demo sink. The receipt includes the destination
  and, after successful storage, the adapter’s storage ID.
- **Choose storage.** The Mac entrypoint protects request keys with macOS
  Keychain. To store real credentials, supply your own durable storage adapter.
  The included browser demo exercises the whole submission with an in-memory
  adapter and a generated sample value.

<a id="actual-demo-screenshots"></a>

## See it

These captures use the project’s original name, Hermes Handoff. The demo uses a
generated sample value and an in-memory destination.

![The demo form shows its fixed destination](docs/images/hermes-handoff-neutral-form.png)

The browser highlights potentially accidental whitespace before it encrypts the
value. In the synthetic demo, the confirmation screen identifies the storage
as ephemeral.

![Whitespace warning preserves the submitted value](docs/images/hermes-handoff-neutral-whitespace-warning.png)

![Ephemeral demo receipt, not durable storage](docs/images/hermes-handoff-neutral-ephemeral-receipt.png)

<a id="quickstart-clean-standalone-install"></a>

## Quickstart

Use Git and Python 3.12 or newer. The demo runs locally with Chromium and
needs no Hermes installation, provider account, or Keychain entry.

```bash
git clone https://github.com/jclark2496/secretbridge.git
cd secretbridge
python3 -m venv .venv
. .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
python -m playwright install chromium
python -m secure_storage.run_browser_canary \
  --protected-test-memory \
  --evidence-dir /tmp/hermes-handoff-demo
```

Chromium opens the form headlessly and submits a generated sample. Look for
`"ok": true` and `"mode": "ephemeral-demo"` in the terminal. Open the JSON
file named by `receipt_path` to see the destination and the
`"storage_durable": false` flag under `local_receipt`. The adjacent
`log_path` points to the run log in the same evidence directory. Add `--headful` to the
canary command to watch the browser. The demo uses temporary SQLite state and
an in-memory wrapping key.

<a id="ci"></a>

### Run the tests

Run the offline unit and integration tests from the activated environment.

```bash
PYTHONDONTWRITEBYTECODE=1 python -m unittest discover -v
```

The GitHub Actions workflow installs the requirements and Chromium, runs the
tests, and runs the synthetic browser demo. All of these use fake or ephemeral
storage. [CI workflow](.github/workflows/offline-tests.yml)

<a id="security-model-briefly"></a>

## How it’s built

![Provider-neutral architecture](docs/images/hermes-handoff-neutral-architecture.png)

- **Browser encryption.** The form’s JavaScript encrypts the value with a fresh
  AES-GCM key, wraps that key to the request’s RSA public key, and posts the
  envelope. No custom cryptographic primitive is involved.
- **Local collector.** The collector binds to loopback, unwraps the envelope
  with the Python `cryptography` library, and passes the plaintext to the
  configured storage adapter. [Server](secure_storage/server.py) ·
  [Crypto](secure_storage/crypto.py)
- **Request store.** Each request, its destination and its expiry live in a
  local SQLite record. There is no HTTP endpoint for creating requests.
  [Request store](secure_storage/store.py)
- **Storage adapters.** The public package ships the ephemeral demo sink. A
  real provider is an operator-supplied class passed as `--sink module:Class`.
  [Adapter contract](secure_storage/sinks.py)
- **Mac entrypoint.** Request keys are protected with macOS Keychain. Private
  HTTPS through Tailscale Serve is described in the
  [Mac-hosted runbook](deploy/mac-hosted/RUNBOOK.md). More detail on the
  prototype is in [secure_storage/README.md](secure_storage/README.md).

## One design decision

**The operator fixes the destination before sharing the link.** At submission
time, the collector loads the destination from the local request record. It
checks that the adapter's receipt identifies the same request and destination
and agrees with the adapter's durability setting before marking the request
used. A successful demo can therefore show its receipt without claiming a
write to a real vault. The tests include both a browser-supplied destination
and a mismatched receipt. [Request store](secure_storage/store.py) ·
[Handoff tests](secure_storage/tests/test_secure_handoff.py)

<a id="durable-sink-configuration"></a>
<a id="sample-placeholder-values"></a>

## Make it yours

To store real credentials in your fork, write an adapter class with
`durable = True` and a `store` method, and pass it to
`secure_storage.production serve` as `--sink module:Class`. The browser cannot
choose the destination: request creation binds `--destination-label` locally.
Checked-in docs and tests use placeholder origins and identities; replace them
with private values outside git when deploying.
[Durable sink configuration and placeholder values](docs/durable-sink.md)

<a id="security-limitations"></a>

## Known limits

- Prototype/publication candidate, not audited production software.
- The served JavaScript must be trusted. A compromised page delivery path can exfiltrate the value before encryption; ciphertext relay is not a malicious-server secrecy proof.
- Same-user local processes are inside the trust boundary. A local process that steals a bearer URL/cookies or can spoof the local proxy path can interfere.
- Tailscale Serve/private HTTPS examples trust the local identity proxy to supply correct `Tailscale-User-Login` headers.
- Do not enter real credentials until you have reviewed and adapted the threat model, destination project isolation, service lifecycle, logging, dependency licenses, and recovery behavior for your environment.

<a id="why-i-built-this"></a>
<a id="public-release-status"></a>

## Credits and license

The public package ships with the ephemeral demo sink. A real provider
integration is operator-supplied through `--sink module:Class`. The existing
module names and deployment identifiers are retained for compatibility with
Hermes Handoff installations.

SecretBridge is independent of Nous Research and the Hermes Agent project. It
has no official endorsement, maintenance, or support from Nous Research. The
[MIT License](LICENSE) covers the project's original code. Tailscale, Hermes
Agent, operator-supplied adapters, and other dependencies have their own terms.

---

<p><img src="docs/readme/fork.svg" width="18" height="18" alt=""> <b>Part of <a href="https://forkthis.ai/">forkthis</a></b> · projects and proofs of concept · <a href="https://forkthis.ai/secretbridge/">SecretBridge’s build note</a></p>
