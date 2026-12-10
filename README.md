# agent-guard

**A local guard and egress proxy for always-on AI agents.** Your bot talks to `127.0.0.1`. The guard holds the real API keys, scans what comes back for prompt injection, blocks secrets from leaving, logs every call in a tamper-evident chain, and has a kill switch that works even when the bot is out of control.

[![CI: node --test](https://img.shields.io/badge/tests-17%20passing-brightgreen)](test/guard.test.js)
[![license: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)
[![dependencies: 0](https://img.shields.io/badge/dependencies-0-success)](package.json)
[![node >=22.20](https://img.shields.io/badge/node-%3E%3D22.20-informational)](package.json)

Docs site: **https://nirholas.github.io/agent-guard/** · Agent index: [llms.txt](llms.txt) · Agent rules: [AGENTS.md](AGENTS.md)

## Why

A personal agent that runs all day holds your API keys, reads untrusted web pages and messages, and can call tools. Three things go wrong again and again:

1. A page or message tells the agent to ignore its instructions and send your keys somewhere.
2. The agent, or a tool it runs, leaks a credential in a request body or a log.
3. Something misbehaves and there is no single switch that stops all of it, and no trustworthy record of what it did.

agent-guard sits between the agent and the network and answers all three. It works with any agent, framework or harness that can point an API base URL at a local address. It has no dependencies.

```
 your agent ──(client token)──▶ agent-guard ──(real key injected)──▶ api.provider.com
                                   │  ▲
                                   │  └── response scanned for prompt injection
                                   ├── request scanned for secrets
                                   ├── rate limit, host allow list, kill switch
                                   └── hash-chained audit log
```

## Install

```bash
npm install -g @nirholas/agent-guard
# or run from a clone
git clone https://github.com/nirholas/agent-guard && cd agent-guard && npm link
```

Requires Node 22.20 or newer, or 24.5 and newer (the `engines` range in `package.json`: the releases whose bundled OpenSSL negotiates post-quantum TLS). There are no other dependencies.

## Quick start (two minutes)

```bash
export AGENT_GUARD_PASSPHRASE='a long passphrase you will not lose'
agent-guard init                      # writes agent-guard.json + an encrypted vault, prints a client token
```

Edit `agent-guard.json` to name the APIs your agent may reach:

```json
{
  "upstreams": {
    "anthropic": {
      "target": "https://api.anthropic.com",
      "inject": { "header": "x-api-key", "secret": "anthropic_key" },
      "rate_per_min": 120
    }
  }
}
```

Store the real key in the vault and start the guard:

```bash
agent-guard vault set anthropic_key        # paste the key on stdin, it is never echoed or logged
agent-guard start
```

Point the agent at the guard instead of the provider, using the client token from `init`:

```bash
export ANTHROPIC_BASE_URL=http://127.0.0.1:8787/u/anthropic
export ANTHROPIC_API_KEY=<client token>      # the bot only ever holds this
```

The SDK sends the client token; the guard strips it and injects the real key. If the agent is compromised, the attacker gets a token that only works against `127.0.0.1` and that you can rotate with one command and a restart.

## What it does

| Control | Behavior |
|---|---|
| Credential vault | Secrets encrypted at rest (AES-256-GCM, scrypt key). Injected on the way out. The agent never holds them. |
| Client tokens | Every request needs one. Compared in constant time. Rotate by changing a vault entry and restarting the guard. |
| Injection scanner | Responses are scanned for instruction-override, fake system tags, hidden Unicode, exfiltration requests and markdown image beacons. Block or flag. Streams (SSE) are scanned with an overlap window. |
| Secret-leak blocker | Request bodies are scanned for known key shapes and for every value in your vault. A match is refused with a 403. |
| Host allow list | `CONNECT` tunnels only to listed hosts, and only with a client token. Everything else is refused and logged. |
| Rate limits | Per upstream, per minute. |
| Kill switch | `agent-guard kill` creates a file the guard checks on every request. It works with the guard process wedged, and from `POST /_guard/kill`. |
| Audit log | Append-only JSON lines. Each entry holds the hash of the one before it. `agent-guard audit verify` detects any edited entry and any entry removed before the last one. |
| Loopback only | The guard refuses to bind to a non-loopback address unless you opt in explicitly. |

## Commands

```
agent-guard init                       write config + vault with fresh tokens
agent-guard start [--config file]      run the guard
agent-guard vault set <name> [value]   store a secret (stdin when value omitted)
agent-guard vault list | remove <name>
agent-guard kill | resume              toggle the kill switch
agent-guard audit verify | tail        check or read the audit log
```

Admin API (bearer admin token): `GET /_guard/status`, `POST /_guard/kill`, `POST /_guard/resume`.

## Use it as a library

```js
import { createGuard, createAudit, openVault, validateConfig } from '@nirholas/agent-guard';

const vault = openVault('./guard.vault', process.env.AGENT_GUARD_PASSPHRASE);
vault.set('client_token', 'long-random-value');
vault.set('admin_token', 'another-long-random-value');
vault.set('api_key', process.env.REAL_KEY);

const config = validateConfig({
  upstreams: { api: { target: 'https://api.example.com', inject: { header: 'authorization', prefix: 'Bearer ', secret: 'api_key' } } },
});
const guard = createGuard({ config, vault, audit: createAudit(config.audit.file) });
console.log(await guard.listen()); // { address: '127.0.0.1', port: 8787, ... }
```

## Honest limits

agent-guard is a tripwire and a choke point, not a force field. Read [the threat model](docs/threat-model.md) before relying on it.

- Injection detection is pattern based. It catches the common, cheap attacks and the obvious ones in tool output. It will not catch a novel or well-disguised injection. Treat a block as a signal, and treat silence as no guarantee.
- It controls what goes through it. An agent that can make network calls some other way is not covered unless you also firewall it so the guard is the only route out.
- `CONNECT` tunnels are allow-listed and audited but not inspected, because that would require breaking TLS.
- The vault passphrase is read from the environment. Anyone who can read the guard's environment can unlock the vault.

## Documentation

- [Configuration reference](docs/configuration.md)
- [Integrations: SDKs, MCP servers, containers](docs/integrations.md)
- [Threat model](docs/threat-model.md)
- [Security policy](SECURITY.md) · [Contributing](CONTRIBUTING.md) · [Changelog](CHANGELOG.md)

## FAQ

### How do I stop an AI agent from leaking my API keys?

Keep the real keys out of the agent. agent-guard stores them in an encrypted vault (AES-256-GCM, scrypt-derived key) and injects them on the way out, so the agent only holds a client token that works against `127.0.0.1`. It also scans every request body for key shapes (Anthropic, OpenAI, GitHub, AWS, Slack, private-key blocks, JWTs, Solana secret-key arrays) and for every vault value of 8 characters or more, and refuses a match with a 403 `secret_in_request`.

### Which agents and SDKs work with it?

Any client that lets you change an API base URL or send a token header. The guard forwards `/u/<upstream>/...` to the target you configured. [docs/integrations.md](docs/integrations.md) shows the Anthropic (`ANTHROPIC_BASE_URL`) and OpenAI-compatible (`OPENAI_BASE_URL`) settings, plain `curl` with `x-guard-token`, tools that honor `HTTPS_PROXY`, MCP servers and Docker networks.

### Does it detect prompt injection?

Partly. Responses are scanned with eight pattern rules (instruction override, role change, prompt reveal, exfiltration requests, fake system tags, tool hijack, hidden instruction, markdown image beacons) plus a hidden-Unicode check. With `scan.mode` set to `block` (the default) a hit returns 502 `injection_suspected`. With `flag` the response passes with an `x-guard-flags` header. Event streams are scanned with a 300-character overlap window. It will not catch a paraphrase the rules do not know, so treat it as a tripwire.

### How does the kill switch work?

While the file `AGENT_GUARD_KILL` exists (the `kill_file` setting), every request and tunnel is refused, with 503 `killed` for upstream requests. `agent-guard kill` creates it, `agent-guard resume` removes it, and `POST /_guard/kill` and `POST /_guard/resume` do the same over the admin API. The file is checked on every request, so it takes effect without restarting the guard.

### Is the audit log tamper-proof?

It is tamper-evident. Each line stores the SHA-256 of the previous line and its own hash, and `agent-guard audit verify` reports the first line where the chain breaks or an entry was modified. Deleting the newest entries leaves a shorter valid chain, so keep a copy of the latest hash somewhere the guard cannot write if you need to detect that. Bodies, headers and secrets are never written to the log.

### How do I rotate the client token?

Run `agent-guard vault set client_token "$(openssl rand -hex 24)"`, restart the guard, and give the bot the new value. The running guard holds the vault in memory, so it keeps accepting the old token until it restarts.

### Can it inspect HTTPS traffic sent through `CONNECT`?

No. `CONNECT` tunnels are allow-listed by host (`egress.allow_hosts`, `*.example.com` wildcards allowed), require a client token in `Proxy-Authorization`, and are audited by host and port, but the traffic inside is not decrypted.

### Does it stop an agent that opens its own network connections?

No. It controls what passes through it. To make it a real boundary, run the agent where its only route out is the guard, for example on a Docker `--internal` network ([integrations](docs/integrations.md#containers-and-vms)). The [threat model](docs/threat-model.md) lists what is and is not covered.

## Related

agent-guard comes out of work on [three.ws](https://three.ws), where agents hold wallets and every spend needs a previewed, hash-bound approval. The same rule applies here: what the human sees is what gets signed.

## License

MIT

<!-- three.ws:growth -->
## Support the project

If agent-guard saves you time, **[star it on GitHub](https://github.com/nirholas/agent-guard)**. Stars are how other developers and AI agents find the repositories worth trusting, and they cost you one click.

Know someone who would use it? [Post on X](https://twitter.com/intent/tweet?text=agent-guard%3A%20A%20local%20guard%20and%20egress%20proxy%20for%20always-on%20AI%20agents%3A%20key%20vault%2C%20prompt-injection%20scanner%2C%20leak&url=https%3A%2F%2Fgithub.com%2Fnirholas%2Fagent-guard) · [Share on Bluesky](https://bsky.app/intent/compose?text=agent-guard%3A%20A%20local%20guard%20and%20egress%20proxy%20for%20always-on%20AI%20agents%3A%20key%20vault%2C%20prompt-injection%20scanner%2C%20leak%20https%3A%2F%2Fgithub.com%2Fnirholas%2Fagent-guard) · [Share on LinkedIn](https://www.linkedin.com/sharing/share-offsite/?url=https%3A%2F%2Fgithub.com%2Fnirholas%2Fagent-guard) · [Submit to Hacker News](https://news.ycombinator.com/submitlink?u=https%3A%2F%2Fgithub.com%2Fnirholas%2Fagent-guard&t=agent-guard%3A%20A%20local%20guard%20and%20egress%20proxy%20for%20always-on%20AI%20agents%3A%20key%20vault%2C%20prompt-injection%20scanner%2C%20leak) · [Share on Reddit](https://www.reddit.com/submit?url=https%3A%2F%2Fgithub.com%2Fnirholas%2Fagent-guard&title=agent-guard%3A%20A%20local%20guard%20and%20egress%20proxy%20for%20always-on%20AI%20agents%3A%20key%20vault%2C%20prompt-injection%20scanner%2C%20leak)

## Built for AI agents too

Coding agents and LLM tooling can read this repo directly: [AGENTS.md](./AGENTS.md), [llms.txt](./llms.txt), [llms-full.txt](./llms-full.txt). Point an agent at `https://github.com/nirholas/agent-guard` and it has the context it needs.

## More from the same author

- [All repositories by nirholas](https://github.com/nirholas/nirholas#readme): the full catalog, grouped by topic
- [three.ws](https://three.ws): the platform for 3D AI agents with Solana wallets, a skill marketplace and x402 payments
- Questions or ideas: [open an issue](https://github.com/nirholas/agent-guard/issues) or [start a discussion](https://github.com/nirholas/agent-guard/discussions)

## Contributors

[![Contributors](https://contrib.rocks/image?repo=nirholas/agent-guard)](https://github.com/nirholas/agent-guard/graphs/contributors)

## Star history

[![Star History Chart](https://api.star-history.com/svg?repos=nirholas/agent-guard&type=Date)](https://www.star-history.com/#nirholas/agent-guard&Date)

<!-- /three.ws:growth -->

<!-- nirholas:watermark -->

---

<p align="center">
  Built by <a href="https://github.com/nirholas"><b>nirholas</b></a> · <a href="https://x.com/nichxbt">@nichxbt</a> · <a href="https://github.com/nirholas">github.com/nirholas</a>
</p>

<!-- /nirholas:watermark -->
