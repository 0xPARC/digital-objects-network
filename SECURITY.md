# Security Policy

The Digital Objects Network is pre-1.0 software. The network runs as a testnet anchored to Ethereum Sepolia: objects on it have no monetary value, and the testnet may be reset. Soundness and privacy bugs are still treated as serious, because the same code is intended to anchor a production network.

## Reporting a vulnerability

Do not report security vulnerabilities in public issues, pull requests, or discussions.

Report privately through GitHub: [open a security advisory](https://github.com/0xPARC/digital-objects-network/security/advisories/new) (Security tab, then "Report a vulnerability").

Please include:

- the affected component and version (`dobj --version`, or a commit hash for source builds)
- steps to reproduce, or a proof of concept
- which guarantee below it breaks, and under which deployment

We will confirm the report, work with you on a fix, and publish a GitHub security advisory crediting you unless you prefer otherwise. Please keep the details private until a fixed release is available.

## Supported versions

Only the latest [release](https://github.com/0xPARC/digital-objects-network/releases) receives security fixes. `dobj update` installs it.

## Scope

The network's guarantees and the trust each deployment places in hosted services are described in [Architecture](docs/src/architecture.md). A vulnerability is anything that breaks a guarantee while the deployment's trust assumptions hold. Examples:

- **Integrity:** the driver accepts an object whose history does not follow its code. This includes soundness bugs in txlib, in the constraints the SDK generates from plugin scripts, in the intro pods, and in the shrink wrapper.
- **No double spend:** a synchronizer running this code derives, from correct blob data, a state in which a commitment is consumed twice or a consumed commitment is reported live.
- **Privacy:** object contents or private witnesses reach the chain, the relayer, the synchronizer, or the archiver.
- **Archived history:** a synchronizer accepts archiver data that does not match the blob commitments in Ethereum block headers.
- **Local daemon access:** a remote website, a DNS-rebinding domain, or a non-loopback host can call the dobjd HTTP or MCP API.
- **Untrusted input:** a plugin (`.pexe`), object file, blob payload, or service response leads to code execution on the host, or to file access outside the dobj home directory (`~/.dobj`, or `$DOBJ_HOME`).
- **Shipped plugins:** a plugin in this repository (under `examples/`) lets a prover produce outputs its rules are meant to forbid.
- **Install and update:** `install.sh`, `install.ps1`, `dobj update`, or the release workflows let a third party substitute the binaries a user installs.

Bugs in [POD2](https://github.com/0xPARC/pod2) that affect this network can be reported here; we will coordinate with the POD2 maintainers.

## Not vulnerabilities

These follow from the documented trust model:

- A synchronizer misreporting which objects are live or consumed to a driver configured to use it. Drivers that use a hosted synchronizer trust it for consistency.
- A relayer dropping, delaying, or refusing updates.
- An archiver being unavailable.
- Local software, including a frontend served from a loopback origin, reading objects or running actions through dobjd. Local frontends are trusted by design; see [dobjd's web UI documentation](services/dobjd/README.md#web-ui).
- Loss of an object whose file was deleted. The driver holds the only copy of an object's contents.
- Testnet resets and loss of testnet state.

## Testing

The hosted synchronizer, relayer, and archiver listed in [Testnet](docs/src/testnet.md) are shared by all testnet users. Reproduce issues locally where possible: `just dev-local` runs the full stack against a local anvil devnet (see [the beacon-shim README](devtools/beacon-shim/README.md)). Do not run load or denial-of-service tests against the hosted endpoints.
