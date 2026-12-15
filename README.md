<p align="center">
  <picture>
    <source media="(max-width: 500px)" srcset="docs/assets/hero-mobile.svg" />
    <img src="docs/assets/hero.svg" alt="Chio: a post-quantum kernel for agentic computing. Research preview." width="900" />
  </picture>
</p>

<p align="center">
  <strong>A post-quantum kernel for agentic computing.</strong><br>
  Research preview.
</p>

<p align="center">
  <a href="https://www.chio.computer/docs">Docs</a>&nbsp;&nbsp;&middot;&nbsp;&nbsp;
  <a href="https://www.chio.computer/docs/reference/ietf-draft">Internet-Draft</a>&nbsp;&nbsp;&middot;&nbsp;&nbsp;
  <a href="https://www.chio.computer/whitepaper">White paper</a>&nbsp;&nbsp;&middot;&nbsp;&nbsp;
  <a href="spec/PROTOCOL.md">Specification</a>
</p>

<br>

> In agentic computing, the program is no longer an input to the computer. It is an output of it.
>
> Swarms of agents compose their plans as they run, across every organization that joins the work. Chio is a kernel for programs no one has written yet.

## What Chio is

A kernel mediates the exercise of delegated authority over its resources and records every decision it makes. Chio applies that idea to computation whose participants, dependencies and commitments appear while it runs.

- **Complete mediation.** No effect reaches the world except through a call the kernel has admitted. Admission precedes execution, and every failure is a refusal.
- **Monotone authority.** Capabilities attenuate as they are delegated. A child can hold less than its parent, never more, however deep the swarm grows.
- **Reserved spend.** Budget is a resource the kernel holds before work is dispatched and releases only against evidence. No agent can spend what was not set aside for it.
- **Decisions as evidence.** Every admission and every refusal becomes a signed receipt, verifiable offline by anyone who holds the signer's key.
- **Bounded judgment.** A pinned decision model can judge a call inside the kernel, but only among the actions policy admits. Its identity and verdict are written into the receipt.
- **Sovereign kernels.** Organizations meet through treaties, never through a shared root of authority. Each keeps its own kernel, keys and policy, and decides for itself what foreign work it admits.
- **Durable signatures.** Every decision is signed with ML-DSA-87, so the record stays binding after today's signatures can be forged.

The protocol is specified as an Internet-Draft, [draft-whelan-chio-protocol](https://www.chio.computer/docs/reference/ietf-draft). The white paper, [A Peer-to-Peer Economy of Verifiable Work](https://www.chio.computer/whitepaper), covers work commitments, settlement and their preservation properties.

<p align="center">
  <picture>
    <source media="(max-width: 500px)" srcset="docs/assets/kernel-boundary-mobile.svg" />
    <img src="docs/assets/kernel-boundary.svg" alt="Two swarms under two kernels, joined by a treaty. Each kernel admits its own swarm's calls through an adapter, signs each decision and commits it to a checkpoint." width="900" />
  </picture>
</p>

## Try it

```sh
curl -fsSL https://www.chio.computer/install.sh | sh   # installs the chio binary
chio init hello-chio                                     # scaffolds a governed demo project
```

The scaffolded project contains a policy, a tool server and a demo runner. Its README walks through one admitted call, one refused call and the resulting receipt. Enforced launch runs on a supported Linux host. To build from source instead, run `cargo install --locked --path crates/products/chio-cli`.

Kernel keys are per-role seed files:

```sh
chio key generate --role receipt --out ./keys/receipt.seed
```

The [quickstart](https://www.chio.computer/docs/quickstart) and [guides](https://www.chio.computer/docs) cover the rest.

## Repository

| Path | Contents |
| --- | --- |
| [`crates/`](crates) | The Rust workspace: kernel, protocol adapters, economy, guards, security and the `chio` CLI |
| [`sdks/`](sdks) | Client SDKs: TypeScript, Python, Go, Swift, JVM, .NET and C++ |
| [`spec/`](spec) | The normative protocol specification |
| [`formal/`](formal) | Formal models and proofs |
| [`contracts/`](contracts) | Settlement contracts |
| [`examples/`](examples) | Runnable examples |
| [`docs/`](docs) | Architecture, operations and research notes |

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md). Chio is licensed under [Apache-2.0](LICENSE).
