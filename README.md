<!-- START doctoc generated TOC please keep comment here to allow auto update -->
<!-- DON'T EDIT THIS SECTION, INSTEAD RE-RUN doctoc TO UPDATE -->
# Table of Contents

- [Introduction](#introduction)
- [Features](#features)
- [Structure](#structure)
- [Installing, Testing, Benchmarks](#installing-testing-benchmarks)
  - [Building](#building)
  - [Running Tests](#running-tests)
  - [Documentation](#documentation)
  - [Benchmarks](#benchmarks)
    - [Criterion](#criterion)
    - [Detailed Metrics (total message sizes sent and received)](#detailed-metrics-total-message-sizes-sent-and-received)
  - [Examples](#examples)
- [Crates structure](#crates-structure)
  - [Protocols](#protocols)
  - [Primitives](#primitives)
  - [E2E Security](#e2e-security)
- [Security](#security)
- [Security Audit](#security-audit)
- [Summary of Changes After the Security Audit](#summary-of-changes-after-the-security-audit)
  - [Setup Messages](#setup-messages)
  - [Message Serialization](#message-serialization)
- [Contributing](#contributing)
- [Reach out to us](#reach-out-to-us)

<!-- END doctoc generated TOC please keep comment here to allow auto update -->

## Introduction
DKLs23 is a high-performance threshold ECDSA signing protocol with dynamic quorum management.

This is a production-ready, audited implementation that powers the [Silent Shard SDK](https://silencelaboratories.com/silent-shard) and has undergone a comprehensive [security audit](./docs/ToB-SilenceLaboratories_2024.04.10.pdf) by Trail of Bits.

## Features

- Distributed Key Generation (DKG)
- Distributed Signature Generation (DSG)
- Pre-signing with
    [single-use security requirements](#presignature-security-considerations)
- Key refresh
- Import a singleton key and distribute it among parties
- Export a threshold key to a singleton one
- Quorum Change: change dynamically the set of participants adding or removing
- Migration: Migrate from compatible curve protocols like: GG** or CMP to DKLs23

## Structure
The repository is structured as follows:

```
crates/
├── msg-relay/           # Message relay crate
└── dkls-metrics/        # Metrics crate
docs/                    # Audit reports and whitepapers
examples/                # Examples (keygen, sign, refresh)
scripts/                 # Utility scripts
src/
├── keygen/              # Key generation module
├── proto/               # Protocol definitions
├── setup/               # Setup module
├── sign/                # Signing module
├── key_export.rs        # Key export functionality
├── key_import.rs        # Key import functionality
├── lib.rs               # Library entry point
├── pairs.rs             # Key pairs functionality
├── proto.rs             # Protocol implementation
└── setup.rs             # Setup implementation
```

## Installing, Testing, Benchmarks
### Building
```bash
cargo build
```
### Running Tests
```bash
cargo test
```

 ### Documentation
 Rustdoc reference is published here:

https://dkls23.silencelaboratories.com/docs/dkls23/

### Benchmarks
Up-to-date benchmarks can be found here:

https://dkls23.silencelaboratories.com/

#### Criterion
```bash
cd crates/dkls-metrics/benches
cargo bench
```
#### Detailed Metrics (total message sizes sent and received)
```bash
cargo run -p dkls-metrics -r -- dkg --n 3 --t 2 --dsg
```
### Examples
Under <a href="./examples/">`/examples/`</a> directory there are examples on how to perform keygen, sign and refresh.

Running the examples:
```bash
cargo run --example keygen
cargo run --example sign
cargo run --example refresh
```

##  Crates structure

### Protocols

<table>
  <tr>
    <td><b> Name </b></td>
    <td><b> Reference </b></td>
    <td><b> Code </b></td>
    <td><b> Audited </b></td>

  </tr>
  <tr>
    <td>DKG</td>
    <td><a href="https://eprint.iacr.org/2022/374.pdf">paper</a></td>
    <td><a href="./src/keygen/dkg.rs">code</a></td>
    <td>Yes</td>

  </tr>
  <tr>
    <td>DSG</td>
    <td><a href="https://eprint.iacr.org/2023/765.pdf">paper</a></td>
    <td><a href="./src/sign/dsg.rs">code</a></td>
    <td>Yes</td>

  </tr>
  <tr>
    <td>Refresh</td>
    <td>-</td>
    <td><a href="./src/keygen/key_refresh.rs">code</a></td>
    <td>Yes</td>

  </tr>
  <tr>
    <td>Import</td>
    <td>-</td>
    <td><a href="./src/key_import.rs">code</a></td>
    <td>No</td>

  </tr>
  <tr>
    <td>Export</td>
    <td>-</td>
    <td><a href="./src/key_export.rs">code</a></td>
    <td>No</td>

  </tr>
<tr>
    <td>Quorum Change</td>
    <td><a href="https://github.com/silence-laboratories/dkls23/blob/core-after-audit/docs/dwtss.pdf">reference</a></td>
    <td><a href="./src/keygen/quorum_change.rs">code</a></td>
    <td>No</td>

  </tr>
<tr>
    <td>Migration</td>
    <td>reference</td>
    <td><a href="./src/keygen/migration.rs">code</a></td>
    <td>No</td>

  </tr>

</table>


### Primitives

<table>
  <tr>
    <td><b> Name </b></td>
    <td><b> Reference </b></td>
    <td><b> Code </b></td>
    <td><b> Audited </b></td>

  </tr>
  <tr>
    <td>1-2 OT</td>
    <td><a href="https://eprint.iacr.org/2019/706.pdf">paper</a></td>
    <td><a href="https://github.com/silence-laboratories/sl-crypto/blob/main/crates/sl-oblivious/src/endemic_ot.rs">code</a></td>
    <td>Yes</td>

  </tr>
  <tr>
    <td>Base OT</td>
    <td><a href="https://eprint.iacr.org/2015/546.pdf">paper</a></td>
    <td><a href="https://github.com/silence-laboratories/sl-crypto/blob/main/crates/sl-oblivious/src/soft_spoken/soft_spoken_ot.rs">code</a></td>
    <td>Yes</td>

</tr>
  <tr>
    <td>Extended OT</td>
    <td><a href="https://eprint.iacr.org/2022/192.pdf">paper</a></td>
    <td><a href="https://github.com/silence-laboratories/sl-crypto/tree/main/crates/sl-oblivious/src/soft_spoken">code</a></td>
    <td>Yes</td>

</tr>
  <tr>
    <td>Polynomial Arithmetics</td>
    <td>-</td>
    <td><a href="https://github.com/silence-laboratories/sl-crypto/blob/main/crates/sl-mpc-mate/src/math.rs">code</a></td>
    <td>Yes</td>
</tr>
 <tr>
    <td>Matrix Arithmetics</td>
    <td>-</td>
    <td><a href="https://github.com/silence-laboratories/sl-crypto/blob/main/crates/sl-mpc-mate/src/matrix.rs
">code</a></td>
    <td>Yes</td>
</tr>
<tr>
    <td>Verifiable Encryption</td>
    <td><a href="https://eprint.iacr.org/2019/706.pdf](https://eprint.iacr.org/1999/008">paper</a></td>
    <td><a href="https://github.com/silence-laboratories/sl-crypto/tree/main/crates/sl-verifiable-enc">code</a></td>
    <td>WIP</td>

  </tr>
</table>

### E2E Security

<table>
  <tr>
    <td><b> Name </b></td>
    <td><b> Code </b></td>
    <td><b> Audited </b></td>

  </tr>
  <tr>
    <td>Key Agreement: x25519+Curve25519</td>
    <td><a href="https://github.com/silence-laboratories/dkls23/blob/core-after-audit/src/proto/scheme.rs">code</a></td>
    <td>Yes</td>

  </tr>
  <tr>
    <td>Authenticated Encryption: ChaCha20Poly1305</td>
    <td><a href="https://github.com/silence-laboratories/dkls23/blob/core-after-audit/src/proto/encrypted.rs">code</a></td>
    <td>Yes</td>

</tr>
  <tr>
    <td>Sender authenticity: EdDSA+Curve25519</td>
    <td><a href="https://github.com/silence-laboratories/dkls23/blob/core-after-audit/src/proto/signed.rs">code</a></td>
    <td>Yes</td>

</tr>

</table>

Sender authenticity is provided only when the setup messages are configured with a real signature scheme. The default setup types disable it; see [Message Authentication and Setup Types](#message-authentication-and-setup-types).

## Security

### Randomness and Seed Security Considerations

The library uses `ChaCha20Rng` initialized with a caller-provided `Seed` to generate cryptographic randomness.

**Each participating party MUST independently generate a fresh, cryptographically secure random seed for every protocol execution.**

The caller MUST ensure that:

- Seeds are generated using a cryptographically secure random number generator (CSPRNG).
- Seeds are never reused, including across different protocols, failed executions, or retries.
- Seeds are kept confidential and never shared between parties.
- Application restarts or state rollback do not cause seed reuse.

Seed reuse, predictability, or disclosure may compromise protocol security and lead to private key leakage.

The library does not enforce these requirements. The caller is responsible for secure seed generation and management.

### PreSignature Security Considerations

The DKLs23 protocol supports separating the signing process into two phases: pre-signing and signing. This allows computationally expensive operations to be performed before the message to be signed is known.

However, using pre-signatures introduces additional security requirements that must be enforced by the application integrating this library.

#### Critical Security Warning

**A `PreSign` MUST NEVER be used more than once.**

Reusing a pre-signature across multiple signing executions may lead to the leakage or complete recovery of the underlying private signing key, compromising the security of the entire threshold signature scheme.

This restriction applies even if:

- The same message is being signed.
- The previous signing attempt failed or was aborted.
- The signing session timed out.
- No valid signature was produced.
- The application crashed during signing.

Once a pre-signature has been allocated to a signing execution, it MUST be considered permanently consumed.

#### PreSignature Lifecycle

The application MUST enforce a strictly one-time lifecycle for each pre-signature:

`Generated → Available → Consumed → Destroyed`

The transition from `Available` to `Consumed` MUST be atomic and irreversible, and must occur **before** initiating the signing protocol.

A consumed pre-signature MUST NEVER transition back to the available state.

#### Application-Level Requirements

Applications integrating this library MUST ensure the following:

- **Unique identification:** Assign a unique identifier to each logical pre-signature and maintain its consumption state.
- **Atomic consumption:** Prevent multiple threads, processes, or distributed application instances from consuming the same pre-signature.
- **Persistent state:** Persist consumption state before initiating the signing protocol to prevent reuse after application crashes or restarts.
- **Rollback protection:** Ensure that restoring database snapshots, backups, or previous application states cannot make consumed pre-signatures available again.
- **Failure handling:** Permanently discard pre-signatures associated with failed, aborted, or timed-out signing sessions.
- **Retry handling:** Always generate or allocate a fresh pre-signature when retrying a signing operation.
- **Session binding:** Ensure that all participating parties use their corresponding pre-signature shares within the same signing session.
- **Secure storage:** Protect pre-signature material against unauthorized access, copying, modification, and disclosure.
- **Secure disposal:** Remove consumed pre-signature material when it is no longer required, while preserving sufficient consumption metadata to prevent reuse.

#### Crash Recovery

If the application cannot reliably determine whether a pre-signature has already been used, it MUST treat that pre-signature as consumed and permanently discard it.

When recovering from a backup or restoring application state, all pre-signatures whose consumption status cannot be independently verified MUST be invalidated.

#### Responsibility

The application integrating this library is responsible for enforcing the one-time usage of pre-signatures across all signing sessions, application instances, and persistent storage systems.

Language-level ownership guarantees alone are insufficient to prevent reuse through serialization, duplication, distributed execution, or state rollback.

**When in doubt, discard the pre-signature and generate a new one.** The computational cost of generating a new pre-signature is negligible compared to the consequences of compromising the private signing key.

### Identifiable Abort and Malicious Party Handling

The `AbortProtocolAndBanParty(party_id)` error indicates a malicious protocol violation detected during the SoftSpokenOT extension protocol.

**Ignoring this error or continuing protocol executions with the identified party may lead to gradual leakage and eventual recovery of private key material.**

Upon receiving this error, the application MUST:

- Immediately abort the current protocol execution.
- Ban the identified malicious party.
- Immediately terminate all concurrent signing and pre-signing sessions involving the same key share and the malicious party.
- Prevent new protocol executions involving the affected key share and the banned party, including automatic retries.
- Enforce the ban across all application instances and persist it across restarts.
- Register the event as a security incident and notify the appropriate security personnel.

The application MUST ensure that no further protocol messages are generated or transmitted within the affected sessions after the ban is enforced.

The ban MUST be associated with the authenticated party identity, not merely its session-specific index.

#### Recovery and Party Reinstatement

Signing with the banned party MUST NOT resume until:

- A manual security investigation has been completed and the party has been explicitly approved for reinstatement.
- The Key Refresh (`key_refresh`) protocol has been successfully completed to renew the BaseOT seeds.

All pre-signatures associated with the previous key share MUST be discarded.

If private key compromise cannot be ruled out, Key Refresh alone is insufficient, and a new signing key MUST be generated.

The integrating application is responsible for enforcing these security requirements. The library does not manage application-wide session cancellation, persistent party bans, or party reinstatement.

### Message Authentication and Setup Types

Every setup message type is generic over a signing key, a verifying key and a signature type. Broadcast and abort messages are authenticated with this signature scheme. The parties' X25519 encryption keys, which protect all peer-to-peer messages, are exchanged in these broadcast messages, so the security of the peer-to-peer channels depends on it as well.

**The default type parameters `NoSigningKey`, `NoVerifyingKey` and `NoSignature` disable message authentication.** All examples and tests use them. With these types, anyone who can modify messages in transit, including the message relay, can replace the parties' encryption keys during key generation, read and re-encrypt all peer-to-peer messages, and learn every key share and the private key. TLS between a party and the relay does not prevent this, because the relay itself is the attacker.

Applications integrating this library MUST either:

- **Use a real signature scheme** (for example Ed25519), with a distinct signing key per party and the verifying keys of all parties distributed over an authenticated channel before the protocol starts; or
- **Use the `No*` types only** if every pair of parties is connected by a mutually authenticated end-to-end channel that the relay cannot read or modify.

The library does not enforce this choice. Using the default types over an untrusted relay or network voids the security of all protocols in this library.

### Message Delivery, Timeouts and Relay Requirements

Protocol messages are addressed by a message ID derived from the instance ID, the sender's and receiver's verifying keys, and the message tag. These values are not secret, so any party that can publish to the relay can compute the ID of any message in a session.

If a message with a valid ID but invalid content (wrong size, invalid signature or failed decryption) reaches a party before the genuine one, the library discards it and keeps waiting for that ID. It does not ask the relay for the ID again. The protocol functions have no local deadline.

**A relay that keeps only the first message published under an ID (as the bundled relays do) never delivers the genuine message in this case, and the session waits until the relay or the caller gives up.**

With real message signing keys this affects liveness only: a forged message is rejected by signature or authenticated-encryption checks and is never used in the computation. With the unauthenticated `NoSigningKey` / `NoVerifyingKey` setup types, broadcast messages are not authenticated, and a forged message of the correct size is accepted as genuine (see [Message Authentication and Setup Types](#message-authentication-and-setup-types)).

Applications integrating this library MUST:

- **Bound every protocol execution with a timeout**, for example `tokio::time::timeout(duration, keygen::run(setup, seed, relay))`. The message TTL in the setup limits how long the relay keeps a message, not how long a party waits for it.
- **Treat a timeout as a failed execution.** Dropping the protocol future is safe. A retry MUST use a fresh seed and, for signing, a fresh pre-signature (see the sections above).
- **Restrict who can publish to the relay**, by authenticating connections or by verifying the sender of each message before storing it, so that only session participants can publish under the session's message IDs.

The library does not enforce timeouts or relay access control. These are the responsibility of the integrating application and of the relay implementation.

### Key Export Authorization

`export_keyshare` encrypts a party's secret share to a receiver's public key. Once the receiver has threshold-many shares, it learns the full private key.

The library does not decide who may receive an export. Before exporting, each party MUST verify that the receiver key belongs to an authorized recipient and that the export was approved by the policy that governs the key.

Export messages are encrypted but not signed. The receiver verifies every share against the public shares stored in its own key share and fails the export with `KeyExportError::InvalidMessage` if any share does not match, has an out-of-range or repeated party id, or cannot be decrypted. Anyone who can publish to the relay can submit a message to an export slot, so such a failure is not proof that a particular party misbehaved.

### Memory Hygiene

The library wipes the following secret material when it is no longer needed:

- `Keyshare` and `KeyshareForRefresh` (zeroized on drop).
- Partial signatures produced during signing.
- Received encrypted protocol messages, after decryption.
- X25519 secret keys and the derived message encryption keys.
- Intermediate secret values of key generation, key refresh, quorum change and signing: secret shares and additive shares, nonce shares, MtA inputs and outputs, and the pre-signature components before encoding.
- The secret shares collected by `receive_keyshares`.

The following secret material is **not** wiped and may remain in freed memory after a protocol execution:

- The caller-provided `Seed` and the RNG state derived from it, from which all secrets of that execution can be regenerated.
- The non-constant coefficients of the secret polynomial in key generation, key refresh and quorum change. The polynomial type does not support zeroization; only its constant term is wiped.
- `PreSign` values. `PreSign` implements `Zeroize`, but is `Copy` and is not wiped automatically on drop.
- The private key returned by `receive_keyshares`, which belongs to the caller.

Even where the library wipes a value, Rust does not guarantee that no other copies exist on the stack, in registers or in reallocated buffers. Zeroization limits the time secret material stays in memory; it does not make it inaccessible.

#### Threat Model

Protection against an attacker who can read the memory of the process (core dumps, swap, hibernation files, memory disclosure bugs, debuggers) is outside the security goals of this library. Such an attacker can read the `Keyshare` itself, which stays in memory for as long as the application uses it. Wiping short-lived intermediate values reduces how long secret material stays in memory, but does not remove this exposure.

#### Application-Level Requirements

Applications that handle key shares SHOULD:

- Disable core dumps for processes that hold key shares (e.g. `RLIMIT_CORE = 0`, `prctl(PR_SET_DUMPABLE, 0)` on Linux).
- Use encrypted swap or no swap, or lock the relevant memory with `mlock`.
- Run protocol executions in a dedicated, isolated process with no untrusted code.
- Wrap seeds, exported private keys and serialized key material in `zeroize::Zeroizing` and wipe them after use.
- Use an HSM or a trusted execution environment where the deployment requires protection against memory disclosure.

### Vulnerability Reporting
If you discover a vulnerability, please follow the instructions in [SECURITY](SECURITY.md).

## Security Audit

Trail of Bits has performed a security audit in February, 2024 on the following commits:
- `1510c2fafe3c` from the [dkls23](https://github.com/silence-laboratories/dkls23/commit/1510c2fafe3cd6866581ce3e2c43c565561b929b) repository.
- `a6b014722a29` from the [sl-crypto](https://github.com/silence-laboratories/sl-crypto/commit/a6b014722a29027d813bcb58720412da68f63d07) repository.

The report is available here:
- [Security Assessment Report: Silent Shard - Trail of Bits, Feb 2024](./docs/ToB-SilenceLaboratories_2024.04.10.pdf).

## Summary of Changes After the Security Audit

### Setup Messages

The `run()` functions are now generic over the setup message type. All
setup message types must implement the trait `ProtocolParticipant`,
which contains associated types that define how to sign and verify
broadcast messages.

`ProtocolParticipant::MessageVerifier` is also used as a unique party
identifier. We use the identifier of the sender and receiver, if any,
to create a unique ID for each message. It is impossible to "parse" an
ID of the messages, but each party is able to calculate the ID of all
messages in a protocol.

### Message Serialization

We implemented what we call zero-copy message serialization. We
redefined all messages sent between parties and their components to be
arrays of bytes or structures of arrays of bytes. This transformation
allows us to safely cast a slice of bytes into a reference to some
message structure if the sizes are equal.

This allows us to implement in-place message construction. We allocate
a memory buffer of an appropriate size, take a mutable reference to
some message structure, and pass it to a message constructor. Then we
calculate the message signature or encrypt the message in place
without any extra memory copying.

This provides not only memory efficiency but also more secure code
because we have exactly one copy of secret material in memory and
overwrite it with in-place encryption.

Key share representation also uses the same technique. We allocate a
memory buffer for the key share at the beginning of the key generation
execution and fill it piece by piece. This allows us to avoid extra
memory copies.

### Abstract networking layer

The `run()` function is also generic over the so-called `relay`. The
relay allows a party to send and receive messages. A message does not
contain explicit receiver-id or sender-id fields. A party does not
send a message to one or more receivers. We say that the party
publishes a message. Also, the party asks for a set of messages
"published" by other parties.

This "pull" pattern works better when some parties can't directly
communicate with each other, and an additional intermediate service is
required to facilitate message exchange.

If you have a two-party protocol, and the parties are connected by a two-way
communication channel, then implementation of `Relay` could simply
drop ask messages.

There is a function `message_receivers()` that allows you to build a message
map.  This map will allow you to implement traditional message routing
with sender-id and receiver-id fields.

## Contributing

Please refer to [CONTRIBUTING](CONTRIBUTING.md).

## Reach out to us
Don't hesitate to contact us if you need any assistance.

info@silencelaboratories.com
security@silencelaboratories.com

**Happy signing!**
