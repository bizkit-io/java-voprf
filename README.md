# voprf

A Kotlin implementation of the verifiable oblivious pseudorandom function (VOPRF) from [RFC 9497](https://www.rfc-editor.org/rfc/rfc9497), with the ristretto255-SHA512 and P384-SHA384 suites. It runs on the JVM (Java 11 or later) and on Android.

It implements:

- The VOPRF mode (`0x01`) for both roles, in both suites:
  - Client: blind, verify a batch proof, finalize.
  - Server: key generation, DeriveKeyPair, BlindEvaluate with a batch DLEQ proof, Evaluate.
- The ristretto255 group from [RFC 9496](https://www.rfc-editor.org/rfc/rfc9496).
- The P-384 group, with the `P384_XMD:SHA-384_SSWU_RO_` hash-to-curve suite from [RFC 9380](https://www.rfc-editor.org/rfc/rfc9380).
- `expand_message_xmd` with SHA-512 and SHA-384 from RFC 9380.

Field arithmetic uses Bouncy Castle's Curve25519 and P-384 implementations.

## Installation

```kotlin
dependencies {
  implementation("io.bizkit:voprf:0.1.0")
}
```

## Usage

Each suite has its own package with the same class names, so the import selects the suite:

| Suite | Package |
|---|---|
| ristretto255-SHA512 | `io.bizkit.voprf.ristretto255` |
| P384-SHA384 | `io.bizkit.voprf.p384` |

`VoprfException` is shared and is always in `io.bizkit.voprf`.

```kotlin
// Server
val keyPair = VoprfServer.generateKeyPair()

// Client: blind the inputs and send the blinded elements to the server.
val blinded = inputs.map { VoprfClient.blind(it) }
val request = blinded.map { it.blindedElement.encode() }

// Server: evaluate the whole batch with one proof.
val evaluation = VoprfServer.blindEvaluate(keyPair, request.map { Element.decode(it)!! })

// Client: verify the proof and unblind. Throws VoprfException if the proof does not verify.
val outputs = VoprfClient.finalize(blinded, evaluation.evaluatedElements, evaluation.proof, keyPair.publicKey)
```

Elements, scalars and proofs have fixed-size encodings. The decoders return `null` for invalid input.

| | Functions | ristretto255-SHA512 | P384-SHA384 |
|---|---|---|---|
| Element | `Element.encode()`, `Element.decode()` | 32 bytes | 49 bytes, compressed SEC1 |
| Scalar | `Scalar.toBytes()`, `Scalar.fromCanonicalBytes()` | 32 bytes, little-endian | 48 bytes, big-endian |
| Proof | `Proof.encode()`, `Proof.decode()` | 64 bytes | 96 bytes |
| Output | | 64 bytes | 48 bytes |

## Security notes

- In the ristretto255 suite, group operations avoid secret-dependent branches: scalar multiplication, encoding, decoding and hash-to-group all do the same work for every input.
- In the P-384 suite, scalar multiplication and hash-to-curve do the same sequence of field operations for every input, but Bouncy Castle's P-384 field arithmetic has data-dependent branches for carries. Its timing protection is therefore weaker than that of the ristretto255 suite.
- Scalar arithmetic modulo the group order uses `BigInteger`, which is not constant time. Inverting the blind is masked with a random factor. The server's proof scalar `s = r - c·k` is not masked.
- The JVM gives no hard constant-time guarantees in general.
- `VoprfClient.finalize` returns nothing unless the batch proof verifies for every element.

## Testing

```sh
./gradlew test
```

The tests use:

- The RFC 9380, RFC 9496 and RFC 9497 test vectors.
- For ristretto255, cross-check fixtures generated with [`@noble/curves`](https://github.com/paulmillr/noble-curves) 2.4.0.
- For P-384, cross-checks against Bouncy Castle's own curve implementation.

## Publishing

The build publishes to Maven Central with [gradle-maven-publish-plugin](https://github.com/vanniktech/gradle-maven-publish-plugin). Publications are signed only when a signing key is configured, so `./gradlew publishToMavenLocal` works without one.

To publish, set these Gradle properties, for example in `~/.gradle/gradle.properties`:

- `mavenCentralUsername` and `mavenCentralPassword`: a Central Portal user token.
- `signingInMemoryKey`, `signingInMemoryKeyId` and `signingInMemoryKeyPassword`: the PGP signing key.

Then run:

```sh
./gradlew publishToMavenCentral
```

## License

MIT
