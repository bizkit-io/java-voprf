# voprf

A Kotlin implementation of the verifiable oblivious pseudorandom function (VOPRF) from [RFC 9497](https://www.rfc-editor.org/rfc/rfc9497), with the ristretto255-SHA512 suite. It runs on the JVM (Java 11 or later) and on Android.

It implements:

- The VOPRF mode (`0x01`) for both roles:
  - Client: blind, verify a batch proof, finalize.
  - Server: key generation, DeriveKeyPair, BlindEvaluate with a batch DLEQ proof, Evaluate.
- The ristretto255 group from [RFC 9496](https://www.rfc-editor.org/rfc/rfc9496).
- `expand_message_xmd` with SHA-512 from [RFC 9380](https://www.rfc-editor.org/rfc/rfc9380).

Field arithmetic uses Bouncy Castle's constant-time Curve25519 implementation.

## Installation

```kotlin
dependencies {
  implementation("io.bizkit:voprf:0.1.0")
}
```

## Usage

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

Elements, scalars and proofs have fixed-size encodings: `Element.encode()` and `Element.decode()` (32 bytes), `Scalar.toBytes()` and `Scalar.fromCanonicalBytes()` (32 bytes), and `Proof.encode()` and `Proof.decode()` (64 bytes). The decoders return `null` for invalid input.

## Security notes

- Group operations avoid secret-dependent branches: scalar multiplication, encoding, decoding and hash-to-group all do the same work for every input.
- Scalar arithmetic modulo l uses `BigInteger`, which is not constant time. Inverting the blind is masked with a random factor. The server's proof scalar `s = r - c·k` is not masked.
- The JVM gives no hard constant-time guarantees in general.
- `VoprfClient.finalize` returns nothing unless the batch proof verifies for every element.

## Testing

```sh
./gradlew test
```

The tests use:

- The RFC 9496 and RFC 9497 test vectors.
- Cross-check fixtures generated with [`@noble/curves`](https://github.com/paulmillr/noble-curves) 2.4.0.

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
