package io.bizkit.voprf.ristretto255

import io.bizkit.voprf.VoprfException
import java.security.SecureRandom

/** The server role of the VOPRF mode of RFC 9497 with the ristretto255-SHA512 suite. */
public object VoprfServer {
  @JvmStatic
  @JvmOverloads
  public fun generateKeyPair(rng: SecureRandom = SecureRandom()): KeyPair = KeyPair.fromSecretKey(Scalar.random(rng))

  /** DeriveKeyPair, RFC 9497 section 3.2.1. */
  @JvmStatic
  public fun deriveKeyPair(seed: ByteArray, info: ByteArray): KeyPair =
    KeyPair.fromSecretKey(Protocol.deriveSecretKey(seed, info))

  /** BlindEvaluate for a batch, with one proof covering every element, RFC 9497 section 3.3.2. */
  @JvmStatic
  @JvmOverloads
  public fun blindEvaluate(
    keyPair: KeyPair,
    blindedElements: List<Element>,
    rng: SecureRandom = SecureRandom(),
  ): BatchEvaluation = blindEvaluate(keyPair, blindedElements, Scalar.random(rng))

  /** BlindEvaluate with a caller-chosen proof randomness, for reproducing test vectors. */
  internal fun blindEvaluate(keyPair: KeyPair, blindedElements: List<Element>, r: Scalar): BatchEvaluation {
    require(blindedElements.isNotEmpty())
    if (blindedElements.any { it.isIdentity }) throw VoprfException("Identity element in request")
    val evaluated = blindedElements.map { it * keyPair.secretKey }
    return BatchEvaluation(evaluated, generateProof(keyPair, blindedElements, evaluated, r))
  }

  /** Evaluate, RFC 9497 section 3.3.2: the output for [input] computed without blinding. */
  @JvmStatic
  public fun evaluate(secretKey: Scalar, input: ByteArray): ByteArray {
    val element = Protocol.hashToGroup(input)
    if (element.isIdentity) throw VoprfException("Input hashes to the identity element")
    return Protocol.finalizeHash(input, element * secretKey)
  }

  /** GenerateProof, RFC 9497 section 2.2.1, with A = G and B = the public key. */
  private fun generateProof(keyPair: KeyPair, blindedElements: List<Element>, evaluatedElements: List<Element>, r: Scalar): Proof {
    val (m, z) = Protocol.computeComposites(keyPair.publicKey, blindedElements, evaluatedElements)
    val c = Protocol.challenge(keyPair.publicKey, m, z, Element.GENERATOR * r, m * r)
    return Proof(c, r - c * keyPair.secretKey)
  }
}
