package io.bizkit.voprf.p384

import io.bizkit.voprf.VoprfException
import java.security.SecureRandom

/** The client role of the VOPRF mode of RFC 9497 with the P384-SHA384 suite. */
public object VoprfClient {
  /** Blind, RFC 9497 section 3.3.2, with a fresh random blind. */
  @JvmStatic
  @JvmOverloads
  public fun blind(input: ByteArray, rng: SecureRandom = SecureRandom()): BlindedInput = blind(input, Scalar.random(rng))

  /** Blind with a caller-chosen blind, for example to reproduce test vectors. */
  @JvmStatic
  public fun blind(input: ByteArray, blind: Scalar): BlindedInput {
    if (blind.isZero) throw VoprfException("The blind must not be zero")
    val element = Protocol.hashToGroup(input)
    if (element.isIdentity) throw VoprfException("Input hashes to the identity element")
    return BlindedInput(input, blind, element * blind)
  }

  /**
   * Verifies the batch [proof] over all evaluations and returns one output per input, RFC 9497
   * section 3.3.2. Nothing is returned unless the proof covers every evaluated element, so a
   * server cannot tag individual outputs.
   */
  @JvmStatic
  @JvmOverloads
  public fun finalize(
    inputs: List<BlindedInput>,
    evaluatedElements: List<Element>,
    proof: Proof,
    publicKey: Element,
    rng: SecureRandom = SecureRandom(),
  ): List<ByteArray> {
    require(inputs.isNotEmpty() && inputs.size == evaluatedElements.size)
    if (publicKey.isIdentity || evaluatedElements.any { it.isIdentity }) {
      throw VoprfException("Identity element in evaluation")
    }
    if (!verifyProof(publicKey, inputs.map { it.blindedElement }, evaluatedElements, proof)) {
      throw VoprfException("Proof verification failed")
    }
    return inputs.zip(evaluatedElements) { input, evaluated ->
      Protocol.finalizeHash(input.input, evaluated * input.blind.invert(rng))
    }
  }

  /** VerifyProof, RFC 9497 section 2.2.2, with A = G and B = the server public key. */
  private fun verifyProof(publicKey: Element, cs: List<Element>, ds: List<Element>, proof: Proof): Boolean {
    val (m, z) = Protocol.computeComposites(publicKey, cs, ds)
    val t2 = Element.GENERATOR * proof.s + publicKey * proof.c
    val t3 = m * proof.s + z * proof.c
    // The identity cannot be encoded for the challenge, and a malicious server can make t2 and t3 the identity.
    if (listOf(m, z, t2, t3).any { it.isIdentity }) return false
    return Protocol.challenge(publicKey, m, z, t2, t3) == proof.c
  }
}
