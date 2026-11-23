package io.bizkit.voprf

/** Thrown when an input cannot be processed or a proof does not verify. */
public class VoprfException(message: String) : Exception(message)

/** A DLEQ proof (RFC 9497 section 2.2): the scalars c and s. */
public class Proof internal constructor(internal val c: Scalar, internal val s: Scalar) {
  /** c followed by s, each as 32 little-endian bytes. */
  public fun encode(): ByteArray = c.toBytes() + s.toBytes()

  public companion object {
    public const val SIZE: Int = 64

    /** Returns null unless both scalars are canonical and non-zero. */
    @JvmStatic
    public fun decode(bytes: ByteArray): Proof? {
      if (bytes.size != SIZE) return null
      val c = Scalar.fromCanonicalBytes(bytes.copyOfRange(0, 32)) ?: return null
      val s = Scalar.fromCanonicalBytes(bytes.copyOfRange(32, 64)) ?: return null
      if (c.isZero || s.isZero) return null
      return Proof(c, s)
    }
  }
}

/** A server key pair: the secret scalar k and the public element k·G. */
public class KeyPair private constructor(public val secretKey: Scalar, public val publicKey: Element) {
  public companion object {
    @JvmStatic
    public fun fromSecretKey(secretKey: Scalar): KeyPair {
      require(!secretKey.isZero) { "The secret key must not be zero" }
      return KeyPair(secretKey, Element.GENERATOR * secretKey)
    }
  }
}

/**
 * The client state for one input: the input itself, the secret blind, and the blinded element
 * that is sent to the server.
 */
public class BlindedInput internal constructor(
  input: ByteArray,
  public val blind: Scalar,
  public val blindedElement: Element,
) {
  private val inputBytes = input.copyOf()

  public val input: ByteArray get() = inputBytes.copyOf()
}

/** The server's answer to a batch of blinded elements: one evaluation each and a single proof. */
public class BatchEvaluation(public val evaluatedElements: List<Element>, public val proof: Proof)
