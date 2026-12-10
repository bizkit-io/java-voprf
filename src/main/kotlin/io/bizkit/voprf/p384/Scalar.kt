package io.bizkit.voprf.p384

import java.math.BigInteger
import java.security.SecureRandom

/** An integer modulo the order n of P-384. */
public class Scalar private constructor(internal val value: BigInteger) {
  internal operator fun plus(other: Scalar) = of(value.add(other.value))

  internal operator fun minus(other: Scalar) = of(value.subtract(other.value))

  internal operator fun times(other: Scalar) = of(value.multiply(other.value))

  internal val isZero: Boolean get() = value.signum() == 0

  /**
   * Returns the inverse. [BigInteger.modInverse] is not constant time, so the secret is first
   * multiplied by a fresh random scalar and the timing only depends on that random product.
   */
  internal fun invert(rng: SecureRandom): Scalar {
    require(!isZero) { "Zero has no inverse" }
    val mask = random(rng)
    return of((this * mask).value.modInverse(N)) * mask
  }

  /** The canonical 48-byte big-endian encoding. */
  public fun toBytes(): ByteArray {
    val bytes = value.toByteArray()
    val out = ByteArray(SIZE)
    // BigInteger may prepend a zero sign byte.
    val length = minOf(SIZE, bytes.size)
    bytes.copyInto(out, SIZE - length, bytes.size - length)
    return out
  }

  override fun equals(other: Any?): Boolean = other is Scalar && other.value == value

  override fun hashCode(): Int = value.hashCode()

  /** Scalars are usually secret, so they are never printed. */
  override fun toString(): String = "Scalar(…)"

  public companion object {
    public const val SIZE: Int = 48

    internal val N: BigInteger =
      BigInteger("ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973", 16)
    internal val ZERO = Scalar(BigInteger.ZERO)
    internal val ONE = Scalar(BigInteger.ONE)

    internal fun of(value: BigInteger) = Scalar(value.mod(N))

    /** Decodes 48 big-endian bytes. Returns null unless the value is below n. */
    @JvmStatic
    public fun fromCanonicalBytes(bytes: ByteArray): Scalar? {
      if (bytes.size != SIZE) return null
      val value = BigInteger(1, bytes)
      return if (value < N) Scalar(value) else null
    }

    /** A uniformly random non-zero scalar. */
    @JvmStatic
    @JvmOverloads
    public fun random(rng: SecureRandom = SecureRandom()): Scalar {
      val bytes = ByteArray(HashToCurve.WIDE_SIZE)
      while (true) {
        rng.nextBytes(bytes)
        val scalar = of(BigInteger(1, bytes))
        if (!scalar.isZero) return scalar
      }
    }
  }
}
