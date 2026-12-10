package io.bizkit.voprf.ristretto255

import java.math.BigInteger
import java.security.SecureRandom

/** An integer modulo the order l of the ristretto255 group. */
public class Scalar internal constructor(internal val value: BigInteger) {
  internal operator fun plus(other: Scalar) = Scalar(value.add(other.value).mod(L))

  internal operator fun minus(other: Scalar) = Scalar(value.subtract(other.value).mod(L))

  internal operator fun times(other: Scalar) = Scalar(value.multiply(other.value).mod(L))

  internal val isZero: Boolean get() = value.signum() == 0

  /**
   * Returns the inverse. [BigInteger.modInverse] is not constant time, so the secret is first
   * multiplied by a fresh random scalar and the timing only depends on that random product.
   */
  internal fun invert(rng: SecureRandom): Scalar {
    require(!isZero) { "Zero has no inverse" }
    val mask = random(rng)
    val maskedInverse = (this * mask).value.modInverse(L)
    return Scalar(maskedInverse.multiply(mask.value).mod(L))
  }

  /** The canonical 32-byte little-endian encoding. */
  public fun toBytes(): ByteArray = Le.fromBigInteger(value, SIZE)

  override fun equals(other: Any?): Boolean = other is Scalar && other.value == value

  override fun hashCode(): Int = value.hashCode()

  /** Scalars are usually secret, so they are never printed. */
  override fun toString(): String = "Scalar(…)"

  public companion object {
    public const val SIZE: Int = 32

    internal val L: BigInteger =
      BigInteger.ONE.shiftLeft(252).add(BigInteger("27742317777372353535851937790883648493"))
    internal val ZERO = Scalar(BigInteger.ZERO)
    internal val ONE = Scalar(BigInteger.ONE)

    internal fun of(value: BigInteger) = Scalar(value.mod(L))

    /** Decodes 32 little-endian bytes. Returns null unless the value is below l. */
    @JvmStatic
    public fun fromCanonicalBytes(bytes: ByteArray): Scalar? {
      if (bytes.size != SIZE) return null
      val value = Le.toBigInteger(bytes)
      return if (value < L) Scalar(value) else null
    }

    /** Reduces 64 little-endian bytes modulo l, as HashToScalar in RFC 9497 requires. */
    internal fun fromWideBytes(bytes: ByteArray): Scalar {
      require(bytes.size == 64)
      return Scalar(Le.toBigInteger(bytes).mod(L))
    }

    /** A uniformly random non-zero scalar. */
    @JvmStatic
    @JvmOverloads
    public fun random(rng: SecureRandom = SecureRandom()): Scalar {
      val bytes = ByteArray(64)
      while (true) {
        rng.nextBytes(bytes)
        val scalar = fromWideBytes(bytes)
        if (!scalar.isZero) return scalar
      }
    }
  }
}
