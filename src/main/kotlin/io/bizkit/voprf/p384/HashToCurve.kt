package io.bizkit.voprf.p384

import java.math.BigInteger
import java.security.MessageDigest

/** Hashing with the suite P384_XMD:SHA-384_SSWU_RO_ from RFC 9380 section 8.3. */
internal object HashToCurve {
  private const val SHA384_OUTPUT = 48
  private const val SHA384_BLOCK = 128

  /** L in RFC 9380: the number of uniform bytes that are reduced to one field element or scalar. */
  const val WIDE_SIZE = 72

  /** hash_to_curve, RFC 9380 section 3. The cofactor of P-384 is 1, so there is nothing to clear. */
  fun hashToCurve(message: ByteArray, dst: ByteArray): Element {
    val uniform = expandMessageXmd(listOf(message), dst, 2 * WIDE_SIZE)
    val u0 = Fe.reduce(uniform.copyOfRange(0, WIDE_SIZE))
    val u1 = Fe.reduce(uniform.copyOfRange(WIDE_SIZE, 2 * WIDE_SIZE))
    return Element.mapToCurve(u0) + Element.mapToCurve(u1)
  }

  /** hash_to_field modulo the group order. */
  fun hashToScalar(message: List<ByteArray>, dst: ByteArray): Scalar =
    Scalar.of(BigInteger(1, expandMessageXmd(message, dst, WIDE_SIZE)))

  /** expand_message_xmd with SHA-384, RFC 9380 section 5.3.1. [message] parts are concatenated. */
  fun expandMessageXmd(message: List<ByteArray>, dst: ByteArray, length: Int): ByteArray {
    require(dst.size <= 255) { "DST too long" }
    val blocks = (length + SHA384_OUTPUT - 1) / SHA384_OUTPUT
    require(length in 1..65535 && blocks <= 255) { "Requested length out of range" }
    val dstPrime = dst + dst.size.toByte()

    val digest = MessageDigest.getInstance("SHA-384")
    digest.update(ByteArray(SHA384_BLOCK))
    message.forEach(digest::update)
    digest.update(byteArrayOf((length ushr 8).toByte(), length.toByte(), 0))
    digest.update(dstPrime)
    val b0 = digest.digest()

    val out = ByteArray(blocks * SHA384_OUTPUT)
    var previous = ByteArray(SHA384_OUTPUT)
    for (i in 1..blocks) {
      val chained = ByteArray(SHA384_OUTPUT) { (b0[it].toInt() xor previous[it].toInt()).toByte() }
      digest.update(chained)
      digest.update(i.toByte())
      digest.update(dstPrime)
      previous = digest.digest()
      previous.copyInto(out, (i - 1) * SHA384_OUTPUT)
    }
    return out.copyOf(length)
  }
}
