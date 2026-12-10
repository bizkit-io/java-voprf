package io.bizkit.voprf.ristretto255

import java.security.MessageDigest

internal object HashToCurve {
  private const val SHA512_OUTPUT = 64
  private const val SHA512_BLOCK = 128

  /** expand_message_xmd with SHA-512, RFC 9380 section 5.3.1. [message] parts are concatenated. */
  fun expandMessageXmd(message: List<ByteArray>, dst: ByteArray, length: Int): ByteArray {
    require(dst.size <= 255) { "DST too long" }
    val blocks = (length + SHA512_OUTPUT - 1) / SHA512_OUTPUT
    require(length in 1..65535 && blocks <= 255) { "Requested length out of range" }
    val dstPrime = dst + dst.size.toByte()

    val digest = MessageDigest.getInstance("SHA-512")
    digest.update(ByteArray(SHA512_BLOCK))
    message.forEach(digest::update)
    digest.update(byteArrayOf((length ushr 8).toByte(), length.toByte(), 0))
    digest.update(dstPrime)
    val b0 = digest.digest()

    val out = ByteArray(blocks * SHA512_OUTPUT)
    var previous = ByteArray(SHA512_OUTPUT)
    for (i in 1..blocks) {
      val chained = ByteArray(SHA512_OUTPUT) { (b0[it].toInt() xor previous[it].toInt()).toByte() }
      digest.update(chained)
      digest.update(i.toByte())
      digest.update(dstPrime)
      previous = digest.digest()
      previous.copyInto(out, (i - 1) * SHA512_OUTPUT)
    }
    return out.copyOf(length)
  }
}
