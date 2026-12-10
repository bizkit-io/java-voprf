package io.bizkit.voprf.ristretto255

import io.bizkit.voprf.VoprfException
import java.security.MessageDigest

/** Functions shared by the client and the server, RFC 9497 sections 2 and 3, mode VOPRF. */
internal object Protocol {
  private const val MODE_VOPRF: Byte = 0x01

  private val CONTEXT = "OPRFV1-".toByteArray() + MODE_VOPRF + "-ristretto255-SHA512".toByteArray()
  private val HASH_TO_GROUP_DST = "HashToGroup-".toByteArray() + CONTEXT
  private val HASH_TO_SCALAR_DST = "HashToScalar-".toByteArray() + CONTEXT
  private val DERIVE_KEY_PAIR_DST = "DeriveKeyPair".toByteArray() + CONTEXT
  private val SEED_DST = "Seed-".toByteArray() + CONTEXT
  private val COMPOSITE = "Composite".toByteArray()
  private val CHALLENGE = "Challenge".toByteArray()
  private val FINALIZE = "Finalize".toByteArray()

  fun hashToGroup(input: ByteArray): Element =
    Element.fromUniformBytes(HashToCurve.expandMessageXmd(listOf(input), HASH_TO_GROUP_DST, 64))

  fun hashToScalar(parts: List<ByteArray>, dst: ByteArray = HASH_TO_SCALAR_DST): Scalar =
    Scalar.fromWideBytes(HashToCurve.expandMessageXmd(parts, dst, 64))

  /** DeriveKeyPair, RFC 9497 section 3.2.1. */
  fun deriveSecretKey(seed: ByteArray, info: ByteArray): Scalar {
    require(info.size <= 0xffff)
    val deriveInput = seed + i2osp2(info.size) + info
    for (counter in 0..255) {
      val secretKey = hashToScalar(listOf(deriveInput, byteArrayOf(counter.toByte())), DERIVE_KEY_PAIR_DST)
      if (!secretKey.isZero) return secretKey
    }
    throw VoprfException("DeriveKeyPair failed")
  }

  /** The output hash shared by client Finalize and server Evaluate, RFC 9497 section 3.3.2. */
  fun finalizeHash(input: ByteArray, unblindedElement: Element): ByteArray {
    require(input.size <= 0xffff)
    val digest = MessageDigest.getInstance("SHA-512")
    digest.update(i2osp2(input.size))
    digest.update(input)
    digest.update(i2osp2(Element.SIZE))
    digest.update(unblindedElement.encode())
    digest.update(FINALIZE)
    return digest.digest()
  }

  /**
   * ComputeComposites, RFC 9497 section 2.2.1. The server variant that uses the secret key gives
   * the same M, and Z = k·M, so one implementation serves both roles.
   */
  fun computeComposites(b: Element, cs: List<Element>, ds: List<Element>): Pair<Element, Element> {
    require(cs.size == ds.size && cs.size <= 0xffff)
    val seedDigest = MessageDigest.getInstance("SHA-512")
    seedDigest.update(i2osp2(Element.SIZE))
    seedDigest.update(b.encode())
    seedDigest.update(i2osp2(SEED_DST.size))
    seedDigest.update(SEED_DST)
    val seed = seedDigest.digest()

    var m = Element.IDENTITY
    var z = Element.IDENTITY
    for (i in cs.indices) {
      val di = hashToScalar(
        listOf(
          i2osp2(seed.size), seed, i2osp2(i),
          i2osp2(Element.SIZE), cs[i].encode(),
          i2osp2(Element.SIZE), ds[i].encode(),
          COMPOSITE,
        ),
      )
      m = cs[i] * di + m
      z = ds[i] * di + z
    }
    return m to z
  }

  fun challenge(b: Element, m: Element, z: Element, t2: Element, t3: Element): Scalar {
    val parts = mutableListOf<ByteArray>()
    for (element in listOf(b, m, z, t2, t3)) {
      parts += i2osp2(Element.SIZE)
      parts += element.encode()
    }
    parts += CHALLENGE
    return hashToScalar(parts)
  }

  private fun i2osp2(value: Int) = byteArrayOf((value ushr 8).toByte(), value.toByte())
}
