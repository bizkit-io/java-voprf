package io.bizkit.voprf.p384

import java.math.BigInteger

/** A point on P-384, stored in homogeneous projective coordinates (X : Y : Z). */
public class Element private constructor(
  private val x: IntArray,
  private val y: IntArray,
  private val z: IntArray,
) {
  /**
   * Algorithm 4 of Renes, Costello and Batina, "Complete addition formulas for prime order elliptic
   * curves" (https://eprint.iacr.org/2015/1060). It also handles doubling and the identity.
   */
  internal operator fun plus(other: Element): Element {
    var t0 = Fe.mul(x, other.x)
    var t1 = Fe.mul(y, other.y)
    var t2 = Fe.mul(z, other.z)
    val t3 = Fe.sub(Fe.mul(Fe.add(x, y), Fe.add(other.x, other.y)), Fe.add(t0, t1))
    val t4 = Fe.sub(Fe.mul(Fe.add(y, z), Fe.add(other.y, other.z)), Fe.add(t1, t2))
    var y3 = Fe.sub(Fe.mul(Fe.add(x, z), Fe.add(other.x, other.z)), Fe.add(t0, t2))
    var x3 = triple(Fe.sub(y3, Fe.mul(Fe.B, t2)))
    val z3 = Fe.sub(t1, x3)
    x3 = Fe.add(t1, x3)
    t2 = triple(t2)
    y3 = triple(Fe.sub(Fe.sub(Fe.mul(Fe.B, y3), t2), t0))
    t0 = Fe.sub(triple(t0), t2)
    t1 = Fe.mul(t4, y3)
    return Element(
      Fe.sub(Fe.mul(t3, x3), t1),
      Fe.add(Fe.mul(x3, z3), Fe.mul(t0, y3)),
      Fe.add(Fe.mul(t4, z3), Fe.mul(t3, t0)),
    )
  }

  internal operator fun unaryMinus(): Element = Element(x, Fe.neg(y), z)

  internal fun double(): Element = this + this

  /**
   * Multiplies by [scalar] with a 4-bit fixed window. Every window does the same doublings and one
   * addition, and the table entry is picked by scanning all 16 entries, so the sequence of
   * group operations does not depend on the scalar.
   */
  internal operator fun times(scalar: Scalar): Element {
    val table = ArrayList<Element>(16)
    table += IDENTITY
    for (i in 1 until 16) table += table[i - 1] + this

    var acc = IDENTITY
    for (byte in scalar.toBytes()) {
      for (shift in intArrayOf(4, 0)) {
        acc = acc.double().double().double().double()
        acc += select(table, (byte.toInt() shr shift) and 0x0f)
      }
    }
    return acc
  }

  public val isIdentity: Boolean get() = Fe.isZero(z) != 0

  /** The 49-byte compressed SEC1 encoding. The identity has none, and [decode] never returns it. */
  public fun encode(): ByteArray {
    check(!isIdentity) { "The identity element has no encoding" }
    val zInv = Fe.inv(z)
    val affineY = Fe.mul(y, zInv)
    return byteArrayOf((2 + Fe.sgn0(affineY)).toByte()) + Fe.encode(Fe.mul(x, zInv))
  }

  override fun equals(other: Any?): Boolean =
    other is Element && isIdentity == other.isIdentity &&
      (isIdentity || encode().contentEquals(other.encode()))

  override fun hashCode(): Int = if (isIdentity) 0 else encode().contentHashCode()

  override fun toString(): String =
    if (isIdentity) "Element(identity)" else "Element(${encode().joinToString("") { "%02x".format(it) }})"

  public companion object {
    public const val SIZE: Int = 49

    internal val IDENTITY = Element(Fe.ZERO, Fe.ONE, Fe.ZERO)

    internal val GENERATOR = Element(
      Fe.of(BigInteger("aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7", 16)),
      Fe.of(BigInteger("3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f", 16)),
      Fe.ONE,
    )

    /** Decodes a compressed SEC1 point. Returns null for any invalid encoding. */
    @JvmStatic
    public fun decode(bytes: ByteArray): Element? {
      if (bytes.size != SIZE) return null
      val sign = bytes[0].toInt() - 2
      if (sign != 0 && sign != 1) return null
      val x = Fe.decode(bytes.copyOfRange(1, SIZE)) ?: return null
      val y = Fe.sqrt(Fe.add(Fe.mul(Fe.add(Fe.sqr(x), Fe.A), x), Fe.B)) ?: return null
      return Element(x, if (Fe.sgn0(y) == sign) y else Fe.neg(y), Fe.ONE)
    }

    /** The simplified SWU map without inversions, RFC 9380 appendix F.2. */
    internal fun mapToCurve(u: IntArray): Element {
      val zu2 = Fe.mul(Fe.SSWU_Z, Fe.sqr(u))
      val tv2 = Fe.add(Fe.sqr(zu2), zu2)
      val xNum = Fe.mul(Fe.B, Fe.add(tv2, Fe.ONE))
      val xDen = Fe.mul(Fe.A, Fe.select(Fe.isZero(tv2), Fe.SSWU_Z, Fe.neg(tv2)))
      val xDen2 = Fe.sqr(xDen)
      val xDen3 = Fe.mul(xDen2, xDen)
      val gxNum = Fe.add(Fe.mul(Fe.add(Fe.sqr(xNum), Fe.mul(Fe.A, xDen2)), xNum), Fe.mul(Fe.B, xDen3))
      val ratio = Fe.sqrtRatio(gxNum, xDen3)
      val x = Fe.select(ratio.wasSquare, xNum, Fe.mul(zu2, xNum))
      val y = Fe.select(ratio.wasSquare, ratio.root, Fe.mul(Fe.mul(zu2, u), ratio.root))
      val flip = -(Fe.sgn0(u) xor Fe.sgn0(y))
      return Element(x, Fe.mul(Fe.select(flip, Fe.neg(y), y), xDen), xDen)
    }

    private fun triple(a: IntArray): IntArray = Fe.add(Fe.add(a, a), a)

    private fun select(table: List<Element>, index: Int): Element {
      var x = Fe.ZERO
      var y = Fe.ONE
      var z = Fe.ZERO
      for (i in table.indices) {
        val mask = ((i xor index) - 1) shr 31
        x = Fe.select(mask, table[i].x, x)
        y = Fe.select(mask, table[i].y, y)
        z = Fe.select(mask, table[i].z, z)
      }
      return Element(x, y, z)
    }
  }
}
