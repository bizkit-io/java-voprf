package io.bizkit.voprf.ristretto255

/**
 * An element of the ristretto255 group (RFC 9496), stored as an extended twisted Edwards point
 * (X : Y : Z : T) on edwards25519 with a = -1.
 */
public class Element private constructor(
  private val x: IntArray,
  private val y: IntArray,
  private val z: IntArray,
  private val t: IntArray,
) {
  /** add-2008-hwcd-3, which is complete for a = -1 and so also handles doubling and the identity. */
  internal operator fun plus(other: Element): Element {
    val a = Fe.mul(Fe.sub(y, x), Fe.sub(other.y, other.x))
    val b = Fe.mul(Fe.add(y, x), Fe.add(other.y, other.x))
    val c = Fe.mul(Fe.mul(t, Fe.TWO_D), other.t)
    val zz = Fe.mul(z, other.z)
    val d = Fe.add(zz, zz)
    val e = Fe.sub(b, a)
    val f = Fe.sub(d, c)
    val g = Fe.add(d, c)
    val h = Fe.add(b, a)
    return Element(Fe.mul(e, f), Fe.mul(g, h), Fe.mul(f, g), Fe.mul(e, h))
  }

  internal operator fun unaryMinus(): Element = Element(Fe.neg(x), y, z, Fe.neg(t))

  internal operator fun minus(other: Element): Element = this + -other

  /** dbl-2008-hwcd with a = -1. */
  internal fun double(): Element {
    val a = Fe.sqr(x)
    val b = Fe.sqr(y)
    val zz = Fe.sqr(z)
    val c = Fe.add(zz, zz)
    val d = Fe.neg(a)
    val e = Fe.sub(Fe.sub(Fe.sqr(Fe.add(x, y)), a), b)
    val g = Fe.add(d, b)
    val f = Fe.sub(g, c)
    val h = Fe.sub(d, b)
    return Element(Fe.mul(e, f), Fe.mul(g, h), Fe.mul(f, g), Fe.mul(e, h))
  }

  /**
   * Multiplies by [scalar] with a 4-bit fixed window. Every window does the same doublings and one
   * addition, and the table entry is picked by scanning all 16 entries, so the sequence of
   * operations does not depend on the scalar.
   */
  internal operator fun times(scalar: Scalar): Element {
    val table = arrayOfNulls<Element>(16)
    table[0] = IDENTITY
    table[1] = this
    for (i in 2 until 16) table[i] = table[i - 1]!! + this

    val bytes = scalar.toBytes()
    var acc = IDENTITY
    for (window in 63 downTo 0) {
      acc = acc.double().double().double().double()
      val nibble = (bytes[window / 2].toInt() shr (4 * (window % 2))) and 0x0f
      acc += select(table, nibble)
    }
    return acc
  }

  /** RFC 9496 section 4.3.3 against the identity (0 : 1 : 1 : 0). */
  public val isIdentity: Boolean get() = (Fe.isZero(x) or Fe.isZero(y)) != 0

  /** The canonical 32-byte encoding, RFC 9496 section 4.3.2. */
  public fun encode(): ByteArray {
    val u1 = Fe.mul(Fe.add(z, y), Fe.sub(z, y))
    val u2 = Fe.mul(x, y)
    val invsqrt = Fe.sqrtRatioM1(Fe.one(), Fe.mul(u1, Fe.sqr(u2))).root
    val den1 = Fe.mul(invsqrt, u1)
    val den2 = Fe.mul(invsqrt, u2)
    val zInv = Fe.mul(Fe.mul(den1, den2), t)
    val rotate = -Fe.isNegative(Fe.mul(t, zInv))
    val rotatedX = Fe.select(rotate, Fe.mul(y, Fe.SQRT_M1), x)
    var rotatedY = Fe.select(rotate, Fe.mul(x, Fe.SQRT_M1), y)
    val denInv = Fe.select(rotate, Fe.mul(den1, Fe.INVSQRT_A_MINUS_D), den2)
    rotatedY = Fe.select(-Fe.isNegative(Fe.mul(rotatedX, zInv)), Fe.neg(rotatedY), rotatedY)
    return Fe.encode(Fe.abs(Fe.mul(denInv, Fe.sub(z, rotatedY))))
  }

  override fun equals(other: Any?): Boolean = other is Element && encode().contentEquals(other.encode())

  override fun hashCode(): Int = encode().contentHashCode()

  override fun toString(): String = "Element(${encode().joinToString("") { "%02x".format(it) }})"

  public companion object {
    public const val SIZE: Int = 32

    internal val IDENTITY = Element(Fe.zero(), Fe.one(), Fe.one(), Fe.zero())

    internal val GENERATOR = decode(
      byteArrayOf(
        0xe2.toByte(), 0xf2.toByte(), 0xae.toByte(), 0x0a, 0x6a, 0xbc.toByte(), 0x4e, 0x71,
        0xa8.toByte(), 0x84.toByte(), 0xa9.toByte(), 0x61, 0xc5.toByte(), 0x00, 0x51, 0x5f,
        0x58, 0xe3.toByte(), 0x0b, 0x6a, 0xa5.toByte(), 0x82.toByte(), 0xdd.toByte(), 0x8d.toByte(),
        0xb6.toByte(), 0xa6.toByte(), 0x59, 0x45, 0xe0.toByte(), 0x8d.toByte(), 0x2d, 0x76,
      ),
    )!!

    /** RFC 9496 section 4.3.1. Returns null for any invalid or non-canonical encoding. */
    @JvmStatic
    public fun decode(bytes: ByteArray): Element? {
      if (bytes.size != SIZE) return null
      val s = Fe.decode(bytes)
      if (!Fe.encode(s).contentEquals(bytes)) return null
      if (Fe.isNegative(s) != 0) return null

      val ss = Fe.sqr(s)
      val u1 = Fe.sub(Fe.one(), ss)
      val u2 = Fe.add(Fe.one(), ss)
      val u2Sqr = Fe.sqr(u2)
      val v = Fe.sub(Fe.neg(Fe.mul(Fe.D, Fe.sqr(u1))), u2Sqr)
      val (wasSquare, invsqrt) = Fe.sqrtRatioM1(Fe.one(), Fe.mul(v, u2Sqr)).let { it.wasSquare to it.root }
      val denX = Fe.mul(invsqrt, u2)
      val denY = Fe.mul(Fe.mul(invsqrt, denX), v)
      val x = Fe.abs(Fe.mul(Fe.add(s, s), denX))
      val y = Fe.mul(u1, denY)
      val t = Fe.mul(x, y)
      if (wasSquare == 0 || Fe.isNegative(t) != 0 || Fe.isZero(y) != 0) return null
      return Element(x, y, Fe.one(), t)
    }

    /** Element derivation from 64 uniform bytes, RFC 9496 section 4.3.4. */
    internal fun fromUniformBytes(bytes: ByteArray): Element {
      require(bytes.size == 64)
      return map(Fe.decode(bytes, 0)) + map(Fe.decode(bytes, 32))
    }

    private fun map(t: IntArray): Element {
      val one = Fe.one()
      val r = Fe.mul(Fe.SQRT_M1, Fe.sqr(t))
      val u = Fe.mul(Fe.add(r, one), Fe.ONE_MINUS_D_SQ)
      val v = Fe.mul(Fe.sub(Fe.neg(one), Fe.mul(r, Fe.D)), Fe.add(r, Fe.D))
      val sqrtRatio = Fe.sqrtRatioM1(u, v)
      val sPrime = Fe.neg(Fe.abs(Fe.mul(sqrtRatio.root, t)))
      val s = Fe.select(sqrtRatio.wasSquare, sqrtRatio.root, sPrime)
      val c = Fe.select(sqrtRatio.wasSquare, Fe.neg(one), r)
      val n = Fe.sub(Fe.mul(Fe.mul(c, Fe.sub(r, one)), Fe.D_MINUS_ONE_SQ), v)
      val ss = Fe.sqr(s)
      val w0 = Fe.mul(Fe.add(s, s), v)
      val w1 = Fe.mul(n, Fe.SQRT_AD_MINUS_ONE)
      val w2 = Fe.sub(one, ss)
      val w3 = Fe.add(one, ss)
      return Element(Fe.mul(w0, w3), Fe.mul(w2, w1), Fe.mul(w1, w3), Fe.mul(w0, w2))
    }

    private fun select(table: Array<Element?>, index: Int): Element {
      var x = Fe.zero()
      var y = Fe.one()
      var z = Fe.one()
      var t = Fe.zero()
      for (i in table.indices) {
        val mask = ((i xor index) - 1) shr 31
        val entry = table[i]!!
        x = Fe.select(mask, entry.x, x)
        y = Fe.select(mask, entry.y, y)
        z = Fe.select(mask, entry.z, z)
        t = Fe.select(mask, entry.t, t)
      }
      return Element(x, y, z, t)
    }
  }
}
