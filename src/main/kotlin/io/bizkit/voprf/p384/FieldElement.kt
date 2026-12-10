package io.bizkit.voprf.p384

import java.math.BigInteger
import org.bouncycastle.math.ec.custom.sec.SecP384R1Field
import org.bouncycastle.math.raw.Nat

/**
 * Arithmetic in GF(p) for P-384 on Bouncy Castle limbs, always fully reduced.
 *
 * Every function returns a new array and never writes to its arguments, so the constants below
 * can be shared safely. Masks are -1 for true and 0 for false.
 */
internal object Fe {
  const val SIZE = 48
  private const val LIMBS = 12

  val P: BigInteger = BigInteger.ONE.shiftLeft(384)
    .subtract(BigInteger.ONE.shiftLeft(128))
    .subtract(BigInteger.ONE.shiftLeft(96))
    .add(BigInteger.ONE.shiftLeft(32))
    .subtract(BigInteger.ONE)

  private val P_MINUS_3_OVER_4: BigInteger = P.shiftRight(2)

  val ZERO: IntArray = of(BigInteger.ZERO)
  val ONE: IntArray = of(BigInteger.ONE)

  /** The curve is y² = x³ + Ax + B. */
  val A: IntArray = of(BigInteger.valueOf(-3))
  val B: IntArray =
    of(BigInteger("b3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef", 16))

  /** The non-square Z of the hash-to-curve suite, RFC 9380 section 8.3. */
  val SSWU_Z: IntArray = of(BigInteger.valueOf(-12))
  private val SQRT_MINUS_Z: IntArray = neg(SSWU_Z).let { mul(it, powPMinus3Over4(it)) }

  fun of(value: BigInteger): IntArray = SecP384R1Field.fromBigInteger(value.mod(P))

  fun toBigInteger(x: IntArray): BigInteger = Nat.toBigInteger(LIMBS, x)

  /** Reads 48 big-endian bytes. Returns null unless the value is below p. */
  fun decode(bytes: ByteArray): IntArray? {
    require(bytes.size == SIZE)
    val value = BigInteger(1, bytes)
    return if (value < P) of(value) else null
  }

  /** Returns the canonical 48-byte big-endian encoding. */
  fun encode(x: IntArray): ByteArray =
    ByteArray(SIZE) { i ->
      val fromEnd = SIZE - 1 - i
      (x[fromEnd / 4] ushr (8 * (fromEnd % 4))).toByte()
    }

  /** Reduces up to 96 big-endian bytes modulo p. The value must be below p². */
  fun reduce(bytes: ByteArray): IntArray {
    val wide = IntArray(2 * LIMBS)
    for (i in bytes.indices) {
      val fromEnd = bytes.size - 1 - i
      wide[fromEnd / 4] = wide[fromEnd / 4] or ((bytes[i].toInt() and 0xff) shl (8 * (fromEnd % 4)))
    }
    return IntArray(LIMBS).also { SecP384R1Field.reduce(wide, it) }
  }

  fun add(a: IntArray, b: IntArray): IntArray = IntArray(LIMBS).also { SecP384R1Field.add(a, b, it) }

  fun sub(a: IntArray, b: IntArray): IntArray = IntArray(LIMBS).also { SecP384R1Field.subtract(a, b, it) }

  fun mul(a: IntArray, b: IntArray): IntArray = IntArray(LIMBS).also { SecP384R1Field.multiply(a, b, it) }

  fun sqr(a: IntArray): IntArray = IntArray(LIMBS).also { SecP384R1Field.square(a, it) }

  fun neg(a: IntArray): IntArray = IntArray(LIMBS).also { SecP384R1Field.negate(a, it) }

  /** Fails with an [ArithmeticException] for zero. */
  fun inv(a: IntArray): IntArray = IntArray(LIMBS).also { SecP384R1Field.inv(a, it) }

  /** sgn0 from RFC 9380 section 4.1. */
  fun sgn0(x: IntArray): Int = x[0] and 1

  fun isZero(x: IntArray): Int = SecP384R1Field.isZero(x)

  fun eq(a: IntArray, b: IntArray): Int {
    var difference = 0
    for (i in 0 until LIMBS) difference = difference or (a[i] xor b[i])
    return ((difference or -difference) shr 31).inv()
  }

  fun select(mask: Int, ifTrue: IntArray, ifFalse: IntArray): IntArray =
    IntArray(LIMBS) { (ifTrue[it] and mask) or (ifFalse[it] and mask.inv()) }

  /** Returns a square root, or null when [x] is not a square. */
  fun sqrt(x: IntArray): IntArray? {
    val root = mul(x, powPMinus3Over4(x))
    return if (eq(sqr(root), x) != 0) root else null
  }

  class SqrtRatio(val wasSquare: Int, val root: IntArray)

  /** sqrt_ratio_3mod4 from RFC 9380 appendix F.2.1.2: the root of u/v, or of Z·u/v when u/v is not a square. */
  fun sqrtRatio(u: IntArray, v: IntArray): SqrtRatio {
    val uv = mul(u, v)
    val y1 = mul(powPMinus3Over4(mul(sqr(v), uv)), uv)
    val wasSquare = eq(mul(sqr(y1), v), u)
    return SqrtRatio(wasSquare, select(wasSquare, y1, mul(y1, SQRT_MINUS_Z)))
  }

  /** Only branches on the bits of the exponent, which is public. */
  private fun powPMinus3Over4(x: IntArray): IntArray {
    var result = x
    for (bit in P_MINUS_3_OVER_4.bitLength() - 2 downTo 0) {
      result = sqr(result)
      if (P_MINUS_3_OVER_4.testBit(bit)) result = mul(result, x)
    }
    return result
  }
}
