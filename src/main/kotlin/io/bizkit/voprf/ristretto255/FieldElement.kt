package io.bizkit.voprf.ristretto255

import java.math.BigInteger
import org.bouncycastle.math.ec.rfc7748.X25519Field

/**
 * Arithmetic in GF(2^255 - 19) on Bouncy Castle limbs.
 *
 * Every function returns a new array and never writes to its arguments, so the constants below
 * can be shared safely. Masks are -1 for true and 0 for false, which is what [X25519Field.cmov]
 * expects.
 */
internal object Fe {
  val P: BigInteger = BigInteger.ONE.shiftLeft(255).subtract(BigInteger.valueOf(19))

  val D: IntArray = of(BigInteger.valueOf(-121665).multiply(BigInteger.valueOf(121666).modInverse(P)))
  val TWO_D: IntArray = add(D, D)
  val SQRT_M1: IntArray =
    of("19681161376707505956807079304988542015446066515923890162744021073123829784752")
  val SQRT_AD_MINUS_ONE: IntArray =
    of("25063068953384623474111414158702152701244531502492656460079210482610430750235")
  val INVSQRT_A_MINUS_D: IntArray =
    of("54469307008909316920995813868745141605393597292927456921205312896311721017578")
  val ONE_MINUS_D_SQ: IntArray =
    of("1159843021668779879193775521855586647937357759715417654439879720876111806838")
  val D_MINUS_ONE_SQ: IntArray =
    of("40440834346308536858101042469323190826248399146238708352240133220865137265952")

  fun zero(): IntArray = X25519Field.create()

  fun one(): IntArray = X25519Field.create().also(X25519Field::one)

  fun of(value: BigInteger): IntArray = decode(Le.fromBigInteger(value.mod(P), 32))

  private fun of(decimal: String): IntArray = of(BigInteger(decimal))

  /** Reads 32 little-endian bytes, ignoring bit 255, without reducing modulo p. */
  fun decode(bytes: ByteArray, offset: Int = 0): IntArray {
    require(bytes.size - offset >= 32)
    val z = X25519Field.create()
    X25519Field.decode255(bytes, offset, z, 0)
    return z
  }

  /** Returns the canonical 32-byte little-endian encoding, fully reduced modulo p. */
  fun encode(x: IntArray): ByteArray {
    val reduced = copy(x)
    X25519Field.normalize(reduced)
    val out = ByteArray(32)
    X25519Field.encode(reduced, out, 0)
    return out
  }

  fun toBigInteger(x: IntArray): BigInteger = Le.toBigInteger(encode(x))

  fun copy(x: IntArray): IntArray {
    val z = X25519Field.create()
    X25519Field.copy(x, 0, z, 0)
    return z
  }

  fun add(a: IntArray, b: IntArray): IntArray {
    val z = X25519Field.create()
    X25519Field.add(a, b, z)
    X25519Field.carry(z)
    return z
  }

  fun sub(a: IntArray, b: IntArray): IntArray {
    val z = X25519Field.create()
    X25519Field.sub(a, b, z)
    X25519Field.carry(z)
    return z
  }

  fun mul(a: IntArray, b: IntArray): IntArray {
    val z = X25519Field.create()
    X25519Field.mul(a, b, z)
    return z
  }

  fun sqr(a: IntArray): IntArray {
    val z = X25519Field.create()
    X25519Field.sqr(a, z)
    return z
  }

  private fun sqrTimes(a: IntArray, times: Int): IntArray {
    val z = X25519Field.create()
    X25519Field.sqr(a, times, z)
    return z
  }

  fun neg(a: IntArray): IntArray {
    val z = X25519Field.create()
    X25519Field.negate(a, z)
    X25519Field.carry(z)
    return z
  }

  /** Returns 1 when the canonical encoding of [x] is odd, which RFC 9496 calls negative. */
  fun isNegative(x: IntArray): Int = encode(x)[0].toInt() and 1

  fun isZero(x: IntArray): Int {
    var acc = 0
    for (b in encode(x)) acc = acc or (b.toInt() and 0xff)
    return ((acc - 1) and acc.inv()) shr 31
  }

  fun eq(a: IntArray, b: IntArray): Int = isZero(sub(a, b))

  fun select(mask: Int, ifTrue: IntArray, ifFalse: IntArray): IntArray {
    val z = copy(ifFalse)
    X25519Field.cmov(mask, ifTrue, 0, z, 0)
    return z
  }

  fun abs(x: IntArray): IntArray {
    val z = copy(x)
    X25519Field.cnegate(isNegative(x), z)
    X25519Field.carry(z)
    return z
  }

  /** Computes x^((p - 5) / 8) = x^(2^252 - 3) with the ref10 addition chain. */
  fun pow22523(x: IntArray): IntArray {
    var t0 = sqr(x)
    var t1 = sqrTimes(t0, 2)
    t1 = mul(x, t1)
    t0 = mul(t0, t1)
    t0 = sqr(t0)
    t0 = mul(t1, t0)
    t1 = sqrTimes(t0, 5)
    t0 = mul(t1, t0)
    t1 = sqrTimes(t0, 10)
    t1 = mul(t1, t0)
    var t2 = sqrTimes(t1, 20)
    t1 = mul(t2, t1)
    t1 = sqrTimes(t1, 10)
    t0 = mul(t1, t0)
    t1 = sqrTimes(t0, 50)
    t1 = mul(t1, t0)
    t2 = sqrTimes(t1, 100)
    t1 = mul(t2, t1)
    t1 = sqrTimes(t1, 50)
    t0 = mul(t1, t0)
    t0 = sqrTimes(t0, 2)
    return mul(t0, x)
  }

  class SqrtRatio(val wasSquare: Int, val root: IntArray)

  /** SQRT_RATIO_M1 from RFC 9496 section 4.2, in constant time. */
  fun sqrtRatioM1(u: IntArray, v: IntArray): SqrtRatio {
    val v3 = mul(sqr(v), v)
    val v7 = mul(sqr(v3), v)
    var r = mul(mul(u, v3), pow22523(mul(u, v7)))
    val check = mul(v, sqr(r))
    val negU = neg(u)
    val correctSignSqrt = eq(check, u)
    val flippedSignSqrt = eq(check, negU)
    val flippedSignSqrtI = eq(check, mul(negU, SQRT_M1))
    r = select(flippedSignSqrt or flippedSignSqrtI, mul(SQRT_M1, r), r)
    return SqrtRatio(correctSignSqrt or flippedSignSqrt, abs(r))
  }
}

/** Little-endian conversions between byte arrays and non-negative integers. */
internal object Le {
  fun toBigInteger(bytes: ByteArray): BigInteger = BigInteger(1, bytes.reversedArray())

  fun fromBigInteger(value: BigInteger, length: Int): ByteArray {
    require(value.signum() >= 0 && value.bitLength() <= length * 8)
    val bigEndian = value.toByteArray()
    val out = ByteArray(length)
    for (i in 0 until minOf(length, bigEndian.size)) {
      out[i] = bigEndian[bigEndian.size - 1 - i]
    }
    return out
  }
}
