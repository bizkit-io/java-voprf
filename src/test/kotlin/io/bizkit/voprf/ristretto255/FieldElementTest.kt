package io.bizkit.voprf.ristretto255

import java.math.BigInteger
import java.util.Random
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Test
import org.junit.Assert.assertThrows

class FieldElementTest {
  private val p = Fe.P
  private val random = Random(42)

  private fun big(x: IntArray) = Fe.toBigInteger(x)

  private fun randomElement() = BigInteger(255, random).mod(p)

  @Test
  fun constantsSatisfyTheirDefinitions() {
    val d = big(Fe.D)
    assertEquals(BigInteger.valueOf(-121665).mod(p), d.multiply(BigInteger.valueOf(121666)).mod(p))
    assertEquals(p.subtract(BigInteger.ONE), big(Fe.sqr(Fe.SQRT_M1)))
    assertEquals(d.negate().subtract(BigInteger.ONE).mod(p), big(Fe.sqr(Fe.SQRT_AD_MINUS_ONE)))
    assertEquals(
      BigInteger.ONE,
      big(Fe.sqr(Fe.INVSQRT_A_MINUS_D)).multiply(BigInteger.ONE.negate().subtract(d)).mod(p),
    )
    assertEquals(BigInteger.ONE.subtract(d.pow(2)).mod(p), big(Fe.ONE_MINUS_D_SQ))
    assertEquals(d.subtract(BigInteger.ONE).pow(2).mod(p), big(Fe.D_MINUS_ONE_SQ))
    assertEquals(d.shiftLeft(1).mod(p), big(Fe.TWO_D))
  }

  @Test
  fun arithmeticMatchesBigInteger() {
    repeat(200) {
      val a = randomElement()
      val b = randomElement()
      val fa = Fe.of(a)
      val fb = Fe.of(b)
      assertEquals(a.add(b).mod(p), big(Fe.add(fa, fb)))
      assertEquals(a.subtract(b).mod(p), big(Fe.sub(fa, fb)))
      assertEquals(a.multiply(b).mod(p), big(Fe.mul(fa, fb)))
      assertEquals(a.pow(2).mod(p), big(Fe.sqr(fa)))
      assertEquals(a.negate().mod(p), big(Fe.neg(fa)))
      assertEquals(a.modPow(BigInteger.ONE.shiftLeft(252).subtract(BigInteger.valueOf(3)), p), big(Fe.pow22523(fa)))
    }
  }

  @Test
  fun chainedAdditionsStayCorrect() {
    var acc = Fe.of(p.subtract(BigInteger.ONE))
    var expected = p.subtract(BigInteger.ONE)
    repeat(50) {
      acc = Fe.mul(Fe.add(Fe.add(acc, acc), Fe.sub(acc, Fe.neg(acc))), acc)
      expected = expected.multiply(BigInteger.valueOf(4)).multiply(expected).mod(p)
    }
    assertEquals(expected, big(acc))
  }

  @Test
  fun encodeReducesNonCanonicalInput() {
    val nonCanonical = Le.fromBigInteger(p.add(BigInteger.valueOf(5)), 32)
    assertArrayEquals(Le.fromBigInteger(BigInteger.valueOf(5), 32), Fe.encode(Fe.decode(nonCanonical)))
  }

  @Test
  fun decodeIgnoresBit255() {
    val bytes = ByteArray(32).also { it[0] = 7; it[31] = 0x80.toByte() }
    assertEquals(BigInteger.valueOf(7), big(Fe.decode(bytes)))
  }

  @Test
  fun masksAndSelection() {
    val a = Fe.of(BigInteger.valueOf(3))
    val b = Fe.of(BigInteger.valueOf(4))
    assertEquals(-1, Fe.isZero(Fe.zero()))
    assertEquals(-1, Fe.isZero(Fe.of(p)))
    assertEquals(0, Fe.isZero(a))
    assertEquals(-1, Fe.eq(a, Fe.of(p.add(BigInteger.valueOf(3)))))
    assertEquals(0, Fe.eq(a, b))
    assertEquals(BigInteger.valueOf(3), big(Fe.select(-1, a, b)))
    assertEquals(BigInteger.valueOf(4), big(Fe.select(0, a, b)))
    assertEquals(1, Fe.isNegative(a))
    assertEquals(0, Fe.isNegative(b))
    assertEquals(p.subtract(BigInteger.valueOf(3)), big(Fe.abs(a)))
    assertEquals(BigInteger.valueOf(4), big(Fe.abs(b)))
  }

  @Test
  fun sqrtRatioM1EdgeCases() {
    fun check(u: Long, v: Long, wasSquare: Boolean) {
      val result = Fe.sqrtRatioM1(Fe.of(BigInteger.valueOf(u)), Fe.of(BigInteger.valueOf(v)))
      assertEquals("u=$u v=$v", if (wasSquare) -1 else 0, result.wasSquare)
      assertEquals("root of u=$u v=$v must be non-negative", 0, Fe.isNegative(result.root))
      val r = big(result.root)
      if (wasSquare) {
        assertEquals("u=$u v=$v", BigInteger.valueOf(u).mod(p), r.pow(2).multiply(BigInteger.valueOf(v)).mod(p))
      }
    }
    check(0, 0, true)
    check(0, 1, true)
    check(1, 0, false)
    check(2, 1, false)
    check(4, 1, true)
    check(1, 4, true)
    assertEquals(BigInteger.valueOf(2), big(Fe.sqrtRatioM1(Fe.of(BigInteger.valueOf(4)), Fe.one()).root))
  }

  @Test
  fun sqrtRatioM1NonSquareReturnsRootOfIRatio() {
    val sqrtM1 = big(Fe.SQRT_M1)
    repeat(50) {
      val u = randomElement()
      val v = randomElement().max(BigInteger.ONE)
      val result = Fe.sqrtRatioM1(Fe.of(u), Fe.of(v))
      val r = big(result.root)
      val expected = if (result.wasSquare != 0) u.mod(p) else sqrtM1.multiply(u).mod(p)
      assertEquals(expected, r.pow(2).multiply(v).mod(p))
    }
  }

  @Test
  fun conversionsRejectInputsOfTheWrongSize() {
    assertThrows(IllegalArgumentException::class.java) { Fe.decode(ByteArray(31)) }
    assertThrows(IllegalArgumentException::class.java) { Fe.decode(ByteArray(32), offset = 1) }
    assertThrows(IllegalArgumentException::class.java) { Le.fromBigInteger(BigInteger.ONE.negate(), 32) }
    assertThrows(IllegalArgumentException::class.java) { Le.fromBigInteger(BigInteger.ONE.shiftLeft(256), 32) }
  }
}
