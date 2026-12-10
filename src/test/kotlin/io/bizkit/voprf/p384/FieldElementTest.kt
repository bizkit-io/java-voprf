package io.bizkit.voprf.p384

import java.math.BigInteger
import java.util.Random
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test
import org.junit.Assert.assertThrows

class FieldElementTest {
  private val p = Fe.P
  private val random = Random(42)
  private val edgeCases = listOf(BigInteger.ZERO, BigInteger.ONE, BigInteger.TWO, p - BigInteger.ONE, p - BigInteger.TWO)
  private val values = edgeCases + List(40) { BigInteger(400, random).mod(p) }

  private fun big(x: IntArray) = Fe.toBigInteger(x)

  @Test
  fun arithmeticMatchesBigInteger() {
    for (a in values) {
      for (b in values) {
        val fa = Fe.of(a)
        val fb = Fe.of(b)
        assertEquals(a.add(b).mod(p), big(Fe.add(fa, fb)))
        assertEquals(a.subtract(b).mod(p), big(Fe.sub(fa, fb)))
        assertEquals(a.multiply(b).mod(p), big(Fe.mul(fa, fb)))
        assertEquals(if (a == b) -1 else 0, Fe.eq(fa, fb))
        assertArrayEquals(fa, Fe.select(-1, fa, fb))
        assertArrayEquals(fb, Fe.select(0, fa, fb))
      }
      val fa = Fe.of(a)
      assertEquals(a.multiply(a).mod(p), big(Fe.sqr(fa)))
      assertEquals(a.negate().mod(p), big(Fe.neg(fa)))
      assertEquals(if (a.signum() == 0) -1 else 0, Fe.isZero(fa))
      assertEquals(a, BigInteger(1, Fe.encode(fa)))
      if (a.signum() != 0) assertEquals(a.modInverse(p), big(Fe.inv(fa)))
    }
  }

  @Test
  fun equalityComparesEveryBit() {
    for (bit in 0 until 384) {
      assertEquals(0, Fe.eq(Fe.ZERO, IntArray(12).also { it[bit / 32] = 1 shl (bit % 32) }))
    }
  }

  @Test
  fun wideReductionMatchesBigInteger() {
    val inputs = List(200) { ByteArray(72).also(random::nextBytes) } + listOf(ByteArray(72), ByteArray(72) { -1 })
    for (bytes in inputs) assertEquals(BigInteger(1, bytes).mod(p), big(Fe.reduce(bytes)))
  }

  @Test
  fun squareRoots() {
    for (a in values.filter { it.signum() != 0 }) {
      val square = Fe.sqr(Fe.of(a))
      assertArrayEquals(square, Fe.sqr(checkNotNull(Fe.sqrt(square))))
      assertNull(Fe.sqrt(Fe.mul(square, Fe.SSWU_Z)))

      val v = Fe.of(BigInteger(383, random).add(BigInteger.ONE))
      val ofSquare = Fe.sqrtRatio(Fe.mul(square, v), v)
      assertEquals(-1, ofSquare.wasSquare)
      assertArrayEquals(square, Fe.sqr(ofSquare.root))
      val ofNonSquare = Fe.sqrtRatio(Fe.mul(Fe.mul(square, Fe.SSWU_Z), v), v)
      assertEquals(0, ofNonSquare.wasSquare)
      assertArrayEquals(Fe.mul(Fe.mul(square, Fe.SSWU_Z), Fe.SSWU_Z), Fe.sqr(ofNonSquare.root))
    }
  }

  @Test
  fun decodingNeeds48Bytes() {
    assertThrows(IllegalArgumentException::class.java) { Fe.decode(ByteArray(47)) }
    assertThrows(IllegalArgumentException::class.java) { Fe.decode(ByteArray(49)) }
  }
}
