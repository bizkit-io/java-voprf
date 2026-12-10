package io.bizkit.voprf.p384

import java.math.BigInteger
import java.security.SecureRandom
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class ScalarTest {
  private val n = Scalar.N
  private val rng = SecureRandom()

  @Test
  fun canonicalDecodingRejectsValuesFromN() {
    val largest = Scalar.of(n - BigInteger.ONE).toBytes()
    assertArrayEquals(largest, checkNotNull(Scalar.fromCanonicalBytes(largest)).toBytes())
    val orderBytes = largest.copyOf().also { it[47]++ }
    assertEquals(n, BigInteger(1, orderBytes))
    assertNull(Scalar.fromCanonicalBytes(orderBytes))
    assertNull(Scalar.fromCanonicalBytes(ByteArray(48) { -1 }))
    assertNull(Scalar.fromCanonicalBytes(ByteArray(47)))
    assertNull(Scalar.fromCanonicalBytes(ByteArray(49)))
  }

  @Test
  fun encodingIsBigEndianAndPadded() {
    assertArrayEquals(ByteArray(48), Scalar.ZERO.toBytes())
    assertArrayEquals(ByteArray(48).also { it[47] = 1 }, Scalar.ONE.toBytes())
    assertArrayEquals(ByteArray(48).also { it[40] = -128 }, Scalar.of(BigInteger.ONE.shiftLeft(63)).toBytes())
  }

  @Test
  fun inversionIsCorrect() {
    repeat(100) {
      val x = Scalar.random(rng)
      assertEquals(Scalar.ONE, x * x.invert(rng))
    }
  }

  @Test
  fun arithmeticWrapsModuloN() {
    val minusOne = Scalar.of(n - BigInteger.ONE)
    assertEquals(Scalar.ZERO, minusOne + Scalar.ONE)
    assertEquals(minusOne, Scalar.ZERO - Scalar.ONE)
    assertEquals(Scalar.ONE, minusOne * minusOne)
  }
}
