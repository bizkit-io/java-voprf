package io.bizkit.voprf.ristretto255

import java.math.BigInteger
import java.security.SecureRandom
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class ScalarTest {
  private val l = Scalar.L
  private val rng = SecureRandom()

  @Test
  fun canonicalDecodingRejectsValuesFromL() {
    assertNull(Scalar.fromCanonicalBytes(Le.fromBigInteger(l, 32)))
    assertNull(Scalar.fromCanonicalBytes(Le.fromBigInteger(l.add(BigInteger.ONE), 32)))
    assertNull(Scalar.fromCanonicalBytes(ByteArray(32) { 0xff.toByte() }))
    assertNull(Scalar.fromCanonicalBytes(ByteArray(31)))
    val largest = Le.fromBigInteger(l.subtract(BigInteger.ONE), 32)
    assertArrayEquals(largest, checkNotNull(Scalar.fromCanonicalBytes(largest)).toBytes())
  }

  @Test
  fun wideReductionMatchesBigInteger() {
    repeat(100) {
      val bytes = ByteArray(64).also(rng::nextBytes)
      assertEquals(Le.toBigInteger(bytes).mod(l), Scalar.fromWideBytes(bytes).value)
    }
  }

  @Test
  fun inversionIsCorrect() {
    repeat(100) {
      val x = Scalar.random(rng)
      assertEquals(Scalar.ONE, x * x.invert(rng))
    }
  }

  @Test
  fun arithmeticWrapsModuloL() {
    val minusOne = Scalar.of(l.subtract(BigInteger.ONE))
    assertEquals(Scalar.ZERO, minusOne + Scalar.ONE)
    assertEquals(minusOne, Scalar.ZERO - Scalar.ONE)
    assertEquals(Scalar.ONE, minusOne * minusOne)
  }
}
