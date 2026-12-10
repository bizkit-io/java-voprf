package io.bizkit.voprf.p384

import io.bizkit.voprf.hexToBytes
import io.bizkit.voprf.toHex
import java.math.BigInteger
import java.security.SecureRandom
import org.bouncycastle.crypto.ec.CustomNamedCurves
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.Assert.assertNotEquals

class ElementTest {
  private val reference = CustomNamedCurves.getByName("secp384r1")
  private val rng = SecureRandom()

  @Test
  fun constantsMatchBouncyCastle() {
    assertEquals(reference.n, Scalar.N)
    assertEquals(reference.curve.field.characteristic, Fe.P)
    assertEquals(reference.curve.b.toBigInteger(), Fe.toBigInteger(Fe.B))
    assertEquals(reference.g.getEncoded(true).toHex(), Element.GENERATOR.encode().toHex())
  }

  @Test
  fun multiplicationMatchesBouncyCastle() {
    val edgeCases = (1L..40L).map(BigInteger::valueOf) + (1L..20L).map { Scalar.N.subtract(BigInteger.valueOf(it)) }
    for (k in edgeCases + List(50) { Scalar.random(rng).value }) {
      assertEquals(reference.g.multiply(k).getEncoded(true).toHex(), (Element.GENERATOR * Scalar.of(k)).encode().toHex())
    }
  }

  @Test
  fun additionHandlesEveryCase() {
    repeat(20) {
      val a = Scalar.random(rng)
      val b = Scalar.random(rng)
      val p = Element.GENERATOR * a
      assertEquals(Element.GENERATOR * (a + b), p + Element.GENERATOR * b)
      assertEquals(Element.GENERATOR * (a + a), p + p)
      assertEquals(p, p + Element.IDENTITY)
      assertEquals(p, Element.IDENTITY + p)
      assertTrue((p + -p).isIdentity)
    }
    assertTrue((Element.IDENTITY + Element.IDENTITY).isIdentity)
    assertTrue((Element.GENERATOR * Scalar.ZERO).isIdentity)
  }

  @Test
  fun decodingAgreesWithBouncyCastle() {
    var accepted = 0
    repeat(200) {
      val bytes = byteArrayOf((2 + it % 2).toByte()) + ByteArray(48).also(rng::nextBytes)
      val expected = runCatching { reference.curve.decodePoint(bytes) }.getOrNull()
      val actual = Element.decode(bytes)
      assertEquals(expected?.getEncoded(true)?.toHex(), actual?.encode()?.toHex())
      // Doubling uses y, so this also checks that the right root was picked.
      assertEquals(expected?.twice()?.getEncoded(true)?.toHex(), actual?.double()?.encode()?.toHex())
      if (actual != null) accepted++
    }
    assertTrue("accepted $accepted", accepted in 50..150)
  }

  @Test
  fun decodingRejectsInvalidEncodings() {
    val valid = Element.GENERATOR.encode()
    assertNotNull(Element.decode(valid))
    for (prefix in listOf(0, 1, 4, 5, 0x82)) {
      assertNull(Element.decode(valid.copyOf().also { it[0] = prefix.toByte() }))
    }
    assertNull(Element.decode(byteArrayOf(0)))
    assertNull(Element.decode(valid.copyOf(48)))
    assertNull(Element.decode(valid + 0))
    assertNull(Element.decode(reference.g.getEncoded(false)))
  }

  @Test
  fun decodingRejectsCoordinatesFromP() {
    // x = 0 and up are tried until a valid one is found, and x + p is the same point in a non-canonical form.
    val x = generateSequence(BigInteger.ZERO) { it.add(BigInteger.ONE) }.first { Element.decode(encoding(it)) != null }
    assertNull(Element.decode(encoding(x.add(Fe.P))))
    assertNull(Element.decode(("02" + "ff".repeat(48)).hexToBytes()))
  }

  @Test
  fun identityHasNoEncoding() {
    assertThrows(IllegalStateException::class.java) { Element.IDENTITY.encode() }
  }

  private fun encoding(x: BigInteger) = ("02" + x.toString(16).padStart(96, '0')).hexToBytes()

  @Test
  fun theIdentityEqualsOnlyItself() {
    val identity = Element.GENERATOR * Scalar.ZERO
    assertEquals(Element.IDENTITY, identity)
    assertEquals(Element.IDENTITY.hashCode(), identity.hashCode())
    assertNotEquals(Element.IDENTITY, Element.GENERATOR)
    assertNotEquals(Element.GENERATOR, Element.IDENTITY)
    assertEquals("Element(identity)", identity.toString())
  }
}
