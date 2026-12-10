package io.bizkit.voprf.ristretto255

import io.bizkit.voprf.hexToBytes
import io.bizkit.voprf.loadJson
import io.bizkit.voprf.objects
import io.bizkit.voprf.strings
import io.bizkit.voprf.toHex
import java.math.BigInteger
import java.security.SecureRandom
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.Assert.assertThrows

class ElementTest {
  private val rfc = loadJson("ristretto255_rfc9496.json")
  private val noble = loadJson("ristretto255_noble.json")
  private val rng = SecureRandom()

  private fun point(hex: String) = checkNotNull(Element.decode(hex.hexToBytes())) { "Invalid point $hex" }

  private fun scalar(hex: String) = Scalar.fromCanonicalBytes(hex.hexToBytes())!!

  @Test
  fun smallMultiplesOfTheGenerator() {
    val expected = rfc.getJSONArray("smallMultiples").strings()
    var sum = Element.IDENTITY
    expected.forEachIndexed { i, hex ->
      assertEquals("$i·G by addition", hex, sum.encode().toHex())
      assertEquals("$i·G by multiplication", hex, (Element.GENERATOR * Scalar.of(BigInteger.valueOf(i.toLong()))).encode().toHex())
      assertEquals("decode then encode $i·G", hex, point(hex).encode().toHex())
      sum += Element.GENERATOR
    }
  }

  @Test
  fun oneWayMapMatchesRfcVectors() {
    for (case in rfc.getJSONArray("oneWayMap").objects()) {
      assertEquals(case.getString("output"), Element.fromUniformBytes(case.getString("input").hexToBytes()).encode().toHex())
    }
  }

  @Test
  fun oneWayMapMatchesNoble() {
    for (case in noble.getJSONArray("oneWayMap").objects()) {
      assertEquals(case.getString("output"), Element.fromUniformBytes(case.getString("input").hexToBytes()).encode().toHex())
    }
  }

  @Test
  fun decodingAgreesWithNoble() {
    var accepted = 0
    var rejected = 0
    for (case in noble.getJSONArray("decode").objects()) {
      val input = case.getString("input")
      val decoded = Element.decode(input.hexToBytes())
      if (case.isNull("output")) {
        assertNull("$input must be rejected", decoded)
        rejected++
      } else {
        assertEquals(input, case.getString("output"), decoded?.encode()?.toHex())
        accepted++
      }
    }
    assertTrue(accepted >= 150 && rejected >= 150)
  }

  @Test
  fun scalarMultiplicationAgreesWithNoble() {
    for (case in noble.getJSONArray("scalarMul").objects()) {
      val product = point(case.getString("point")) * scalar(case.getString("scalar"))
      assertEquals(case.getString("product"), product.encode().toHex())
    }
  }

  @Test
  fun additionAgreesWithNoble() {
    for (case in noble.getJSONArray("add").objects()) {
      val a = point(case.getString("a"))
      val b = point(case.getString("b"))
      assertEquals(case.getString("sum"), (a + b).encode().toHex())
      assertEquals(case.getString("difference"), (a - b).encode().toHex())
    }
  }

  @Test
  fun groupLaws() {
    repeat(10) {
      val a = Scalar.random(rng)
      val b = Scalar.random(rng)
      val g = Element.GENERATOR
      assertEquals(g * (a + b), g * a + g * b)
      assertEquals((g * a) * b, g * (a * b))
      val p = g * a
      assertEquals(p + p, p.double())
      assertTrue((p - p).isIdentity)
      assertTrue(!p.isIdentity)
    }
    assertTrue((Element.GENERATOR * Scalar.of(Scalar.L)).isIdentity)
    assertTrue(Element.IDENTITY.isIdentity)
    assertEquals("00".repeat(32), Element.IDENTITY.encode().toHex())
  }

  @Test
  fun rejectsWrongLength() {
    assertNull(Element.decode(ByteArray(31)))
    assertNull(Element.decode(ByteArray(33)))
  }

  @Test
  fun derivationNeeds64UniformBytes() {
    assertThrows(IllegalArgumentException::class.java) { Element.fromUniformBytes(ByteArray(63)) }
    assertThrows(IllegalArgumentException::class.java) { Scalar.fromWideBytes(ByteArray(65)) }
  }

  @Test
  fun theIdentityEncodesAsZeros() {
    assertEquals(Element.IDENTITY, Element.GENERATOR * Scalar.ZERO)
    assertEquals("Element(${"00".repeat(32)})", Element.IDENTITY.toString())
  }
}
