package io.bizkit.voprf.p384

import io.bizkit.voprf.loadJson
import io.bizkit.voprf.objects
import io.bizkit.voprf.toHex
import java.math.BigInteger
import org.bouncycastle.crypto.ec.CustomNamedCurves
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Test

/** RFC 9380 appendix J.2.1. */
class HashToCurveTest {
  private val fixture = loadJson("p384_rfc9380.json")
  private val dst = fixture.getString("dst").toByteArray()
  private val curve = CustomNamedCurves.getByName("secp384r1").curve

  private fun compressed(x: String, y: String) = curve.createPoint(BigInteger(x, 16), BigInteger(y, 16)).getEncoded(true).toHex()

  @Test
  fun hashToCurveMatchesVectors() {
    for (v in fixture.getJSONArray("vectors").objects()) {
      val uniform = HashToCurve.expandMessageXmd(listOf(v.getString("msg").toByteArray()), dst, 144)
      for (i in 0..1) {
        val u = Fe.reduce(uniform.copyOfRange(72 * i, 72 * (i + 1)))
        assertEquals(v.getString("u[$i]"), Fe.encode(u).toHex())
        assertEquals(compressed(v.getString("Q$i.x"), v.getString("Q$i.y")), Element.mapToCurve(u).encode().toHex())
      }
      val point = HashToCurve.hashToCurve(v.getString("msg").toByteArray(), dst)
      assertEquals(compressed(v.getString("P.x"), v.getString("P.y")), point.encode().toHex())
    }
  }

  @Test
  fun mapHandlesTheExceptionalInput() {
    val point = Element.mapToCurve(Fe.ZERO)
    assertNotNull(Element.decode(point.encode()))
    assertEquals(Element.decode(point.encode()), point)
  }

  @Test
  fun messagePartsAreConcatenated() {
    val whole = HashToCurve.expandMessageXmd(listOf("abcdef".toByteArray()), dst, 72)
    val parts = HashToCurve.expandMessageXmd(listOf("ab".toByteArray(), ByteArray(0), "cdef".toByteArray()), dst, 72)
    assertEquals(whole.toHex(), parts.toHex())
  }
}
