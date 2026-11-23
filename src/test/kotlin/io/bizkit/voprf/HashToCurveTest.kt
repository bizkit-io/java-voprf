package io.bizkit.voprf

import org.junit.Assert.assertEquals
import org.junit.Test

class HashToCurveTest {
  @Test
  fun expandMessageXmdAgreesWithNoble() {
    val cases = loadJson("ristretto255_noble.json").getJSONArray("expandMessageXmd").objects()
    for (case in cases) {
      val output = HashToCurve.expandMessageXmd(
        listOf(case.getString("msg").hexToBytes()),
        case.getString("dst").hexToBytes(),
        case.getInt("length"),
      )
      assertEquals(case.toString(), case.getString("output"), output.toHex())
    }
  }

  @Test
  fun messagePartsAreConcatenated() {
    val dst = "test".toByteArray()
    val whole = HashToCurve.expandMessageXmd(listOf("abcdef".toByteArray()), dst, 64)
    val parts = HashToCurve.expandMessageXmd(listOf("ab".toByteArray(), "".toByteArray(), "cdef".toByteArray()), dst, 64)
    assertEquals(whole.toHex(), parts.toHex())
  }
}
