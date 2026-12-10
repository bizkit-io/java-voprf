package io.bizkit.voprf.ristretto255

import io.bizkit.voprf.VoprfException
import io.bizkit.voprf.toHex
import java.security.SecureRandom
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Test

/** Input validation and value semantics of the public API. */
class ApiTest {
  private val rng = SecureRandom()
  private val keyPair = VoprfServer.generateKeyPair(rng)

  /** Hands out zero bytes on the first draw, which a generator of non-zero scalars has to reject. */
  private class ZeroFirstRandom : SecureRandom() {
    var draws = 0

    override fun nextBytes(bytes: ByteArray) {
      draws++
      if (draws == 1) bytes.fill(0) else super.nextBytes(bytes)
    }
  }

  private fun evaluated(input: ByteArray = byteArrayOf(1, 2, 3)): Pair<BlindedInput, BatchEvaluation> {
    val blinded = VoprfClient.blind(input, rng)
    return blinded to VoprfServer.blindEvaluate(keyPair, listOf(blinded.blindedElement), rng)
  }

  @Test
  fun randomScalarsAreNeverZero() {
    val zeroFirst = ZeroFirstRandom()
    assertNotEquals(Scalar.ZERO, Scalar.random(zeroFirst))
    assertEquals(2, zeroFirst.draws)
  }

  @Test
  fun everyStepWorksWithTheDefaultRandomness() {
    val serverKey = VoprfServer.generateKeyPair()
    val input = VoprfClient.blind(byteArrayOf(4, 5, 6))
    val evaluation = VoprfServer.blindEvaluate(serverKey, listOf(input.blindedElement))
    val output = VoprfClient.finalize(listOf(input), evaluation.evaluatedElements, evaluation.proof, serverKey.publicKey)
    assertEquals(VoprfServer.evaluate(serverKey.secretKey, input.input).toHex(), output.single().toHex())
    assertNotEquals(Scalar.random(), Scalar.random())
  }

  @Test
  fun scalarsCompareByValueAndNeverRevealIt() {
    val scalar = keyPair.secretKey
    val copy = checkNotNull(Scalar.fromCanonicalBytes(scalar.toBytes()))
    assertEquals(scalar, copy)
    assertEquals(scalar.hashCode(), copy.hashCode())
    assertNotEquals(scalar, Scalar.ONE)
    assertNotEquals(scalar, scalar.toBytes())
    assertEquals("Scalar(…)", scalar.toString())
  }

  @Test
  fun elementsCompareByEncoding() {
    val element = keyPair.publicKey
    val copy = checkNotNull(Element.decode(element.encode()))
    assertEquals(element, copy)
    assertEquals(element.hashCode(), copy.hashCode())
    assertNotEquals(element, Element.GENERATOR)
    assertNotEquals(element, element.encode())
    assertEquals("Element(${element.encode().toHex()})", element.toString())
  }

  @Test
  fun zeroHasNoInverse() {
    assertThrows(IllegalArgumentException::class.java) { Scalar.ZERO.invert(rng) }
  }

  @Test
  fun keyPairsNeedANonZeroSecretKey() {
    assertThrows(IllegalArgumentException::class.java) { KeyPair.fromSecretKey(Scalar.ZERO) }
    assertEquals(Element.GENERATOR * keyPair.secretKey, KeyPair.fromSecretKey(keyPair.secretKey).publicKey)
  }

  @Test
  fun blindEvaluateRejectsEmptyBatchesAndTheIdentity() {
    assertThrows(IllegalArgumentException::class.java) { VoprfServer.blindEvaluate(keyPair, emptyList(), rng) }
    assertThrows(VoprfException::class.java) { VoprfServer.blindEvaluate(keyPair, listOf(Element.IDENTITY), rng) }
  }

  @Test
  fun finalizeRejectsMismatchedBatchesAndTheIdentity() {
    val (input, evaluation) = evaluated()
    val elements = evaluation.evaluatedElements
    val proof = evaluation.proof
    val publicKey = keyPair.publicKey
    assertThrows(IllegalArgumentException::class.java) { VoprfClient.finalize(emptyList(), emptyList(), proof, publicKey, rng) }
    assertThrows(IllegalArgumentException::class.java) { VoprfClient.finalize(listOf(input, input), elements, proof, publicKey, rng) }
    assertThrows(VoprfException::class.java) { VoprfClient.finalize(listOf(input), listOf(Element.IDENTITY), proof, publicKey, rng) }
    assertThrows(VoprfException::class.java) { VoprfClient.finalize(listOf(input), elements, proof, Element.IDENTITY, rng) }
  }

  @Test
  fun proofsRoundTripAndRejectInvalidScalars() {
    val encoded = evaluated().second.proof.encode()
    assertEquals(Proof.SIZE, encoded.size)
    assertArrayEquals(encoded, checkNotNull(Proof.decode(encoded)).encode())
    val c = encoded.copyOfRange(0, Scalar.SIZE)
    assertNull("zero s", Proof.decode(c + ByteArray(Scalar.SIZE)))
    assertNull("s not below the order", Proof.decode(c + ByteArray(Scalar.SIZE) { -1 }))
    assertNull("too long", Proof.decode(encoded + 0))
  }

  @Test
  fun blindedInputsKeepTheirOwnCopyOfTheInput() {
    val input = byteArrayOf(1, 2, 3)
    val blinded = VoprfClient.blind(input, rng)
    input[0] = 9
    blinded.input[1] = 9
    assertArrayEquals(byteArrayOf(1, 2, 3), blinded.input)
  }

  @Test
  fun lengthPrefixedFieldsAreLimitedTo65535Bytes() {
    assertNotNull(VoprfServer.evaluate(keyPair.secretKey, ByteArray(0xffff)))
    assertThrows(IllegalArgumentException::class.java) { VoprfServer.evaluate(keyPair.secretKey, ByteArray(0x10000)) }
    assertThrows(IllegalArgumentException::class.java) { VoprfServer.deriveKeyPair(ByteArray(32), ByteArray(0x10000)) }
  }

  @Test
  fun expandMessageXmdRejectsArgumentsOutOfRange() {
    val message = listOf(byteArrayOf(1))
    assertEquals(255 * XMD_OUTPUT, HashToCurve.expandMessageXmd(message, ByteArray(255), 255 * XMD_OUTPUT).size)
    assertThrows(IllegalArgumentException::class.java) { HashToCurve.expandMessageXmd(message, ByteArray(256), 32) }
    assertThrows(IllegalArgumentException::class.java) { HashToCurve.expandMessageXmd(message, ByteArray(8), 0) }
    assertThrows(IllegalArgumentException::class.java) { HashToCurve.expandMessageXmd(message, ByteArray(8), 255 * XMD_OUTPUT + 1) }
  }

  private companion object {
    /** The output size of the suite's hash, which expand_message_xmd may repeat at most 255 times. */
    const val XMD_OUTPUT = 64
  }
}
