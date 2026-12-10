package io.bizkit.voprf.p384

import io.bizkit.voprf.VoprfException
import io.bizkit.voprf.hexToBytes
import io.bizkit.voprf.loadJson
import io.bizkit.voprf.objects
import io.bizkit.voprf.strings
import io.bizkit.voprf.toHex
import java.security.SecureRandom
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Test

/** RFC 9497 appendix A.4.2: P384-SHA384 in VOPRF mode. */
class VoprfTest {
  private val fixture = loadJson("voprf_p384_sha384.json")
  private val keyPair = KeyPair.fromSecretKey(Scalar.fromCanonicalBytes(fixture.getString("skSm").hexToBytes())!!)
  private val rng = SecureRandom()

  private class Vector(
    val inputs: List<BlindedInput>,
    val evaluated: List<Element>,
    val proof: ByteArray,
    val proofRandomScalar: Scalar,
    val outputs: List<String>,
    val blindedHex: List<String>,
  )

  private val vectors = fixture.getJSONArray("vectors").objects().map { v ->
    val inputs = v.getJSONArray("Input").strings().map { it.hexToBytes() }
    val blinds = v.getJSONArray("Blind").strings().map { Scalar.fromCanonicalBytes(it.hexToBytes())!! }
    Vector(
      inputs = inputs.zip(blinds) { input, blind -> VoprfClient.blind(input, blind) },
      evaluated = v.getJSONArray("EvaluationElement").strings().map { Element.decode(it.hexToBytes())!! },
      proof = v.getString("Proof").hexToBytes(),
      proofRandomScalar = Scalar.fromCanonicalBytes(v.getString("ProofRandomScalar").hexToBytes())!!,
      outputs = v.getJSONArray("Output").strings(),
      blindedHex = v.getJSONArray("BlindedElement").strings(),
    )
  }

  @Test
  fun deriveKeyPairMatchesVector() {
    val derived = VoprfServer.deriveKeyPair(fixture.getString("Seed").hexToBytes(), fixture.getString("KeyInfo").hexToBytes())
    assertEquals(fixture.getString("skSm"), derived.secretKey.toBytes().toHex())
    assertEquals(fixture.getString("pkSm"), derived.publicKey.encode().toHex())
  }

  @Test
  fun publicKeyMatchesSecretKey() {
    assertEquals(fixture.getString("pkSm"), keyPair.publicKey.encode().toHex())
  }

  @Test
  fun blindMatchesVectors() {
    for (vector in vectors) {
      assertEquals(vector.blindedHex, vector.inputs.map { it.blindedElement.encode().toHex() })
    }
  }

  @Test
  fun blindEvaluateReproducesEvaluationsAndProofs() {
    for (vector in vectors) {
      val evaluation = VoprfServer.blindEvaluate(keyPair, vector.inputs.map { it.blindedElement }, vector.proofRandomScalar)
      assertEquals(vector.evaluated, evaluation.evaluatedElements)
      assertEquals(vector.proof.toHex(), evaluation.proof.encode().toHex())
    }
  }

  @Test
  fun finalizeVerifiesProofAndMatchesOutputs() {
    for (vector in vectors) {
      val outputs = VoprfClient.finalize(vector.inputs, vector.evaluated, Proof.decode(vector.proof)!!, keyPair.publicKey, rng)
      assertEquals(vector.outputs, outputs.map { it.toHex() })
    }
  }

  @Test
  fun evaluateMatchesOutputs() {
    for (vector in vectors) {
      assertEquals(vector.outputs, vector.inputs.map { VoprfServer.evaluate(keyPair.secretKey, it.input).toHex() })
    }
  }

  @Test
  fun rejectsTamperedProof() {
    val vector = vectors.last()
    val tampered = vector.proof.copyOf().also { it[5] = (it[5].toInt() xor 1).toByte() }
    val proof = checkNotNull(Proof.decode(tampered))
    assertThrows(VoprfException::class.java) {
      VoprfClient.finalize(vector.inputs, vector.evaluated, proof, keyPair.publicKey, rng)
    }
  }

  @Test
  fun rejectsSwappedEvaluations() {
    val vector = vectors.last()
    assertThrows(VoprfException::class.java) {
      VoprfClient.finalize(vector.inputs, vector.evaluated.reversed(), Proof.decode(vector.proof)!!, keyPair.publicKey, rng)
    }
  }

  @Test
  fun rejectsWrongPublicKey() {
    val vector = vectors.first()
    assertThrows(VoprfException::class.java) {
      VoprfClient.finalize(vector.inputs, vector.evaluated, Proof.decode(vector.proof)!!, VoprfServer.generateKeyPair(rng).publicKey, rng)
    }
  }

  @Test
  fun proofDecodingRejectsNonCanonicalAndZeroScalars() {
    val valid = vectors.first().proof
    assertNull(Proof.decode(ByteArray(48) + valid.copyOfRange(48, 96)))
    assertNull(Proof.decode(valid.copyOfRange(0, 48) + Scalar.N.toByteArray().takeLast(48).toByteArray()))
    assertNull(Proof.decode(valid.copyOf(95)))
  }

  @Test
  fun batchRoundTrip() {
    val serverKey = VoprfServer.generateKeyPair(rng)
    val inputs = List(25) { i -> VoprfClient.blind(byteArrayOf(i.toByte(), 7, 7), rng) }
    val evaluation = VoprfServer.blindEvaluate(serverKey, inputs.map { it.blindedElement }, rng)
    val outputs = VoprfClient.finalize(inputs, evaluation.evaluatedElements, evaluation.proof, serverKey.publicKey, rng)
    assertEquals(inputs.map { VoprfServer.evaluate(serverKey.secretKey, it.input).toHex() }, outputs.map { it.toHex() })
  }

  @Test
  fun rejectsZeroBlind() {
    assertThrows(VoprfException::class.java) { VoprfClient.blind(byteArrayOf(1), Scalar.ZERO) }
  }

  /** A server that knows k can pick s = -c·k, which makes both commitments the identity. */
  @Test
  fun rejectsProofWithIdentityCommitments() {
    val input = VoprfClient.blind(byteArrayOf(1), rng)
    val evaluated = input.blindedElement * keyPair.secretKey
    val proof = Proof(Scalar.ONE, Scalar.ZERO - keyPair.secretKey)
    assertThrows(VoprfException::class.java) {
      VoprfClient.finalize(listOf(input), listOf(evaluated), proof, keyPair.publicKey, rng)
    }
  }
}
