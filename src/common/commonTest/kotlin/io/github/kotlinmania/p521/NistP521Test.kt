package io.github.kotlinmania.p521

import io.github.kotlinmania.ecdsa.EcdsaError
import io.github.kotlinmania.p521.testvectors.ecdsa.ECDSA_TEST_VECTORS
import io.github.kotlinmania.p521.testvectors.ecdsa.P521TestVector
import io.github.kotlinmania.p521.testvectors.group.ADD_TEST_VECTORS
import io.github.kotlinmania.p521.testvectors.group.MUL_TEST_VECTORS
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull

class NistP521Test {
    @Test
    fun curveMetadataAndFieldScalarArithmetic() {
        assertEquals(66, NistP521.FIELD_BYTES_SIZE)
        assertEquals("1.3.132.0.35", NistP521.OID)
        assertEquals("P-521", NistP521.CRV)

        val feTwo = FieldElement.TWO
        val feInv = feTwo.invert()!!
        assertEquals(FieldElement.ONE, feTwo * feInv)
        val four = feTwo + feTwo
        assertEquals(four, four.sqrt()!!.square())

        val sOne = Scalar.ONE
        val sTwo = sOne + sOne
        val sThree = sTwo + sOne
        assertEquals(sTwo * sThree, sThree + sThree)
        assertEquals(sTwo, -(-sTwo))
        assertEquals(Scalar.ONE, sThree * sThree.invert()!!)
    }

    @Test
    fun affineSec1AndValidation() {
        val gen = AffinePoint.GENERATOR
        val compressed = gen.toSec1Bytes(compress = true)
        val uncompressed = gen.toSec1Bytes(compress = false)
        assertEquals(67, compressed.size)
        assertEquals(133, uncompressed.size)
        assertEquals(gen, AffinePoint.fromSec1Bytes(compressed))
        assertEquals(gen, AffinePoint.fromSec1Bytes(uncompressed))
        assertEquals(gen, -(-gen))
        assertEquals(AffinePoint.IDENTITY, AffinePoint.fromSec1Bytes(byteArrayOf(0x00)))

        val bad = uncompressed.copyOf()
        bad[132] = (bad[132].toInt() xor 0x01).toByte()
        assertNull(AffinePoint.fromSec1Bytes(bad))
        assertNull(AffinePoint.fromCoordinates(FieldElement.ONE, FieldElement.ONE))
    }

    @Test
    fun groupAddVectors() {
        var acc = ProjectivePoint.IDENTITY
        for ((expectedX, expectedY) in ADD_TEST_VECTORS) {
            acc = acc + ProjectivePoint.GENERATOR
            val aff = acc.toAffine()
            assertEquals(expectedX.toList(), aff.x.toBytes().toList())
            assertEquals(expectedY.toList(), aff.y.toBytes().toList())
        }
    }

    @Test
    fun groupMulVectorsBatch1() {
        verifyMulVectors(0, 4)
    }

    @Test
    fun groupMulVectorsBatch2() {
        verifyMulVectors(4, 8)
    }

    @Test
    fun groupMulVectorsBatch3() {
        verifyMulVectors(8, 12)
    }

    @Test
    fun groupMulVectorsBatch4() {
        verifyMulVectors(12, 16)
    }

    @Test
    fun groupMulVectorsBatch5() {
        verifyMulVectors(16, 20)
    }

    @Test
    fun groupMulVectorsBatch6() {
        verifyMulVectors(20, 24)
    }

    @Test
    fun groupMulVectorsBatch7() {
        verifyMulVectors(24, 28)
    }

    @Test
    fun groupMulVectorsBatch8() {
        verifyMulVectors(28, MUL_TEST_VECTORS.size)
    }

    private fun verifyMulVectors(
        fromIndex: Int,
        toIndex: Int,
    ) {
        for ((kBytes, expectedX, expectedY) in MUL_TEST_VECTORS.subList(fromIndex, toIndex)) {
            val k = Scalar.fromBytes(kBytes)!!
            val pt = (ProjectivePoint.GENERATOR * k).toAffine()
            assertEquals(expectedX.toList(), pt.x.toBytes().toList())
            assertEquals(expectedY.toList(), pt.y.toBytes().toList())
        }
    }

    @Test
    fun rfc6979AppendixA27() {
        val x =
            "00FAD06DAA62BA3B25D2FB40133DA757205DE67F5BB0018FEE8C86E1B68C7E75CAA896EB32F1F47C70855836A6D16FCC1466F6D8FBEC67DB89EC0C08B0E996B83538"
                .hexToByteArray()
        val signer = SigningKey.fromBytes(x)!!
        val verifier = signer.verifyingKey()
        val msg = "sample".encodeToByteArray()
        val sig = signer.sign(msg)
        assertEquals(
            "00C328FAFCBD79DD77850370C46325D987CB525569FB63C5D3BC53950E6D4C5F174E25A1EE9017B5D450606ADD152B534931D7D4E8455CC91F9B15BF05EC36E377FA"
                .lowercase() +
                "00617CCE7CF5064806C467F678D3B4080D6F1CC50AF26CA209417308281B68AF282623EAA63E5B5C0723D8B8C37FF0777B1A20F8CCB1DCCC43997F1EE0E44DA4A67A"
                    .lowercase(),
            sig.toBytes().toHexString(),
        )
        verifier.verify(msg, sig)
        assertFailsWith<EcdsaError.InvalidSignature> {
            verifier.verify("tampered".encodeToByteArray(), sig)
        }
    }

    @Test
    fun fips1864EcdsaVectorsBatch1() {
        verifyFipsVectors(ECDSA_TEST_VECTORS.subList(0, 2))
    }

    @Test
    fun fips1864EcdsaVectorsBatch2() {
        verifyFipsVectors(ECDSA_TEST_VECTORS.subList(2, 4))
    }

    @Test
    fun fips1864EcdsaVectorsBatch3() {
        verifyFipsVectors(ECDSA_TEST_VECTORS.subList(4, 6))
    }

    @Test
    fun fips1864EcdsaVectorsBatch4() {
        verifyFipsVectors(ECDSA_TEST_VECTORS.subList(6, 8))
    }

    @Test
    fun fips1864EcdsaVectorsBatch5() {
        verifyFipsVectors(ECDSA_TEST_VECTORS.subList(8, 10))
    }

    @Test
    fun fips1864EcdsaVectorsBatch6() {
        verifyFipsVectors(ECDSA_TEST_VECTORS.subList(10, 12))
    }

    @Test
    fun fips1864EcdsaVectorsBatch7() {
        verifyFipsVectors(ECDSA_TEST_VECTORS.subList(12, 14))
    }

    @Test
    fun fips1864EcdsaVectorsBatch8() {
        verifyFipsVectors(ECDSA_TEST_VECTORS.subList(14, ECDSA_TEST_VECTORS.size))
    }

    private fun verifyFipsVectors(vectors: List<P521TestVector>) {
        for (vec in vectors) {
            val signer = SigningKey.fromBytes(vec.d)!!
            val verifier = signer.verifyingKey()
            assertEquals(
                vec.qX.toList(),
                verifier.affinePoint.x
                    .toBytes()
                    .toList(),
            )
            assertEquals(
                vec.qY.toList(),
                verifier.affinePoint.y
                    .toBytes()
                    .toList(),
            )
            val sig = Signature(vec.r, vec.s)
            // Upstream TestVector stores the 64-byte SHA-512 hash right-aligned with 2 leading 0x00 bytes
            verifier.verifyPrehash(vec.m.copyOfRange(2, 66), sig)
        }
    }

    @Test
    fun ecdhRoundtrip() {
        val alice = EphemeralSecret(Scalar.fromU64(98765uL))
        val bob = EphemeralSecret(Scalar.fromU64(43210uL))
        val aliceShared = alice.diffieHellman(bob.publicKey())
        val bobShared = bob.diffieHellman(alice.publicKey())
        assertEquals(aliceShared, bobShared)
        assertNotEquals(ByteArray(66).toList(), aliceShared.rawSecretBytes().toList())
        alice.close()
        aliceShared.close()
    }

    @Test
    fun derAndPemRoundtrip() {
        val signer = SigningKey.random()
        val msg = "p521-kotlin message".encodeToByteArray()
        val sig = signer.sign(msg)
        val der = sig.toDer()
        assertEquals(sig, Signature.fromDer(der))
        signer.verifyingKey().verify(msg, Signature.fromDer(der))

        val sec1Der = signer.toSec1Der()
        val pkcs8Der = signer.toPkcs8Der()
        val pkcs8Pem = signer.toPkcs8Pem()
        assertEquals(signer.toBytes().toList(), SigningKey.fromSec1Der(sec1Der)?.toBytes()?.toList())
        assertEquals(signer.toBytes().toList(), SigningKey.fromPkcs8Der(pkcs8Der)?.toBytes()?.toList())
        assertEquals(signer.toBytes().toList(), SigningKey.fromPkcs8Pem(pkcs8Pem)?.toBytes()?.toList())

        val verifier = signer.verifyingKey()
        val spkiDer = verifier.toSubjectPublicKeyInfoDer()
        val spkiPem = verifier.toSubjectPublicKeyInfoPem()
        assertEquals(verifier, VerifyingKey.fromSubjectPublicKeyInfoDer(spkiDer))
        assertEquals(verifier, VerifyingKey.fromSubjectPublicKeyInfoPem(spkiPem))

        assertNotNull(SecretKey.fromBytes(signer.toBytes()))
        signer.close()
        assertEquals(ByteArray(66).toList(), signer.toBytes().toList())
        assertFalse(verifier.affinePoint.isIdentity())
    }
}
