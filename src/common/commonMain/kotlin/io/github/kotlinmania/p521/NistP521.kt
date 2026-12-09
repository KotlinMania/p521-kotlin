package io.github.kotlinmania.p521

import io.github.kotlinmania.asn1.bitstring.BitString
import io.github.kotlinmania.asn1.objectidentifier.ObjectIdentifier
import io.github.kotlinmania.asn1.parser.parseSingleBytes
import io.github.kotlinmania.asn1.types.Asn1BitString
import io.github.kotlinmania.asn1.types.Asn1ByteArray
import io.github.kotlinmania.asn1.types.Asn1Explicit
import io.github.kotlinmania.asn1.types.Asn1ObjectIdentifier
import io.github.kotlinmania.asn1.types.BigUint
import io.github.kotlinmania.asn1.types.Explicit
import io.github.kotlinmania.asn1.types.Sequence
import io.github.kotlinmania.asn1.types.SequenceWriter
import io.github.kotlinmania.asn1.writer.writeSingleBytes
import io.github.kotlinmania.pem.Pem
import io.github.kotlinmania.rustlang.core.result.Result
import io.github.kotlinmania.zeroize.Zeroize
import io.github.kotlinmania.zeroize.ZeroizeOnDrop
import io.github.kotlinmania.pem.encode as encodePem
import io.github.kotlinmania.pem.parse as parsePem

/**
 * NIST P-521 (`secp521r1`) elliptic curve, NIST SP 800-186.
 */
object NistP521 {
    const val FIELD_BYTES_SIZE: Int = 66

    const val MODULUS_HEX: String = FieldElement.MODULUS_HEX

    const val ORDER_HEX: String = Scalar.ORDER_HEX

    const val COMPRESS_POINTS: Boolean = false

    const val COMPACT_POINTS: Boolean = false

    /** OID for NIST P-521 (`secp521r1`): 1.3.132.0.35 */
    const val OID: String = "1.3.132.0.35"

    const val CRV: String = "P-521"

    fun decodeFieldBytes(bytes: ByteArray): FieldElement = FieldElement.fromBytes(bytes)

    fun encodeFieldBytes(fe: FieldElement): ByteArray = fe.toBytes()
}

/** Non-zero scalar in NIST P-521 group. */
class NonZeroScalar(
    val scalar: Scalar,
) : Zeroize,
    ZeroizeOnDrop,
    AutoCloseable {
    init {
        require(!scalar.isZero()) { "Scalar must not be zero" }
    }

    override fun zeroize() {
        scalar.zeroize()
    }

    override fun close() {
        zeroize()
    }

    companion object {
        fun fromBytes(bytes: ByteArray): NonZeroScalar? {
            val s = Scalar.fromBytes(bytes) ?: return null
            return if (s.isZero()) null else NonZeroScalar(s)
        }

        fun random(): NonZeroScalar {
            while (true) {
                val s = Scalar.random()
                if (!s.isZero()) {
                    return NonZeroScalar(s)
                }
            }
        }
    }
}

/** Public key represented by an [AffinePoint]. */
class PublicKey(
    val point: AffinePoint,
) {
    init {
        require(!point.isIdentity()) { "PublicKey cannot be the identity point" }
    }

    fun toSec1Bytes(compress: Boolean = false): ByteArray = point.toSec1Bytes(compress)

    fun toEncodedPoint(compress: Boolean = false): EncodedPoint = point.toEncodedPoint(compress)

    fun toSubjectPublicKeyInfoDer(): ByteArray = P521KeyEncoding.encodeSpkiDer(toSec1Bytes(false))

    fun toSubjectPublicKeyInfoPem(): String =
        encodePem(Pem.new("PUBLIC KEY", toSubjectPublicKeyInfoDer()))

    override fun equals(other: Any?): Boolean = other is PublicKey && point == other.point

    override fun hashCode(): Int = point.hashCode()

    companion object {
        fun fromSec1Bytes(bytes: ByteArray): PublicKey? {
            val pt = AffinePoint.fromSec1Bytes(bytes) ?: return null
            return if (pt.isIdentity()) null else PublicKey(pt)
        }

        fun fromSubjectPublicKeyInfoDer(derBytes: ByteArray): PublicKey? =
            P521KeyEncoding.decodeSpkiDer(derBytes)?.let(::fromSec1Bytes)

        fun fromSubjectPublicKeyInfoPem(pemText: String): PublicKey? {
            val pem =
                when (val res = parsePem(pemText)) {
                    is Result.Ok -> res.okValue()
                    is Result.Err -> return null
                }
            if (pem.tag() != "PUBLIC KEY") return null
            return fromSubjectPublicKeyInfoDer(pem.contentsBytes())
        }
    }
}

/** Secret key represented by a [NonZeroScalar]. */
class SecretKey(
    val scalar: NonZeroScalar,
) : Zeroize,
    ZeroizeOnDrop,
    AutoCloseable {
    fun publicKey(): PublicKey = PublicKey((ProjectivePoint.GENERATOR * scalar.scalar).toAffine())

    fun toBytes(): ByteArray = scalar.scalar.toBytes()

    fun toSec1Der(): ByteArray =
        P521KeyEncoding.encodeSec1Der(toBytes(), publicKey().toSec1Bytes(false))

    fun toSec1Pem(): String = encodePem(Pem.new("EC PRIVATE KEY", toSec1Der()))

    fun toPkcs8Der(): ByteArray =
        P521KeyEncoding.encodePkcs8Der(toBytes(), publicKey().toSec1Bytes(false))

    fun toPkcs8Pem(): String = encodePem(Pem.new("PRIVATE KEY", toPkcs8Der()))

    override fun zeroize() {
        scalar.zeroize()
    }

    override fun close() {
        zeroize()
    }

    companion object {
        fun random(): SecretKey = SecretKey(NonZeroScalar.random())

        fun fromBytes(bytes: ByteArray): SecretKey? {
            val s = Scalar.fromBytes(bytes) ?: return null
            if (s.isZero()) return null
            return SecretKey(NonZeroScalar(s))
        }

        fun fromSec1Der(derBytes: ByteArray): SecretKey? =
            P521KeyEncoding.decodeSec1Der(derBytes)?.let(::fromBytes)

        fun fromSec1Pem(pemText: String): SecretKey? {
            val pem =
                when (val res = parsePem(pemText)) {
                    is Result.Ok -> res.okValue()
                    is Result.Err -> return null
                }
            if (pem.tag() != "EC PRIVATE KEY") return null
            return fromSec1Der(pem.contentsBytes())
        }

        fun fromPkcs8Der(derBytes: ByteArray): SecretKey? =
            P521KeyEncoding.decodePkcs8Der(derBytes)?.let(::fromBytes)

        fun fromPkcs8Pem(pemText: String): SecretKey? {
            val pem =
                when (val res = parsePem(pemText)) {
                    is Result.Ok -> res.okValue()
                    is Result.Err -> return null
                }
            return when (pem.tag()) {
                "PRIVATE KEY" -> fromPkcs8Der(pem.contentsBytes())
                "EC PRIVATE KEY" -> fromSec1Der(pem.contentsBytes())
                else -> null
            }
        }
    }
}

/** Encoded point bytes. */
class EncodedPoint(
    val bytes: ByteArray,
)

internal object P521KeyEncoding {
    private val ecPublicKeyOid: ObjectIdentifier =
        ObjectIdentifier.fromString("1.2.840.10045.2.1")!!
    private val p521CurveOid: ObjectIdentifier =
        ObjectIdentifier.fromString(NistP521.OID)!!
    private val integerZero: BigUint = BigUint.new(listOf(0u.toUByte()))!!
    private val integerOne: BigUint = BigUint.new(listOf(1u.toUByte()))!!

    fun encodeSpkiDer(sec1Point: ByteArray): ByteArray {
        val spkBitString =
            BitString.new(List(sec1Point.size) { i -> sec1Point[i].toUByte() }, 0u.toUByte())
                ?: throw IllegalArgumentException("Invalid public key bytes for BIT STRING")
        val algWriter =
            SequenceWriter { w ->
                when (val res = w.writeElement(ecPublicKeyOid, Asn1ObjectIdentifier)) {
                    is Result.Ok -> w.writeElement(p521CurveOid, Asn1ObjectIdentifier)
                    is Result.Err -> res
                }
            }
        val spkiWriter =
            SequenceWriter { w ->
                when (val res = w.writeElement(algWriter, SequenceWriter)) {
                    is Result.Ok -> w.writeElement(spkBitString, Asn1BitString)
                    is Result.Err -> res
                }
            }
        return when (val res = writeSingleBytes(spkiWriter, SequenceWriter)) {
            is Result.Ok -> res.okValue()
            is Result.Err -> throw IllegalStateException("Failed to encode SPKI DER")
        }
    }

    fun decodeSpkiDer(derBytes: ByteArray): ByteArray? {
        val seq =
            when (val res = parseSingleBytes(derBytes, Sequence)) {
                is Result.Ok -> res.okValue()
                is Result.Err -> return null
            }
        val parsed =
            seq.parse { inner ->
                val algSeq =
                    when (val res = inner.readElement(Sequence)) {
                        is Result.Ok -> res.okValue()
                        is Result.Err -> return@parse Result.Err(res.errValue())
                    }
                val algOk =
                    algSeq.parse { algInner ->
                        val oid1 =
                            when (val res = algInner.readElement(Asn1ObjectIdentifier)) {
                                is Result.Ok -> res.okValue()
                                is Result.Err -> return@parse Result.Err(res.errValue())
                            }
                        val oid2 =
                            when (val res = algInner.readElement(Asn1ObjectIdentifier)) {
                                is Result.Ok -> res.okValue()
                                is Result.Err -> return@parse Result.Err(res.errValue())
                            }
                        Result.Ok(oid1 == ecPublicKeyOid && oid2 == p521CurveOid)
                    }
                val isP521Alg =
                    when (algOk) {
                        is Result.Ok -> algOk.okValue()
                        is Result.Err -> return@parse Result.Err(algOk.errValue())
                    }
                val spk =
                    when (val res = inner.readElement(Asn1BitString)) {
                        is Result.Ok -> res.okValue()
                        is Result.Err -> return@parse Result.Err(res.errValue())
                    }
                if (!isP521Alg || spk.paddingBits() != 0u.toUByte()) {
                    Result.Ok(null)
                } else {
                    val raw = spk.asBytes()
                    Result.Ok(ByteArray(raw.size) { i -> raw[i].toByte() })
                }
            }
        return when (parsed) {
            is Result.Ok -> parsed.okValue()
            is Result.Err -> null
        }
    }

    fun encodeSec1Der(
        secretBytes: ByteArray,
        publicPointBytes: ByteArray? = null,
    ): ByteArray {
        val writer =
            SequenceWriter { w ->
                val r1 = w.writeElement(integerOne, BigUint)
                if (r1 is Result.Err) return@SequenceWriter r1
                val r2 = w.writeElement(secretBytes, Asn1ByteArray)
                if (r2 is Result.Err) return@SequenceWriter r2
                val r3 =
                    w.writeElement(
                        Explicit.new(p521CurveOid),
                        Asn1Explicit.of(0u, Asn1ObjectIdentifier),
                    )
                if (r3 is Result.Err || publicPointBytes == null) return@SequenceWriter r3
                val pubBs =
                    BitString.new(
                        List(publicPointBytes.size) { i -> publicPointBytes[i].toUByte() },
                        0u.toUByte(),
                    ) ?: return@SequenceWriter r3
                w.writeElement(Explicit.new(pubBs), Asn1Explicit.of(1u, Asn1BitString))
            }
        return when (val res = writeSingleBytes(writer, SequenceWriter)) {
            is Result.Ok -> res.okValue()
            is Result.Err -> throw IllegalStateException("Failed to encode SEC1 ECPrivateKey DER")
        }
    }

    fun decodeSec1Der(derBytes: ByteArray): ByteArray? {
        val seq =
            when (val res = parseSingleBytes(derBytes, Sequence)) {
                is Result.Ok -> res.okValue()
                is Result.Err -> return null
            }
        val parsed =
            seq.parse { inner ->
                val version =
                    when (val res = inner.readElement(BigUint)) {
                        is Result.Ok -> res.okValue()
                        is Result.Err -> return@parse Result.Err(res.errValue())
                    }
                val keyBytes =
                    when (val res = inner.readElement(Asn1ByteArray)) {
                        is Result.Ok -> res.okValue()
                        is Result.Err -> return@parse Result.Err(res.errValue())
                    }
                val paramsOpt =
                    when (val res = inner.readOptionalElement(Asn1Explicit.of(0u, Asn1ObjectIdentifier))) {
                        is Result.Ok -> res.okValue()
                        is Result.Err -> return@parse Result.Err(res.errValue())
                    }
                when (val res = inner.readOptionalElement(Asn1Explicit.of(1u, Asn1BitString))) {
                    is Result.Ok -> Unit
                    is Result.Err -> return@parse Result.Err(res.errValue())
                }
                val validVersion = version.asBytes() == listOf(1u.toUByte())
                val validCurve = paramsOpt == null || paramsOpt.asInner() == p521CurveOid
                if (validVersion && validCurve && keyBytes.size == NistP521.FIELD_BYTES_SIZE) {
                    Result.Ok(keyBytes)
                } else {
                    Result.Ok(null)
                }
            }
        return when (parsed) {
            is Result.Ok -> parsed.okValue()
            is Result.Err -> null
        }
    }

    fun encodePkcs8Der(
        secretBytes: ByteArray,
        publicPointBytes: ByteArray? = null,
    ): ByteArray {
        val innerEc = encodeSec1DerWithoutCurve(secretBytes, publicPointBytes)
        val algWriter =
            SequenceWriter { w ->
                when (val res = w.writeElement(ecPublicKeyOid, Asn1ObjectIdentifier)) {
                    is Result.Ok -> w.writeElement(p521CurveOid, Asn1ObjectIdentifier)
                    is Result.Err -> res
                }
            }
        val p8Writer =
            SequenceWriter { w ->
                val r1 = w.writeElement(integerZero, BigUint)
                if (r1 is Result.Err) return@SequenceWriter r1
                val r2 = w.writeElement(algWriter, SequenceWriter)
                if (r2 is Result.Err) return@SequenceWriter r2
                w.writeElement(innerEc, Asn1ByteArray)
            }
        return when (val res = writeSingleBytes(p8Writer, SequenceWriter)) {
            is Result.Ok -> res.okValue()
            is Result.Err -> throw IllegalStateException("Failed to encode PKCS#8 PrivateKeyInfo DER")
        }
    }

    fun decodePkcs8Der(derBytes: ByteArray): ByteArray? {
        val seq =
            when (val res = parseSingleBytes(derBytes, Sequence)) {
                is Result.Ok -> res.okValue()
                is Result.Err -> return null
            }
        val parsed =
            seq.parse { inner ->
                val version =
                    when (val res = inner.readElement(BigUint)) {
                        is Result.Ok -> res.okValue()
                        is Result.Err -> return@parse Result.Err(res.errValue())
                    }
                val algSeq =
                    when (val res = inner.readElement(Sequence)) {
                        is Result.Ok -> res.okValue()
                        is Result.Err -> return@parse Result.Err(res.errValue())
                    }
                val algOk =
                    algSeq.parse { algInner ->
                        val oid1 =
                            when (val res = algInner.readElement(Asn1ObjectIdentifier)) {
                                is Result.Ok -> res.okValue()
                                is Result.Err -> return@parse Result.Err(res.errValue())
                            }
                        val oid2 =
                            when (val res = algInner.readElement(Asn1ObjectIdentifier)) {
                                is Result.Ok -> res.okValue()
                                is Result.Err -> return@parse Result.Err(res.errValue())
                            }
                        Result.Ok(oid1 == ecPublicKeyOid && oid2 == p521CurveOid)
                    }
                val isP521Alg =
                    when (algOk) {
                        is Result.Ok -> algOk.okValue()
                        is Result.Err -> return@parse Result.Err(algOk.errValue())
                    }
                val ecDer =
                    when (val res = inner.readElement(Asn1ByteArray)) {
                        is Result.Ok -> res.okValue()
                        is Result.Err -> return@parse Result.Err(res.errValue())
                    }
                if (version.asBytes() != listOf(0u.toUByte()) || !isP521Alg) {
                    Result.Ok(null)
                } else {
                    Result.Ok(decodeSec1Der(ecDer))
                }
            }
        return when (parsed) {
            is Result.Ok -> parsed.okValue()
            is Result.Err -> null
        }
    }

    private fun encodeSec1DerWithoutCurve(
        secretBytes: ByteArray,
        publicPointBytes: ByteArray?,
    ): ByteArray {
        val writer =
            SequenceWriter { w ->
                val r1 = w.writeElement(integerOne, BigUint)
                if (r1 is Result.Err) return@SequenceWriter r1
                val r2 = w.writeElement(secretBytes, Asn1ByteArray)
                if (r2 is Result.Err || publicPointBytes == null) return@SequenceWriter r2
                val pubBs =
                    BitString.new(
                        List(publicPointBytes.size) { i -> publicPointBytes[i].toUByte() },
                        0u.toUByte(),
                    ) ?: return@SequenceWriter r2
                w.writeElement(Explicit.new(pubBs), Asn1Explicit.of(1u, Asn1BitString))
            }
        return when (val res = writeSingleBytes(writer, SequenceWriter)) {
            is Result.Ok -> res.okValue()
            is Result.Err -> throw IllegalStateException("Failed to encode inner SEC1 key DER")
        }
    }
}
