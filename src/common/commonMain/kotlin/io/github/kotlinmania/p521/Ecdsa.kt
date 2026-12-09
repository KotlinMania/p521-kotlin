// port-lint: source ecdsa.rs
package io.github.kotlinmania.p521

import io.github.kotlinmania.constanttimeeq.constantTimeEq
import io.github.kotlinmania.ecdsa.recovery.RecoveryId
import io.github.kotlinmania.sha2.Sha512
import io.github.kotlinmania.zeroize.Zeroize
import io.github.kotlinmania.zeroize.ZeroizeOnDrop
import io.github.kotlinmania.ecdsa.Signature as CoreSignature
import io.github.kotlinmania.ecdsa.signing.SigningKey as CoreSigningKey
import io.github.kotlinmania.ecdsa.verifying.VerifyingKey as CoreVerifyingKey

/**
 * ECDSA/P-521 fixed-size signature `(r, s)` as 66-byte big-endian arrays.
 */
data class Signature(
    val r: ByteArray,
    val s: ByteArray,
) {
    init {
        require(r.size == 66) { "r must be 66 bytes" }
        require(s.size == 66) { "s must be 66 bytes" }
    }

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is Signature) return false
        return constantTimeEq(r, other.r) && constantTimeEq(s, other.s)
    }

    override fun hashCode(): Int {
        var result = r.contentHashCode()
        result = 31 * result + s.contentHashCode()
        return result
    }

    fun toBytes(): ByteArray = r + s

    fun toDer(): ByteArray = toCore().toDer()

    fun normalizeS(): Signature? = toCore().normalizeS()?.let(::fromCore)

    internal fun toCore(): CoreSignature<FieldElement, Scalar> =
        CoreSignature.fromBytes(NistP521CurveParams, toBytes())

    companion object {
        fun fromBytes(bytes: ByteArray): Signature {
            require(bytes.size == 132) { "Signature must be 132 bytes" }
            return Signature(bytes.copyOfRange(0, 66), bytes.copyOfRange(66, 132))
        }

        fun fromScalars(
            r: Scalar,
            s: Scalar,
        ): Signature = fromCore(CoreSignature.fromScalars(NistP521CurveParams, r, s))

        fun fromDer(derBytes: ByteArray): Signature = fromCore(CoreSignature.fromDer(NistP521CurveParams, derBytes))

        internal fun fromCore(sig: CoreSignature<FieldElement, Scalar>): Signature =
            Signature(sig.r.toBytes(), sig.s.toBytes())
    }
}

/**
 * ECDSA/P-521 signing key.
 */
class SigningKey(
    val secretScalar: NonZeroScalar,
) : Zeroize,
    ZeroizeOnDrop,
    AutoCloseable {
    constructor(scalar: Scalar) : this(NonZeroScalar(scalar))

    private fun toCore(): CoreSigningKey<FieldElement, Scalar> =
        CoreSigningKey.fromScalar(NistP521CurveParams, secretScalar.scalar)

    fun verifyingKey(): VerifyingKey = VerifyingKey(AffinePoint.fromPrimeOrder(toCore().verifyingKey().asAffine()))

    fun sign(msg: ByteArray): Signature = Signature.fromCore(toCore().sign(msg))

    fun signPrehash(prehash: ByteArray): Signature = Signature.fromCore(toCore().signPrehash(prehash))

    fun signRecoverable(msg: ByteArray): Pair<Signature, RecoveryId> {
        val (sig, recId) = toCore().signRecoverable(msg)
        return Signature.fromCore(sig) to recId
    }

    fun signPrehashRecoverable(prehash: ByteArray): Pair<Signature, RecoveryId> {
        val (sig, recId) = toCore().signPrehashRecoverable(prehash)
        return Signature.fromCore(sig) to recId
    }

    fun toBytes(): ByteArray = secretScalar.scalar.toBytes()

    fun toPkcs8Der(): ByteArray =
        P521KeyEncoding.encodePkcs8Der(toBytes(), verifyingKey().toSec1Bytes(false))

    fun toPkcs8Pem(): String = SecretKey(NonZeroScalar(secretScalar.scalar)).toPkcs8Pem()

    fun toSec1Der(): ByteArray =
        P521KeyEncoding.encodeSec1Der(toBytes(), verifyingKey().toSec1Bytes(false))

    override fun zeroize() {
        secretScalar.zeroize()
    }

    override fun close() {
        zeroize()
    }

    companion object {
        fun random(): SigningKey = SigningKey(NonZeroScalar.random())

        fun fromBytes(bytes: ByteArray): SigningKey? {
            val s = Scalar.fromBytes(bytes) ?: return null
            if (s.isZero()) return null
            return SigningKey(NonZeroScalar(s))
        }

        fun fromPkcs8Der(derBytes: ByteArray): SigningKey? =
            P521KeyEncoding.decodePkcs8Der(derBytes)?.let(::fromBytes)

        fun fromPkcs8Pem(pemText: String): SigningKey? =
            SecretKey.fromPkcs8Pem(pemText)?.let { SigningKey(it.scalar) }

        fun fromSec1Der(derBytes: ByteArray): SigningKey? =
            P521KeyEncoding.decodeSec1Der(derBytes)?.let(::fromBytes)

        fun sha512Digest(message: ByteArray): ByteArray = Sha512.digest(message)
    }
}

/**
 * ECDSA/P-521 verifying key (public key).
 */
class VerifyingKey(
    val affinePoint: AffinePoint,
) {
    init {
        require(!affinePoint.isIdentity()) { "VerifyingKey cannot be the identity point" }
    }

    private fun toCore(): CoreVerifyingKey<FieldElement, Scalar> =
        CoreVerifyingKey.fromAffine(affinePoint.toPrimeOrder())

    fun toSec1Bytes(compress: Boolean = false): ByteArray = affinePoint.toSec1Bytes(compress)

    fun toSubjectPublicKeyInfoDer(): ByteArray =
        P521KeyEncoding.encodeSpkiDer(toSec1Bytes(false))

    fun toSubjectPublicKeyInfoPem(): String = PublicKey(affinePoint).toSubjectPublicKeyInfoPem()

    fun verify(
        msg: ByteArray,
        signature: Signature,
    ) {
        toCore().verify(msg, signature.toCore())
    }

    fun verifyPrehash(
        prehash: ByteArray,
        signature: Signature,
    ) {
        toCore().verifyPrehash(prehash, signature.toCore())
    }

    override fun equals(other: Any?): Boolean = other is VerifyingKey && affinePoint == other.affinePoint

    override fun hashCode(): Int = affinePoint.hashCode()

    companion object {
        fun fromSec1Bytes(bytes: ByteArray): VerifyingKey? {
            val pt = AffinePoint.fromSec1Bytes(bytes) ?: return null
            return if (pt.isIdentity()) null else VerifyingKey(pt)
        }

        fun fromSubjectPublicKeyInfoDer(derBytes: ByteArray): VerifyingKey? =
            P521KeyEncoding.decodeSpkiDer(derBytes)?.let(::fromSec1Bytes)

        fun fromSubjectPublicKeyInfoPem(pemText: String): VerifyingKey? =
            PublicKey.fromSubjectPublicKeyInfoPem(pemText)?.let { VerifyingKey(it.point) }

        fun recoverFromMsg(
            msg: ByteArray,
            signature: Signature,
            recoveryId: RecoveryId,
        ): VerifyingKey {
            val core = CoreVerifyingKey.recoverFromMsg(NistP521CurveParams, msg, signature.toCore(), recoveryId)
            return VerifyingKey(AffinePoint.fromPrimeOrder(core.asAffine()))
        }

        fun recoverFromPrehash(
            prehash: ByteArray,
            signature: Signature,
            recoveryId: RecoveryId,
        ): VerifyingKey {
            val core =
                CoreVerifyingKey.recoverFromPrehash(NistP521CurveParams, prehash, signature.toCore(), recoveryId)
            return VerifyingKey(AffinePoint.fromPrimeOrder(core.asAffine()))
        }
    }
}
