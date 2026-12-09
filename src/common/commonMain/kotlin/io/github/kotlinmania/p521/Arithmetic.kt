// port-lint: source arithmetic.rs
package io.github.kotlinmania.p521

import io.github.kotlinmania.ecdsa.EcdsaCurveParams
import io.github.kotlinmania.primeorder.EquationKind
import io.github.kotlinmania.sha2.Sha512
import io.github.kotlinmania.primeorder.affine.AffinePoint as PrimeAffinePoint
import io.github.kotlinmania.primeorder.projective.ProjectivePoint as PrimeProjectivePoint

/**
 * Curve parameters for NIST P-521 (`secp521r1`), NIST SP 800-186 § 3.2.1.5.
 *
 * The equation is `y² = x³ - 3x + b`.
 */
object CurveParams {
    val EQUATION_A: FieldElement = FieldElement.fromU64(3uL).negate()

    val EQUATION_B: FieldElement =
        FieldElement.fromHex(
            "0051953eb9618e1c9a1f929a21a0b68540eea2da725b99b315f3b8b489918ef109e156193951ec7e937b1652c0bd3bb1bf073573df883d2c34f1ef451fd46b503f00",
        )

    val EQUATION_B3: FieldElement = EQUATION_B.add(EQUATION_B).add(EQUATION_B)

    val GENERATOR_X: FieldElement =
        FieldElement.fromHex(
            "00c6858e06b70404e9cd9e3ecb662395b4429c648139053fb521f828af606b4d3dbaa14b5e77efe75928fe1dc127a2ffa8de3348b3c1856a429bf97e7e31c2e5bd66",
        )

    val GENERATOR_Y: FieldElement =
        FieldElement.fromHex(
            "011839296a789a3bc0045c8a5fb42c7d1bd998f54449579b446817afbd17273e662c97ee72995ef42640c550b9013fad0761353c7086a272c24088be94769fd16650",
        )
}

/**
 * `primeorder` + `ecdsa` curve parameter descriptor for NIST P-521 (`secp521r1`).
 */
object NistP521CurveParams : EcdsaCurveParams<FieldElement, Scalar> {
    override val fieldZero: FieldElement = FieldElement.ZERO
    override val fieldOne: FieldElement = FieldElement.ONE
    override val scalarZero: Scalar = Scalar.ZERO
    override val scalarOne: Scalar = Scalar.ONE
    override val equationA: FieldElement = CurveParams.EQUATION_A
    override val equationB: FieldElement = CurveParams.EQUATION_B
    override val equationB3: FieldElement = CurveParams.EQUATION_B3
    override val generatorX: FieldElement = CurveParams.GENERATOR_X
    override val generatorY: FieldElement = CurveParams.GENERATOR_Y
    override val fieldByteSize: Int = 66
    override val scalarByteSize: Int = 66
    override val orderBitLength: Int = 521
    override val orderBytes: ByteArray = Scalar.ORDER_HEX.hexToByteArray()
    override val equationKind: EquationKind = EquationKind.MINUS_THREE

    override val normalizeS: Boolean = false
    override val digestBlockSize: Int = 128
    override val digestOutputSize: Int = 64
    override val digestAlgName: String = "Sha512"

    override fun fieldFromBytes(bytes: ByteArray): FieldElement? = FieldElement.fromRepr(bytes)

    override fun fieldFromU64(value: ULong): FieldElement = FieldElement.fromU64(value)

    override fun scalarFromBytes(bytes: ByteArray): Scalar? = Scalar.fromBytes(bytes)

    override fun scalarFromBytesReduced(bytes: ByteArray): Scalar {
        val sliced = if (bytes.size > 66) bytes.copyOfRange(0, 66) else bytes
        return Scalar.reduceBytes(sliced)
    }

    override fun defaultDigest(data: ByteArray): ByteArray = Sha512.digest(data)
}

/**
 * Elliptic curve point in affine coordinates for NIST P-521.
 */
data class AffinePoint(
    val x: FieldElement,
    val y: FieldElement,
) {
    fun isIdentity(): Boolean = x.isZero() && y.isZero()

    fun negate(): AffinePoint = if (isIdentity()) IDENTITY else AffinePoint(x, y.negate())

    operator fun unaryMinus(): AffinePoint = negate()

    fun toProjective(): ProjectivePoint = ProjectivePoint.fromAffine(this)

    fun toSec1Bytes(compress: Boolean = false): ByteArray = toPrimeOrder().toSec1Bytes(compress)

    fun toEncodedPoint(compress: Boolean = false): EncodedPoint = EncodedPoint(toSec1Bytes(compress))

    internal fun toPrimeOrder(): PrimeAffinePoint<FieldElement, Scalar> =
        if (isIdentity()) {
            PrimeAffinePoint.identity(NistP521CurveParams)
        } else {
            PrimeAffinePoint.fromCoordinates(NistP521CurveParams, x.toBytes(), y.toBytes())
                ?: throw IllegalStateException("AffinePoint coordinates are not on the NIST P-521 curve")
        }

    companion object {
        val IDENTITY: AffinePoint = AffinePoint(FieldElement.ZERO, FieldElement.ZERO)

        val GENERATOR: AffinePoint = AffinePoint(CurveParams.GENERATOR_X, CurveParams.GENERATOR_Y)

        fun fromCoordinates(
            x: FieldElement,
            y: FieldElement,
        ): AffinePoint? =
            PrimeAffinePoint.fromCoordinates(NistP521CurveParams, x.toBytes(), y.toBytes())?.let(::fromPrimeOrder)

        fun decompress(
            xBytes: ByteArray,
            yIsOdd: Boolean,
        ): AffinePoint? = PrimeAffinePoint.decompress(NistP521CurveParams, xBytes, yIsOdd)?.let(::fromPrimeOrder)

        fun fromSec1Bytes(bytes: ByteArray): AffinePoint? =
            PrimeAffinePoint.fromSec1Bytes(NistP521CurveParams, bytes)?.let(::fromPrimeOrder)

        fun fromEncodedPoint(encoded: EncodedPoint): AffinePoint? = fromSec1Bytes(encoded.bytes)

        internal fun fromPrimeOrder(point: PrimeAffinePoint<FieldElement, Scalar>): AffinePoint =
            if (point.isIdentity()) IDENTITY else AffinePoint(point.x, point.y)
    }
}

/**
 * Elliptic curve point in projective coordinates for NIST P-521.
 */
data class ProjectivePoint(
    val x: FieldElement,
    val y: FieldElement,
    val z: FieldElement,
) {
    fun isIdentity(): Boolean = z.isZero()

    fun toAffine(): AffinePoint = AffinePoint.fromPrimeOrder(toPrimeOrder().toAffine())

    fun add(other: ProjectivePoint): ProjectivePoint =
        fromPrimeOrder(toPrimeOrder().add(other.toPrimeOrder()))

    fun addAffine(other: AffinePoint): ProjectivePoint =
        fromPrimeOrder(toPrimeOrder().addMixed(other.toPrimeOrder()))

    fun sub(other: ProjectivePoint): ProjectivePoint =
        fromPrimeOrder(toPrimeOrder().sub(other.toPrimeOrder()))

    fun double(): ProjectivePoint = fromPrimeOrder(toPrimeOrder().double())

    fun negate(): ProjectivePoint = fromPrimeOrder(toPrimeOrder().negate())

    fun mul(scalar: Scalar): ProjectivePoint = fromPrimeOrder(toPrimeOrder().mul(scalar))

    operator fun plus(other: ProjectivePoint): ProjectivePoint = add(other)

    operator fun minus(other: ProjectivePoint): ProjectivePoint = sub(other)

    operator fun unaryMinus(): ProjectivePoint = negate()

    operator fun times(scalar: Scalar): ProjectivePoint = mul(scalar)

    fun toSec1Bytes(compress: Boolean = false): ByteArray = toAffine().toSec1Bytes(compress)

    internal fun toPrimeOrder(): PrimeProjectivePoint<FieldElement, Scalar> =
        PrimeProjectivePoint(NistP521CurveParams, x, y, z)

    companion object {
        val IDENTITY: ProjectivePoint =
            ProjectivePoint(FieldElement.ZERO, FieldElement.ONE, FieldElement.ZERO)

        val GENERATOR: ProjectivePoint =
            ProjectivePoint(CurveParams.GENERATOR_X, CurveParams.GENERATOR_Y, FieldElement.ONE)

        fun fromAffine(point: AffinePoint): ProjectivePoint =
            if (point.isIdentity()) IDENTITY else ProjectivePoint(point.x, point.y, FieldElement.ONE)

        fun fromSec1Bytes(bytes: ByteArray): ProjectivePoint? =
            AffinePoint.fromSec1Bytes(bytes)?.toProjective()

        fun lincomb(
            points: List<ProjectivePoint>,
            scalars: List<Scalar>,
        ): ProjectivePoint {
            require(points.size == scalars.size) { "points and scalars must have the same length" }
            return fromPrimeOrder(
                PrimeProjectivePoint.lincomb(
                    NistP521CurveParams,
                    points.indices.map { i -> points[i].toPrimeOrder() to scalars[i] },
                ),
            )
        }

        internal fun fromPrimeOrder(point: PrimeProjectivePoint<FieldElement, Scalar>): ProjectivePoint =
            ProjectivePoint(point.x, point.y, point.z)
    }
}
