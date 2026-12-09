#if canImport(Testing)
import Testing
import P521

@Suite("P521 Swift Export Tests")
struct P521CryptoExportTests {
    @Test("P521 curve constants and generator export cleanly to Swift")
    func testP521ExportSurface() throws {
        #expect(NistP521.shared.FIELD_BYTES_SIZE == 66)
        #expect(NistP521.shared.OID == "1.3.132.0.35")
        #expect(NistP521.shared.CRV == "P-521")
        let gen = ProjectivePoint.Companion.shared.GENERATOR
        let doubled = gen.double().toAffine()
        #expect(!doubled.isIdentity())
    }
}
#elseif canImport(XCTest)
import XCTest
import P521

final class P521CryptoExportTests: XCTestCase {
    func testP521ExportSurface() throws {
        XCTAssertEqual(NistP521.shared.FIELD_BYTES_SIZE, 66)
        XCTAssertEqual(NistP521.shared.OID, "1.3.132.0.35")
        XCTAssertEqual(NistP521.shared.CRV, "P-521")
        let gen = ProjectivePoint.Companion.shared.GENERATOR
        let doubled = gen.double().toAffine()
        XCTAssertFalse(doubled.isIdentity())
    }
}
#endif
