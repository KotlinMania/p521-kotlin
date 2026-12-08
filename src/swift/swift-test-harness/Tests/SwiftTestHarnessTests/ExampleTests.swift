#if canImport(Testing)
import Testing
import P521

@Suite("P521 Swift Export Tests")
struct P521ExportTests {
    @Test("P521 swift module imported cleanly")
    func testSwiftModuleLoads() throws {
        #expect(Bool(true), "P521 swift module imported cleanly")
    }
}
#elseif canImport(XCTest)
import XCTest
import P521

final class P521ExportTests: XCTestCase {
    func testSwiftModuleLoads() throws {
        XCTAssertTrue(true, "P521 swift module imported cleanly")
    }
}
#endif
