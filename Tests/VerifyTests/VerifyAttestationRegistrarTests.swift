import XCTest
@testable import WalletConnectNetworking

/// Covers the two pure functions in the attestation patch. Both have already
/// been wrong once, and both fail silently in production — a bad parse or a
/// bad origin just means "no badge", which nobody notices until a user reports
/// it. Hence tests rather than trust.
final class VerifyAttestationRegistrarTests: XCTestCase {

    // MARK: - extractAttestation

    /// The exact body shape the live endpoint returns (captured 2026-08-13).
    ///
    /// Note the UNQUOTED `type:` / `attestation:` keys — this is a JavaScript
    /// object literal the browser stringifies at runtime, NOT JSON. The first
    /// implementation assumed JSON, matched nothing, and silently produced no
    /// attestation at all. That regression is what this test exists to catch.
    func testExtractsJWTFromLiveResponseShape() {
        let body = #"<script>window.parent.postMessage(JSON.stringify({type:"verify_attestation",attestation:"aaa.bbb.ccc"}),"https://asksurf.ai")</script>"#
        XCTAssertEqual(VerifyAttestationRegistrar.extractAttestation(from: body), "aaa.bbb.ccc")
    }

    /// Should the endpoint ever switch to real JSON, the parser must keep up.
    func testExtractsJWTWhenKeyIsQuoted() {
        let body = #"{"type":"verify_attestation","attestation":"aaa.bbb.ccc"}"#
        XCTAssertEqual(VerifyAttestationRegistrar.extractAttestation(from: body), "aaa.bbb.ccc")
    }

    /// The server uses `null` to say "no attestation for this origin". That is
    /// a legitimate answer, not a parse failure, and must yield nil rather than
    /// the string "null" — which would be published and rejected as a bad
    /// signature by the wallet.
    func testNullAttestationYieldsNil() {
        let body = #"<script>window.parent.postMessage(JSON.stringify({type:"verify_attestation",attestation:null}),"https://asksurf.ai")</script>"#
        XCTAssertNil(VerifyAttestationRegistrar.extractAttestation(from: body))
    }

    /// Anything that is not three dot-separated segments is not a JWT. Better
    /// to send nothing than to send something the wallet will reject.
    func testNonJWTShapeIsRejected() {
        let body = #"{attestation:"not-a-jwt"}"#
        XCTAssertNil(VerifyAttestationRegistrar.extractAttestation(from: body))
    }

    func testUnrelatedBodyYieldsNil() {
        XCTAssertNil(VerifyAttestationRegistrar.extractAttestation(from: "Bad Request"))
    }

    // MARK: - origin

    /// `AppMetadata.url` carries a trailing slash in practice ("https://asksurf.ai/").
    /// A JS wallet compares against `new URL(metadata.url).origin`, which drops
    /// it — so keeping the slash would mint a JWT that can never match, turning
    /// UNKNOWN into INVALID. That is strictly worse for the user.
    func testStripsTrailingSlashAndPath() {
        XCTAssertEqual(VerifyAttestationRegistrar.origin(from: "https://asksurf.ai/"), "https://asksurf.ai")
        XCTAssertEqual(VerifyAttestationRegistrar.origin(from: "https://asksurf.ai/app/wc"), "https://asksurf.ai")
    }

    func testPreservesExplicitPort() {
        XCTAssertEqual(VerifyAttestationRegistrar.origin(from: "http://localhost:3000/"), "http://localhost:3000")
    }

    /// A native app may ship a metadata url that is not a web URL at all.
    /// Returning nil disables attestation rather than requesting one for a
    /// nonsense origin.
    func testRejectsNonWebURL() {
        XCTAssertNil(VerifyAttestationRegistrar.origin(from: "surfwallet://"))
        XCTAssertNil(VerifyAttestationRegistrar.origin(from: ""))
    }

    // MARK: - hashMessage

    /// Must equal `hashMessage` in @walletconnect/utils: hex(sha256(utf8(s))).
    /// Cross-checked against `printf '%s' 'hello' | shasum -a 256`.
    func testHashMessageMatchesJSImplementation() {
        XCTAssertEqual(
            VerifyAttestationRegistrar.hashMessage("hello"),
            "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
        )
    }
}
