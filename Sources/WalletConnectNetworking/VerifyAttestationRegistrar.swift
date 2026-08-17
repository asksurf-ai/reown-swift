import Foundation
import CryptoKit

/// Fetches a WalletConnect Verify attestation for an OUTGOING session proposal.
///
/// ## Why this file exists (it is not upstream)
///
/// Upstream reown-swift 2.3.1 ships only the CONSUMER half of Verify. It can
/// validate an attestation a peer attached — `AttestationJWTVerifier`,
/// `OriginVerifier`, `VerifyContextFactory` — but it never produces one. The
/// producer half is present as scaffolding only:
///
///   - `AssertionRegistrer.registerAssertion()` has the body `{}`
///   - `AttestChallengeProvider.getChallenge()` is `fatalError("not implemented")`
///   - `AttestKeyGenerator.generateKeys()` returns the literal string `"keyId"`,
///     with every `DCAppAttestService` call commented out
///   - `VerifyClient.registerAttestationIfNeeded()` / `registerAssertion()` have
///     no production caller, and are not even in `VerifyClientProtocol`
///   - `VerifyAPI` has exactly one case, `.resolve`. There is no register.
///   - `ProposeSession.Params` had no field to carry an attestation
///
/// The consequence is user-visible. With no attestation on the proposal, the
/// wallet's `ApproveEngine` falls through its catch to
/// `createVerifyContext(origin: nil, …)`, which lands in the `else` branch of
/// `VerifyContextFactory` and yields `.unknown` — rendered on the consent
/// screen as "unknown origin / domain not verified".
///
/// The JS SDK does register (`@walletconnect/core`, `Verify.register`), but
/// through a hidden iframe keyed on `window.location.origin`. That is a
/// browser-only mechanism with no native analogue, which is presumably why the
/// Swift port stopped at scaffolding rather than finishing it.
///
/// ## What this does instead
///
/// It requests the same URL the iframe loads, directly. Measured 2026-08-13:
/// the endpoint authorizes on `projectId` + `origin` alone. It does not require
/// a browser, a `Referer`, or a `Sec-Fetch-Site` header — a plain request for
/// an allowlisted (projectId, origin) pair returns a signed JWT carrying
/// `isVerified: true`.
///
/// ## Failure is deliberately not an error
///
/// Every path returns nil rather than throwing, matching the JS contract
/// (`register` returns `""` and never propagates). A nil attestation reproduces
/// upstream behaviour exactly — an unverified consent screen — so if the
/// endpoint ever starts requiring browser provenance, connecting still works.
/// This is the whole safety argument for the patch: it can only add a badge,
/// never block a connection.
public final class VerifyAttestationRegistrar {

    /// Matches `VERIFY_SERVER_V3` in `@walletconnect/core/src/constants/verify.ts`.
    private static let attestationURL = "https://verify.walletconnect.org/v3/attestation"

    /// The iframe budget in the JS implementation is 5s (`ONE_SECOND * 5`).
    /// Reused verbatim: this call sits in front of the relay publish, so it is
    /// latency the user waits through on every connect.
    private static let timeout: TimeInterval = 5

    /// Optional observer for the host app's debug surface. PATCH (not upstream).
    ///
    /// Without it an attestation failure is completely invisible — the connect
    /// flow succeeds either way and the only symptom is a banner in someone
    /// else's app. `id` is echoed so a capture can be checked against the
    /// wallet's own `sha256(encryptedMessage)`.
    public static var onResult: ((_ jwt: String?, _ id: String) -> Void)?

    public init() {}

    /// `hex(sha256(utf8(message)))` — the Swift twin of `hashMessage` in
    /// `@walletconnect/utils/src/crypto.ts`. Both ends must agree byte for byte
    /// or the wallet's `messageId == claims.id` check fails.
    public static func hashMessage(_ message: String) -> String {
        SHA256.hash(data: Data(message.utf8))
            .map { String(format: "%02x", $0) }
            .joined()
    }

    /// Normalizes an `AppMetadata.url` into a web origin: `scheme://host[:port]`.
    ///
    /// Not cosmetic. A JS wallet validates with
    /// `result.origin === new URL(metadata.url).origin`, and
    /// `new URL("https://asksurf.ai/").origin` is `"https://asksurf.ai"` — no
    /// trailing slash, no path. Sending the raw metadata string would mint a
    /// JWT whose origin can never string-equal that, turning a would-be VALID
    /// into INVALID, which reads WORSE to the user than the unverified state we
    /// started from. (Swift wallets compare `.host` and would not notice; JS
    /// and React Native wallets would.)
    /// ⚠️ `http(s)` and a non-empty host are both required, and neither check is
    /// redundant. `URLComponents("surfwallet://")` parses happily, reporting
    /// scheme "surfwallet" and host `""` — an EMPTY STRING, not nil — so a
    /// plain `let host = components.host` binding succeeds and would hand the
    /// server "surfwallet://" as an origin. A Verify origin is a web origin by
    /// definition; anything else should disable attestation, not request a
    /// nonsensical one.
    public static func origin(from metadataURL: String) -> String? {
        guard let components = URLComponents(string: metadataURL),
              let scheme = components.scheme?.lowercased(),
              scheme == "http" || scheme == "https",
              let host = components.host, !host.isEmpty
        else { return nil }
        if let port = components.port {
            return "\(scheme)://\(host):\(port)"
        }
        return "\(scheme)://\(host)"
    }

    /// - Parameters:
    ///   - id: `hashMessage` of the ENCRYPTED (base64) envelope. This is the
    ///     only field the wallet cross-checks — `AttestationJWTVerifier.verify`
    ///     compares it against `sha256(payload.encryptedMessage)`.
    ///   - decryptedId: `hashMessage` of the plaintext JSON-RPC payload. Used
    ///     server-side for the legacy v1 `/attestation/{hash}` lookup, not by
    ///     the JWT check.
    /// - Returns: the attestation JWT, or nil if anything at all went wrong.
    public func register(
        id: String,
        decryptedId: String,
        projectId: String,
        origin: String
    ) async -> String? {
        guard var components = URLComponents(string: Self.attestationURL) else { return nil }
        components.queryItems = [
            URLQueryItem(name: "projectId", value: projectId),
            URLQueryItem(name: "origin", value: origin),
            URLQueryItem(name: "id", value: id),
            URLQueryItem(name: "decryptedId", value: decryptedId)
        ]
        guard let url = components.url else { return nil }

        let configuration = URLSessionConfiguration.ephemeral
        configuration.timeoutIntervalForRequest = Self.timeout
        configuration.timeoutIntervalForResource = Self.timeout

        var jwt: String?
        do {
            let (data, response) = try await URLSession(configuration: configuration).data(from: url)
            if let http = response as? HTTPURLResponse, http.statusCode == 200,
               let body = String(data: data, encoding: .utf8) {
                jwt = Self.extractAttestation(from: body)
            }
        } catch {
            jwt = nil
        }
        Self.onResult?(jwt, id)
        return jwt
    }

    /// The endpoint answers with an HTML shim intended for an iframe:
    ///
    ///     <script>window.parent.postMessage(JSON.stringify(
    ///       {type:"verify_attestation",attestation:"<JWT>"}),"https://example.com")</script>
    ///
    /// so the JWT has to be lifted out of the script body.
    ///
    /// ⚠️ The key is UNQUOTED. That body is a JavaScript object *literal* which
    /// the browser stringifies at runtime — it is not JSON, despite reading
    /// like it. A `"attestation"\s*:` pattern matches nothing here; verified
    /// against the live endpoint 2026-08-13. The quotes are accepted as
    /// optional below so that a future switch to real JSON keeps working.
    ///
    /// `attestation` can legitimately be `null` (the JS treats that as "no
    /// attestation"), which the `[^"]` class declines to match — nil, correctly.
    static func extractAttestation(from body: String) -> String? {
        let pattern = #""?attestation"?\s*:\s*"([^"]+)""#
        guard let regex = try? NSRegularExpression(pattern: pattern),
              let match = regex.firstMatch(in: body, range: NSRange(body.startIndex..., in: body)),
              let range = Range(match.range(at: 1), in: body)
        else { return nil }
        let jwt = String(body[range])
        // A JWT is three dot-separated segments. Anything else means the shim
        // changed shape and we should stay silent rather than ship garbage that
        // the wallet will reject as an invalid signature.
        return jwt.split(separator: ".").count == 3 ? jwt : nil
    }
}
