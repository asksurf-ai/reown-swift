import Foundation

public struct ProposeSession: RelayRPC {
    struct Params: Codable {
        let pairingTopic: String
        let sessionProposal: String
        let correlationId: RPCID?
        /// Verify attestation JWT. PATCH (not upstream) — see
        /// `VerifyAttestationRegistrar`. The relay already accepts this field
        /// on `wc_proposeSession`: it is what `@walletconnect/core`'s
        /// `publishCustom` sends, and the inbound half is already modelled here
        /// (`Subscription.Params.Contents.attestation`). Only the outbound half
        /// was missing. Optional, so nil keeps the key off the wire entirely
        /// and the frame stays byte-identical to upstream's.
        let attestation: String?

        init(pairingTopic: String, sessionProposal: String, correlationId: RPCID?, attestation: String? = nil) {
            self.pairingTopic = pairingTopic
            self.sessionProposal = sessionProposal
            self.correlationId = correlationId
            self.attestation = attestation
        }
    }
    
    let params: Params
    
    var method: String {
        "wc_proposeSession"
    }
}
