//! A fake verifier: the "signature" is the chain, one made-up certificate per line, leaf first. Not PKCS #7.

use sbkit::seam::{
    Failure, Pkcs7Verifier, SignerResult, TimestampEvidence, VerifyError, VerifyRequest,
};

/// Fails on the text `bad`; otherwise every line is a chain certificate.
#[derive(Default)]
pub struct LineVerifier {
    pub timestamp: Option<TimestampEvidence>,
}

impl Pkcs7Verifier for LineVerifier {
    fn verify(&self, request: &VerifyRequest<'_>) -> Result<SignerResult, VerifyError> {
        if request.signature == b"bad" {
            return Err(VerifyError::Failed(Failure::Malformed));
        }
        let chain: Vec<Vec<u8>> = request
            .signature
            .split(|b| *b == b'\n')
            .map(<[u8]>::to_vec)
            .collect();
        Ok(SignerResult {
            signer_cert_der: chain[0].clone(),
            chain,
            verified_timestamp: self.timestamp.clone(),
            signed_alg: Some(request.alg),
        })
    }
}
