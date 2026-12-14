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
        let mut chain: Vec<Vec<u8>> = request
            .signature
            .split(|b| *b == b'\n')
            .map(<[u8]>::to_vec)
            .collect();
        complete(&mut chain, request.candidates);
        let mut verified_timestamp = self.timestamp.clone();
        if let Some(t) = &mut verified_timestamp {
            complete(&mut t.tsa_chain, request.candidates);
        }
        Ok(SignerResult {
            signer_cert_der: chain[0].clone(),
            chain,
            verified_timestamp,
            signed_alg: Some(request.alg),
        })
    }
}

/// Append the issuers found among `candidates`. In the made-up certificates `issuer:serial:subject`, a certificate
/// whose third field equals another's first field issued it.
fn complete(chain: &mut Vec<Vec<u8>>, candidates: &[&[u8]]) {
    fn field(c: &[u8], n: usize) -> Option<&[u8]> {
        c.split(|b| *b == b':').nth(n)
    }
    while let Some(last) = chain.last() {
        let Some(issuer) = candidates
            .iter()
            .find(|c| field(c, 2) == field(last, 0) && !chain.iter().any(|x| x == **c))
        else {
            break;
        };
        chain.push(issuer.to_vec());
    }
}
