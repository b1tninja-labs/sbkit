//! A verifier that lacks one digest algorithm: the image's other digests are still tried.

mod common;

use common::{FakeHasher, FakeReader};
use sbkit::evaluate::{Input, Report, Seam, evaluate};
use sbkit::hash::HashAlg;
use sbkit::mode::Modes;
use sbkit::model::{CertEntry, Database, Image, ImageDigest, Signature};
use sbkit::seam::{Capability, Failure, Pkcs7Verifier, SignerResult, VerifyError, VerifyRequest};
use sbkit::verdict::{Reason, Shortfall, Verdict};

const LEAF: &[u8] = b"ca:1:leaf";

/// Has no SHA-384; the signature covers `signed`.
struct NoSha384 {
    signed: HashAlg,
}

impl Pkcs7Verifier for NoSha384 {
    fn verify(&self, request: &VerifyRequest<'_>) -> Result<SignerResult, VerifyError> {
        if request.alg == HashAlg::Sha384 {
            return Err(VerifyError::Unsupported(Capability::DigestAlgorithm(
                request.alg,
            )));
        }
        if request.alg != self.signed {
            return Err(VerifyError::Failed(Failure::DigestMismatch));
        }
        Ok(SignerResult {
            signer_cert_der: LEAF.to_vec(),
            chain: vec![LEAF.to_vec()],
            verified_timestamp: None,
            signed_alg: Some(request.alg),
        })
    }
}

fn run(algs: &[HashAlg], signed: HashAlg, in_dbx: bool) -> Report {
    let bytes = [7; 64];
    let digests: Vec<ImageDigest<'_>> = algs
        .iter()
        .map(|&alg| ImageDigest {
            alg,
            digest: &bytes[..alg.len()],
        })
        .collect();
    let signatures = [Signature {
        certificate_type: 2,
        cert_type: None,
        blob: b"x",
    }];
    let leaf = [CertEntry {
        owner: [1; 16],
        der: LEAF,
    }];
    let other = [CertEntry {
        owner: [2; 16],
        der: b"ca:2:other",
    }];
    let input = Input {
        image: Image {
            digests: &digests,
            signatures: &signatures,
        },
        db: Database {
            certificates: &leaf,
            ..Database::default()
        },
        dbx: Database {
            certificates: if in_dbx { &leaf } else { &other },
            ..Database::default()
        },
        dbt: Database::default(),
        modes: Modes {
            secure_boot: true,
            setup_mode: false,
            audit_mode: false,
            deployed_mode: false,
            pk_present: true,
        },
        timestamps_supported: false,
        sbat: None,
    };
    let verifier = NoSha384 { signed };
    let seam = Seam {
        verifier: Some(&verifier),
        reader: Some(&FakeReader),
        hasher: Some(&FakeHasher),
    };
    evaluate(&input, &seam)
}

fn unsupported_steps(report: &Report) -> usize {
    let reason = Some(Reason::CouldNotAsk(Shortfall::VerifierUnsupported));
    report
        .trace
        .steps()
        .iter()
        .filter(|s| s.reason == reason && s.signature == Some(0))
        .count()
}

#[test]
fn a_later_digest_algorithm_is_tried_and_the_missing_one_is_recorded() {
    let algs = [HashAlg::Sha384, HashAlg::Sha256];
    let revoked = run(&algs, HashAlg::Sha256, true);
    assert_eq!(revoked.verdict, Verdict::Forbidden);
    assert_eq!(unsupported_steps(&revoked), 1);

    let allowed = run(&algs, HashAlg::Sha256, false);
    assert_eq!(allowed.verdict, Verdict::Allowed);
    assert_eq!(unsupported_steps(&allowed), 1);
}

#[test]
fn a_signature_over_the_missing_algorithm_is_never_allowed() {
    for algs in [
        &[HashAlg::Sha384, HashAlg::Sha256][..],
        &[HashAlg::Sha256, HashAlg::Sha384][..],
        &[HashAlg::Sha384][..],
    ] {
        let report = run(algs, HashAlg::Sha384, false);
        assert_eq!(report.verdict, Verdict::FirmwareDefined, "{algs:?}");
        assert_eq!(unsupported_steps(&report), 1, "{algs:?}");
    }
}
