//! The verdict and its trace (row `sb.verdict.shape`): the answer and every step that led to it, as data. sbkit formats
//! no text; a caller renders the trace.

use alloc::vec::Vec;

/// The answer. `Allowed` is only ever produced by a db match with no dbx hit (and, for a signature, a verifier).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Authorised by db and not forbidden by dbx.
    Allowed,
    /// Forbidden by dbx (or, in its own stage, SBAT).
    Forbidden,
    /// Neither a hash nor a signature is found in db.
    NotFound,
    /// Secure Boot enforcement is off; policy was not applied.
    NotEnforced,
    /// A certificate question could not be asked because no verifier was supplied.
    NeedsVerifier,
    /// The specification leaves this case to the firmware; see the trace.
    FirmwareDefined,
}

/// The rule a step applied, with its source section.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Rule {
    /// Mode variables decide whether policy is enforced.
    Mode,
    /// dbx holds the image hash.
    DbxHash,
    /// dbx holds the To-Be-Signed hash of a chain certificate.
    DbxTbsHash,
    /// dbx holds a chain certificate (same issuer, serial and To-Be-Signed hash).
    DbxCertificate,
    /// db holds the image hash.
    DbHash,
    /// db holds a chain certificate.
    DbCertificate,
    /// A timestamp was considered against a revocation time.
    Timestamp,
    /// The signature could not be verified or the verifier lacks a capability.
    Signature,
    /// A certificate-table entry of an unknown or unsupported form.
    CertificateType,
    /// No entry matched.
    NoMatch,
    /// The SBAT stage (shim's rule, not UEFI's).
    Sbat,
}

impl Rule {
    /// The section or source the rule comes from.
    #[must_use]
    pub const fn cite(self) -> &'static str {
        match self {
            Self::Mode => "UEFI 2.11 3.3, 32.3",
            Self::DbxHash => {
                "UEFI 2.11 32.5.3.3 A (SHA-256; other hash types are sbkit's D4 policy)"
            }
            Self::DbxTbsHash => "UEFI 2.11 32.5.3.3 B",
            Self::DbxCertificate => "UEFI 2.11 32.5.3.3 C",
            Self::DbHash => "UEFI 2.11 32.5.3.3 step 3",
            Self::DbCertificate => "UEFI 2.11 32.5.3.3 step 3, 32.2.4.1",
            Self::Timestamp => "UEFI 2.11 32.5.1",
            Self::Signature => "UEFI 2.11 32.2.4",
            Self::CertificateType => "UEFI 2.11 32.2.4.1 Table 32.4",
            Self::NoMatch => "UEFI 2.11 32.5.3.3",
            Self::Sbat => "shim sbat.c (not UEFI policy)",
        }
    }
}

/// One step of the trace.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Step {
    /// The rule applied.
    pub rule: Rule,
    /// What the step concluded about the image at this point.
    pub result: Verdict,
    /// Which signature of the image (table order), if the step is about one.
    pub signature: Option<usize>,
    /// Which certificate of that signature's chain (0 is the leaf).
    pub chain_index: Option<usize>,
    /// Index of the database entry that matched, within the slice the caller passed.
    pub entry: Option<usize>,
    /// That entry's `SignatureOwner`.
    pub owner: Option<[u8; 16]>,
}

impl Step {
    /// A step with only a rule and a result.
    #[must_use]
    pub const fn new(rule: Rule, result: Verdict) -> Self {
        Self {
            rule,
            result,
            signature: None,
            chain_index: None,
            entry: None,
            owner: None,
        }
    }
}

/// The most steps a trace keeps (row `sb.hostile.alloc`); later steps are dropped and [`Trace::truncated`] says so.
pub const MAX_STEPS: usize = 256;

/// The ordered steps, capped. A full trace drops the **latest** steps, which may include the deciding one, so an
/// evaluator keeps its verdict outside the trace and never derives it from [`Trace::steps`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Trace {
    steps: Vec<Step>,
    truncated: bool,
}

impl Trace {
    /// Append a step unless the cap is reached.
    pub fn push(&mut self, step: Step) {
        if self.steps.len() < MAX_STEPS {
            self.steps.push(step);
        } else {
            self.truncated = true;
        }
    }

    /// The steps kept, in order.
    #[must_use]
    pub fn steps(&self) -> &[Step] {
        &self.steps
    }

    /// True when a step was dropped.
    #[must_use]
    pub const fn truncated(&self) -> bool {
        self.truncated
    }
}
