//! Errors returned when converting or validating EIP-8141 fields.

/// An invalid EIP-8141 field.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Eip8141Error {
    /// Unknown frame execution mode.
    #[error("invalid frame mode: {0}")]
    InvalidMode(u8),
    /// Unknown approval scope.
    #[error("invalid approval scope: {0}")]
    InvalidScope(u8),
    /// Unknown frame receipt status.
    #[error("invalid frame status: {0}")]
    InvalidStatus(u8),
    /// A proof frame has an invalid field or is outside the leading proof prefix.
    #[error("invalid proof frame: {0}")]
    InvalidProof(&'static str),
    /// A malformed SSZ encoding.
    #[error("invalid SSZ encoding: {0}")]
    InvalidSsz(&'static str),
}

impl Eip8141Error {
    /// Returns true if this is [`Self::InvalidMode`].
    pub const fn is_invalid_mode(self) -> bool {
        matches!(self, Self::InvalidMode(_))
    }

    /// Returns true if this is [`Self::InvalidScope`].
    pub const fn is_invalid_scope(self) -> bool {
        matches!(self, Self::InvalidScope(_))
    }

    /// Returns true if this is [`Self::InvalidStatus`].
    pub const fn is_invalid_status(self) -> bool {
        matches!(self, Self::InvalidStatus(_))
    }
}
