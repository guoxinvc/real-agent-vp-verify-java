package cn.guoxin.vc.realagent;

/**
 * VP/VC 验证失败的语义化原因。
 */
public enum VerifyReason {
    INVALID_ARGUMENT("InvalidArgument"),
    MALFORMED_JWT("MalformedJWT"),
    HEADER_INVALID("HeaderInvalid"),
    PAYLOAD_INVALID("PayloadInvalid"),
    KEY_NOT_FOUND("KeyNotFound"),
    SIG_INVALID("SigInvalid"),
    DIGEST_MISSING("DigestMissing"),
    DISCLOSURE_INVALID("DisclosureInvalid"),
    NONCE_MISMATCH("NonceMismatch"),
    AUD_MISMATCH("AudMismatch"),
    VALIDITY_OUT_OF_RANGE("ValidityOutOfRange"),
    VALIDITY_WINDOW_CONFLICT("ValidityWindowConflict"),
    HOLDER_MISMATCH("HolderMismatch"),
    CREDENTIAL_REVOKED("CredentialRevoked"),
    CREDENTIAL_STATUS_INVALID("CredentialStatusInvalid"),
    CREDENTIAL_STATUS_UNAVAILABLE("CredentialStatusUnavailable");

    private final String displayName;

    VerifyReason(String displayName) {
        this.displayName = displayName;
    }

    public String getDisplayName() {
        return displayName;
    }

    @Override
    public String toString() {
        return displayName;
    }
}
