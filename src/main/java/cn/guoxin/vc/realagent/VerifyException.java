package cn.guoxin.vc.realagent;

/**
 * 验证失败时抛出的结构化异常,携带 reason / stage / field,便于调用方分支处理。
 */
public final class VerifyException extends RuntimeException {

    private static final long serialVersionUID = 1L;

    private final VerifyReason reason;
    private final String stage;
    private final String field;

    VerifyException(VerifyReason reason, String stage, String field, String message, Throwable cause) {
        super(format(reason, stage, field, message), cause);
        this.reason = reason;
        this.stage = stage;
        this.field = field;
    }

    private static String format(VerifyReason reason, String stage, String field, String message) {
        if (field != null && !field.isEmpty()) {
            return "[" + reason + "] " + stage + ": field=" + field + ": " + message;
        }
        return "[" + reason + "] " + stage + ": " + message;
    }

    public VerifyReason getReason() {
        return reason;
    }

    /** 失败阶段,例如 {@code vp.header} / {@code vc.signature} / {@code vp.cross-check}。 */
    public String getStage() {
        return stage;
    }

    /** 失败涉及的具体字段,可能为空字符串。 */
    public String getField() {
        return field;
    }
}
