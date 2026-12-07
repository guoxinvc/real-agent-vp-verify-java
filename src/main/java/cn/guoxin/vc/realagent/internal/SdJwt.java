package cn.guoxin.vc.realagent.internal;

import java.util.ArrayList;
import java.util.List;

/** SD-JWT 字符串原语:切分、JWT 三段解析。 */
public final class SdJwt {

    private SdJwt() {
    }

    /** JWT 部分 + disclosures 列表(已跳过空段)。 */
    public record Split(String jwt, List<String> disclosures) {
    }

    /**
     * 把 {@code "...~d1~d2"} 或 {@code "...~d1~d2~"} 切分为 JWT 与 disclosures。
     * 零披露(纯 JWT)合法。
     */
    public static Split split(String raw) {
        if (raw == null || raw.isEmpty()) {
            throw new IllegalArgumentException("empty SD-JWT");
        }
        String[] parts = raw.split("~", -1);
        List<String> disclosures = new ArrayList<>();
        for (int i = 1; i < parts.length; i++) {
            if (!parts[i].isEmpty()) {
                disclosures.add(parts[i]);
            }
        }
        return new Split(parts[0], List.copyOf(disclosures));
    }

    /** 把 {@code "<h>.<p>.<sig>"} 切成 3 段。 */
    public static String[] parseJwt(String jwt) {
        String[] parts = jwt.split("\\.", -1);
        if (parts.length != 3) {
            throw new IllegalArgumentException("JWT must have exactly 3 dot-separated parts");
        }
        return parts;
    }
}
