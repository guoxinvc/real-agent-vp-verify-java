# Real-Agent VP 验证 SDK（Java）

业务系统收到用户智能体出示的实名声明后，需要先判断这份声明是否可信。本 SDK 面向验证方，一次调用即可完成 Real-Agent VP 的五项核心校验：出示方签名有效、内层实名凭证确由国信签发、凭证仍在有效期内、凭证未被吊销、凭证归属于出示方本人；同时支持 nonce 防重放与 aud 受众比对。验证方无需自行实现国密 SM2 与 SD-JWT 的细节，接入后可直接将「该智能体已完成实名关联」作为业务判断依据。

## 安装

本 SDK 未发布到远程仓库，使用方需先在本地安装：

```bash
mvn -f real-agent-vp-verify-java/pom.xml clean install
```

然后在业务项目的 `pom.xml` 中引入：

```xml
<dependency>
  <groupId>cn.guoxin</groupId>
  <artifactId>real-agent-vp-verify-java</artifactId>
  <version>1.0.0</version>
</dependency>
```

## 环境要求

- JDK 17+
- 运行依赖：`jackson-databind` 2.17.2、`bcprov-jdk18on` 1.78
- 验签时需能访问内层 VC 的 `credentialStatus` 状态接口（默认超时 5 秒）

## 签名验证模型

- **VP 签名**：用 VP JWT header 的 `kid` 验签；该 `kid` 必须本身就是 holder 的未压缩 SM2 公钥 hex。
- **VC 签名**：用调用方传入的 `issuerPublicKey` 验签，必须与国信发证方当前配置一致；VC 的 `header.kid` 只做非空校验，不参与取公钥。

国信发证方 issuer 公钥（未压缩 SM2，130 字符 hex，`04` 前缀；也接受 128 字符裸 X||Y）：

```
04898ffef8ac755f351b1d923a83dd910cf4f54b913e56e6dcf39c320c11adc936c097d7bcac66e79c565718823d43fd9db7ffcababf02d17d75aab2ac30465ab6
```

## 验证 VP

```java
import cn.guoxin.vc.realagent.Option;
import cn.guoxin.vc.realagent.VPVerifyResult;
import cn.guoxin.vc.realagent.VerifyException;
import cn.guoxin.vc.realagent.VpVerifier;

import java.time.Instant;

VPVerifyResult res = VpVerifier.verify(
        vpSdJwt,                             // 待验证的 VP 原文
        issuerPublicKey,                     // 必填:国信发证方当前配置的 issuer 公钥 hex(见上)
        Option.nonce(expectedNonce),         // 空字符串/null 则跳过
        Option.aud(expectedAud),             // 空字符串/null 则跳过
        Option.validityAt(Instant.now())     // 不传则跳过所有时间校验
);
```

成功时返回 `VPVerifyResult`，包含 holder、nonce、aud、iat/exp、所有 disclosures，以及递归验证后的 `InnerVC`（含 issuer、validFrom/validUntil、subject 等）。

## 错误处理

失败统一抛 `VerifyException`，按 `getReason()` 分支：

```java
try {
    VpVerifier.verify(vpSdJwt, issuerPublicKey, Option.nonce(nonce));
} catch (VerifyException e) {
    switch (e.getReason()) {
        case SIG_INVALID -> log.warn("签名失败: {}", e.getMessage());
        case VALIDITY_OUT_OF_RANGE -> log.warn("VC/VP 过期或未生效: {}", e.getMessage());
        case HOLDER_MISMATCH -> log.warn("holder 绑定不一致: {}", e.getMessage());
        case NONCE_MISMATCH -> log.warn("nonce 不匹配(重放防护): {}", e.getMessage());
        case AUD_MISMATCH -> log.warn("aud 不匹配: {}", e.getMessage());
        case VALIDITY_WINDOW_CONFLICT -> log.warn("VP 时间窗越过 VC 时间窗: {}", e.getMessage());
        case CREDENTIAL_REVOKED -> log.warn("凭证已吊销: {}", e.getMessage());
        case CREDENTIAL_STATUS_INVALID -> log.warn("凭证缺少合法的 credentialStatus: {}", e.getMessage());
        case CREDENTIAL_STATUS_UNAVAILABLE -> log.warn("凭证状态查询失败: {}", e.getMessage());
        default -> log.warn("VP 验证失败: {}", e.getMessage());
    }
}
```

完整枚举见 `VerifyReason`。
