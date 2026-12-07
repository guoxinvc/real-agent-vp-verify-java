# Real-Agent VP 验证 SDK(Java)

**VP (Verifiable Presentation) 验证** Java SDK。

## 构建与安装

本 SDK 未发布到远程仓库,使用方需先在本地安装:

```bash
mvn -f real-agent-vp-verify-java/pom.xml clean install
```

然后在业务项目的 `pom.xml` 中引入:

```xml
<dependency>
  <groupId>cn.guoxin</groupId>
  <artifactId>real-agent-vp-verify-java</artifactId>
  <version>1.0.0</version>
</dependency>
```

## 环境要求

- JDK 17+
- 运行依赖:`jackson-databind` 2.17.2、`bcprov-jdk18on` 1.78

## 功能范围

- VP 的 holder 公钥直接取自 JWT header 的 `kid`(kid 本身是未压缩 SM2 公钥 hex)
- 内层 VC 使用内置 issuer 公钥验签
- 可选校验 `nonce` / `aud`
- 可选校验 VP 的 `iat`/`exp`、VC 的 `validFrom`/`validUntil`
- 交叉校验:VP 的 `iat`/`exp` 必须落在 VC 的 `[validFrom, validUntil]` 内
- holder 绑定:`VP.holder == VC.credentialSubject.id`
- 失败抛 `VerifyException`,按 `VerifyReason` 枚举分类

不支持 DID Document 解析,`holder` / `issuer` 仅作为不透明字符串处理。
`VpVerifier` 无状态,可并发调用。

## 签名验证模型

没有 resolver:

- **VP 签名**:holder 公钥取自 VP JWT header 的 `kid`,该 `kid` 必须本身就是未压缩 SM2 公钥 hex。
- **内层 VC 签名**:使用**编译期写死**的 issuer 公钥,不可配置,只认该 issuer。
- **VC disclosure 位置**:内层 VC 的 disclosure digest 需出现在 VC JWT payload 的**顶层 `_sd`** 中。
- `kid` / `holder` / `issuer` 都不是 DID 解析入口,使用方如需要 DID 归属校验,请在拿到结果后自行处理。

## 验证 VP

```java
import cn.guoxin.vc.realagent.Option;
import cn.guoxin.vc.realagent.VPVerifyResult;
import cn.guoxin.vc.realagent.VerifyException;
import cn.guoxin.vc.realagent.VpVerifier;

import java.time.Instant;

VPVerifyResult res = VpVerifier.verify(
        vpSdJwt,                             // 待验证的 VP 原文
        Option.nonce(expectedNonce),         // 空字符串/null 则跳过
        Option.aud(expectedAud),             // 空字符串/null 则跳过
        Option.validityAt(Instant.now())     // 不传则跳过所有时间校验
);

// res.getHolder() / res.getInnerVC().getCredentialSubject() / res.getNonce() / ...
```

成功返回 `VPVerifyResult`,包含 holder、nonce、aud、iat/exp、所有 disclosures,以及递归验证后的
`InnerVC`(issuer、validFrom/validUntil、subject 等)。

## 错误处理

失败统一抛 `VerifyException`,按 `getReason()` 分支:

```java
try {
    VpVerifier.verify(vpSdJwt, Option.nonce(nonce));
} catch (VerifyException e) {
    switch (e.getReason()) {
        case SIG_INVALID -> log.warn("签名失败: {}", e.getMessage());
        case VALIDITY_OUT_OF_RANGE -> log.warn("VC/VP 过期或未生效: {}", e.getMessage());
        case HOLDER_MISMATCH -> log.warn("holder 绑定不一致: {}", e.getMessage());
        case NONCE_MISMATCH -> log.warn("nonce 不匹配(重放防护): {}", e.getMessage());
        case AUD_MISMATCH -> log.warn("aud 不匹配: {}", e.getMessage());
        case VALIDITY_WINDOW_CONFLICT -> log.warn("VP 时间窗越过 VC 时间窗: {}", e.getMessage());
        default -> log.warn("VP 验证失败: {}", e.getMessage());
    }
}
```

完整枚举见 `VerifyReason`。
