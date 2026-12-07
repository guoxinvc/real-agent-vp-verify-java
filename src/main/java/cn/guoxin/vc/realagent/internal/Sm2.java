package cn.guoxin.vc.realagent.internal;

import org.bouncycastle.crypto.CipherParameters;
import org.bouncycastle.crypto.params.ECDomainParameters;
import org.bouncycastle.crypto.params.ECPrivateKeyParameters;
import org.bouncycastle.crypto.params.ECPublicKeyParameters;
import org.bouncycastle.crypto.params.ParametersWithID;
import org.bouncycastle.crypto.params.ParametersWithRandom;
import org.bouncycastle.crypto.signers.SM2Signer;
import org.bouncycastle.jce.ECNamedCurveTable;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.jce.spec.ECNamedCurveParameterSpec;
import org.bouncycastle.math.ec.ECPoint;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Security;
import java.security.interfaces.ECPrivateKey;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;

/**
 * SM2 签名/验签封装,固定 user ID "1234567812345678"。
 * 公钥支持未压缩 hex(130 字符,04 前缀)或裸 X||Y(128 字符)。
 */
public final class Sm2 {

    private static final String CURVE = "sm2p256v1";
    private static final ECNamedCurveParameterSpec CURVE_SPEC = ECNamedCurveTable.getParameterSpec(CURVE);
    private static final ECDomainParameters DOMAIN_PARAMS = new ECDomainParameters(
            CURVE_SPEC.getCurve(), CURVE_SPEC.getG(), CURVE_SPEC.getN(), CURVE_SPEC.getH());
    private static final BigInteger N = CURVE_SPEC.getN();
    private static final byte[] DEFAULT_USER_ID = "1234567812345678".getBytes(StandardCharsets.UTF_8);
    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    static {
        if (Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null) {
            Security.addProvider(new BouncyCastleProvider());
        }
    }

    private Sm2() {
    }

    public static KeyPair generateKeyPair() {
        try {
            KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC", BouncyCastleProvider.PROVIDER_NAME);
            kpg.initialize(new ECGenParameterSpec(CURVE));
            return kpg.generateKeyPair();
        } catch (Exception e) {
            throw new IllegalStateException("Failed to generate SM2 key pair", e);
        }
    }

    public static PrivateKey privateKeyFromHex(String hex) {
        try {
            BigInteger s = new BigInteger(hex, 16);
            org.bouncycastle.jce.spec.ECPrivateKeySpec spec =
                    new org.bouncycastle.jce.spec.ECPrivateKeySpec(s, CURVE_SPEC);
            KeyFactory kf = KeyFactory.getInstance("EC", BouncyCastleProvider.PROVIDER_NAME);
            return kf.generatePrivate(spec);
        } catch (Exception e) {
            throw new IllegalArgumentException("Failed to load SM2 private key from hex", e);
        }
    }

    public static PublicKey publicKeyFromHex(String hex) {
        try {
            byte[] keyBytes = Hex.decode(hex.length() == 128 ? "04" + hex : hex);
            ECPoint point = CURVE_SPEC.getCurve().decodePoint(keyBytes);
            org.bouncycastle.jce.spec.ECPublicKeySpec spec =
                    new org.bouncycastle.jce.spec.ECPublicKeySpec(point, CURVE_SPEC);
            KeyFactory kf = KeyFactory.getInstance("EC", BouncyCastleProvider.PROVIDER_NAME);
            return kf.generatePublic(spec);
        } catch (Exception e) {
            throw new IllegalArgumentException("Failed to load SM2 public key from hex", e);
        }
    }

    public static String privateKeyToHex(PrivateKey privateKey) {
        ECPrivateKey ecKey = (ECPrivateKey) privateKey;
        return String.format("%064x", ecKey.getS());
    }

    public static String publicKeyToHex(PublicKey publicKey) {
        ECPublicKey ecKey = (ECPublicKey) publicKey;
        String x = String.format("%064x", ecKey.getW().getAffineX());
        String y = String.format("%064x", ecKey.getW().getAffineY());
        return "04" + x + y;
    }

    /** 用私钥对 data 签名,返回 ASN.1 DER 签名。 */
    public static byte[] sign(PrivateKey privateKey, String data) {
        return Hex.decode(sign(privateKeyToHex(privateKey), data));
    }

    /** 用未压缩公钥 hex 验 ASN.1 DER 签名。 */
    public static boolean verify(String publicKeyHex, String data, byte[] signature) {
        return verify(publicKeyHex, data, Hex.encode(signature));
    }

    private static String sign(String privateKeyHex, String data) {
        if (data == null) {
            throw new IllegalArgumentException("data is null");
        }
        ECPrivateKeyParameters privateKey = parsePrivateKey(privateKeyHex);
        byte[] dataBytes = data.getBytes(StandardCharsets.UTF_8);
        try {
            SM2Signer signer = new SM2Signer();
            CipherParameters params = new ParametersWithID(
                    new ParametersWithRandom(privateKey, SECURE_RANDOM), DEFAULT_USER_ID);
            signer.init(true, params);
            signer.update(dataBytes, 0, dataBytes.length);
            return Hex.encode(signer.generateSignature());
        } catch (Exception e) {
            throw new IllegalStateException("SM2 signing failed", e);
        }
    }

    private static boolean verify(String publicKeyHex, String data, String signatureHex) {
        if (data == null) {
            throw new IllegalArgumentException("data is null");
        }
        ECPublicKeyParameters publicKey = parsePublicKey(publicKeyHex);
        byte[] dataBytes = data.getBytes(StandardCharsets.UTF_8);
        byte[] sigBytes = Hex.decode(signatureHex);
        try {
            SM2Signer verifier = new SM2Signer();
            verifier.init(false, new ParametersWithID(publicKey, DEFAULT_USER_ID));
            verifier.update(dataBytes, 0, dataBytes.length);
            return verifier.verifySignature(sigBytes);
        } catch (Exception e) {
            return false;
        }
    }

    private static ECPrivateKeyParameters parsePrivateKey(String privateKeyHex) {
        if (privateKeyHex == null || privateKeyHex.isBlank()) {
            throw new IllegalArgumentException("privateKeyHex is blank");
        }
        byte[] keyBytes = Hex.decode(privateKeyHex);
        if (keyBytes.length != 32) {
            throw new IllegalArgumentException("SM2 private key must be 32 bytes");
        }
        BigInteger d = new BigInteger(1, keyBytes);
        if (d.signum() <= 0 || d.compareTo(N) >= 0) {
            throw new IllegalArgumentException("invalid SM2 private key range");
        }
        return new ECPrivateKeyParameters(d, DOMAIN_PARAMS);
    }

    private static ECPublicKeyParameters parsePublicKey(String publicKeyHex) {
        if (publicKeyHex == null || publicKeyHex.isBlank()) {
            throw new IllegalArgumentException("publicKeyHex is blank");
        }
        String normalized = publicKeyHex.trim();
        if (normalized.length() == 128) {
            normalized = "04" + normalized;
        }
        ECPoint q = DOMAIN_PARAMS.getCurve().decodePoint(Hex.decode(normalized)).normalize();
        if (q.isInfinity()) {
            throw new IllegalArgumentException("invalid SM2 public key");
        }
        return new ECPublicKeyParameters(q, DOMAIN_PARAMS);
    }
}
