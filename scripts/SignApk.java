import com.android.apksig.ApkSigner;
import com.android.apksig.KeyConfig;
import com.android.apksig.SigningCertificateLineage;
import java.io.BufferedReader;
import java.io.File;
import java.io.InputStreamReader;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.cert.X509Certificate;
import java.security.interfaces.ECPublicKey;
import java.security.spec.NamedParameterSpec;
import java.util.HexFormat;
import java.util.List;

class SignApk {
    private static final int HYBRID_SDK = 37;

    private static ApkSigner.SignerConfig signer(String alias, KeyStore.PrivateKeyEntry entry,
                                                 boolean hybrid) throws Exception {
        var key = new KeyConfig.Jca(entry.getPrivateKey());
        var cert = (X509Certificate) entry.getCertificate();
        var builder = new ApkSigner.SignerConfig.Builder(alias, key, List.of(cert));
        if (hybrid) {
            // Build Tools 37 requires non-null lineages even with no past signers.
            var current = new SigningCertificateLineage.SignerConfig.Builder(key, cert).build();
            var lineage = new SigningCertificateLineage.Builder(current)
                    .setMinSdkVersion(HYBRID_SDK).build();
            builder.setLineageForMinSdkVersion(lineage, HYBRID_SDK);
        }
        return builder.build();
    }

    public static void main(String[] args) throws Exception {
        var store = KeyStore.getInstance("PKCS12");
        var password = new BufferedReader(new InputStreamReader(System.in)).readLine().toCharArray();
        try (var input = Files.newInputStream(Path.of(args[0]))) {
            store.load(input, password);
        }
        var protection = new KeyStore.PasswordProtection(password);
        var ec = (KeyStore.PrivateKeyEntry) store.getEntry("p521", protection);
        var pqc = (KeyStore.PrivateKeyEntry) store.getEntry("mldsa87", protection);
        if (ec == null || !(ec.getCertificate().getPublicKey() instanceof ECPublicKey key)
                || key.getParams().getCurve().getField().getFieldSize() != 521) {
            throw new IllegalArgumentException("Expected P-521 private key under alias p521");
        }
        if (pqc == null
                || !(pqc.getCertificate().getPublicKey().getParams() instanceof NamedParameterSpec spec)
                || !spec.getName().equals("ML-DSA-87")) {
            throw new IllegalArgumentException("Expected ML-DSA-87 private key under alias mldsa87");
        }

        var hybrid = new ApkSigner.HybridSignerConfig.Builder()
                .setClassicalSignerConfig(signer("p521", ec, true))
                .setPqcSignerConfig(signer("mldsa87", pqc, true))
                .setMinSdkVersion(HYBRID_SDK).build();
        new ApkSigner.Builder(List.of(signer("p521", ec, false)))
                .setHybridSignerConfig(hybrid)
                .setV1SigningEnabled(false).setV2SigningEnabled(false)
                .setV3SigningEnabled(true).setV4SigningEnabled(false)
                .setDebuggableApkPermitted(false).setAlignmentPreserved(true)
                .setInputApk(new File(args[1])).setOutputApk(new File(args[2]))
                .build().sign();

        var sha256 = MessageDigest.getInstance("SHA-256");
        for (var entry : List.of(ec, pqc)) {
            System.out.println(HexFormat.of().formatHex(sha256.digest(entry.getCertificate().getEncoded())));
        }
    }
}
