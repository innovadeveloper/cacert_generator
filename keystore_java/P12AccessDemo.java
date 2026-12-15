import java.io.FileInputStream;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.cert.Certificate;
import java.util.Enumeration;

public class P12AccessDemo {

    public static void main(String[] args) throws Exception {
        String p12Path = "truststore.p12";
        char[] storePass = "abexa@123".toCharArray();   // contraseña del keystore
        char[] keyPass   = "abexa@123".toCharArray();   // contraseña de la clave privada (PKCS12 suele ser igual a storePass)

        // 1. Cargar PKCS12
        KeyStore ks = KeyStore.getInstance("PKCS12");
        try (FileInputStream fis = new FileInputStream(p12Path)) {
            ks.load(fis, storePass);
        }

        // 2. Recorrer todos los alias
        Enumeration<String> aliases = ks.aliases();
        while (aliases.hasMoreElements()) {
            String alias = aliases.nextElement();
            boolean isKeyEntry = ks.isKeyEntry(alias);        // ¿tiene clave privada?
            boolean isCertEntry = ks.isCertificateEntry(alias); // ¿solo certificado de confianza?

            System.out.println("Alias: " + alias
                    + " | PrivateKeyEntry: " + isKeyEntry
                    + " | TrustedCertEntry: " + isCertEntry);

            // 3. Obtener clave pública (ambos tipos de entrada pueden)
            Certificate cert = ks.getCertificate(alias);
            PublicKey publicKey = null;
            if (cert != null) {
                publicKey = cert.getPublicKey();
                System.out.println("  Algoritmo de clave pública: " + publicKey.getAlgorithm());
            }

            // 4. Obtener clave privada (solo PrivateKeyEntry)
            if (isKeyEntry) {
                PrivateKey privateKey = (PrivateKey) ks.getKey(alias, keyPass);
                System.out.println("  Algoritmo de clave privada: " + privateKey.getAlgorithm());

                // 5. Demostración de firma
                byte[] data = "mensaje de prueba".getBytes("UTF-8");
                Signature signer = Signature.getInstance("SHA256withRSA");
                signer.initSign(privateKey);
                signer.update(data);
                byte[] signatureBytes = signer.sign();

                // 6. Demostración de verificación (usando la clave pública)
                Signature verifier = Signature.getInstance("SHA256withRSA");
                verifier.initVerify(publicKey);
                verifier.update(data);
                boolean ok = verifier.verify(signatureBytes);
                System.out.println("  Verificación de firma: " + ok);
            }
        }
    }
}