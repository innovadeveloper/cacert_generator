import java.io.FileInputStream;
import java.net.URL;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.util.Base64;
import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.X509TrustManager;

/** Demo: normal CA-chain validation + HTTPS hostname verification + leaf SPKI pin. */
public final class SpkiPinningDemo {
    private static final String HOST = "beex-mobile-security.abexa.pe";
    private static final String URL_TO_CALL = "https://" + HOST + "/";
    private static final String TRUSTSTORE = "keystore_java/truststore.p12";
    private static final char[] TRUSTSTORE_PASSWORD = "abexa@123".toCharArray();
    private static final String PIN = "V/WtG3rcQLYIO35lr0q12Hcu2cowqFgj26nbliupQrE=";
    private static X509TrustManager caValidator = null;

    public static void main(String[] args) throws Exception {
        KeyStore trustStore = KeyStore.getInstance("PKCS12");
        try (FileInputStream in = new FileInputStream(TRUSTSTORE)) {
            trustStore.load(in, TRUSTSTORE_PASSWORD);
        }

        // Delega a la validación estándar de la CA configurada en el truststore.
        TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        tmf.init(trustStore);
        for (var manager : tmf.getTrustManagers()) {
            if (manager instanceof X509TrustManager) caValidator = (X509TrustManager) manager;
        }
        if (caValidator == null) throw new IllegalStateException("No hay X509TrustManager disponible");

        X509TrustManager pinnedValidator = new X509TrustManager() {
            @Override public void checkServerTrusted(X509Certificate[] chain, String authType)
                    throws CertificateException {
                caValidator.checkServerTrusted(chain, authType);
                if (chain == null || chain.length == 0) throw new CertificateException("Cadena vacía");
                try {
                    byte[] digest = MessageDigest.getInstance("SHA-256").digest(chain[0].getPublicKey().getEncoded());
                    String actual = Base64.getEncoder().encodeToString(digest);
                    if (!PIN.equals(actual)) throw new CertificateException("SPKI pin no coincide");
                } catch (CertificateException e) {
                    throw e;
                } catch (Exception e) {
                    throw new CertificateException("No se pudo calcular SPKI pin", e);
                }
            }
            @Override public void checkClientTrusted(X509Certificate[] chain, String authType)
                    throws CertificateException { caValidator.checkClientTrusted(chain, authType); }
            @Override public X509Certificate[] getAcceptedIssuers() { return caValidator.getAcceptedIssuers(); }
        };

        SSLContext context = SSLContext.getInstance("TLS");
        context.init(null, new javax.net.ssl.TrustManager[] { pinnedValidator }, null);
        HttpsURLConnection connection = (HttpsURLConnection) new URL(URL_TO_CALL).openConnection();
        connection.setSSLSocketFactory(context.getSocketFactory());
        // HttpsURLConnection mantiene habilitada por defecto la verificación del hostname.
        connection.setConnectTimeout(10000);
        connection.setReadTimeout(10000);
        try {
            System.out.println("HTTP " + connection.getResponseCode());
            System.out.println("TLS, hostname y pin validados para " + HOST);
        } finally {
            connection.disconnect();
        }
    }
}
