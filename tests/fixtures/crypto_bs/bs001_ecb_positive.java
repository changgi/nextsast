// CRYPTO-BS-001 양성 — Java Cipher.getInstance("AES/ECB/...")
import javax.crypto.Cipher;

class EcbSample {
    Cipher cipher = Cipher.getInstance("AES/ECB/PKCS5Padding");
}
