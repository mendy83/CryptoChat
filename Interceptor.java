import java.io.*;
import javax.crypto.*;
import javax.crypto.spec.*;
import java.security.*;
import java.util.Base64;

public class Interceptor {

    private SecretKey aesKey;

    public Interceptor(String password) {
        try {
            MessageDigest sha256 = MessageDigest.getInstance("SHA-256");
            byte[] keyBytes = sha256.digest(password.getBytes("UTF-8"));
            this.aesKey = new SecretKeySpec(keyBytes, "AES");
            System.out.println("[Interceptor] AES-CBC key derived from password.");
        } catch (Exception e) {
            throw new RuntimeException("Key derivation failed", e);
        }
    }

    public void onHandshake(BufferedReader input, PrintWriter output) throws IOException {
        System.out.println("[Interceptor] Handshake (no exchange needed, shared password)");
    }

    public String beforeSend(String plainText) {
        try {
            System.out.println("[Interceptor] Encrypting: " + plainText);

            Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");

            byte[] iv = new byte[16];
            new SecureRandom().nextBytes(iv);
            IvParameterSpec ivSpec = new IvParameterSpec(iv);

            cipher.init(Cipher.ENCRYPT_MODE, aesKey, ivSpec);
            byte[] encrypted = cipher.doFinal(plainText.getBytes("UTF-8"));

            byte[] ivAndCipher = new byte[iv.length + encrypted.length];
            System.arraycopy(iv, 0, ivAndCipher, 0, iv.length);
            System.arraycopy(encrypted, 0, ivAndCipher, iv.length, encrypted.length);

            return Base64.getEncoder().encodeToString(ivAndCipher);

        } catch (Exception e) {
            throw new RuntimeException("Encryption failed", e);
        }
    }

    public String afterReceive(String base64Message) {
        try {
            System.out.println("[Interceptor] Decrypting...");

            byte[] ivAndCipher = Base64.getDecoder().decode(base64Message);

            byte[] iv = new byte[16];
            byte[] encrypted = new byte[ivAndCipher.length - 16];
            System.arraycopy(ivAndCipher, 0, iv, 0, 16);
            System.arraycopy(ivAndCipher, 16, encrypted, 0, encrypted.length);

            Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
            cipher.init(Cipher.DECRYPT_MODE, aesKey, new IvParameterSpec(iv));

            byte[] decrypted = cipher.doFinal(encrypted);
            return new String(decrypted, "UTF-8");

        } catch (Exception e) {
            return "[Decryption failed: " + e.getMessage() + "]";
        }
    }
}