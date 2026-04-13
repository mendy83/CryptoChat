import java.io.*;
import javax.crypto.*;
import javax.crypto.spec.*;
import java.security.*;
import java.security.spec.*;
import java.util.Base64;

public class Interceptor {

    private SecretKey aesKey;
    private static final int GCM_TAG_LENGTH = 128;
    private static final int GCM_IV_LENGTH = 12;

    public Interceptor() {
        // La clé AES sera dérivée pendant le handshake ECDH
    }

    public void onHandshake(BufferedReader input, PrintWriter output) throws IOException {
        try {
            System.out.println("[Interceptor] Starting ECDH key exchange...");

            // ÉTAPE 1 : Générer une paire de clés ECDH éphémère
            // P-256 = courbe elliptique 256 bits = 128 bits de sécurité
            KeyPairGenerator keyPairGen = KeyPairGenerator.getInstance("EC");
            keyPairGen.initialize(new ECGenParameterSpec("secp256r1"));
            KeyPair myKeyPair = keyPairGen.generateKeyPair();

            PublicKey myPublicKey = myKeyPair.getPublic();
            PrivateKey myPrivateKey = myKeyPair.getPrivate();

            // ÉTAPE 2 : Envoyer sa clé publique (encodée en Base64)
            String myPublicKeyB64 = Base64.getEncoder()
                .encodeToString(myPublicKey.getEncoded());
            output.println(myPublicKeyB64);
            System.out.println("[Interceptor] Sent public key.");

            // ÉTAPE 3 : Recevoir la clé publique de l'autre client
            String otherPublicKeyB64 = input.readLine();
            System.out.println("[Interceptor] Received other public key.");

            byte[] otherPublicKeyBytes = Base64.getDecoder().decode(otherPublicKeyB64);
            KeyFactory keyFactory = KeyFactory.getInstance("EC");
            PublicKey otherPublicKey = keyFactory.generatePublic(
                new X509EncodedKeySpec(otherPublicKeyBytes));

            // ÉTAPE 4 : Calculer le secret partagé ECDH
            // secret = maPrivée × publiqueDeLautre
            // Les deux clients arrivent au même résultat sans l'avoir transmis
            KeyAgreement keyAgreement = KeyAgreement.getInstance("ECDH");
            keyAgreement.init(myPrivateKey);
            keyAgreement.doPhase(otherPublicKey, true);
            byte[] sharedSecret = keyAgreement.generateSecret();

            System.out.println("[Interceptor] Shared secret computed ("
                + sharedSecret.length * 8 + " bits)");

            // ÉTAPE 5 : Dériver la clé AES-256 depuis le secret partagé via SHA-256
            MessageDigest sha256 = MessageDigest.getInstance("SHA-256");
            byte[] aesKeyBytes = sha256.digest(sharedSecret);
            this.aesKey = new SecretKeySpec(aesKeyBytes, "AES");

            System.out.println("[Interceptor] AES-GCM session key derived. Handshake complete!");

        } catch (Exception e) {
            throw new IOException("ECDH Handshake failed: " + e.getMessage(), e);
        }
    }

    public String beforeSend(String plainText) {
        try {
            System.out.println("[Interceptor] Encrypting: " + plainText);

            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            byte[] iv = new byte[GCM_IV_LENGTH];
            new SecureRandom().nextBytes(iv);
            GCMParameterSpec gcmSpec = new GCMParameterSpec(GCM_TAG_LENGTH, iv);
            cipher.init(Cipher.ENCRYPT_MODE, aesKey, gcmSpec);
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
            byte[] iv = new byte[GCM_IV_LENGTH];
            byte[] encrypted = new byte[ivAndCipher.length - GCM_IV_LENGTH];
            System.arraycopy(ivAndCipher, 0, iv, 0, GCM_IV_LENGTH);
            System.arraycopy(ivAndCipher, GCM_IV_LENGTH, encrypted, 0, encrypted.length);

            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            GCMParameterSpec gcmSpec = new GCMParameterSpec(GCM_TAG_LENGTH, iv);
            cipher.init(Cipher.DECRYPT_MODE, aesKey, gcmSpec);

            byte[] decrypted = cipher.doFinal(encrypted);
            return new String(decrypted, "UTF-8");

        } catch (AEADBadTagException e) {
            return "[INTEGRITY VIOLATION DETECTED - message was tampered!]";
        } catch (Exception e) {
            return "[Decryption failed: " + e.getMessage() + "]";
        }
    }
}