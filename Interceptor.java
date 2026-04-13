import java.io.*;
import java.nio.file.*;
import javax.crypto.*;
import javax.crypto.spec.*;
import java.security.*;
import java.security.spec.*;
import java.util.Base64;

public class Interceptor {

    private PrivateKey myLongTermPrivateKey;
    private PublicKey myLongTermPublicKey;
    // La clé long terme de l'autre sera reçue pendant le handshake
    // C'est la VULNÉRABILITÉ de cette étape : on lui fait confiance aveuglément
    private PublicKey otherLongTermPublicKey;

    private SecretKey aesKey;
    private static final int GCM_TAG_LENGTH = 128;
    private static final int GCM_IV_LENGTH = 12;

    public Interceptor(String privateKeyPath, String publicKeyPath) {
        try {
            this.myLongTermPrivateKey = loadPrivateKey(privateKeyPath);
            this.myLongTermPublicKey = loadPublicKey(publicKeyPath);
            System.out.println("[Interceptor] Long-term ECDSA keys loaded.");
        } catch (Exception e) {
            throw new RuntimeException("Failed to load keys: " + e.getMessage(), e);
        }
    }

    public void onHandshake(BufferedReader input, PrintWriter output) throws IOException {
        try {
            System.out.println("[Interceptor] Starting ECDH + ECDSA handshake...");

            // ÉTAPE 1 : Générer une paire de clés ECDH éphémère
            KeyPairGenerator keyPairGen = KeyPairGenerator.getInstance("EC");
            keyPairGen.initialize(new ECGenParameterSpec("secp256r1"));
            KeyPair myEphemeralKeyPair = keyPairGen.generateKeyPair();
            PublicKey myEphemeralPublic = myEphemeralKeyPair.getPublic();
            PrivateKey myEphemeralPrivate = myEphemeralKeyPair.getPrivate();

            // ÉTAPE 2 : Envoyer notre clé publique LONG TERME
            // Elle transite par le réseau → l'attaquant peut la remplacer
            String myLongTermPubB64 = Base64.getEncoder()
                .encodeToString(myLongTermPublicKey.getEncoded());
            output.println(myLongTermPubB64);
            System.out.println("[Interceptor] Sent long-term public key.");

            // ÉTAPE 3 : Recevoir la clé publique long terme de l'autre
            // VULNÉRABILITÉ : on accepte cette clé sans vérifier son identité
            String otherLongTermPubB64 = input.readLine();
            if (otherLongTermPubB64 == null) {
                throw new IOException("Connection closed during handshake");
            }
            KeyFactory kf = KeyFactory.getInstance("EC");
            byte[] otherLongTermPubBytes = Base64.getDecoder().decode(otherLongTermPubB64);
            this.otherLongTermPublicKey = kf.generatePublic(
                new X509EncodedKeySpec(otherLongTermPubBytes));
            System.out.println("[Interceptor] Received other long-term public key " +
                "(WARNING: not certified!)");

            // ÉTAPE 4 : Signer notre clé éphémère avec notre clé privée long terme
            byte[] myEphemeralPublicBytes = myEphemeralPublic.getEncoded();
            Signature signer = Signature.getInstance("SHA256withECDSA");
            signer.initSign(myLongTermPrivateKey);
            signer.update(myEphemeralPublicBytes);
            byte[] mySignature = signer.sign();

            // ÉTAPE 5 : Envoyer clé éphémère + signature
            output.println(Base64.getEncoder().encodeToString(myEphemeralPublicBytes));
            output.println(Base64.getEncoder().encodeToString(mySignature));
            System.out.println("[Interceptor] Sent ephemeral key + ECDSA signature.");

            // ÉTAPE 6 : Recevoir clé éphémère + signature de l'autre
            String otherEphemeralKeyB64 = input.readLine();
            String otherSignatureB64 = input.readLine();
            if (otherEphemeralKeyB64 == null || otherSignatureB64 == null) {
                throw new IOException("Connection closed during handshake");
            }

            byte[] otherEphemeralKeyBytes = Base64.getDecoder().decode(otherEphemeralKeyB64);
            byte[] otherSignatureBytes = Base64.getDecoder().decode(otherSignatureB64);

            // ÉTAPE 7 : Vérifier la signature avec la clé long terme REÇUE
            // On vérifie que la clé éphémère a bien été signée par
            // le propriétaire de la clé long terme reçue.
            // MAIS on ne sait pas si cette clé long terme appartient vraiment
            // à notre interlocuteur → l'attaquant peut substituer la sienne !
            Signature verifier = Signature.getInstance("SHA256withECDSA");
            verifier.initVerify(otherLongTermPublicKey);
            verifier.update(otherEphemeralKeyBytes);
            boolean isValid = verifier.verify(otherSignatureBytes);

            if (!isValid) {
                throw new IOException(
                    "[SECURITY ALERT] Signature FAILED! Possible MitM attack!");
            }
            System.out.println("[Interceptor] Signature verified (key not certified - " +
                "MitM still possible!)");

            // ÉTAPE 8 : Calculer le secret partagé ECDH
            PublicKey otherEphemeralPublic = kf.generatePublic(
                new X509EncodedKeySpec(otherEphemeralKeyBytes));
            KeyAgreement keyAgreement = KeyAgreement.getInstance("ECDH");
            keyAgreement.init(myEphemeralPrivate);
            keyAgreement.doPhase(otherEphemeralPublic, true);
            byte[] sharedSecret = keyAgreement.generateSecret();

            // ÉTAPE 9 : Dériver la clé AES-256 via SHA-256
            MessageDigest sha256 = MessageDigest.getInstance("SHA-256");
            this.aesKey = new SecretKeySpec(sha256.digest(sharedSecret), "AES");

            System.out.println("[Interceptor] AES-GCM session key derived. Handshake complete!");

        } catch (IOException e) {
            throw e;
        } catch (Exception e) {
            throw new IOException("Handshake failed: " + e.getMessage(), e);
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
            cipher.init(Cipher.DECRYPT_MODE, aesKey,
                new GCMParameterSpec(GCM_TAG_LENGTH, iv));
            return new String(cipher.doFinal(encrypted), "UTF-8");
        } catch (AEADBadTagException e) {
            return "[INTEGRITY VIOLATION DETECTED]";
        } catch (Exception e) {
            return "[Decryption failed: " + e.getMessage() + "]";
        }
    }

    private PrivateKey loadPrivateKey(String path) throws Exception {
        String pem = new String(Files.readAllBytes(Paths.get(path)));
        if (!pem.contains("BEGIN PRIVATE KEY")) {
            throw new Exception("Format PKCS8 requis. " +
                "Utilise: openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256");
        }
        String base64 = pem
            .replace("-----BEGIN PRIVATE KEY-----", "")
            .replace("-----END PRIVATE KEY-----", "")
            .replaceAll("\\s", "");
        KeyFactory kf = KeyFactory.getInstance("EC");
        return kf.generatePrivate(new PKCS8EncodedKeySpec(Base64.getDecoder().decode(base64)));
    }

    private PublicKey loadPublicKey(String path) throws Exception {
        String pem = new String(Files.readAllBytes(Paths.get(path)));
        String base64 = pem
            .replace("-----BEGIN PUBLIC KEY-----", "")
            .replace("-----END PUBLIC KEY-----", "")
            .replaceAll("\\s", "");
        KeyFactory kf = KeyFactory.getInstance("EC");
        return kf.generatePublic(new X509EncodedKeySpec(Base64.getDecoder().decode(base64)));
    }
}