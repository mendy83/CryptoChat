import java.io.*;
import java.nio.file.*;
import javax.crypto.*;
import javax.crypto.spec.*;
import java.security.*;
import java.security.cert.*;
import java.security.spec.*;
import java.util.Base64;

public class Interceptor {

    private PrivateKey myPrivateKey;
    private X509Certificate myCert;
    private X509Certificate caCert;
    private SecretKey aesKey;

    private static final int GCM_TAG_LENGTH = 128;
    private static final int GCM_IV_LENGTH = 12;

    public Interceptor(String privateKeyPath, String myCertPath, String caCertPath) {
        try {
            this.myPrivateKey = loadPrivateKey(privateKeyPath);
            this.myCert = loadCertificate(myCertPath);
            this.caCert = loadCertificate(caCertPath);
            System.out.println("[Interceptor] Keys and certificates loaded.");
            System.out.println("[Interceptor] My identity: "
                + myCert.getSubjectX500Principal().getName());
        } catch (Exception e) {
            throw new RuntimeException("Failed to load keys/certs: " + e.getMessage(), e);
        }
    }

    public void onHandshake(BufferedReader input, PrintWriter output) throws IOException {
        try {
            System.out.println("[Interceptor] Starting ECDH + Certificate handshake...");

            // ÉTAPE 1 : Générer une paire de clés ECDH éphémère
            KeyPairGenerator keyPairGen = KeyPairGenerator.getInstance("EC");
            keyPairGen.initialize(new ECGenParameterSpec("secp256r1"));
            KeyPair myEphemeralKeyPair = keyPairGen.generateKeyPair();
            PublicKey myEphemeralPublic = myEphemeralKeyPair.getPublic();
            PrivateKey myEphemeralPrivate = myEphemeralKeyPair.getPrivate();

            // ÉTAPE 2 : Envoyer notre certificat X.509
            // Le certificat contient : notre clé publique long terme + identité
            // + signature de l'AC → le destinataire peut tout vérifier
            byte[] myCertBytes = myCert.getEncoded();
            output.println(Base64.getEncoder().encodeToString(myCertBytes));
            System.out.println("[Interceptor] Sent my certificate.");

            // ÉTAPE 3 : Recevoir le certificat de l'autre client
            String otherCertB64 = input.readLine();
            if (otherCertB64 == null) throw new IOException("Connection closed");

            byte[] otherCertBytes = Base64.getDecoder().decode(otherCertB64);
            CertificateFactory cf = CertificateFactory.getInstance("X.509");
            X509Certificate otherCert = (X509Certificate) cf.generateCertificate(
                new ByteArrayInputStream(otherCertBytes));

            // ÉTAPE 4 : Vérifier le certificat reçu avec la clé publique de l'AC
            // Si l'AC n'a pas signé ce certificat → CertificateException → refus
            // Si la date est expirée → CertificateExpiredException → refus
            try {
                otherCert.verify(caCert.getPublicKey());
                otherCert.checkValidity();
            } catch (Exception e) {
                throw new IOException(
                    "[SECURITY ALERT] Invalid certificate! MitM detected! " + e.getMessage());
            }

            // Afficher l'identité certifiée du client distant
            String otherIdentity = otherCert.getSubjectX500Principal().getName();
            System.out.println("[Interceptor] Certificate VALID!");
            System.out.println("[Interceptor] Talking to: " + otherIdentity);

            // ÉTAPE 5 : Signer notre clé éphémère avec notre clé privée long terme
            byte[] myEphemeralPublicBytes = myEphemeralPublic.getEncoded();
            Signature signer = Signature.getInstance("SHA256withECDSA");
            signer.initSign(myPrivateKey);
            signer.update(myEphemeralPublicBytes);
            byte[] mySignature = signer.sign();

            // ÉTAPE 6 : Envoyer clé éphémère + signature
            output.println(Base64.getEncoder().encodeToString(myEphemeralPublicBytes));
            output.println(Base64.getEncoder().encodeToString(mySignature));
            System.out.println("[Interceptor] Sent ephemeral key + ECDSA signature.");

            // ÉTAPE 7 : Recevoir clé éphémère + signature de l'autre
            String otherEphemeralKeyB64 = input.readLine();
            String otherSignatureB64 = input.readLine();
            if (otherEphemeralKeyB64 == null || otherSignatureB64 == null) {
                throw new IOException("Connection closed during handshake");
            }

            byte[] otherEphemeralKeyBytes = Base64.getDecoder().decode(otherEphemeralKeyB64);
            byte[] otherSignatureBytes = Base64.getDecoder().decode(otherSignatureB64);

            // ÉTAPE 8 : Vérifier la signature avec la clé publique du certificat vérifié
            // La clé vient du certificat déjà authentifié par l'AC → confiance totale
            PublicKey otherLongTermPub = otherCert.getPublicKey();
            Signature verifier = Signature.getInstance("SHA256withECDSA");
            verifier.initVerify(otherLongTermPub);
            verifier.update(otherEphemeralKeyBytes);
            boolean isValid = verifier.verify(otherSignatureBytes);

            if (!isValid) {
                throw new IOException("[SECURITY ALERT] Signature verification FAILED!");
            }
            System.out.println("[Interceptor] Signature verified. Secure channel established!");

            // ÉTAPE 9 : Calculer le secret partagé ECDH
            KeyFactory kf = KeyFactory.getInstance("EC");
            PublicKey otherEphemeralPublic = kf.generatePublic(
                new X509EncodedKeySpec(otherEphemeralKeyBytes));
            KeyAgreement keyAgreement = KeyAgreement.getInstance("ECDH");
            keyAgreement.init(myEphemeralPrivate);
            keyAgreement.doPhase(otherEphemeralPublic, true);
            byte[] sharedSecret = keyAgreement.generateSecret();

            // ÉTAPE 10 : Dériver la clé AES-256 via SHA-256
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
            throw new Exception("Format PKCS8 requis.");
        }
        String base64 = pem
            .replace("-----BEGIN PRIVATE KEY-----", "")
            .replace("-----END PRIVATE KEY-----", "")
            .replaceAll("\\s", "");
        KeyFactory kf = KeyFactory.getInstance("EC");
        return kf.generatePrivate(
            new PKCS8EncodedKeySpec(Base64.getDecoder().decode(base64)));
    }

    private X509Certificate loadCertificate(String path) throws Exception {
        try (InputStream is = new FileInputStream(path)) {
            CertificateFactory cf = CertificateFactory.getInstance("X.509");
            return (X509Certificate) cf.generateCertificate(is);
        }
    }
}