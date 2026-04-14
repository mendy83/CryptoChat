import javax.crypto.*;
import javax.crypto.spec.*;
import java.security.*;
import java.security.spec.*;
import java.util.Base64;

public class ServerInterceptor {

    private static final int GCM_TAG_LENGTH = 128;
    private static final int GCM_IV_LENGTH = 12;

    // Suivi du handshake
    // Ordre des messages par client : cert → clé éphémère → signature
    private boolean gotCertClient1 = false, gotCertClient2 = false;
    private boolean gotEphemeralClient1 = false, gotEphemeralClient2 = false;
    private boolean handshakeDone = false;

    public ServerInterceptor() {
        System.out.println("[Server] MITM Attack mode - Certificate attack (will be detected)");
        System.out.println("[MITM] Cannot forge certificates without CA private key.");
    }

    public String onMessageRelay(String message, int fromClient, int toClient) {
        try {
            if (!handshakeDone) {
                return interceptHandshake(message, fromClient, toClient);
            }
            // Si on arrive ici c'est que le handshake a réussi honnêtement
            // L'attaquant ne peut pas déchiffrer les messages
            System.out.println("[MITM] Message relayed (encrypted - cannot read).");
            return message;
        } catch (Exception e) {
            System.out.println("[MITM] Error: " + e.getMessage());
            return message;
        }
    }

    private String interceptHandshake(String message, int fromClient, int toClient) {

        // ── CERTIFICAT Client 1 → Client 2 ───────────────────────────────────
        if (fromClient == 1 && !gotCertClient1) {
            gotCertClient1 = true;
            System.out.println("[MITM] Got certificate from Client 1.");
            System.out.println("[MITM] Cannot forge a valid CA-signed certificate.");
            System.out.println("[MITM] Forced to relay original certificate.");
            // On ne peut que relayer le vrai certificat
            // Mais alors on ne pourra pas signer les clés éphémères substituées
            return message;
        }

        // ── CERTIFICAT Client 2 → Client 1 ───────────────────────────────────
        if (fromClient == 2 && !gotCertClient2) {
            gotCertClient2 = true;
            System.out.println("[MITM] Got certificate from Client 2.");
            System.out.println("[MITM] Forced to relay original certificate.");
            return message;
        }

        // ── CLÉ ÉPHÉMÈRE Client 1 → Client 2 ─────────────────────────────────
        if (fromClient == 1 && gotCertClient1 && !gotEphemeralClient1) {
            gotEphemeralClient1 = true;
            System.out.println("[MITM] Got ephemeral key from Client 1.");
            System.out.println("[MITM] Could replace it, but signature would fail.");
            System.out.println("[MITM] Client 2 would detect: wrong signature!");
            // Si on remplace la clé éphémère, on ne peut pas produire
            // une signature valide car on n'a pas la clé privée de Client 1
            // → Client 2 rejetterait la connexion
            return message;
        }

        // ── CLÉ ÉPHÉMÈRE Client 2 → Client 1 ─────────────────────────────────
        if (fromClient == 2 && gotCertClient2 && !gotEphemeralClient2) {
            gotEphemeralClient2 = true;
            System.out.println("[MITM] Got ephemeral key from Client 2.");
            System.out.println("[MITM] Same problem: cannot forge signature.");
            return message;
        }

        // ── SIGNATURE Client 1 ────────────────────────────────────────────────
        if (fromClient == 1 && gotEphemeralClient1 && !handshakeDone) {
            System.out.println("[MITM] Got signature from Client 1 → relaying.");
            System.out.println("[MITM] ATTACK COMPLETELY BLOCKED by certificates!");
            System.out.println("[MITM] Clients communicate securely without knowing we exist.");
            handshakeDone = true;
            return message;
        }

        // ── SIGNATURE Client 2 ────────────────────────────────────────────────
        if (fromClient == 2 && gotEphemeralClient2) {
            System.out.println("[MITM] Got signature from Client 2 → relaying.");
            return message;
        }

        return message;
    }
}