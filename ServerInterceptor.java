public class ServerInterceptor {

    // Mode d'attaque : changer ici pour tester les différentes attaques
    // "HONEST"      → relais honnête, tout fonctionne normalement
    // "REPLAY"      → rejoue le premier message plusieurs fois
    // "DROP"        → supprime certains messages
    private static final String ATTACK_MODE = "REPLAY";

    // Pour l'attaque par rejeu : on stocke le premier message
    private String firstMessageFromClient1 = null;
    private boolean handshakeDone = false;
    private int messageCount = 0;

    // Suivi du handshake (6 messages : cert + clé eph + sig pour chaque client)
    private int handshakeMessages = 0;

    public ServerInterceptor() {
        System.out.println("[Server] Mode: " + ATTACK_MODE);
    }

    public String onMessageRelay(String message, int fromClient, int toClient) {

        // Les 6 premiers messages sont le handshake → on ne touche pas
        if (handshakeMessages < 6) {
            handshakeMessages++;
            if (handshakeMessages == 6) {
                handshakeDone = true;
                System.out.println("[Server] Handshake complete. Starting attack: "
                    + ATTACK_MODE);
            }
            System.out.println("[Server] Handshake msg " + handshakeMessages + "/6 relayed.");
            return message;
        }

        // Phase messages
        messageCount++;

        switch (ATTACK_MODE) {

            case "HONEST":
                System.out.println("[Server] Relaying message " + messageCount);
                return message;

            case "REPLAY":
                // On stocke le premier message de Client 1
                if (fromClient == 1 && firstMessageFromClient1 == null) {
                    firstMessageFromClient1 = message;
                    System.out.println("[Server] Stored first message for replay attack.");
                }
                // Au 3ème message, on rejoue le premier à la place
                if (messageCount == 3 && firstMessageFromClient1 != null) {
                    System.out.println("==========================================");
                    System.out.println("[REPLAY ATTACK] Replaying first message!");
                    System.out.println("[REPLAY] Original message: " + message);
                    System.out.println("[REPLAY] Sending instead:  " + firstMessageFromClient1);
                    System.out.println("==========================================");
                    return firstMessageFromClient1;
                }
                System.out.println("[Server] Relaying message " + messageCount);
                return message;

            case "DROP":
                // On supprime les messages 2 et 3
                if (messageCount == 2 || messageCount == 3) {
                    System.out.println("==========================================");
                    System.out.println("[DROP ATTACK] Dropping message " + messageCount + "!");
                    System.out.println("[DROP] Message suppressed: " + message);
                    System.out.println("==========================================");
                    return null; // null = ne pas relayer
                }
                System.out.println("[Server] Relaying message " + messageCount);
                return message;

            default:
                return message;
        }
    }
}