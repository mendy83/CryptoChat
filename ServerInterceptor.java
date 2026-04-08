public class ServerInterceptor {
    public ServerInterceptor() {
        System.out.println("[Server] MITM Attack mode - ROT13");
    }

    private String rot13(String text) {
        StringBuilder result = new StringBuilder();
        for (char c : text.toCharArray()) {
            if (c >= 'a' && c <= 'z') {
                result.append((char) ((c - 'a' + 13) % 26 + 'a'));
            } else if (c >= 'A' && c <= 'Z') {
                result.append((char) ((c - 'A' + 13) % 26 + 'A'));
            } else {
                result.append(c);
            }
        }
        return result.toString();
    }

    public String onMessageRelay(String message, int fromClient, int toClient) {
        String decrypted = rot13(message);

        System.out.println("=================================");
        System.out.println("[MITM ATTACK]");
        System.out.println("From client " + fromClient + " to client " + toClient);
        System.out.println("Message chiffre : " + message);
        System.out.println("Message en clair : " + decrypted);
        System.out.println("=================================");

        return message; // on relaie le message original sans le modifier
    }
}