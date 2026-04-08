public class ServerInterceptor {
    public ServerInterceptor() {
        System.out.println("[Server] MITM Attack mode - testing AES-GCM integrity");
    }

    public String onMessageRelay(String message, int fromClient, int toClient) {
        System.out.println("=================================");
        System.out.println("[MITM ATTACK]");
        System.out.println("From client " + fromClient + " to client " + toClient);
        System.out.println("Message chiffre (Base64) : " + message);

        char[] chars = message.toCharArray();
        if (chars.length > 25) {
            chars[24] = (chars[24] == 'A') ? 'B' : 'A';
        }
        String modified = new String(chars);
        System.out.println("[MITM] Message modifie : " + modified);
        System.out.println("=================================");

        return modified;
    }
}