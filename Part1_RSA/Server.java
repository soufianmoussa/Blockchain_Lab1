package Part1_RSA;

import java.io.*;
import java.net.*;
import java.nio.file.*;
import java.security.*;
import javax.crypto.*;
import javax.crypto.spec.SecretKeySpec;

/**
 * Server
 * ------
 * Serveur qui reçoit une clé AES chiffrée et un fichier chiffré,
 * puis déchiffre et sauvegarde le fichier.
 *
 * écoute sur le port 5000, reçoit la clé AES chiffrée
 * et le fichier chiffré, utilise la clé RSA privée pour déchiffrer la clé AES,
 * puis déchiffre le fichier avec AES.
 *
 * Explications: implémente le côté récepteur du protocole hybride RSA+AES.
 *
 * Résultat attendu: fichier déchiffré sauvegardé sous `Part1_RSA/received_file`.
 */
public class Server {

    /**
    * Point d'entrée serveur.
    * - démarre le socket, reçoit et traite les données
    * - explications: étapes de réception, déchiffrement RSA puis AES, sauvegarde
     * - résultat attendu: `File received and decrypted -> saved as: received_file`
     */
    public static void main(String[] args) throws Exception {
        // 1) Charger la clé privée RSA (pour déchiffrer la clé AES)
        PrivateKey priv = RSALab.loadPrivateKey("Part1_RSA/private.key");

        // 2) Démarrer le serveur
        ServerSocket serverSocket = new ServerSocket(5000);
        System.out.println("Server listening on port 5000...");
        Socket socket = serverSocket.accept();
        System.out.println("Client connected!");

        // 3) Recevoir (clé AES chiffrée) + (fichier chiffré)
        DataInputStream in = new DataInputStream(socket.getInputStream());

        int encKeyLen = in.readInt();
        byte[] encryptedAesKey = in.readNBytes(encKeyLen);

        int encFileLen = in.readInt();
        byte[] encryptedFile = in.readNBytes(encFileLen);

        // 4) Déchiffrer la clé AES avec RSA
        byte[] aesKeyBytes = RSALab.decrypt(encryptedAesKey, priv);
        SecretKey aesKey = new SecretKeySpec(aesKeyBytes, "AES");

        // 5) Déchiffrer le fichier avec AES
        Cipher aes = Cipher.getInstance("AES/ECB/PKCS5Padding");
        aes.init(Cipher.DECRYPT_MODE, aesKey);
        byte[] plainFile = aes.doFinal(encryptedFile);

        // 6) Sauvegarder le fichier
        Files.write(Path.of("Part1_RSA/received_file"), plainFile);

        System.out.println("File received and decrypted -> saved as: received_file");

        socket.close();
        serverSocket.close();
    }
}
