package Part1_RSA;

import java.io.*;
import java.net.*;
import java.nio.file.*;
import java.security.*;

/**
 * SignServer
 * ----------
 * Serveur de signature: reçoit un fichier, le signe avec la clé privée RSA
 * et renvoie la signature au client.
 *
 * lit les octets du client, utilise `RSALab.sign`
 * pour produire une signature et renvoie les octets de la signature.
 *
 * Explications: utile pour déléguer la signature à une autorité possédant
 * la clé privée sans exposer la clé au client.
 *
 * Résultat attendu: le client reçoit une signature vérifiable.
 */
public class SignServer {

    /**
     * Point d'entrée serveur.
    * - écoute sur le port 6000, signe les fichiers reçus
     * - explications: stocke facultativement le fichier, signe et renvoie la signature
     * - résultat attendu: impression `File signed and signature sent back.`
     */
    public static void main(String[] args) throws Exception {
        // 1) Charger la clé privée (pour signer)
        PrivateKey priv = RSALab.loadPrivateKey("Part1_RSA/private.key");

        // 2) Démarrer le serveur
        ServerSocket serverSocket = new ServerSocket(6000);
        System.out.println("SignServer listening on port 6000...");
        Socket socket = serverSocket.accept();
        System.out.println("Client connected!");

        DataInputStream in = new DataInputStream(socket.getInputStream());
        DataOutputStream out = new DataOutputStream(socket.getOutputStream());

        // 3) Recevoir le fichier (bytes)
        int fileLen = in.readInt();
        byte[] fileData = in.readNBytes(fileLen);

        // (Optionnel) sauvegarde pour preuve / debug
        Files.write(Path.of("Part1_RSA/file_received_to_sign"), fileData);

        // 4) Signer le fichier
        byte[] signature = RSALab.sign(fileData, priv);

        // 5) Renvoyer la signature au client
        out.writeInt(signature.length);
        out.write(signature);

        System.out.println("File signed and signature sent back.");

        socket.close();
        serverSocket.close();
    }
}
