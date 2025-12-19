package Part1_RSA;

import java.io.*;
import java.net.*;
import java.nio.file.*;
import java.security.*;

/**
 * SignClient
 * ----------
 * Client qui envoie un fichier à un service de signature et vérifie la signature
 * reçue à l'aide de la clé publique RSA.
 *
 * envoie les octets du fichier, reçoit la signature et
 * la vérifie localement avec `RSALab.verify`.
 *
 * Explications: illustre le protocole de signature distante: on confie la
 * signature au serveur et on vérifie ensuite avec la clé publique.
 *
 * Résultat attendu: affiche `Signature valid: true` si tout se passe bien.
 */
public class SignClient {

    /**
     * Point d'entrée: `java SignClient <path_to_file>`
    * - envoie le fichier et vérifie la signature reçue
     * - explications: flux socket -> envoi -> réception signature -> vérification
     * - résultat attendu: message de validation et sauvegarde optionnelle
     */
    public static void main(String[] args) throws Exception {
        if (args.length != 1) {
            System.out.println("Usage: java SignClient <path_to_file>");
            return;
        }

        // 1) Charger la clé publique du serveur (pour vérifier)
        PublicKey pub = RSALab.loadPublicKey("Part1_RSA/public.key");

        // 2) Lire le fichier
        byte[] fileData = Files.readAllBytes(Path.of(args[0]));

        // 3) Connexion au serveur
        Socket socket = new Socket("localhost", 6000);
        DataOutputStream out = new DataOutputStream(socket.getOutputStream());
        DataInputStream in = new DataInputStream(socket.getInputStream());

        // 4) Envoyer le fichier
        out.writeInt(fileData.length);
        out.write(fileData);

        // 5) Recevoir la signature
        int sigLen = in.readInt();
        byte[] signature = in.readNBytes(sigLen);

        socket.close();

        // 6) Vérifier
        boolean ok = RSALab.verify(fileData, signature, pub);
        System.out.println("Signature valid: " + ok);

        // (Optionnel) sauvegarder la signature
        Files.write(Path.of("Part1_RSA/received_signature.bin"), signature);
    }
}
