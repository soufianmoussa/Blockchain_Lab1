package Part1_RSA;

import java.io.*;
import java.net.*;
import java.nio.file.*;
import java.security.*;
import javax.crypto.*;

/**
 * Client
 * ------
 * Programme client pour chiffrer un fichier avec AES et envoyer la clé AES
 * chiffrée par RSA au serveur.
 *
 * lit un fichier local, génère une clé AES, chiffre
 * le fichier, chiffre la clé AES avec la clé publique RSA du serveur,
 * puis envoie les deux éléments.
 *
 * Explications: protège la clé symétrique avec RSA (hybride) pour transporter
 * en toute sécurité la clé AES. Le serveur peut déchiffrer la clé AES
 * avec sa clé privée et récupérer le fichier en clair.
 *
 * Résultat attendu: le serveur reçoit et déchiffre le fichier correctement.
 */
public class Client {

    /**
     * Usage: `java Client <path_to_file>`
     * - commentaires effectue le flux d'envoi sécurisé du fichier
     * - explications: lectures, chiffrement AES, chiffrement RSA, envoi socket
     * - résultat attendu: message `Encrypted file sent to server!`
     */
    public static void main(String[] args) throws Exception {
        if (args.length != 1) {
            System.out.println("Usage: java Client <path_to_file>");
            return;
        }

        // 1) Charger la clé publique RSA (pour chiffrer la clé AES)
        PublicKey pub = RSALab.loadPublicKey("Part1_RSA/public.key");

        // 2) Lire le fichier
        byte[] fileData = Files.readAllBytes(Path.of(args[0]));

        // 3) Générer une clé AES aléatoire
        KeyGenerator kg = KeyGenerator.getInstance("AES");
        kg.init(128);
        SecretKey aesKey = kg.generateKey();

        // 4) Chiffrer le fichier avec AES
        Cipher aes = Cipher.getInstance("AES/ECB/PKCS5Padding");
        aes.init(Cipher.ENCRYPT_MODE, aesKey);
        byte[] encryptedFile = aes.doFinal(fileData);

        // 5) Chiffrer la clé AES avec RSA
        byte[] encryptedAesKey = RSALab.encrypt(aesKey.getEncoded(), pub);

        // 6) Envoyer au serveur
        Socket socket = new Socket("localhost", 5000);
        DataOutputStream out = new DataOutputStream(socket.getOutputStream());

        out.writeInt(encryptedAesKey.length);
        out.write(encryptedAesKey);

        out.writeInt(encryptedFile.length);
        out.write(encryptedFile);

        socket.close();
        System.out.println("Encrypted file sent to server!");
    }
}
