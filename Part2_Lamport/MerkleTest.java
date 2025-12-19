package Part2_Lamport;

import java.util.ArrayList;
import java.util.List;

/**
 * MerkleTest
 * ---------
 * Démonstration de la combinaison Merkle + Lamport.
 *
 * génère N paires Lamport, construit un MerkleTree
 * à partir des hachés de clés publiques, signe un message avec une clé Lamport
 * et produit le chemin d'authentification.
 *
 * Explications: montre comment produire une signature évolutive (many-time)
 * en regroupant des signatures one-time via un Merkle tree.
 *
 * Résultat attendu: affichage de la racine, taille du chemin d'authentification
 * et messages indiquant succès de génération/signature.
 */
public class MerkleTest {

    /**
     * Point d'entrée: exécute la démonstration Merkle+Lamport.
    * - flux complet de génération -> construction -> signature
     * - explications: crée des paires, construit arbre, signe et récupère auth path
     * - résultat attendu: sortie console décrivant les étapes et tailles
     */
    public static void main(String[] args) throws Exception {

        int N = 4; // number of Lamport keys
        List<LamportKeyPair> keyPairs = new ArrayList<>();
        List<byte[]> leafHashes = new ArrayList<>();

        // 1) Generate N Lamport key pairs
        for (int i = 0; i < N; i++) {
            LamportKeyPair kp = new LamportKeyPair();
            keyPairs.add(kp);
            leafHashes.add(MerkleSignature.hashLamportPublicKey(kp));
        }

        // 2) Build Merkle Tree
        MerkleTree tree = new MerkleTree(leafHashes);
        byte[] root = tree.getRoot();

        System.out.println("Merkle Root (master public key) generated.");

        // 3) Sign a message using Lamport key index 0
        byte[] message = "Hello Merkle Lamport".getBytes();
        int index = 0;

        byte[][] lamportSig = LamportSignature.sign(message, keyPairs.get(index));
        var authPath = tree.getAuthenticationPath(index);

        System.out.println("Message signed using Lamport key #" + index);
        System.out.println("Authentication path size: " + authPath.size());

        System.out.println("Merkle signature created successfully.");
    }
}
