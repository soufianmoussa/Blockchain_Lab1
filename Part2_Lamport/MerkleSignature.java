package Part2_Lamport;

import java.security.MessageDigest;
import java.util.List;

/**
 * MerkleSignature
 * ---------------
 * Combines Lamport signature with Merkle authentication path.
 */
public class MerkleSignature {

    public static class Signature {
        /** Signature Lamport associée et chemin d'authentification Merkle. */
        public final byte[][] lamportSignature;
        /** Chemin d'authentification Merkle (liste de hachés). */
        public final List<byte[]> authPath;
        /** Indice de la clé Lamport utilisée. */
        public final int keyIndex;

        /**
         * Crée un objet MerkleSignature.Signature
         * - regroupe la signature Lamport et le chemin Merkle
         * - explications: utilisé pour prouver l'authenticité d'un message via Merkle+Lamport
         * - résultat attendu: instance immuable contenant les éléments nécessaires
         */
        public Signature(byte[][] lamportSignature, List<byte[]> authPath, int keyIndex) {
            this.lamportSignature = lamportSignature;
            this.authPath = authPath;
            this.keyIndex = keyIndex;
        }
    }

    public static byte[] hashLamportPublicKey(LamportKeyPair kp) throws Exception {
        /**
         * Hache la clé publique Lamport entière pour en faire une feuille Merkle.
         *
         * concatène implicitement les hachés de chaque
         * élément public puis calcule SHA-256 sur l'ensemble.
         *
         * Explications: produit un unique haché représentant la clé publique
         * Lamport, utilisable comme feuille dans MerkleTree.
         *
         * Résultat attendu: renvoie un tableau d'octets (32 octets) représentant
         * le haché agrégé de la clé publique.
         */
        MessageDigest sha = MessageDigest.getInstance("SHA-256");
        for (byte[] pk : kp.publicKey) {
            sha.update(pk);
        }
        return sha.digest();
    }
}
