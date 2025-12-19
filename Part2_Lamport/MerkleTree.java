package Part2_Lamport;

import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.List;

/**
 * MerkleTree
 * ----------
 * Builds a Merkle Tree from Lamport public keys.
 * The root hash is the master public key.
 */
public class MerkleTree {

    private final List<byte[]> leaves;
    private final List<List<byte[]>> tree;

    /**
     * Construit un Merkle Tree à partir d'une liste de hachés de feuilles.
     *
    * crée toutes les couches du Merkle tree
     * jusqu'à la racine en concaténant et hachant paires de nœuds.
     *
     * Explications: la racine (root) est la clé publique maître pour Merkle.
     *
     * Résultat attendu: `tree` contient toutes les couches et `getRoot()`
     * pourra retourner la racine.
     */
    public MerkleTree(List<byte[]> leaves) throws Exception {
        this.leaves = leaves;
        this.tree = new ArrayList<>();
        buildTree();
    }

    /**
     * Construit les couches internes du Merkle tree à partir des feuilles.
     *
    * itère par paliers en concaténant `left||right`
     * et en hachant pour produire le parent. Si nombre impair, le dernier
     * est dupliqué.
     *
     * Explications: utilise SHA-256 pour les nœuds internes.
     *
     * Résultat attendu: `tree` contient une liste par niveau jusqu'à la racine.
     */
    private void buildTree() throws Exception {
        MessageDigest sha = MessageDigest.getInstance("SHA-256");
        tree.add(leaves);

        List<byte[]> current = leaves;

        while (current.size() > 1) {
            List<byte[]> next = new ArrayList<>();

            for (int i = 0; i < current.size(); i += 2) {
                byte[] left = current.get(i);
                byte[] right = (i + 1 < current.size()) ? current.get(i + 1) : left;

                sha.reset();
                sha.update(left);
                sha.update(right);
                next.add(sha.digest());
            }
            tree.add(next);
            current = next;
        }
    }

    public byte[] getRoot() {
        /**
         * Retourne la racine du Merkle tree.
         * - racine = couche la plus haute, élément 0
         * - résultat attendu: tableau d'octets du haché racine
         */
        return tree.get(tree.size() - 1).get(0);
    }

    public List<byte[]> getAuthenticationPath(int index) {
        /**
         * Calcule le chemin d'authentification (auth path) pour la feuille `index`.
         *
         * parcourt les couches et collecte les nœuds frères
         * nécessaires pour prouver l'inclusion d'une feuille.
         *
         * Explications: le chemin est une liste de hachés (sibling hashes) qui
         * permet de remonter jusqu'à la racine.
         *
         * Résultat attendu: liste d'octets correspondant aux hachés d'authentification.
         */
        List<byte[]> path = new ArrayList<>();
        int idx = index;

        for (int level = 0; level < tree.size() - 1; level++) {
            List<byte[]> layer = tree.get(level);
            int sibling = (idx % 2 == 0) ? idx + 1 : idx - 1;
            if (sibling < layer.size()) {
                path.add(layer.get(sibling));
            }
            idx /= 2;
        }
        return path;
    }
}
