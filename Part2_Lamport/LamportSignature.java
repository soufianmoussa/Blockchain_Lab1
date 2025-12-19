package Part2_Lamport;

import java.security.MessageDigest;
import java.util.Arrays;

/**
 * LamportSignature
 * ----------------
 * Provides sign() and verify() for Lamport one-time signatures.
 */
public class LamportSignature {

    /**
     * Signe un message avec une paire Lamport (clé privée).
     *
    * calcule le haché SHA-256 du message (256 bits),
     * puis pour chaque bit choisit l'un des deux blocs privés correspondants.
     *
     * Explications: la signature contient 256 blocs de 32 octets,
     * un par bit du haché. Le vérificateur hachera chaque bloc signé
     * et le comparera au haché publié correspondant dans la clé publique.
     *
     * Résultat attendu: renvoie un tableau `byte[256][32]` représentant la signature.
     */
    public static byte[][] sign(byte[] message, LamportKeyPair kp) throws Exception {
        MessageDigest sha = MessageDigest.getInstance("SHA-256");
        byte[] h = sha.digest(message); // 256-bit hash

        byte[][] signature = new byte[256][32];

        for (int i = 0; i < 256; i++) {
            int bit = (h[i / 8] >> (7 - (i % 8))) & 1; // extract bit i
            signature[i] = kp.privateKey[i * 2 + bit]; // choose x_i_bit
        }
        return signature;
    }

    /**
     * Vérifie une signature Lamport avec la clé publique.
     *
    * pour chaque bloc de la signature, on calcule
     * SHA-256 du bloc reçu et on compare avec l'élément correspondant
     * dans `kp.publicKey`.
     *
     * Explications: si tous les hachés correspondent, la signature est valide.
     *
     * Résultat attendu: renvoie `true` si la signature est valide, `false` sinon.
     */
    public static boolean verify(byte[] message, byte[][] signature, LamportKeyPair kp) throws Exception {
        if (signature.length != 256) return false;

        MessageDigest sha = MessageDigest.getInstance("SHA-256");
        byte[] h = sha.digest(message);

        for (int i = 0; i < 256; i++) {
            int bit = (h[i / 8] >> (7 - (i % 8))) & 1;

            // hash the received signature block
            byte[] hashedSigBlock = sha.digest(signature[i]);

            // compare with corresponding public key element
            if (!Arrays.equals(hashedSigBlock, kp.publicKey[i * 2 + bit])) {
                return false;
            }
        }
        return true;
    }
}
