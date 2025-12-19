package Part2_Lamport;

import java.security.MessageDigest;
import java.security.SecureRandom;

/**
 * LamportKeyPair
 * --------------
 * Représente une paire de clés pour les signatures Lamport (one-time).
 *
 * le champ `privateKey` contient 512 valeurs
 * aléatoires de 32 octets (256 bits) ; le champ `publicKey` contient
 * le haché SHA-256 de chaque valeur privée.
 *
 * Explications: Lamport utilise pour chaque bit du message deux valeurs
 * privées (donc 512 pour 256 bits) et publie leur haché pour vérification.
 *
 * Résultat attendu: après construction, `privateKey` et `publicKey`
 * sont initialisés et cohérents (publicKey[i] = SHA-256(privateKey[i])).
 */
public class LamportKeyPair {

    /** Clé privée: 512 blocs de 32 octets chacun. */
    public final byte[][] privateKey = new byte[512][32];
    /** Clé publique: hachés SHA-256 de chaque bloc privé. */
    public final byte[][] publicKey  = new byte[512][32];

    /**
     * Génère une paire de clés Lamport.
    * - remplit `privateKey` aléatoirement et calcule `publicKey`.
     * - explications: utilise `SecureRandom` pour l'entropie et `MessageDigest` SHA-256.
     * - résultat attendu: tableaux `privateKey` et `publicKey` initialisés.
     */
    public LamportKeyPair() throws Exception {
        SecureRandom rand = new SecureRandom();
        MessageDigest sha = MessageDigest.getInstance("SHA-256");

        for (int i = 0; i < 512; i++) {
            rand.nextBytes(privateKey[i]);       // generate 256-bit secret
            publicKey[i] = sha.digest(privateKey[i]); // publish its hash
        }
    }
}
