package Part2_Lamport;

/**
 * LamportTest
 * ----------
 * Petit programme de démonstration pour tester la signature Lamport.
 *
 * exécute la génération de clé, signe un message
 * puis vérifie la signature (test positif) et vérifie qu'une modification
 * du message casse la vérification (test négatif).
 *
 * Explications: utilise `LamportKeyPair` pour générer une paire de clés,
 * `LamportSignature.sign` pour signer et `LamportSignature.verify` pour vérifier.
 *
 * Résultat attendu: affiche `Valid signature: true` puis
 * `Valid after message change: false`.
 */
public class LamportTest {

    /**
     * Point d'entrée du test.
    * - lance la séquence de test
     * - explications: génère une clé, signe, vérifie et teste un cas négatif
     * - résultat attendu: affichage des états de validation
     */
    public static void main(String[] args) throws Exception {
        LamportKeyPair kp = new LamportKeyPair();

        byte[] msg = "Hello Lamport".getBytes();
        byte[][] sig = LamportSignature.sign(msg, kp);

        boolean ok = LamportSignature.verify(msg, sig, kp);
        System.out.println("Valid signature: " + ok);

        // Negative test (message changed)
        byte[] msg2 = "Hello Lamport!".getBytes();
        boolean ok2 = LamportSignature.verify(msg2, sig, kp);
        System.out.println("Valid after message change: " + ok2);
    }
}

