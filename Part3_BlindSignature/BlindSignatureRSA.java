package Part3_BlindSignature;

import java.math.BigInteger;
import java.security.*;
import java.security.spec.RSAPrivateKeySpec;
import java.security.spec.RSAPublicKeySpec;
import java.security.spec.KeySpec;
import java.util.Arrays;

/**
 * BlindSignatureRSA
 * -----------------
 * Implémentation d'un schéma de signature aveugle basé sur RSA.
 *
 * fournit les opérations de génération de clefs,
 * d'aveuglement, signature aveugle, dé-aveuglement et vérification.
 *
 * Explications: la donnée est d'abord hachée (SHA-256) puis transformée en
 * BigInteger. Le client aveugle la valeur, l'autorité signe la valeur aveuglée,
 * puis le client dé-aveugle pour obtenir la signature sur le haché original.
 *
 * Résultat attendu: démonstration complète dans `main` montrant `Valid: true`
 * pour le cas correct et `false` si la donnée change.
 */
public class BlindSignatureRSA {

    private BigInteger n, e, d;

    // ================= AUTHORITY SETUP =================
    /**
     * Génère une paire RSA et initialise (n, e, d).
    * - prépare l'autorité pour signer
     * - explications: extrait les paramètres modulo et exposant
     * - résultat attendu: n,e,d initialisés
     */
    public void generateKeys() throws Exception {
        KeyPairGenerator gen = KeyPairGenerator.getInstance("RSA");
        gen.initialize(2048);
        KeyPair kp = gen.generateKeyPair();

        KeyFactory kf = KeyFactory.getInstance("RSA");
        RSAPublicKeySpec pub = kf.getKeySpec(kp.getPublic(), RSAPublicKeySpec.class);
        RSAPrivateKeySpec priv = kf.getKeySpec(kp.getPrivate(), RSAPrivateKeySpec.class);

        n = pub.getModulus();
        e = pub.getPublicExponent();
        d = priv.getPrivateExponent();
    }

    // ================= HASH DATA =================
    /**
     * Hache des données arbitraires en un BigInteger positif (SHA-256).
    * - convertit le haché en BigInteger signum=1
     * - explications: nécessaire pour appliquer les opérations modulo RSA
     * - résultat attendu: BigInteger représentant le haché
     */
    public BigInteger hashData(byte[] data) throws Exception {
        MessageDigest sha = MessageDigest.getInstance("SHA-256");
        return new BigInteger(1, sha.digest(data));
    }

    // ================= BLIND =================
    /**
     * Aveugle m avec r: m' = m * r^e (mod n).
    * - préparation côté client avant signature
     * - explications: r doit être inversible modulo n
     * - résultat attendu: BigInteger aveuglé
     */
    public BigInteger blind(BigInteger m, BigInteger r) {
        return m.multiply(r.modPow(e, n)).mod(n);
    }

    // ================= SIGN (AUTHORITY) =================
    /**
     * Signature effectuée par l'autorité sur le message aveuglé: s' = (m')^d (mod n)
    * - opération réalisée par le signataire
     * - résultat attendu: signature aveuglée
     */
    public BigInteger sign(BigInteger blinded) {
        return blinded.modPow(d, n);
    }

    // ================= UNBLIND =================
    /**
     * Dé-aveuglement: s = s' * r^{-1} (mod n).
    * - opération client pour récupérer la signature réelle
     * - résultat attendu: signature sur m
     */
    public BigInteger unblind(BigInteger signedBlinded, BigInteger r) {
        return signedBlinded.multiply(r.modInverse(n)).mod(n);
    }

    // ================= VERIFY =================
    /**
     * Vérifie que s est une signature de m: s^e (mod n) == m.
    * - vérification publique standard RSA
     * - résultat attendu: true si la signature est valide
     */
    public boolean verify(BigInteger m, BigInteger s) {
        return s.modPow(e, n).equals(m.mod(n));
    }

    // ================= UTIL: choose valid r =================
    /**
     * Choisit un r aléatoire tel que gcd(r, n) = 1 (donc inversible mod n).
    * - nécessaire pour l'aveuglement
     * - résultat attendu: BigInteger r inversible modulo n
     */
    public BigInteger generateValidR() {
        SecureRandom rnd = new SecureRandom();
        BigInteger r;
        do {
            r = new BigInteger(256, rnd);
        } while (r.equals(BigInteger.ZERO) || !r.gcd(n).equals(BigInteger.ONE));
        return r;
    }

    // ================= TEST =================
    /**
     * Démonstration complète: hash -> blind -> sign -> unblind -> verify.
    * - montre le déroulé complet et un test négatif
     * - résultat attendu: affiche `Valid: true` puis `Valid after data change: false`
     */
    public static void main(String[] args) throws Exception {
        BlindSignatureRSA bs = new BlindSignatureRSA();
        bs.generateKeys();

        // Arbitrary data (can be text, file bytes, etc.)
        byte[] data = "Vote: Alice".getBytes();

        // Hash first (required modification)
        BigInteger m = bs.hashData(data);

        // Generate valid blinding factor r
        BigInteger r = bs.generateValidR();

        // Blind -> Sign -> Unblind
        BigInteger blinded = bs.blind(m, r);
        BigInteger signedBlinded = bs.sign(blinded);
        BigInteger signature = bs.unblind(signedBlinded, r);

        // Verify
        boolean ok = bs.verify(m, signature);
        System.out.println("Valid: " + ok);

        // Negative test: change data (hash changes)
        byte[] data2 = "Vote: Bob".getBytes();
        BigInteger m2 = bs.hashData(data2);
        System.out.println("Valid after data change: " + bs.verify(m2, signature));
    }
}
