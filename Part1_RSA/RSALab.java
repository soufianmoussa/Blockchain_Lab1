package Part1_RSA;

import java.nio.file.*;
import java.security.*;
import java.security.spec.*;
import javax.crypto.Cipher;

/**
 * RSALab
 * ------
 * Utilitaires RSA: génération de clefs, chargement, chiffrement/déchiffrement
 * et signature/verification.
 *
 * regroupe les fonctions courantes pour travailler
 * avec RSA dans les exercices du labo.
 *
 * Explications: utilise RSA 2048, OAEP pour le chiffrement et SHA256withRSA
 * pour les signatures.
 *
 * Résultat attendu: méthodes permettant de générer/charger clés,
 * chiffrer/déchiffrer des octets et signer/vérifier des messages.
 */
public class RSALab {
// ================= KEY GENERATION =================
	/**
	 * Génère une paire RSA 2048 et écrit les clés sur disque.
	 * - clé publique -> Part1_RSA/public.key
	 *   clé privée -> Part1_RSA/private.key
	 * - explications: utilise KeyPairGenerator et sauvegarde les encodages
	 * - résultat attendu: création de deux fichiers contenant les clefs encodées
	 */
	public static void generateKeys() throws Exception {
		KeyPairGenerator keyGen = KeyPairGenerator.getInstance("RSA");
		keyGen.initialize(2048);
		KeyPair pair = keyGen.generateKeyPair();
		Files.write(Path.of("Part1_RSA/public.key"), pair.getPublic().getEncoded());
		Files.write(Path.of("Part1_RSA/private.key"), pair.getPrivate().getEncoded());
	}
// ================= LOAD KEYS =================
	/**
	 * Charge une clé publique au format X.509 depuis un fichier.
	 * - lit le fichier et reconstruit l'objet PublicKey
	 * - explications: utile pour chiffrer ou vérifier des signatures
	 * - résultat attendu: objet `PublicKey` prêt à l'emploi
	 */
	public static PublicKey loadPublicKey(String filename) throws Exception {
		byte[] keyBytes = Files.readAllBytes(Path.of(filename));
		X509EncodedKeySpec spec = new X509EncodedKeySpec(keyBytes);
		return KeyFactory.getInstance("RSA").generatePublic(spec);
	}
	/**
	 * Charge une clé privée au format PKCS#8 depuis un fichier.
	 * -lit le fichier et reconstruit l'objet PrivateKey
	 * - explications: utile pour déchiffrer ou signer
	 * - résultat attendu: objet `PrivateKey` prêt à l'emploi
	 */
	public static PrivateKey loadPrivateKey(String filename) throws Exception {
		byte[] keyBytes = Files.readAllBytes(Path.of(filename));
		PKCS8EncodedKeySpec spec = new PKCS8EncodedKeySpec(keyBytes);
		return KeyFactory.getInstance("RSA").generatePrivate(spec);
	}
// ================= ENCRYPT / DECRYPT =================
	/**
	 * Chiffre des octets avec une clé publique RSA en OAEP SHA-256.
	 * -  mode `RSA/ECB/OAEPWithSHA-256AndMGF1Padding`
	 * - explications: protège une petite quantité de données (ex: clé AES)
	 * - résultat attendu: tableau d'octets chiffrés
	 */
	public static byte[] encrypt(byte[] message, PublicKey pub) throws Exception {
		Cipher cipher = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
		cipher.init(Cipher.ENCRYPT_MODE, pub);
		return cipher.doFinal(message);
	}
	/**
	 * Déchiffre des octets chiffrés avec RSA OAEP SHA-256.
	 * - symétrique de `encrypt`
	 * - explications: nécessite la clé privée correspondante
	 * - résultat attendu: tableau d'octets en clair
	 */
	public static byte[] decrypt(byte[] cipherText, PrivateKey priv) throws Exception {
		Cipher cipher = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
		cipher.init(Cipher.DECRYPT_MODE, priv);
		return cipher.doFinal(cipherText);
	}
// ================= SIGN / VERIFY =================
	/**
	 * Signe un message (octets) avec la clé privée en utilisant SHA256withRSA.
	 * - crée une signature numérique standard
	 * - explications: utile pour prouver l'intégrité et l'authenticité
	 * - résultat attendu: tableau d'octets représentant la signature
	 */
	public static byte[] sign(byte[] message, PrivateKey priv) throws Exception {
		Signature sig = Signature.getInstance("SHA256withRSA");
		sig.initSign(priv);
		sig.update(message);
		return sig.sign();
	}
	/**
	 * Vérifie une signature pour un message donné et une clé publique.
	 * - symétrique de `sign`
	 * - explications: retourne true si la signature est valide
	 * - résultat attendu: booléen indiquant la validité
	 */
	public static boolean verify(byte[] message, byte[] signature, PublicKey pub) throws Exception {
		Signature sig = Signature.getInstance("SHA256withRSA");
		sig.initVerify(pub);
		sig.update(message);
		return sig.verify(signature);
	}
// ================= TEST =================
	/**
	 * Test basique: génère des clés, chiffre/déchiffre et signe/vérifie.
	 * - utilitaire pour vérifier que les méthodes fonctionnent
	 * - explications: affiche le message déchiffré et l'état de la signature
	 * - résultat attendu: impression du texte et `Signature valid: true`
	 */
	public static void main(String[] args) throws Exception {
		generateKeys();
		PublicKey pub = loadPublicKey("Part1_RSA/public.key");
		PrivateKey priv = loadPrivateKey("Part1_RSA/private.key");
		String msg = "Bob pays Alice 5 BTC";
		byte[] cipher = encrypt(msg.getBytes(), pub);
		byte[] plain = decrypt(cipher, priv);
		byte[] signature = sign(msg.getBytes(), priv);
		boolean ok = verify(msg.getBytes(), signature, pub);
		System.out.println(new String(plain));
		System.out.println("Signature valid: " + ok);
	}
}