# Crypto-lab — Lab1

Résumé
------
Ce répertoire contient des exercices de cryptographie en Java répartis en trois parties :

- Part1_RSA : exemples RSA (génération de clés, chiffrement hybride RSA+AES, signature)
- Part2_Lamport : implémentation et tests des signatures Lamport et Merkle
- Part3_BlindSignature : implémentation d'une signature aveugle RSA

Organisation des fichiers
-------------------------
Part1_RSA/
- `RSALab.java`      : utilitaires RSA (génération, chargement, chiffrement, signature)
- `Server.java`      : serveur qui reçoit un fichier chiffré et la clé AES chiffrée
- `Client.java`      : client qui chiffre un fichier avec AES et envoie la clé chiffrée
- `SignServer.java`  : serveur de signature (reçoit un fichier, renvoie signature)
- `SignClient.java`  : client pour demander une signature au SignServer
- fichiers auxiliaires : `public.key`, `private.key` (générés par `RSALab.generateKeys()`)

Part2_Lamport/
- `LamportKeyPair.java` : génération d'une paire Lamport (clé privée/publique)
- `LamportSignature.java`: fonctions `sign` et `verify` pour Lamport
- `LamportTest.java`    : test/démonstration simple
- `MerkleTree.java`     : construction d'un Merkle tree à partir de feuilles (hachés)
- `MerkleSignature.java`: structure de signature combinée (Lamport + Merkle)
- `MerkleTest.java`     : démonstration d'utilisation Merkle + Lamport

Part3_BlindSignature/
- `BlindSignatureRSA.java`: implémentation RSA de signature aveugle (hash+blind/sign/unblind)

Pré-requis
----------
- JDK 11+ installé et `javac` / `java` disponibles

Compilation
-----------
Depuis le dossier `Lab1`, compiler toutes les sources :

```powershell
javac Part1_RSA/*.java Part2_Lamport/*.java Part3_BlindSignature/*.java -d out
```

Exécution — exemples
---------------------
- Générer des clés RSA (optionnel, `RSALab.main` le fait) :

```powershell
java -cp out Part1_RSA.RSALab
```

- Démarrer le `Server` (réception de fichier chiffré) :

```powershell
java -cp out Part1_RSA.Server
```

- Envoyer un fichier chiffré avec le `Client` :

```powershell
java -cp out Part1_RSA.Client path\to\file
```

- Démarrer `SignServer` (écoute port 6000) et utiliser `SignClient` pour obtenir une signature :

```powershell
java -cp out Part1_RSA.SignServer
java -cp out Part1_RSA.SignClient path\to\file
```

- Tests Lamport / Merkle :

```powershell
java -cp out Part2_Lamport.LamportTest
java -cp out Part2_Lamport.MerkleTest
```

- Test BlindSignature :

```powershell
java -cp out Part3_BlindSignature.BlindSignatureRSA
```

Résultats attendus
------------------
- `Server` sauvegarde le fichier déchiffré sous `Part1_RSA/received_file`.
- `SignClient` affiche `Signature valid: true` après vérification.
- `LamportTest` : affiche `Valid signature: true` puis `Valid after message change: false`.
- `MerkleTest` : construit la racine Merkle et génère une signature Merkle+Lamport.
- `BlindSignatureRSA` : affiche `Valid: true` puis `Valid after data change: false`.



