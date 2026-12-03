# Inventaire de préparation postquantique

Cet outil en Python produit un inventaire cryptographique à partir d’un registre CSV et de certificats publics exportés. Il traite les fichiers localement. Le résultat peut servir directement au [planificateur de migration](https://github.com/corzosoft/pqc-migration-planner).

## Démarrage rapide

Avec Python 3.10 ou une version ultérieure, dans un environnement virtuel, lancez les commandes suivantes depuis la copie locale du dépôt.

```sh
python -m pip install .
pqc-inventory examples/assets.csv --output output/inventory.csv
```

Le [registre fictif](examples/assets.csv) contient trois services. Pour la passerelle partenaire, le certificat indique une clé publique RSA de 2 048 bits et une signature RSA/SHA-256. L’échange de clés reste `unknown` en l’absence d’observation de connexion. Comparez votre fichier au [résultat attendu](examples/inventory.csv).

## Utilisation avec vos données

- Fournissez un identifiant unique dans `asset_id` et un nom dans `service`. Ajoutez l’environnement, le responsable et le fournisseur lorsque vous les connaissez.
- Dans `certificate_file`, indiquez le chemin relatif d’un seul certificat public PEM ou DER sous le répertoire du registre.
- Si un échange de clés a été observé, renseignez ensemble `key_exchange`, la référence `key_exchange_evidence` et la date `observed_on` au format AAAA-MM-JJ. Les valeurs inconnues peuvent rester vides.
- Le résultat conserve l’empreinte du certificat, l’OID de signature, la date d’expiration et les lacunes du registre. Vérifiez les références avec les responsables des systèmes. Gardez vos clés privées et vos données d’entreprise en dehors des dépôts publics.

Transmettez le CSV au planificateur avec `--inventory` en conservant les mêmes identifiants dans le fichier de contexte. Pour lancer les tests : `python -m unittest discover -s tests -v`. [Documentation complète en anglais](README.md).
