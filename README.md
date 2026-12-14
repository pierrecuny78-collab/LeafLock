# LeafLock

Coffre local Android pour mots de passe et notes secrètes. Les données saisies
dans l'application restent sur le téléphone : LeafLock ne déclare aucune
permission, en particulier aucun accès réseau, et la sauvegarde Android est
désactivée.

## Modèle de sécurité (format v2)

- Tout le contenu du coffre — secrets, noms, catégories, sous-catégories et
  collections — est chiffré avec **AES-256-GCM** et une clé de coffre
  aléatoire de 256 bits.
- Cette clé est emballée par une clé dérivée du code maître avec
  **PBKDF2-HMAC-SHA256, 600 000 itérations** et un sel aléatoire de 32 octets.
  Sans le bon code, le déchiffrement échoue : le code n'est pas un simple
  verrou d'écran.
- La clé emballée reçoit une couche supplémentaire **Android KeyStore**
  propre à l'appareil, utilisable seulement appareil déverrouillé
  (Android 9+).
- Rien n'est déchiffré avant la saisie du code. Le coffre se referme dès que
  l'application passe en arrière-plan et après 5 minutes sans utilisation.
- Après 5 codes incorrects, un délai progressif s'applique (30 secondes,
  puis doublement, plafonné à 30 minutes).
- Captures d'écran et aperçu dans les applications récentes sont bloqués
  (`FLAG_SECURE`). Un secret copié est marqué sensible (Android 13+) et le
  presse-papiers est effacé après 30 secondes s'il contient toujours ce
  secret. Un secret affiché se remasque après 15 secondes.
- Nouveaux codes : 6 chiffres minimum, sans suite évidente. Le code peut
  être changé dans l'application sans rechiffrer tout le contenu.
- Chaque enregistrement conserve le blob chiffré précédent comme copie de
  secours locale ; si le blob principal devient illisible, le secours est
  restauré au déverrouillage.

## Migration depuis l'ancien format

Au premier déverrouillage avec l'ancien code, les anciennes entrées sont
déchiffrées, réécrites au format v2, relues et vérifiées, puis seulement
l'ancien stockage (métadonnées en clair et ancien hash du code) est effacé.
Si une ancienne entrée est illisible, la migration s'arrête et l'ancien
stockage est conservé tel quel.

## Limites connues

- Pas de récupération : sans le code maître, le coffre ne peut pas être
  déchiffré.
- Le coffre est lié à l'appareil (clé Android KeyStore) : pas encore
  d'export/sauvegarde chiffrée pour changer de téléphone.
- Pas encore de déverrouillage biométrique.
- La compilation Release de GitHub Actions est minifiée mais **non signée** :
  aucune clé privée n'est stockée dans ce dépôt. L'APK Debug de CI est signée
  par une clé de test du runner, pas stable d'une exécution à l'autre.
  **Ne jamais désinstaller LeafLock pour installer une autre APK : la
  désinstallation efface le coffre.** Pour mettre à jour l'application
  installée sans perdre les données, il faut signer avec la même clé que
  l'APK déjà installée, ou une clé personnelle stable conservée hors du
  dépôt (secrets GitHub Actions) dès la première installation.

## Développement

```bash
gradle :app:testDebugUnitTest
gradle :app:assembleDebug
gradle :app:assembleRelease
```
