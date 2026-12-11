# CrossPoint Writer : spécification (Phase 0)

> Statut : option (c) validée le 2026-11-22. Phase 1 implémentée, avec les touches mortes avancées de la Phase 2 ; testée sur une X4 Pro (UC8279) avec un Corne ZMK. Voir le §12 pour l'écart entre le plan et le code.
> Branche : `feat/writer-mode` (locale, non poussée).
> Dernière mise à jour : 2026-11-29.

## 1. Objectif

Je veux continuer à écrire mes nouvelles en déplacement sur la X4 Pro, avec mon clavier Corne en Bluetooth, et les retrouver dans Obsidian sans manipulation manuelle. La liseuse continue de fonctionner comme avant. Le mode écriture est une entrée de plus dans le menu d'accueil.

## 2. Décisions issues de l'entretien

| Sujet | Décision |
|---|---|
| Appareil | X4 Pro : ESP32-S3, 8 Mo de PSRAM, env `x4pro`, déploiement par `firmware.bin` sur la SD. |
| Clavier | Corne (typeractive) sous ZMK, en BLE HID. |
| Disposition | **U.S. International – PC** (celle du Mac) : touches mortes `' " `` ` `` ^ ~` et AltGr (Option droite). Pas d'AZERTY dans le MVP. |
| Coffre Obsidian | Synchronisé par **Obsidian Sync**, qui est fermé, donc la X4 ne peut pas s'y connecter directement. |
| Synchro X4 ↔ Obsidian | **Dans les deux sens.** Un plugin Obsidian (iPhone et Mac) parle au WebDAV de la X4, puis Obsidian Sync propage. |
| Réseau en déplacement | La X4 crée son propre Wi-Fi (mode point d'accès) et l'iPhone s'y connecte. |
| Conflit | **On garde les deux** : la version de la X4 arrive à côté, sous le nom `Titre (conflit X4 AAAA-MM-JJ HHmm).md`. |
| Périmètre de synchro | Une liste de dossiers du coffre, configurée dans le plugin. |
| Fichiers | Un `.md` par nouvelle. |
| Frontmatter YAML | **Masqué** dans l'éditeur, conservé à l'octet près. |
| Création sur la X4 | Oui, le titre est tapé au clavier et le fichier s'appelle `Titre.md`. |
| Affichage | Markdown **brut**. |
| Fonctions de l'éditeur | Annuler et rétablir ; sélection et copier-coller ; recherche et navigation ; remplacements automatiques. |
| Remplacements | `--` donne `—` et `...` donne `…`. Les règles sont **configurables dans une note Markdown du coffre**, synchronisée. |
| Veille | Veille légère, Bluetooth maintenu, réveil par une touche du clavier (à valider par des mesures, voir §9). |
| Rafraîchissement e-ink | **Réglable** dans les paramètres, mode rapide par défaut. |
| Livrables | Ce fichier, dans le repo. |

## 3. Matériel

Le brief part de la X4 « classique » (ESP32-C3, environ 400 Ko de SRAM). **La X4 Pro est une ESP32-S3 avec 8 Mo de PSRAM** (`board = esp32-s3-devkitc1-n16r8`, `platformio.ini:397`). Conséquences :

- Un document entier tient en PSRAM. On peut prévoir 1 Mo, alors qu'une nouvelle de 30 000 mots pèse environ 200 Ko. Pas besoin d'un buffer fenêtré.
- Sur S3, les allocations de plus de 4 Ko vont déjà en PSRAM (`RadioPolicy.h:42`).
- Flash : la dernière compilation x4pro occupait 83 % d'un slot OTA de 6,25 Mo, soit environ 1 Mo libre. C'est suffisant pour l'éditeur, qui n'ajoute pas de pile BLE puisqu'elle est déjà embarquée.
- La radio ne fait que du BLE (pas de Bluetooth classique). Le Corne sous ZMK est en BLE, donc compatible.

Le support C3 n'est pas visé. Le code restera compilable sur C3 (fonctionnalité masquée ou limitée) pour ne pas casser les autres envs.

## 4. Audit de CrossPointXT

Dépôt `lukecarbis/CrossPointXT`, cloné et lu sans rien exécuter.

### Constats

- **Taille** : 9 commits, environ 2 400 lignes de C++. L'éditeur fait 1 275 lignes (`src/activities/editor/TextEditorActivity.cpp`) et la couche BLE environ 900 (`src/input/BluetoothKeyboardInput.cpp`).
- **Pile BLE** : NimBLE-Arduino, version non épinglée.
  - Connexion bloquante de 8 s dans la boucle principale, jumelage « Just Works ».
  - Un seul clavier mémorisé, reconnu par son nom et non par son adresse. Pas d'option pour l'oublier.
  - Aucune mesure de RAM ni de flash.
  - Testé uniquement sur ESP32-C3.
- **Clavier** :
  - Table QWERTY US codée en dur. Pas de touches mortes ni d'AltGr ; Ctrl et Cmd sont ignorés (Ctrl+S insère un « s »).
  - Accents limités, via un calque maison sur Alt. Manquent ê ë ü ñ œ « » €.
  - Retour arrière déclenché au relâchement, aucune répétition automatique.
- **Éditeur** :
  - Le texte est stocké comme un `std::vector<std::string>` de lignes, plafonné à 64 Ko.
  - Pas de sélection, de copier-coller, d'annulation ni de recherche.
  - Tout le document est remis en page à chaque rendu.
  - **Bug** : `wrappedText(..., 16)` tronque les paragraphes de plus de 16 lignes.
- **Perte de données** :
  - La lecture du fichier s'arrête à 50 000 octets. Une note plus grosse est tronquée en silence, et l'autosave réécrit ensuite la version tronquée.
  - La sauvegarde n'est **pas atomique** : l'ancien fichier est supprimé, puis le nouveau écrit.
- **E-ink** : rafraîchissement rapide de tout l'écran à chaque frappe, sans nettoyage périodique du ghosting.
- **Énergie** :
  - L'éditeur bloque la mise en veille et la baisse de fréquence du CPU.
  - Le BLE n'est jamais arrêté, y compris pendant l'usage du Wi-Fi.
- **Santé du projet** :
  - 689 commits de retard sur l'upstream, dernier commit le 2026-06-23 (5 mois d'inactivité).
  - Issues désactivées, ni CI ni release.
  - Licence MIT, donc on peut reprendre du code avec attribution.
- **Conflit avec l'upstream** : l'upstream (et donc ton fork) embarque maintenant `freeink-sdk/BleKeyboardHost`, un hôte BLE HID sur NimBLE 2.5.1, réglé pour C3 et S3, avec 4 appareils mémorisés et une interface de jumelage (`BleSettingsActivity`). La couche BLE de XT ferait doublon avec lui et entrerait en conflit.

### Recommandation : option (c)

**On réimplémente le mode écriture dans ton fork (`develop`), en s'inspirant de XT.**

- (a) *Utiliser XT tel quel* : écarté. Il n'est pas compatible X4 Pro, il perd des données, il ignore l'US-International, et tu perdrais toutes les fonctions de ton fork.
- (b) *Forker XT* : écarté. Il faudrait rattraper 689 commits avec de gros conflits (`ActivityManager`, `HomeActivity`, `platformio.ini`), puis jeter sa couche BLE. Ce n'est pas rentable, et le projet est inactif, donc une PR là-bas a peu de chances d'aboutir. Une PR vers l'upstream n'est pas possible non plus : `SCOPE.md:57` exclut les éditeurs.
- (c) *Réimplémenter* : on réutilise ce que ton fork a déjà, c'est-à-dire l'hôte BLE, le jumelage, le WebDAV, le mode point d'accès, les polices avec les accents et `Storage.replaceFile` pour l'écriture atomique. On reprend quelques idées de XT, avec attribution MIT si du code est copié :
  - les helpers UTF-8 et de déplacement par mot (environ 300 lignes) ;
  - la gestion de la liste de notes (environ 200 lignes) ;
  - l'affichage « machine à écrire » (la phrase courante en noir) comme option future.

## 5. Périmètre fonctionnel

### 5.1 Accès et fichiers

- Une entrée **« Écriture »** dans le menu d'accueil ouvre la liste des documents.
- La racine sur la SD est `/Ecriture/`. Elle reproduit à l'identique les dossiers synchronisés : `Nouvelles/Le phare.md` dans le coffre devient `/Ecriture/Nouvelles/Le phare.md` sur la SD.
- La liste montre les dossiers puis les fichiers `.md` et `.txt`, triés par date de dernière édition sur la X4. On rouvre directement le dernier document édité.
- **« Nouveau »** : on choisit un dossier, on tape le titre au clavier, et le fichier `Titre.md` est créé. Les caractères interdits par FAT (`\ / : * ? " < > |`) sont remplacés ; en cas de doublon, on ajoute ` 2`.
- Les fichiers sont toujours stockés en UTF-8, sans BOM, avec des fins de ligne `\n`. Un fichier en `\r\n` est relu correctement et réécrit dans son format d'origine.

### 5.2 Éditeur

- **Frontmatter** : un bloc `---` … `---` en tête de fichier est masqué, remplacé à l'écran par une ligne grise `⋯ propriétés`. Il est conservé tel quel et non modifiable sur la X4. Le curseur ne peut pas y entrer.
- **Déplacements** : flèches ; Alt+←/→ par mot ; Cmd+←/→ ou Home/End en début et fin de ligne ; Cmd+↑/↓ en début et fin de document ; PgUp/PgDn par écran.
- **Édition** : retour arrière et suppression (avec Alt pour agir mot par mot), Entrée, Tab (insère une tabulation, à confirmer).
- **Sélection** : Shift combiné à n'importe quel déplacement ; Cmd+A pour tout sélectionner.
- **Presse-papiers** interne à la X4 : Cmd+C, Cmd+X, Cmd+V. Il est stocké en PSRAM et survit au changement de document, mais pas au redémarrage.
- **Annuler et rétablir** : Cmd+Z, Cmd+Shift+Z et Cmd+Y. Les opérations sont regroupées par mot ou par rafale de frappe. L'historique est limité à 1 000 groupes ou 256 Ko et vidé à la fermeture du document.
- **Recherche** : Cmd+F ouvre une barre de recherche ; Entrée et Shift+Entrée passent au résultat suivant ou précédent. La recherche ignore la casse et les accents (é trouve e). Le remplacement est hors MVP.
- **Navigation par titres** : Cmd+G (ou bouton Confirmer) ouvre la liste des lignes `#` du document pour y sauter.
- **Commande** : **Ctrl et Cmd (GUI) sont équivalents.** Le keymap ZMK peut envoyer l'un ou l'autre, et tes réflexes Mac jouent sur Cmd.
- **Barre d'état discrète** : nom du fichier, mots du document (frontmatter exclu), mots de la session, indicateur de sauvegarde, état du clavier, batterie.
- **Boutons physiques** : Retour sauvegarde puis revient à la liste ; un appui court sur un bouton latéral fait défiler d'un écran, un appui long (0,7 s) met le curseur au tout début ou à la toute fin du document ; le bouton qui recule d'une page dans un livre recule ici (dispositions « précédent/suivant » et « suivant/précédent » ; les dispositions à sens unique ou désactivées gardent la disposition par défaut). Glisser le doigt vers le haut affiche l'écran suivant, vers le bas l'écran précédent ; le curseur suit ; Confirmer fait un rafraîchissement complet. *Prévu* : l'appui long sur Confirmer ouvrira le menu du document (titres, rafraîchissement complet, synchroniser, fermer).

### 5.3 Clavier : U.S. International – PC

L'hôte BLE du SDK fournit, pour chaque frappe, `keycode` (code HID brut) et `mods`. Sa conversion en caractère (`ch`) ne couvre que l'ASCII US. On ajoute donc un **décodeur de disposition** pur (une classe `KeyLayout`, testable sur PC) qui transforme `(keycode, mods)` en un point de code Unicode, une touche morte ou une action.

- **Touches mortes** :
  - `'` suivie de e, a, i, o, u ou c donne é á í ó ú ç ;
  - `` ` `` donne è à ù ;
  - `^` donne ê â î ô û ;
  - `"` donne ë ï ü ;
  - `~` donne ñ õ ;
  - touche morte puis espace donne le caractère seul ;
  - touche morte puis un caractère qui ne se combine pas donne les deux caractères ;
  - les majuscules sont gérées (`'` + Shift+E donne É).
- **AltGr (Option droite)** : é, ç, «, », €, œ, æ, ß, etc. La table exacte sera **relevée sur la disposition macOS « U.S. International – PC »** et vérifiée touche par touche sur l'appareil en Phase 2.
- **Point d'attention** : la touche morte `'` passe avant les remplacements. Pour obtenir une apostrophe, on tape `'` puis espace, comme sur le Mac.
- **Hors MVP** : une disposition AZERTY, sélectionnable dans les réglages. L'architecture la permet (une table par disposition).

### 5.4 Remplacements automatiques

- Les règles se trouvent dans une note du coffre, par exemple `X4/Remplacements.md`. Elle est synchronisée vers `/Ecriture/.config/replacements.md`. Ce chemin commence par un point pour rester invisible dans la liste, et le plugin l'écrit via un chemin WebDAV dédié (voir §7).
- Format : un tableau Markdown. On ne prend que les deux premières colonnes ; le reste de la note est libre et sert de documentation.

  ```markdown
  | Tapé | Remplacé par |
  |------|--------------|
  | --   | —            |
  | ...  | …            |
  ```

- La règle s'applique **quand on tape le dernier caractère de la séquence**. La plus longue séquence qui correspond gagne.
- Cmd+Z juste après un remplacement le défait (on récupère `--`).
- Limites : 64 règles, 16 octets par séquence et par remplacement.
- Une règle invalide est ignorée et signalée par une ligne dans le journal série.
- Les règles par défaut, s'il n'y a pas de fichier, sont `--` et `...`, plus `—-` → `---` et `----` → `----` pour que les suites de tirets (frontmatter, séparateur de tableau) restent telles que tapées.

### 5.5 Sauvegarde : aucune perte possible

- **Autosave** 2 s après la dernière frappe, et aussi en quittant, avant la veille, avant une synchro, et quand la batterie descend sous 5 %.
- **Écriture atomique** : on écrit dans `Titre.md.tmp`, on fait `flush`, puis `Storage.replaceFile(tmp, path)`. Au démarrage, un `.tmp` orphelin plus récent que l'original est proposé en récupération, jamais supprimé en silence.
- On contrôle la taille relue après l'écriture. En cas d'échec, une alerte s'affiche et le document reste ouvert, non marqué comme sauvegardé.
- **Aucune limite de lecture** à 50 Ko. Au-delà de 1 Mo, le fichier est ouvert en lecture seule avec un avertissement.

### 5.6 Rafraîchissement e-ink

Ce qu'on savait : le firmware ne faisait que des rafraîchissements de tout l'écran, en mode rapide, moyen ou complet (`GfxRenderer::displayBuffer`). Le SDK expose `FreeInkDisplay::displayWindow(x, y, w, h)`, désormais utilisé par l'éditeur (voir §12).

- **Réglage « Rafraîchissement en écriture »** :
  - **Rapide** (défaut) : rafraîchissement rapide à chaque rendu, plusieurs frappes groupées par rendu, et nettoyage complet après 10 s de pause ou toutes les N pages.
  - **Équilibré** : comme Rapide, avec un nettoyage moyen toutes les 20 lignes.
  - **Net** : rafraîchissement moyen à chaque rendu.
- **Cmd+R** force un rafraîchissement complet.
- **Phase 1** : on mesure le délai entre l'arrivée d'une frappe et la fin de l'affichage, en mode rapide plein écran. Si c'est trop lent (au-delà de 300 ms environ), on expérimente `displayWindow` sur la zone des lignes modifiées.
- La mise en page est **incrémentale** : on ne recalcule que le paragraphe modifié et la suite de l'écran, jamais tout le document.

## 6. Architecture firmware

```
lib/TextEdit/              (pur C++, sans Arduino, testé sur PC)
  TextBuffer               gap buffer UTF-8 en PSRAM, curseur et sélection en octets
  UndoStack                journal d'opérations regroupées
  KeyLayout                (keycode, mods) → codepoint / touche morte / action ; table US-Intl PC
  Replacer                 règles de remplacement, analyse de la note Markdown
  Frontmatter              détection et découpage du bloc YAML
  WordCount                compte de mots
src/activities/writer/
  WriterHomeActivity       liste dossiers/fichiers, Nouveau, dernier document
  WriterActivity           éditeur : entrée clavier → TextBuffer → mise en page → rendu
  WriterLayout             retour à la ligne incrémental par paragraphe (getTextAdvanceX…)
  WriterSearch, WriterOutline
lib/BlePageTurner/         petit ajout : mode « consommateur clavier »
src/network/WebDAVHandler  ETag, dates réelles, accès à /Ecriture/.config (voir §7)
```

- **Entrée clavier.** Aujourd'hui, `BlePageTurner` possède la radio et **jette les frappes** hors du lecteur (`Runtime.cpp`, `drainRemote()`). On ajoute un mode dans lequel une activité déclare consommer le clavier : la radio reste allumée dans l'écran d'écriture et les `KeyPress` lui sont transmis au lieu d'être jetés. C'est la seule modification dans ce module.
- **Répétition des touches.** Le SDK simule déjà la répétition quand on maintient une touche, mais il considère une touche relâchée si aucun rapport n'arrive pendant 150 ms (`kReleaseTimeoutMs`, réglage prévu pour les télécommandes de pages). Il faut vérifier avec le Corne que maintenir Retour arrière fonctionne ; sinon, on désactive ce délai quand c'est un clavier qui est connecté.
- **Jumelage** : on réutilise `BleSettingsActivity`. L'écran d'écriture affiche « Clavier déconnecté » avec un raccourci vers ce réglage.
- **Veille.** L'activité empêche la mise en veille automatique pendant la frappe, et chaque frappe réinitialise le minuteur d'inactivité ; ce n'est pas le cas aujourd'hui, le SDK ne le fait pas. Pour la veille légère avec le BLE maintenu, voir §9.
- **Textes de l'interface** : ajout des chaînes `STR_WRITER_*` dans `english.yaml` et `french.yaml` (conventions i18n du projet).
- **Style** : clang-format, patron des activités et thèmes existants.
- **Périmètre upstream** : `SCOPE.md:57` rejette explicitement les outils d'écriture (« No typed notes, journals, or editors »). Le mode écriture restera donc **propre au fork**, sans PR vers l'upstream. Le code reste isolé (`lib/TextEdit`, `src/activities/writer`) pour limiter les conflits lors des synchros avec l'upstream. Seules des briques génériques pourraient être proposées en amont (`SCOPE.md:61-73`), par exemple les ETag WebDAV ou le mot de passe du point d'accès, et uniquement si tu le demandes.

## 7. Synchronisation avec Obsidian

### 7.1 Principe

```
X4 (WebDAV, point d'accès « CrossPoint-Writer »)  ⇄  plugin Obsidian (iPhone / Mac)  ⇄  Obsidian Sync  ⇄  autres appareils
```

La synchro est toujours lancée **depuis Obsidian**. La X4 sert les fichiers et ne pousse rien elle-même, ce qui garde le firmware simple.

### 7.2 Côté X4

1. **Mode « Synchroniser »**, depuis le menu Écriture.
   - On sauvegarde, on coupe le BLE, puis on démarre le point d'accès et le serveur web. On réutilise `CrossPointWebServerActivity` en mode point d'accès ; le BLE et le Wi-Fi ne tournent jamais en même temps.
   - L'écran affiche le nom du réseau, son mot de passe et l'adresse (`192.168.4.1`).
   - En sortie, le firmware actuel redémarre l'appareil (`silentRestart`). C'est acceptable pour le MVP : on rouvre ensuite le dernier document.
2. **Sécurité (nouveau).** Aujourd'hui, le point d'accès est **ouvert et le WebDAV n'a pas d'authentification**. Pour la synchro en déplacement, on ajoute :
   - un mot de passe WPA2 pour le point d'accès, généré une fois, affiché à l'écran et modifiable ;
   - une authentification HTTP Basic sur le WebDAV, avec un jeton partagé saisi une fois dans le plugin.
3. **Détection des changements (nouveau).** Aujourd'hui, toutes les dates WebDAV valent `Thu, 01 Jan 2024` et aucun ETag n'est envoyé.
   - On ajoute un **ETag fondé sur le contenu** (CRC32 + taille) pour les fichiers de `/Ecriture`.
   - Ces valeurs sont mises en cache dans `/.crosspoint/writer/index.json` et recalculées seulement quand la taille ou la date de modification change, ou après une écriture par l'éditeur ou par un PUT.
   - Le PROPFIND renvoie cet ETag en `getetag`.
4. **Dossier de configuration** : le WebDAV refuse tout chemin dont un segment commence par un point. On fait une exception pour `/Ecriture/.config/`.
5. **Captive portal.** Le DNS du point d'accès redirige tout vers la X4, ce qui risque de faire apparaître la fenêtre « portail » d'iOS. À tester ; si ça gêne, on désactive ce DNS en mode Synchroniser.

### 7.3 Côté Obsidian : plugin « CrossPoint Sync »

- **Plugin desktop et mobile** (TypeScript). Il passe par `requestUrl`, donc pas de souci de CORS.
- **Dépôt** : proposé `yemM/crosspoint-obsidian-sync`, séparé du firmware.
- **Réglages** :
  - adresse de la X4 (par défaut `http://192.168.4.1`, ou `crosspoint.local` sur le Wi-Fi de la maison) ;
  - jeton d'accès ;
  - **liste des dossiers à synchroniser** ;
  - chemin de la note des remplacements.
- **Commande « Synchroniser avec la X4 »**, avec une icône dans le ruban et un compte rendu à la fin (envoyés, reçus, conflits).
- **Algorithme à trois sources.** Pour chaque fichier, le plugin mémorise la *base*, c'est-à-dire le hash du contenu et l'ETag de la X4 au dernier succès. Il compare ensuite :

  | Obsidian vs base | X4 vs base | Action |
  |---|---|---|
  | identique | identique | rien |
  | modifié | identique | PUT vers la X4 |
  | identique | modifié | GET puis écriture dans le coffre |
  | modifié | modifié (contenus différents) | **conflit** : le coffre garde sa version, celle de la X4 est enregistrée sous `Titre (conflit X4 AAAA-MM-JJ HHmm).md`, et la X4 reçoit la version d'Obsidian |
  | supprimé | identique | DELETE sur la X4 |
  | identique | supprimé | suppression dans le coffre (corbeille Obsidian) |
  | nouveau d'un côté | absent | copie vers l'autre côté |

- La date du nom de conflit vient du téléphone ou du Mac, qui ont une horloge fiable.
- Une synchro interrompue (Wi-Fi coupé) ne met pas la base à jour pour les fichiers non terminés. Relancer la synchro est donc sans risque.
- Le plugin n'écrit **jamais** en dehors des dossiers configurés et de `/Ecriture/.config/`.

### 7.4 Déroulé en déplacement

1. Sur la X4 : menu Écriture, puis Synchroniser.
2. Sur l'iPhone : Réglages, Wi-Fi, « CrossPoint-Writer » (le mot de passe n'est demandé qu'une fois).
3. Dans Obsidian : « Synchroniser avec la X4 ».
4. L'iPhone revient sur la 4G ou son Wi-Fi habituel, et Obsidian Sync propage les fichiers.

## 8. Contraintes et mesures

- **Mémoire** :
  - document jusqu'à 1 Mo, historique d'annulation 256 Ko, presse-papiers ;
  - tout en PSRAM, tas interne surveillé ;
  - journal `heap/psram` à l'entrée dans l'éditeur, toutes les 10 s, et après une ouverture ou une sauvegarde.
- **Latence de frappe** : objectif au plus 300 ms entre l'appui et le caractère visible en mode Rapide. Le délai réel est mesuré et documenté dans ce fichier en Phase 1.
- **Batterie** (environ 650 mAh) : on mesure la consommation en écriture avec le BLE connecté (milliampères ou pourcentage par heure, relevé sur l'indicateur de batterie pendant une heure).
- **Pas de BLE et de Wi-Fi en même temps.**

## 9. Risques et points ouverts

1. **Veille légère avec le BLE maintenu.**
   - Sur S3, il faut le « light sleep » automatique (`CONFIG_PM_ENABLE`), que la variante Arduino précompilée n'active peut-être pas.
   - Solution de repli :
     - CPU à basse fréquence et écran figé, déjà en place après 3 s d'inactivité ;
     - réveil instantané par une touche ;
     - **veille profonde après 30 min** sans frappe, réglable, avec réveil par le bouton power et reconnexion automatique du Corne.
   - Décision après mesure, en Phase 3.
2. **Rafraîchissement partiel** : résolu, voir §12.
3. **Répétition des touches et délai de 150 ms** du SDK (voir §6).
4. **Keymap ZMK** : il faut vérifier si la touche « Cmd » du Corne envoie GUI ou Ctrl. Le MVP accepte les deux.
5. **Portail captif iOS** sur le point d'accès de la X4 (voir §7.2).
6. **Tests sur PC** : `cmake` n'est pas installé sur le Mac (`brew install cmake`), ce qui est nécessaire pour les tests de `lib/TextEdit`.
7. **Hors périmètre** : mise en forme riche, correcteur orthographique, IA, AZERTY, recherche et remplacement, renommage ou suppression de fichiers depuis la X4.

## 10. Phases

Chaque phase suit le même cycle : `pio run -e x4pro`, puis `firmware.bin` sur la SD (la X4 Pro est verrouillée en USB), puis tests sur l'appareil. Les commits sont petits et faits sur `feat/writer-mode`, chacun après ton accord, et rien n'est poussé sans ton feu vert.

### Phase 1 : prototype

- **À faire** :
  - mode « consommateur clavier » dans `BlePageTurner` ;
  - entrée « Écriture » dans le menu ;
  - ouverture et création d'un fichier dans `/Ecriture/` ;
  - frappe en ASCII, retour arrière, Entrée, flèches ;
  - mise en page incrémentale et rendu rapide ;
  - sauvegarde atomique ;
  - journaux de latence et de mémoire.
- **Tests sur la X4** :
  - le Corne se jumelle et se reconnecte après un redémarrage ;
  - la frappe s'affiche ; latence ressentie et valeurs relevées dans le journal ;
  - maintenir Retour arrière ;
  - on écrit, on attend 3 s, on coupe l'appareil brutalement, et le texte est bien là au redémarrage ;
  - un fichier de 200 Ko s'ouvre correctement.

### Phase 2 : clavier et édition

- **À faire** :
  - `KeyLayout` US-Intl PC (touches mortes et AltGr) ;
  - raccourcis Cmd/Ctrl ;
  - annuler et rétablir ;
  - sélection et presse-papiers ;
  - masquage du frontmatter ;
  - remplacements avec lecture de la note ;
  - réglage du rafraîchissement.
- **Tests sur la X4** :
  - une phrase qui contient é è ê ë à ç œ « » € — … ;
  - un cycle annuler / rétablir ;
  - copier et coller un paragraphe ;
  - frontmatter intact après une édition (diff dans Obsidian) ;
  - le ghosting dans chaque mode de rafraîchissement.

### Phase 3 : confort

- **À faire** :
  - recherche ;
  - navigation par titres ;
  - barre d'état et compteurs ;
  - liste des documents et « Nouveau » avec titre ;
  - veille (mesures, puis choix).
- **Tests sur la X4** :
  - consommation sur une heure d'écriture ;
  - réveil par le clavier ;
  - création d'une nouvelle sur la X4.

### Phase 4 : synchronisation

- **À faire, côté firmware** :
  - mode Synchroniser ;
  - mot de passe du point d'accès et authentification WebDAV ;
  - ETag fondé sur le contenu ;
  - accès à `.config`.
- **À faire, côté plugin** : plugin Obsidian (Mac puis iPhone).
- **Tests sur la X4** :
  - modification d'un seul côté, dans les deux sens ;
  - modification des deux côtés, pour vérifier la copie de conflit ;
  - suppression ;
  - nouvelle créée sur la X4 qui arrive dans Obsidian et sur les autres appareils ;
  - synchro coupée au milieu puis relancée.

## 11. À valider

- [ ] L'option (c) : réimplémentation dans le fork, avec XT comme inspiration.
- [ ] La racine `/Ecriture/` sur la SD et la reproduction à l'identique des dossiers du coffre.
- [ ] L'équivalence Ctrl/Cmd et les raccourcis du §5.2.
- [ ] Le plugin dans un dépôt séparé `yemM/crosspoint-obsidian-sync`.
- [ ] La sécurité du point d'accès et du WebDAV (mot de passe et jeton).
- [ ] L'ordre des phases (synchro en dernier, ou plus tôt si tu veux l'utiliser vite).

## 12. État de la Phase 1 (écarts avec le plan)

Ce qui est en place :

- **Accès**
  - Une entrée « Écriture » dans le menu d'accueil et dans la barre d'onglets de l'accueil grille et Stats, uniquement sur les cartes avec PSRAM (`WRITER_AVAILABLE`).
  - La liste `/Ecriture` est triée par nom (pas par date : sans horloge pour le FAT, les dates de modification ne sont pas fiables).
- **Clavier**
  - Le décodage « U.S. International – PC » est complet : touches mortes `' " ` ^ ~` et couche AltGr. Option gauche fonctionne comme AltGr pour les caractères, et Option + flèches reste le saut de mot à mot.
  - Ctrl et Cmd sont équivalents.
- **Éditeur**
  - Les fins de ligne CRLF sont préservées, et le BOM UTF-8 est retiré.
  - La sauvegarde automatique se fait 2 s après la dernière frappe, par écriture atomique.
  - Après un échec de sauvegarde, un nouvel essai a lieu toutes les 10 s.
  - Retour refuse de quitter tant que le texte n'est pas sauvegardé ; un second appui sur Retour dans les 5 s quitte quand même.
  - Remplacements automatiques (`lib/TextEdit/Replacer`) : la note `/Ecriture/.config/replacements.md` est relue à chaque ouverture d'un document (16 premiers Ko ; une ligne coupée à cette limite est ignorée) ; sans note, les règles par défaut du §5.4 s'appliquent. Seules comptent les lignes de tableau sous une ligne de séparation (`|---|---|`) ; la ligne d'en-tête au-dessus est ignorée, et chaque tableau a besoin de sa propre séparation. Les règles sont comparées au texte juste avant le curseur, après chaque caractère tapé (pas après Entrée, Tab ou un effacement) ; on peut donc écrire une règle qui part d'un remplacement, comme `—-` → `---`. Une règle identique des deux côtés et plus longue, comme `----` → `----`, l'emporte sur `--` et laisse le texte tel quel. Des accents graves autour d'une cellule gardent ses espaces et ses caractères Markdown (`` ` ;` ``), `\|` donne une barre verticale. Une ligne dont les deux cellules ne sont que des tirets est lue comme une séparation : mettre la séquence entre accents graves. Une séquence déjà listée garde la première règle. Une règle refusée (cellule vide, séquence ou remplacement de plus de 16 octets, texte qui n'est pas en UTF-8, doublon, au-delà de 64) est signalée dans le journal série avec son numéro de ligne. Le nouveau texte est inséré avant que la séquence soit effacée : il faut donc la place des deux à la fois ; un remplacement qui ne tient pas n'est pas fait, et rien de tapé n'est perdu. Une règle identique des deux côtés ne touche pas au texte. Cmd+Z (sans Shift, gardé pour rétablir) défait le remplacement seulement s'il vient juste avant : toute autre touche, un bouton de page ou Confirmer l'oublie ; l'annulation générale n'existe pas encore.
  - À la sortie, si la sauvegarde échoue, une copie `Titre (recovered N).md` est écrite à côté du fichier.
  - Boutons latéraux : un appui court (au relâchement) agit comme PgUp/PgDn, un appui de 0,7 s comme Cmd+↑/↓ (début ou fin du document), par le même code. Ils suivent le sens des boutons de page du lecteur (`areSidePageButtonsSwapped`, et la disposition « suivant/précédent » qui les inverse). Glisser vers le haut affiche l'écran suivant, vers le bas l'écran précédent. Une page fait défiler la vue d'un écran moins une ligne et le curseur garde sa ligne à l'écran ; si ce bout du document est déjà affiché, seul le curseur va au bout. Ces changements d'écran passent par le rafraîchissement moyen (HALF) : la forme d'onde rapide les rendrait illisibles.
  - La liste répare un `X.md.tmp` resté orphelin, si une sauvegarde a été coupée entre la suppression et le renommage.
- **Affichage** : en paysage (le sens de lecture s'il est paysage, sinon paysage horaire), texte en Courier Prime 12 (chasse fixe, à empattements, OFL ; police intégrée des seules cartes PSRAM ; les caractères qu'elle n'a pas viennent de Noto Sans, sans chasse fixe), curseur souligné sous le caractère suivant. La ligne du curseur est grisée (un pixel sur deux effacé, en damier) : moitié moins d'encre, donc moitié moins de traces quand ses lettres se décalent.
- **Rafraîchissement**
  - Seules les lignes modifiées sont redessinées dans le framebuffer, puis rafraîchies par une seule fenêtre (`GfxRenderer::displayWindow`). Si l'étendue des lignes changées dépasse la moitié de l'écran, comme au défilement : tout l'écran passe par la forme d'onde du nettoyage (`settleWindow`, 10 images, sans flash), car la forme d'onde courte laisserait l'ancien texte sous le nouveau ; les écrans sans ce passage gardent le rafraîchissement rapide. Ce passage est plus long qu'un rafraîchissement de frappe (durée non mesurée) et compte comme une fenêtre pour le HALF périodique.
  - Pendant la frappe, la barre d'état attend la pause : une fenêtre qui réunirait une ligne de texte et la barre couvrirait presque tout l'écran. L'accent en attente s'affiche tout de suite.
  - Mode frappe (`setTypingMode`, SDK) : sur l'UC8279 de la X4 Pro, tous les rafraîchissements rapides utilisent une forme d'onde externe de 2 images au lieu du DU de l'OTP ; une fenêtre n'envoie au contrôleur que ses propres lignes. Mesuré sur un appareil (build expérimental) : environ 106 ms de la frappe à l'affichage (forme d'onde 82 ms), contre 1 280 ms au départ. 1 image laisse le texte gris. La variante d'écran 0x67, que le firmware d'origine garde sur les formes d'onde de l'OTP, reste sur le DU.
  - Sur la X4 Pro (sauf la variante d'écran 0x67), un pixel qui passe au blanc pendant la frappe (lettre effacée, mot déplacé par le retour à la ligne) reçoit encore la forme d'onde blanche aux 2 fenêtres de frappe suivantes, même si sa ligne est loin du curseur : la fenêtre, toujours sur toute la largeur, s'étend alors jusqu'à elle. Un passage de nettoyage, un HALF ou un rafraîchissement de tout l'écran l'en dispensent. Sans cela il reste gris jusqu'au passage de nettoyage. Les pixels inchangés ne reçoivent rien. Le pilote garde pour cela l'écran affiché et deux plans de compteurs en PSRAM (144 Ko, seulement en mode frappe) ; sans cette mémoire, la frappe marche comme avant.
  - Une modification qui déplace ou efface du texte déjà affiché (insertion avant d'autres caractères de la ligne, saut de ligne au milieu du document, effacement) laisse des traces lourdes : le passage `settleWindow` vient alors après 0,6 s de pause au lieu de 2,5 s. Une touche qui arrive pendant ce passage attend sa fin.
  - Après 2,5 s sans changement affiché (frappe, déplacement du curseur, état du clavier), donc après la sauvegarde automatique, `settleWindow` repasse sans flash les lignes rafraîchies (10 images, pixels inchangés compris), avec la barre d'état si elle a changé : il efface les traces laissées par la forme d'onde courte. Si la sauvegarde change la barre d'état après un passage à 0,6 s, le passage à 2,5 s revient pour elle. Le retour à la ligne automatique qui pousse les lignes du dessous n'avance pas le passage. Les autres contrôleurs n'ont pas ce passage ; seule la barre d'état est alors rafraîchie.
  - Rafraîchissement moyen (HALF) 10 s après le dernier changement affiché, tous les 50 rafraîchissements de tout l'écran ou 300 fenêtres, sur Cmd+R, sur le bouton Confirmer, et quand les boutons latéraux, le doigt, PgUp/PgDn ou Cmd+↑/↓ amènent un autre écran (rien si la vue ne bouge pas). Le défilement au clavier par flèches ou par la frappe n'amène pas de HALF (voir plus haut). Il saute par blocs : un curseur qui sort par le bas amène sa ligne au tiers de l'écran, un curseur qui sort par le haut aux deux tiers, pour que chaque défilement, qui redessine tout l'écran, vienne rarement. Le réglage du rafraîchissement n'existe pas encore.
  - Le dessin incrémental suppose le mode framebuffer unique (`EINK_DISPLAY_SINGLE_BUFFER_MODE`), celui de toutes les cartes PSRAM ; `settleWindow` ne fait rien en double framebuffer.
  - Risques acceptés ou à mesurer :
    - les rafraîchissements qui repoussent vers le blanc les pixels effacés ajoutent eux aussi une poussée dans un seul sens ; à surveiller avec le reste ;
    - le passage de nettoyage pousse les pixels inchangés dans un seul sens (noir vers le noir, blanc vers le blanc), sans équilibre de charge ; à surveiller après de longues sessions (rémanence) ;
    - la forme d'onde est fixe, sans compensation de température : à essayer au froid ;
    - en mode nuit (écran inversé), chaque touche rafraîchit tout l'écran et le nettoyage ne passe pas ;
    - un glyphe qui dépasse de sa ligne peut être coupé ou laisser une trace quand la ligne voisine change, jusqu'au prochain HALF ; c'est plus probable avec les caractères de secours de Noto Sans (accents combinés sur majuscules, cyrillique), plus hauts que Courier Prime ;
    - une touche arrivée pendant un nettoyage, ou pendant un défilement (qui en est un), attend sa fin ;
    - sur les autres cartes PSRAM (X4C, Metalio, PaperMono…), le rafraîchissement par fenêtre n'a pas été testé sur l'appareil ;
    - la forme d'onde de frappe n'a été validée que sur une X4 Pro ; les autres variantes d'écran UC8279 (sauf 0x67) l'utilisent sans test.
- **Bluetooth**
  - Le contexte `Where::Writer` (la liste et l'éditeur) garde la radio allumée sans l'arrêt pour inactivité.
  - Sans clavier connecté, la radio écoute presque sans pause tant que le clavier ne répond pas : après une tentative de 8 s restée sans réponse, ou quand le lien tombe, la suivante part aussitôt, sans l'attente de 4 s du SDK. Un échec rapide (chiffrement, HID) garde cette attente ; après plusieurs échecs rapides, le plan du SDK peut s'épuiser. La reconnexion est aussi réarmée 100 s après l'armement, avant la fin de la fenêtre de 120 s du SDK, et 1 s après un armement refusé.
  - Un refus de mémoire n'y déclenche jamais de redémarrage.
  - L'appareil qui tape trois lettres différentes en mode écriture (liste ou éditeur) est enregistré comme clavier (`Config::keyboardAddr`, clé `bleKeyboardAddr`), sauf s'il a une table de boutons de télécommande : certaines télécommandes envoient un ou deux codes de lettre. À l'accueil et dans un livre, il ne démarre pas la radio ; s'il est déjà connecté, il compte comme « rien de connecté » et la radio s'arrête après 30 s. Sinon il garderait la radio allumée partout et viderait la batterie. Il ne tourne donc pas les pages. Le mode écriture se connecte à lui, même si une télécommande est l'appareil choisi. L'oublier dans les Réglages efface cet enregistrement.
  - Appairage : ZMK n'accepte que les Secure Connections (`BT_SMP_SC_PAIR_ONLY`), alors que le SDK n'offrait que le « legacy ». `BleKeyboardHost` les offre désormais ; un appareil qui ne les connaît pas retombe sur le legacy. Côté ZMK, le profil Bluetooth actif doit être libre, sinon le Corne refuse l'appairage.
- **SDK** : le mode frappe, `settleWindow` et les Secure Connections vivent dans le sous-module, pointé sur le fork `yemM/freeink-sdk` (`.gitmodules`). Ils pourront être proposés à Free-Ink.
- **Journal série** :
  - à chaque ouverture : la mémoire ;
  - à chaque sauvegarde : la mémoire et la durée de la sauvegarde.

Ce qui diffère du plan :

- **Taille maximale** : un document de plus de 1 Mo est refusé, pas ouvert en lecture seule.
- **Ce qui manque encore** :
  - la vérification de la taille relue après l'écriture ;
  - le raccourci vers le jumelage depuis l'éditeur ;
  - le menu du document sur Confirmer.
- **Noms dans le code** : `WriterBrowserActivity`, `LineBreaker` et `countWords()` remplacent `WriterHomeActivity`, `WriterLayout` et `WordCount`.
- **Mémoire** : elle est journalisée à l'ouverture et à chaque sauvegarde, pas toutes les 10 s. Le journal global du firmware la donne déjà toutes les 10 s.

Limites connues, à traiter plus tard :

- **Touche maintenue** : elle ne se répète pas. Le SDK `BleKeyboardHost` ne transmet pas les relâchements de touche et oublie une touche tenue au bout de 150 ms, ce qui peut aussi doubler une lettre quand deux touches se chevauchent longtemps. La correction passe par le SDK (sous-module, fork yemM puis Free-Ink).
- **Clavier et télécommande** : le clavier s'appaire dans les Réglages du « Bluetooth Page Turner », comme une télécommande. Tant qu'il n'est pas enregistré comme clavier (trois lettres tapées), le mode écriture se connecte à l'appareil choisi. Ensuite, on peut appairer une télécommande : les livres utilisent la télécommande, le mode écriture le clavier. Dans un livre, le menu montre la ligne Bluetooth même quand le seul appareil est le clavier.
- **Création d'un document** : la saisie du titre se fait au clavier à l'écran, ce qui coupe la radio, puis le clavier se reconnecte.
- **Logique d'édition** : avant la Phase 2 (annuler, sélection, frontmatter), elle doit sortir de `WriterActivity` vers `lib/TextEdit`, pour être testée sur l'ordinateur.
- **œ** : ce caractère n'existe pas dans « U.S. International – PC ». Dans Obsidian, un plugin remplace « oe » par « œ ». Ici, ce sont des règles de remplacement sur des mots précis (cœur, œuvre…), car « oe » seul casserait « coexister » ou « moelle ».
- **Phase 4 (synchro)** : la réparation des `X.md.tmp` orphelins n'a lieu qu'au rechargement de la liste. Le WebDAV devra masquer les `*.tmp` sous `/Ecriture` ou partager cette réparation, et les copies `(recovered N).md` remonteront dans le coffre comme des documents ordinaires.

