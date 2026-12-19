# Spécifications des vues

Une spec par onglet. Gabarit commun :

- **Référence** : capture(s) dans `docs/reference/`.
- **But** : la question à laquelle l'onglet répond.
- **Données** : ce que l'analyseur extrait, tables SQL, endpoints API.
- **Mise en page** : blocs dans l'ordre, comportement par largeur.
- **Améliorations par rapport à la référence**.
- **Critères d'acceptation** : testables (fixtures + `./x.sh shots`).

Règles transverses (sauf mention contraire) :

- En-tête de page : titre, sous-titre d'une ligne, compteur total, actions (export CSV/JSON des
  lignes filtrées).
- Les filtres d'une vue sont reflétés dans l'URL (partage d'état, retour arrière).
- Toute IP affichée utilise le composant `Endpoint` (IP mono, port grisé, drapeau, nom résolu en infobulle,
  clic -> fiche hôte, `hosts.md` ; texte seul dans un élément déjà interactif).
- Toute liste longue est paginée côté serveur (keyset) et virtualisée côté UI.
- Le bouton flottant « To Details » de la référence est remplacé par une navigation interne
  (ancres de section dans l'en-tête de page).

Index, une ligne par spec, triée par nom de fichier (une nouvelle spec ajoute sa ligne à sa place) :

- [`arp.md`](arp.md) : ARP (phase 5)
- [`captures.md`](captures.md) : Browse Captures / import (phase 2)
- [`connections.md`](connections.md) : Connections (phase 3)
- [`credentials.md`](credentials.md) : Credentials (phase 3)
- [`dns.md`](dns.md) : DNS (phase 3)
- [`documents.md`](documents.md) : Documents (phase 5)
- [`ethernet.md`](ethernet.md) : Ethernet (phase 5)
- [`export-pcap.md`](export-pcap.md) : Save PCAP, Overview et Connections (phase 4)
- [`ftp.md`](ftp.md) : FTP (phase 5)
- [`hosts.md`](hosts.md) : Hosts, liste des hôtes et fiche par hôte (phase 5)
- [`http-headers.md`](http-headers.md) : HTTP Headers (phase 3)
- [`http.md`](http.md) : HTTP (phase 3)
- [`ibm-mq.md`](ibm-mq.md) : IBM MQ (phase 5)
- [`mqtt-sn.md`](mqtt-sn.md) : MQTT-SN, sous-onglet de MQTT (phase 5)
- [`mqtt.md`](mqtt.md) : MQTT (phase 5)
- [`network.md`](network.md) : Network (phase 3)
- [`open-ports.md`](open-ports.md) : Open Ports (phase 3)
- [`overview.md`](overview.md) : Data Overview (phase 2)
- [`pictures.md`](pictures.md) : Pictures (phase 3)
- [`reports.md`](reports.md) : Rapports, synthèse et rapport technique (phase 5)
- [`servers.md`](servers.md) : Servers (phase 3)
- [`sip.md`](sip.md) : SIP (phase 5)
- [`smb.md`](smb.md) : SMB (phase 3)
- [`ssdp.md`](ssdp.md) : SSDP (phase 5)
- [`telnet.md`](telnet.md) : Telnet (phase 5)
- [`time-filter.md`](time-filter.md) : filtre temporel global, toutes les vues (phase 5)
- [`tls.md`](tls.md) : SSL/TLS (phase 3)
- [`wifi.md`](wifi.md) : WiFi (802.11), inventaire sans handshakes (phase 5)
