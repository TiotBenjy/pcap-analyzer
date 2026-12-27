//! Texts of the reports in English and French. General labels are fields of [`Strings`] (one
//! constant per language: a missing translation does not compile); the labels of the keys of the
//! model (rules, figures, lists, details) are `match`es that give both languages side by side.
//!
//! French typography: no-break space before `:` `;` `?` `!`, straight apostrophe, `…`.

// Translation tables: the same word for several keys, and long `match`es.
#![allow(clippy::match_same_arms, clippy::too_many_lines)]

use crate::model::{FactKey, Finding, ListKey, MetricKey, Module, RuleId, SecretKind, Severity};
use crate::options::{Lang, Section};
use crate::rules::{SCAN_MAX_REPLIES, SCAN_MAX_SENT, SCAN_MIN_TARGETS};

const fn tr(lang: Lang, en: &'static str, fr: &'static str) -> &'static str {
    match lang {
        Lang::En => en,
        Lang::Fr => fr,
    }
}

pub struct Strings {
    pub title_summary: &'static str,
    pub title_technical: &'static str,
    pub session: &'static str,
    pub session_id: &'static str,
    pub period: &'static str,
    pub whole_session: &'static str,
    pub generated: &'static str,
    pub generator: &'static str,
    pub sources: &'static str,
    pub times_utc: &'static str,
    pub range_note: &'static str,
    pub empty_range: &'static str,
    pub incomplete: &'static str,
    pub footer: &'static str,
    pub contents: &'static str,
    // Figures.
    pub packets: &'static str,
    pub volume: &'static str,
    pub flows: &'static str,
    pub hosts: &'static str,
    pub duration: &'static str,
    pub files: &'static str,
    pub anomalies: &'static str,
    // Summary.
    pub at_a_glance: &'static str,
    pub observed: &'static str,
    pub risks: &'static str,
    pub recommendations: &'static str,
    pub no_risk: &'static str,
    pub risks_intro: &'static str,
    pub details_in_technical: &'static str,
    pub recommendation: &'static str,
    pub general_recommendation: &'static str,
    pub traffic_chart: &'static str,
    pub protocols_chart: &'static str,
    pub findings_by_severity: &'static str,
    pub items_per_finding: &'static str,
    pub evidence_timeline: &'static str,
    pub evidence_timeline_note: &'static str,
    pub hosts_chart: &'static str,
    pub conversations_chart: &'static str,
    pub server_ports: &'static str,
    pub credentials_by_protocol: &'static str,
    // Technical.
    pub findings_intro: &'static str,
    pub evidence_note: &'static str,
    pub source_files: &'static str,
    pub chunk_statuses: &'static str,
    pub link_types: &'static str,
    pub read_order_ok: &'static str,
    pub read_order_ko: &'static str,
    pub anomalies_by_kind: &'static str,
    pub first_anomalies: &'static str,
    pub no_anomaly: &'static str,
    pub main_hosts: &'static str,
    pub categories: &'static str,
    pub countries: &'static str,
    pub main_conversations: &'static str,
    pub largest_flows: &'static str,
    pub app_protocols: &'static str,
    pub servers: &'static str,
    pub open_ports: &'static str,
    pub not_analyzed: &'static str,
    pub nothing_seen: &'static str,
    pub public_ips: &'static str,
    pub dns_names: &'static str,
    pub server_names: &'static str,
    pub http_hosts: &'static str,
    pub ja3: &'static str,
    pub ja4: &'static str,
    pub certificates: &'static str,
    pub extracted_files: &'static str,
    pub credentials_hidden: &'static str,
    pub credentials_shown: &'static str,
    pub rules_applied: &'static str,
    pub method: &'static str,
    pub method_text: &'static str,
    pub limits: &'static str,
    pub limits_items: [&'static str; 4],
    // Columns.
    pub c_address: &'static str,
    pub c_name: &'static str,
    pub c_country: &'static str,
    pub c_category: &'static str,
    pub c_sent: &'static str,
    pub c_received: &'static str,
    pub c_client: &'static str,
    pub c_server: &'static str,
    pub c_bytes: &'static str,
    pub c_packets: &'static str,
    pub c_flows: &'static str,
    pub c_flow: &'static str,
    pub c_frame: &'static str,
    pub c_protocol: &'static str,
    pub c_transport: &'static str,
    pub c_start: &'static str,
    pub c_end: &'static str,
    pub c_role: &'static str,
    pub c_port: &'static str,
    pub c_service: &'static str,
    pub c_detected: &'static str,
    pub c_banner: &'static str,
    pub c_file: &'static str,
    pub c_format: &'static str,
    pub c_status: &'static str,
    pub c_size: &'static str,
    pub c_head_hash: &'static str,
    pub c_kind: &'static str,
    pub c_time: &'static str,
    pub c_count: &'static str,
    pub c_value: &'static str,
    pub c_source: &'static str,
    pub c_target: &'static str,
    pub c_details: &'static str,
    pub c_user: &'static str,
    pub c_domain: &'static str,
    pub c_secret: &'static str,
    pub c_state: &'static str,
    pub c_seen: &'static str,
    pub c_sha256: &'static str,
    pub c_subject: &'static str,
    pub c_issuer: &'static str,
    pub c_expires: &'static str,
    pub c_sessions: &'static str,
    pub c_rule: &'static str,
    pub c_severity: &'static str,
    pub c_condition: &'static str,
    pub c_seq: &'static str,
    pub c_files: &'static str,
    pub c_hosts: &'static str,
    pub c_anomalies: &'static str,
    pub c_credentials: &'static str,
    pub c_queries: &'static str,
    pub c_host: &'static str,
    pub c_transactions: &'static str,
    pub c_fingerprint: &'static str,
    // Values.
    pub unknown: &'static str,
    pub secret_hidden: &'static str,
    pub secret_withheld: &'static str,
    pub secret_unknown_withheld: &'static str,
    pub secret_none: &'static str,
    pub secrets_in_clear: &'static str,
    pub yes: &'static str,
    pub no: &'static str,
    pub empty_table: &'static str,
    pub other: &'static str,
}

pub const EN: Strings = Strings {
    title_summary: "Network capture summary",
    title_technical: "Network capture technical report",
    session: "Session",
    session_id: "Session id",
    period: "Period",
    whole_session: "whole session",
    generated: "Generated",
    generator: "Generator",
    sources: "Sources",
    times_utc: "All times are in UTC.",
    range_note: "This report covers a time range of the session. Source files and anomalies are those of the whole session.",
    empty_range: "No packet of the session falls in the requested range.",
    incomplete: "The import of this session was interrupted: the figures cover only what was analyzed.",
    footer: "Generated offline by NetSift from a network capture. May contain sensitive information.",
    contents: "Contents",
    packets: "Packets",
    volume: "Volume",
    flows: "Flows",
    hosts: "Hosts",
    duration: "Duration",
    files: "Source files",
    anomalies: "Anomalies",
    at_a_glance: "At a glance",
    observed: "What was observed",
    risks: "Risks",
    recommendations: "Recommendations",
    no_risk: "None of the rules applied found a risk in this capture. This does not prove the absence of threats: the rules only cover what can be seen in the traffic.",
    risks_intro: "Risks are ranked by severity. Each one comes from an explicit rule applied to the capture.",
    details_in_technical: "The technical report lists the evidence of each risk (frame and flow numbers).",
    recommendation: "Recommendation",
    general_recommendation: "Keep this capture and this report: they are the basis for any further investigation.",
    traffic_chart: "Traffic over time by protocol",
    protocols_chart: "Traffic by protocol",
    findings_by_severity: "Risks by severity",
    items_per_finding: "Items per finding",
    evidence_timeline: "Proofs over time",
    evidence_timeline_note: "Each mark is a proof listed with its finding below (at most 10 per finding); a number beside a mark counts the proofs too close to be told apart.",
    hosts_chart: "Main hosts by volume",
    conversations_chart: "Main conversations by volume",
    server_ports: "Server ports",
    credentials_by_protocol: "Credentials by protocol",
    findings_intro: "Findings of the risk rules (see the appendix for their exact conditions), most severe first.",
    evidence_note: "Frames are numbered from 0 in reading order (Wireshark numbers them from 1); a flow is numbered by the frame of its first packet.",
    source_files: "Source files",
    chunk_statuses: "Files by status",
    link_types: "Link types",
    read_order_ok: "Packets were read in timestamp order.",
    read_order_ko: "Packets were not all read in timestamp order (overlapping files or timestamps going backwards).",
    anomalies_by_kind: "Anomalies by kind",
    first_anomalies: "First anomalies",
    no_anomaly: "No anomaly: the files form a continuous capture.",
    main_hosts: "Main hosts",
    categories: "Address categories",
    countries: "Countries of public addresses",
    main_conversations: "Main conversations",
    largest_flows: "Largest flows",
    app_protocols: "Application protocols",
    servers: "Infrastructure servers",
    open_ports: "Open ports",
    not_analyzed: "Not analyzed in this session (imported by an earlier version).",
    nothing_seen: "Nothing observed.",
    public_ips: "Public addresses",
    dns_names: "Domain names queried",
    server_names: "TLS server names",
    http_hosts: "HTTP hosts",
    ja3: "JA3 fingerprints (TLS clients)",
    ja4: "JA4 fingerprints (TLS clients)",
    certificates: "Server certificates",
    extracted_files: "Extracted files",
    credentials_hidden: "Secrets are hidden. Generate the report with the option to show credentials to print them.",
    credentials_shown: "This report prints secrets in clear, except access tokens: share it with care.",
    rules_applied: "Rules applied",
    method: "Method",
    method_text: "NetSift read the capture files offline, rebuilt the flows and analyzed each protocol. The figures come from the session database; lists are limited to their first items. Findings come from fixed rules, each tied to frames or flows of the capture so that they can be checked in the application or in Wireshark.",
    limits: "Limits",
    limits_items: [
        "Encrypted traffic is only seen through its metadata (handshakes, names, certificates).",
        "A rule finds what it describes, nothing more: the absence of findings is not a proof of safety.",
        "Folded items (flows, sessions) are counted in full when they overlap the period.",
        "Texts taken from the capture are shown as read, with invisible characters written as [U+XXXX].",
    ],
    c_address: "Address",
    c_name: "Name",
    c_country: "Country",
    c_category: "Category",
    c_sent: "Sent",
    c_received: "Received",
    c_client: "Client",
    c_server: "Server",
    c_bytes: "Bytes",
    c_packets: "Packets",
    c_flows: "Flows",
    c_flow: "Flow",
    c_frame: "Frame",
    c_protocol: "Protocol",
    c_transport: "Transport",
    c_start: "Start",
    c_end: "End",
    c_role: "Role",
    c_port: "Port",
    c_service: "Service",
    c_detected: "Detected",
    c_banner: "Banner",
    c_file: "File",
    c_format: "Format",
    c_status: "Status",
    c_size: "Size",
    c_head_hash: "SHA-256 of the first 64 KiB",
    c_kind: "Kind",
    c_time: "Time",
    c_count: "Count",
    c_value: "Value",
    c_source: "Source",
    c_target: "Target",
    c_details: "Details",
    c_user: "User",
    c_domain: "Domain",
    c_secret: "Secret",
    c_state: "State",
    c_seen: "Seen",
    c_sha256: "SHA-256",
    c_subject: "Subject",
    c_issuer: "Issuer",
    c_expires: "Expires",
    c_sessions: "Sessions",
    c_rule: "Rule",
    c_severity: "Severity",
    c_condition: "Condition",
    c_seq: "No.",
    c_files: "Files",
    c_hosts: "Hosts",
    c_anomalies: "Anomalies",
    c_credentials: "Credentials",
    c_queries: "Queries",
    c_host: "Host",
    c_transactions: "Transactions",
    c_fingerprint: "Fingerprint",
    unknown: "Unknown",
    secret_hidden: "hidden",
    secret_withheld: "token, not printed",
    secret_unknown_withheld: "secret, not printed",
    secret_none: "none",
    secrets_in_clear: "Secrets in clear",
    yes: "yes",
    no: "no",
    empty_table: "None.",
    other: "Other",
};

pub const FR: Strings = Strings {
    title_summary: "Synthèse de la capture réseau",
    title_technical: "Rapport technique de la capture réseau",
    session: "Session",
    session_id: "Identifiant de session",
    period: "Période",
    whole_session: "session entière",
    generated: "Généré le",
    generator: "Générateur",
    sources: "Sources",
    times_utc: "Toutes les heures sont en UTC.",
    range_note: "Ce rapport porte sur une plage horaire de la session. Les fichiers sources et les anomalies sont ceux de la session entière.",
    empty_range: "Aucun paquet de la session ne tombe dans la plage demandée.",
    incomplete: "L'import de cette session a été interrompu : les chiffres ne couvrent que ce qui a été analysé.",
    footer: "Généré hors ligne par NetSift à partir d'une capture réseau. Peut contenir des informations sensibles.",
    contents: "Sommaire",
    packets: "Paquets",
    volume: "Volume",
    flows: "Flux",
    hosts: "Hôtes",
    duration: "Durée",
    files: "Fichiers sources",
    anomalies: "Anomalies",
    at_a_glance: "En bref",
    observed: "Ce qui a été observé",
    risks: "Risques",
    recommendations: "Recommandations",
    no_risk: "Aucune des règles appliquées n'a relevé de risque dans cette capture. Cela ne prouve pas l'absence de menace : les règles ne couvrent que ce qui se voit dans le trafic.",
    risks_intro: "Les risques sont classés par gravité. Chacun provient d'une règle explicite appliquée à la capture.",
    details_in_technical: "Le rapport technique donne les preuves de chaque risque (numéros de trame et de flux).",
    recommendation: "Recommandation",
    general_recommendation: "Conserver cette capture et ce rapport : ils servent de base à toute investigation ultérieure.",
    traffic_chart: "Trafic dans le temps par protocole",
    protocols_chart: "Trafic par protocole",
    findings_by_severity: "Risques par gravité",
    items_per_finding: "Éléments par constat",
    evidence_timeline: "Preuves dans le temps",
    evidence_timeline_note: "Chaque marque est une preuve listée avec son constat ci-dessous (10 au plus par constat) ; un nombre à côté d'une marque compte les preuves trop proches pour être distinguées.",
    hosts_chart: "Hôtes principaux par volume",
    conversations_chart: "Conversations principales par volume",
    server_ports: "Ports des serveurs",
    credentials_by_protocol: "Identifiants par protocole",
    findings_intro: "Constats des règles de risque (conditions exactes en annexe), les plus graves d'abord.",
    evidence_note: "Les trames sont numérotées à partir de 0 dans l'ordre de lecture (Wireshark les numérote à partir de 1) ; un flux porte le numéro de la trame de son premier paquet.",
    source_files: "Fichiers sources",
    chunk_statuses: "Fichiers par état",
    link_types: "Types de liaison",
    read_order_ok: "Les paquets ont été lus dans l'ordre des horodatages.",
    read_order_ko: "Les paquets n'ont pas tous été lus dans l'ordre des horodatages (fichiers qui se chevauchent ou horodatages qui reculent).",
    anomalies_by_kind: "Anomalies par type",
    first_anomalies: "Premières anomalies",
    no_anomaly: "Aucune anomalie : les fichiers forment une capture continue.",
    main_hosts: "Hôtes principaux",
    categories: "Catégories d'adresses",
    countries: "Pays des adresses publiques",
    main_conversations: "Conversations principales",
    largest_flows: "Flux les plus volumineux",
    app_protocols: "Protocoles applicatifs",
    servers: "Serveurs d'infrastructure",
    open_ports: "Ports ouverts",
    not_analyzed: "Non analysé dans cette session (importée par une version antérieure).",
    nothing_seen: "Rien n'a été observé.",
    public_ips: "Adresses publiques",
    dns_names: "Noms de domaine demandés",
    server_names: "Noms de serveurs TLS",
    http_hosts: "Hôtes HTTP",
    ja3: "Empreintes JA3 (clients TLS)",
    ja4: "Empreintes JA4 (clients TLS)",
    certificates: "Certificats des serveurs",
    extracted_files: "Fichiers extraits",
    credentials_hidden: "Les secrets sont masqués. Générer le rapport avec l'option d'affichage des identifiants pour les imprimer.",
    credentials_shown: "Ce rapport imprime des secrets en clair, sauf les jetons d'accès : à partager avec précaution.",
    rules_applied: "Règles appliquées",
    method: "Méthode",
    method_text: "NetSift a lu les fichiers de capture hors ligne, reconstitué les flux et analysé chaque protocole. Les chiffres proviennent de la base de la session ; les listes sont limitées à leurs premiers éléments. Les constats proviennent de règles fixes, chacune reliée à des trames ou des flux de la capture pour pouvoir être vérifiée dans l'application ou dans Wireshark.",
    limits: "Limites",
    limits_items: [
        "Le trafic chiffré n'est vu qu'à travers ses métadonnées (négociations, noms, certificats).",
        "Une règle trouve ce qu'elle décrit, rien de plus : l'absence de constat n'est pas une preuve de sécurité.",
        "Les éléments repliés (flux, sessions) sont comptés en entier quand ils chevauchent la période.",
        "Les textes tirés de la capture sont affichés tels que lus, les caractères invisibles écrits [U+XXXX].",
    ],
    c_address: "Adresse",
    c_name: "Nom",
    c_country: "Pays",
    c_category: "Catégorie",
    c_sent: "Envoyés",
    c_received: "Reçus",
    c_client: "Client",
    c_server: "Serveur",
    c_bytes: "Octets",
    c_packets: "Paquets",
    c_flows: "Flux",
    c_flow: "Flux",
    c_frame: "Trame",
    c_protocol: "Protocole",
    c_transport: "Transport",
    c_start: "Début",
    c_end: "Fin",
    c_role: "Rôle",
    c_port: "Port",
    c_service: "Service",
    c_detected: "Détecté",
    c_banner: "Bannière",
    c_file: "Fichier",
    c_format: "Format",
    c_status: "État",
    c_size: "Taille",
    c_head_hash: "SHA-256 des 64 premiers Kio",
    c_kind: "Type",
    c_time: "Heure",
    c_count: "Nombre",
    c_value: "Valeur",
    c_source: "Source",
    c_target: "Cible",
    c_details: "Détails",
    c_user: "Utilisateur",
    c_domain: "Domaine",
    c_secret: "Secret",
    c_state: "État",
    c_seen: "Vu",
    c_sha256: "SHA-256",
    c_subject: "Sujet",
    c_issuer: "Émetteur",
    c_expires: "Expire le",
    c_sessions: "Sessions",
    c_rule: "Règle",
    c_severity: "Gravité",
    c_condition: "Condition",
    c_seq: "N°",
    c_files: "Fichiers",
    c_hosts: "Hôtes",
    c_anomalies: "Anomalies",
    c_credentials: "Identifiants",
    c_queries: "Requêtes",
    c_host: "Hôte",
    c_transactions: "Transactions",
    c_fingerprint: "Empreinte",
    unknown: "Inconnu",
    secret_hidden: "masqué",
    secret_withheld: "jeton, non imprimé",
    secret_unknown_withheld: "secret, non imprimé",
    secret_none: "aucun",
    secrets_in_clear: "Secrets en clair",
    yes: "oui",
    no: "non",
    empty_table: "Aucun.",
    other: "Autres",
};

pub fn strings(lang: Lang) -> &'static Strings {
    match lang {
        Lang::En => &EN,
        Lang::Fr => &FR,
    }
}

/// Word for a count: `one` when `n == 1` (and 0 in French), else `other`.
pub fn plural(lang: Lang, n: u64, one: &'static str, other: &'static str) -> &'static str {
    let singular = match lang {
        Lang::En => n == 1,
        Lang::Fr => n <= 1,
    };
    if singular { one } else { other }
}

/// `10 of 245 shown` / `10 sur 245 affichés`.
pub fn shown_of(lang: Lang, shown: u64, total: u64) -> String {
    let (s, t) = (
        crate::text::count(lang, shown),
        crate::text::count(lang, total),
    );
    match lang {
        Lang::En => format!("{s} of {t} shown."),
        Lang::Fr => format!("{s} sur {t} affichés."),
    }
}

/// Page number in the footer of a PDF report: `Page 2 of 9` / `Page 2 sur 9`.
pub fn page_of(lang: Lang, page: usize, total: usize) -> String {
    match lang {
        Lang::En => format!("Page {page} of {total}"),
        Lang::Fr => format!("Page {page} sur {total}"),
    }
}

pub fn section(lang: Lang, s: Section) -> &'static str {
    match s {
        Section::Findings => tr(lang, "Findings", "Constats"),
        Section::Sources => tr(lang, "Sources and integrity", "Sources et intégrité"),
        Section::Traffic => tr(lang, "Hosts, flows and servers", "Hôtes, flux et serveurs"),
        Section::Web => tr(lang, "Web: DNS, HTTP, TLS", "Web : DNS, HTTP, TLS"),
        Section::Files => tr(
            lang,
            "Files: SMB, FTP, documents",
            "Fichiers : SMB, FTP, documents",
        ),
        Section::Messaging => tr(
            lang,
            "Messaging and remote access",
            "Messagerie et accès distant",
        ),
        Section::Local => tr(lang, "Local network", "Réseau local"),
        Section::Indicators => tr(lang, "Indicators", "Indicateurs"),
        Section::Credentials => tr(lang, "Credentials", "Identifiants"),
        Section::Appendix => tr(lang, "Appendix", "Annexe"),
    }
}

pub fn module(lang: Lang, m: Module) -> &'static str {
    match m {
        Module::Dns => "DNS",
        Module::Http => "HTTP",
        Module::Tls => "TLS",
        Module::Smb => "SMB",
        Module::SmbFiles => tr(lang, "SMB files", "Fichiers SMB"),
        Module::Ftp => "FTP",
        Module::Documents => tr(lang, "Documents", "Documents"),
        Module::Mqtt => "MQTT",
        Module::MqttSn => "MQTT-SN",
        Module::IbmMq => "IBM MQ",
        Module::Sip => "SIP",
        Module::Telnet => "Telnet",
        Module::Arp => "ARP",
        Module::Ethernet => "Ethernet",
        Module::Ssdp => "SSDP",
    }
}

pub fn severity(lang: Lang, s: Severity) -> &'static str {
    match s {
        Severity::High => tr(lang, "High", "Élevée"),
        Severity::Medium => tr(lang, "Medium", "Moyenne"),
        Severity::Low => tr(lang, "Low", "Faible"),
    }
}

/// Texts of a rule: title, explanation in plain language, recommendation.
pub fn rule(lang: Lang, id: RuleId) -> (&'static str, &'static str, &'static str) {
    match id {
        RuleId::CleartextCredentials => (
            tr(
                lang,
                "Credentials sent in clear",
                "Identifiants transmis en clair",
            ),
            tr(
                lang,
                "Passwords were sent without encryption: anyone on the network path could read them.",
                "Des mots de passe ont circulé sans chiffrement : toute personne sur le chemin réseau pouvait les lire.",
            ),
            tr(
                lang,
                "Change the exposed passwords and replace these protocols by encrypted ones (SFTP, HTTPS, IMAPS...).",
                "Changer les mots de passe exposés et remplacer ces protocoles par des versions chiffrées (SFTP, HTTPS, IMAPS…).",
            ),
        ),
        RuleId::CrackableHashes => (
            tr(
                lang,
                "Password hashes that can be cracked offline",
                "Empreintes de mots de passe cassables hors ligne",
            ),
            tr(
                lang,
                "Authentication exchanges (such as NTLM) were captured: an attacker could try to recover the passwords from them.",
                "Des échanges d'authentification (NTLM par exemple) ont été capturés : un attaquant pourrait tenter d'en retrouver les mots de passe.",
            ),
            tr(
                lang,
                "Enforce strong passwords, prefer Kerberos, disable NTLMv1 and LM.",
                "Imposer des mots de passe robustes, préférer Kerberos, désactiver NTLMv1 et LM.",
            ),
        ),
        RuleId::CleartextRemoteAccess => (
            tr(
                lang,
                "Remote access, file transfer or messaging without encryption",
                "Accès distant, transfert de fichiers ou messagerie sans chiffrement",
            ),
            tr(
                lang,
                "Telnet, FTP or IBM MQ sessions were used: their commands, contents, files and messages travel in clear.",
                "Des sessions Telnet, FTP ou IBM MQ ont été utilisées : leurs commandes, contenus, fichiers et messages circulent en clair.",
            ),
            tr(
                lang,
                "Replace Telnet by SSH and FTP by SFTP or FTPS; enable TLS on the IBM MQ channels.",
                "Remplacer Telnet par SSH et FTP par SFTP ou FTPS ; activer TLS sur les canaux IBM MQ.",
            ),
        ),
        RuleId::ObsoleteTls => (
            tr(lang, "Obsolete TLS versions", "Versions de TLS obsolètes"),
            tr(
                lang,
                "Some encrypted connections used old versions of TLS or SSL, which have known weaknesses.",
                "Des connexions chiffrées ont utilisé d'anciennes versions de TLS ou SSL, aux faiblesses connues.",
            ),
            tr(
                lang,
                "Disable SSL 3.0, TLS 1.0 and TLS 1.1 on the servers concerned and require TLS 1.2 or later.",
                "Désactiver SSL 3.0, TLS 1.0 et TLS 1.1 sur les serveurs concernés et exiger TLS 1.2 ou plus.",
            ),
        ),
        RuleId::WeakCipher => (
            tr(
                lang,
                "Weak encryption algorithms",
                "Algorithmes de chiffrement faibles",
            ),
            tr(
                lang,
                "Some encrypted connections used weak algorithms (such as RC4 or 3DES) that protect the data poorly.",
                "Des connexions chiffrées ont utilisé des algorithmes faibles (RC4 ou 3DES par exemple) qui protègent mal les données.",
            ),
            tr(
                lang,
                "Remove the weak cipher suites from the configuration of the servers.",
                "Retirer les suites de chiffrement faibles de la configuration des serveurs.",
            ),
        ),
        RuleId::CertificateIssues => (
            tr(lang, "Certificate problems", "Problèmes de certificats"),
            tr(
                lang,
                "Servers presented certificates that are expired, self-signed or use short keys: users cannot be sure they reach the right server.",
                "Des serveurs ont présenté des certificats expirés, auto-signés ou à clé courte : les utilisateurs ne peuvent pas être sûrs de joindre le bon serveur.",
            ),
            tr(
                lang,
                "Renew the certificates concerned with a trusted authority and keys of at least 2048 bits (RSA).",
                "Renouveler les certificats concernés auprès d'une autorité de confiance, avec des clés d'au moins 2048 bits (RSA).",
            ),
        ),
        RuleId::PortScan => (
            tr(lang, "Port scan", "Balayage de ports"),
            tr(
                lang,
                "A machine tried to reach many services that did not answer: this is typical of a scan looking for open services.",
                "Une machine a tenté de joindre de nombreux services qui n'ont pas répondu : c'est le signe d'un balayage à la recherche de services ouverts.",
            ),
            tr(
                lang,
                "Identify the scanning machine; if the scan was not authorized, isolate it and look for a compromise.",
                "Identifier la machine à l'origine du balayage ; s'il n'était pas autorisé, l'isoler et rechercher une compromission.",
            ),
        ),
        RuleId::SipScanner => (
            tr(
                lang,
                "Telephony scanning tool",
                "Outil de balayage de téléphonie",
            ),
            tr(
                lang,
                "Telephony (SIP) requests came from a known scanning tool, often used to find and abuse phone accounts.",
                "Des requêtes de téléphonie (SIP) provenaient d'un outil de balayage connu, souvent utilisé pour trouver et détourner des comptes téléphoniques.",
            ),
            tr(
                lang,
                "Block the source, restrict SIP to known peers and check the phone accounts.",
                "Bloquer la source, restreindre SIP aux correspondants connus et vérifier les comptes téléphoniques.",
            ),
        ),
        RuleId::UnusualPort => (
            tr(
                lang,
                "Services on unusual ports",
                "Services sur des ports inhabituels",
            ),
            tr(
                lang,
                "Some services (such as SSH or web servers) answered on non-standard ports, which can hide unwanted or forgotten services.",
                "Des services (SSH ou serveurs web par exemple) ont répondu sur des ports non standard, ce qui peut cacher des services indésirables ou oubliés.",
            ),
            tr(
                lang,
                "Check that each of these services is expected and documented; close the others.",
                "Vérifier que chacun de ces services est attendu et documenté ; fermer les autres.",
            ),
        ),
        RuleId::MqttNoAuth => (
            tr(
                lang,
                "MQTT broker without authentication",
                "Broker MQTT sans authentification",
            ),
            tr(
                lang,
                "A message broker for connected devices (MQTT) accepted clients that gave no credential: anyone on the network can read or send messages.",
                "Un broker de messages pour objets connectés (MQTT) a accepté des clients sans identifiant : n'importe qui sur le réseau peut lire ou envoyer des messages.",
            ),
            tr(
                lang,
                "Require authentication on the broker and encrypt the connections (MQTT over TLS).",
                "Exiger une authentification sur le broker et chiffrer les connexions (MQTT sur TLS).",
            ),
        ),
        RuleId::MqttSnPublic => (
            tr(
                lang,
                "MQTT-SN sensors reachable from the Internet",
                "Capteurs MQTT-SN joignables depuis Internet",
            ),
            tr(
                lang,
                "Sensor messages (MQTT-SN) were exchanged with a public address. This protocol has no authentication and no encryption: anyone on the path can read the messages or send false ones.",
                "Des messages de capteurs (MQTT-SN) ont été échangés avec une adresse publique. Ce protocole n'a ni authentification ni chiffrement : n'importe qui sur le chemin peut lire les messages ou en envoyer de faux.",
            ),
            tr(
                lang,
                "Keep the MQTT-SN gateways on a closed network (or behind a VPN) and filter their ports at the firewall.",
                "Garder les passerelles MQTT-SN sur un réseau fermé (ou derrière un VPN) et filtrer leurs ports au pare-feu.",
            ),
        ),
        RuleId::IbmMqSystemChannel => (
            tr(
                lang,
                "IBM MQ access through a system channel",
                "Accès IBM MQ par un canal système",
            ),
            tr(
                lang,
                "Applications connected to the message server (IBM MQ) through a predefined system channel, often left open with broad rights.",
                "Des applications se sont connectées au serveur de messages (IBM MQ) par un canal système prédéfini, souvent laissé ouvert avec des droits étendus.",
            ),
            tr(
                lang,
                "Disable or restrict the SYSTEM.* channels (channel authentication rules) and use dedicated channels.",
                "Désactiver ou restreindre les canaux SYSTEM.* (règles d'authentification de canal) et utiliser des canaux dédiés.",
            ),
        ),
        RuleId::MisleadingDocument => (
            tr(
                lang,
                "Files with a misleading name",
                "Fichiers au nom trompeur",
            ),
            tr(
                lang,
                "Files were transferred under a name that does not match their real type (for example a program named like a PDF), a common trick to deliver malware.",
                "Des fichiers ont été transférés sous un nom qui ne correspond pas à leur type réel (un programme nommé comme un PDF par exemple), une ruse courante pour diffuser un logiciel malveillant.",
            ),
            tr(
                lang,
                "Analyze these files in an isolated environment and check the machines that received them.",
                "Analyser ces fichiers dans un environnement isolé et vérifier les machines qui les ont reçus.",
            ),
        ),
        RuleId::Smb1 => (
            tr(
                lang,
                "Obsolete SMB1 file sharing",
                "Partage de fichiers SMB1 obsolète",
            ),
            tr(
                lang,
                "File sharing used the SMB1 protocol, obsolete and exploited by well-known attacks.",
                "Le partage de fichiers a utilisé le protocole SMB1, obsolète et exploité par des attaques connues.",
            ),
            tr(
                lang,
                "Disable SMB1 on the clients and servers concerned.",
                "Désactiver SMB1 sur les clients et serveurs concernés.",
            ),
        ),
        RuleId::SmbExecutableWrite => (
            tr(
                lang,
                "Programs copied to other machines over SMB",
                "Programmes copiés sur d'autres machines par SMB",
            ),
            tr(
                lang,
                "Programs or scripts were written to file shares, or files to administrative shares (ADMIN$, C$...): this is how remote administration tools work, and how attackers spread from one machine to the next.",
                "Des programmes ou des scripts ont été écrits sur des partages de fichiers, ou des fichiers sur des partages d'administration (ADMIN$, C$…) : c'est ainsi que fonctionnent les outils d'administration à distance, et que les attaquants se propagent d'une machine à l'autre.",
            ),
            tr(
                lang,
                "Check that each copy matches a known administration task; otherwise analyze the files and examine the machines that received them.",
                "Vérifier que chaque copie correspond à une tâche d'administration connue ; sinon analyser les fichiers et examiner les machines qui les ont reçus.",
            ),
        ),
        RuleId::ArpConflict => (
            tr(
                lang,
                "Address claimed by several machines",
                "Adresse revendiquée par plusieurs machines",
            ),
            tr(
                lang,
                "The same IP address was announced by several network cards: a possible sign of ARP spoofing to intercept traffic, or of a misconfiguration.",
                "La même adresse IP a été annoncée par plusieurs cartes réseau : signe possible d'une usurpation ARP visant à intercepter le trafic, ou d'une erreur de configuration.",
            ),
            tr(
                lang,
                "Check the machines behind these MAC addresses and enable dynamic ARP inspection on the switches.",
                "Vérifier les machines derrière ces adresses MAC et activer l'inspection ARP dynamique sur les commutateurs.",
            ),
        ),
    }
}

/// Texts of a finding: those of its rule, except the explanation and recommendation of plain-text
/// credentials that include access tokens (some or all of them).
pub fn finding(lang: Lang, f: &Finding) -> (&'static str, &'static str, &'static str) {
    let (title, explanation, recommendation) = rule(lang, f.rule);
    if f.rule != RuleId::CleartextCredentials || f.tokens == 0 {
        return (title, explanation, recommendation);
    }
    if f.tokens >= f.total {
        return (
            title,
            tr(
                lang,
                "Access tokens were sent without encryption: anyone on the network path could read and reuse them until they expire.",
                "Des jetons d'accès ont circulé sans chiffrement : toute personne sur le chemin réseau pouvait les lire et les réutiliser jusqu'à leur expiration.",
            ),
            tr(
                lang,
                "Revoke the exposed tokens, shorten their lifetime and send them only encrypted (HTTPS, SIPS for SIP over TLS, WSS).",
                "Révoquer les jetons exposés, raccourcir leur durée de vie et ne les transmettre que chiffrés (HTTPS, SIPS pour SIP sur TLS, WSS).",
            ),
        );
    }
    (
        title,
        tr(
            lang,
            "Passwords and access tokens were sent without encryption: anyone on the network path could read them.",
            "Des mots de passe et des jetons d'accès ont circulé sans chiffrement : toute personne sur le chemin réseau pouvait les lire.",
        ),
        tr(
            lang,
            "Change the exposed passwords, revoke the exposed tokens and switch to encrypted protocols (SFTP, HTTPS, IMAPS, SIPS, WSS...).",
            "Changer les mots de passe, révoquer les jetons exposés et passer à des protocoles chiffrés (SFTP, HTTPS, IMAPS, SIPS, WSS…).",
        ),
    )
}

/// Exact condition of a rule (appendix of the technical report).
pub fn rule_logic(lang: Lang, id: RuleId) -> String {
    match id {
        RuleId::CleartextCredentials => tr(
            lang,
            "Credential whose secret was captured in plain text (state plaintext): password, community string or access token (SIP bearer, OAuth token response, token sent as an MQTT user name). Access tokens are counted apart and named in the finding.",
            "Identifiant dont le secret a été capturé en clair (état plaintext) : mot de passe, communauté ou jeton d'accès (Bearer SIP, réponse de jeton OAuth, jeton envoyé comme nom d'utilisateur MQTT). Les jetons d'accès sont comptés à part et nommés dans le constat.",
        )
        .to_owned(),
        RuleId::CrackableHashes => tr(
            lang,
            "Credential with an offline recovery line (state recoverable: NTLM challenge and response...).",
            "Identifiant avec une ligne de récupération hors ligne (état recoverable : défi et réponse NTLM…).",
        )
        .to_owned(),
        RuleId::CleartextRemoteAccess => tr(
            lang,
            "Telnet session, FTP session that never switched to TLS (AUTH TLS), or IBM MQ connection read in clear (not inside TLS), whatever its outcome.",
            "Session Telnet, session FTP jamais passée en TLS (AUTH TLS), ou connexion IBM MQ lue en clair (hors TLS), quelle que soit son issue.",
        )
        .to_owned(),
        RuleId::ObsoleteTls => tr(
            lang,
            "TLS session whose negotiated version is below TLS 1.2.",
            "Session TLS dont la version négociée est inférieure à TLS 1.2.",
        )
        .to_owned(),
        RuleId::WeakCipher => tr(
            lang,
            "TLS session whose negotiated cipher suite is flagged weak (RC4, 3DES, NULL, export, anonymous...).",
            "Session TLS dont la suite négociée est marquée faible (RC4, 3DES, NULL, export, anonyme…).",
        )
        .to_owned(),
        RuleId::CertificateIssues => tr(
            lang,
            "TLS session with a certificate expired or not yet valid at the time of the session, self-signed, or with a key below 2048 bits (RSA, DSA) or 224 bits (EC).",
            "Session TLS avec un certificat expiré ou pas encore valide au moment de la session, auto-signé, ou à clé de moins de 2048 bits (RSA, DSA) ou 224 bits (EC).",
        )
        .to_owned(),
        RuleId::PortScan => match lang {
            Lang::En => format!(
                "Source of at least {SCAN_MIN_TARGETS} failed TCP attempts to distinct pairs of host and port. Failed attempt: TCP flow left in state syn_sent or reset, with at most {SCAN_MAX_SENT} packets from the source and {SCAN_MAX_REPLIES} from the target (SYN unanswered, refused, or half-open probe), no data exchanged."
            ),
            Lang::Fr => format!(
                "Source d'au moins {SCAN_MIN_TARGETS} tentatives TCP échouées vers des couples hôte et port distincts. Tentative échouée\u{a0}: flux TCP resté à l'état syn_sent ou reset, avec au plus {SCAN_MAX_SENT} paquets de la source et {SCAN_MAX_REPLIES} de la cible (SYN sans réponse, refusé, ou sonde semi-ouverte), sans données échangées."
            ),
        },
        RuleId::SipScanner => tr(
            lang,
            "SIP message whose user agent names a scanning tool (friendly-scanner, sipvicious...), grouped by source and tool.",
            "Message SIP dont l'agent utilisateur nomme un outil de balayage (friendly-scanner, sipvicious…), regroupé par source et outil.",
        )
        .to_owned(),
        RuleId::UnusualPort => tr(
            lang,
            "Open port whose service was recognized by its content (SSH, HTTP, FTP, SMTP, POP3, IMAP, VNC, SMB, RTSP) on a port other than its standard or common ones (HTTP also on 81, 631, 3000, 5000, 5985, 8000-8888, 9000, 9001, 9090, 9200...); TLS is not judged.",
            "Port ouvert dont le service a été reconnu par son contenu (SSH, HTTP, FTP, SMTP, POP3, IMAP, VNC, SMB, RTSP) sur un autre port que ses ports standard ou courants (HTTP aussi sur 81, 631, 3000, 5000, 5985, 8000-8888, 9000, 9001, 9090, 9200…) ; TLS n'est pas jugé.",
        )
        .to_owned(),
        RuleId::MqttNoAuth => tr(
            lang,
            "MQTT connection accepted by the broker without user name, password or enhanced authentication.",
            "Connexion MQTT acceptée par le broker sans nom d'utilisateur, mot de passe ni authentification étendue.",
        )
        .to_owned(),
        RuleId::MqttSnPublic => tr(
            lang,
            "MQTT-SN session whose gateway or client has a public address.",
            "Session MQTT-SN dont la passerelle ou le client a une adresse publique.",
        )
        .to_owned(),
        RuleId::IbmMqSystemChannel => tr(
            lang,
            "IBM MQ connection on a channel whose name starts with SYSTEM. that the queue manager did not reject.",
            "Connexion IBM MQ sur un canal dont le nom commence par SYSTEM. que le gestionnaire de files n'a pas rejetée.",
        )
        .to_owned(),
        RuleId::MisleadingDocument => tr(
            lang,
            "Extracted document whose extension and content belong to different categories.",
            "Document extrait dont l'extension et le contenu relèvent de catégories différentes.",
        )
        .to_owned(),
        RuleId::Smb1 => tr(
            lang,
            "SMB session that negotiated SMB1.",
            "Session SMB qui a négocié SMB1.",
        )
        .to_owned(),
        RuleId::SmbExecutableWrite => match lang {
            Lang::En => format!(
                "File written over SMB2/3 (write not refused by the server) whose name ends with a program or script extension ({}), or whose content is a program (PE, ELF, Mach-O), or written to an administrative share (ADMIN$ or a drive letter followed by $).",
                crate::rules::EXECUTABLE_EXTENSIONS.join(", ")
            ),
            Lang::Fr => format!(
                "Fichier écrit en SMB2/3 (écriture non refusée par le serveur) dont le nom finit par une extension de programme ou de script ({}), ou dont le contenu est un programme (PE, ELF, Mach-O), ou écrit sur un partage d'administration (ADMIN$ ou une lettre de lecteur suivie de $).",
                crate::rules::EXECUTABLE_EXTENSIONS.join(", ")
            ),
        },
        RuleId::ArpConflict => tr(
            lang,
            "IPv4 address bound to more than one MAC address by ARP over the period (a redundancy protocol such as VRRP can cause it legitimately).",
            "Adresse IPv4 liée à plus d'une adresse MAC par ARP sur la période (un protocole de redondance comme VRRP peut l'expliquer légitimement).",
        )
        .to_owned(),
    }
}

/// Unit of the count of a finding: `3 flows`, `1 source`...
pub fn finding_total(lang: Lang, id: RuleId, n: u64) -> String {
    let c = crate::text::count(lang, n);
    let (one, other) = match id {
        RuleId::CleartextCredentials | RuleId::CrackableHashes => (
            tr(lang, "credential", "identifiant"),
            tr(lang, "credentials", "identifiants"),
        ),
        RuleId::CleartextRemoteAccess | RuleId::Smb1 | RuleId::MqttSnPublic => (
            tr(lang, "session", "session"),
            tr(lang, "sessions", "sessions"),
        ),
        RuleId::ObsoleteTls | RuleId::WeakCipher | RuleId::CertificateIssues => (
            tr(lang, "TLS session", "session TLS"),
            tr(lang, "TLS sessions", "sessions TLS"),
        ),
        RuleId::PortScan | RuleId::SipScanner => {
            (tr(lang, "source", "source"), tr(lang, "sources", "sources"))
        }
        RuleId::UnusualPort => (
            tr(lang, "open port", "port ouvert"),
            tr(lang, "open ports", "ports ouverts"),
        ),
        RuleId::MqttNoAuth | RuleId::IbmMqSystemChannel => (
            tr(lang, "connection", "connexion"),
            tr(lang, "connections", "connexions"),
        ),
        RuleId::MisleadingDocument | RuleId::SmbExecutableWrite => {
            (tr(lang, "file", "fichier"), tr(lang, "files", "fichiers"))
        }
        RuleId::ArpConflict => (
            tr(lang, "address", "adresse"),
            tr(lang, "addresses", "adresses"),
        ),
    };
    format!("{c} {}", plural(lang, n, one, other))
}

/// Count of a finding, with its access tokens when some of its items are tokens: `5 credentials,
/// 2 of them access tokens`.
pub fn finding_total_with_tokens(lang: Lang, f: &Finding) -> String {
    let total = finding_total(lang, f.rule, f.total);
    if f.tokens == 0 {
        return total;
    }
    let t = crate::text::count(lang, f.tokens);
    match lang {
        Lang::En => format!(
            "{total}, {t} of them {}",
            plural(lang, f.tokens, "an access token", "access tokens")
        ),
        Lang::Fr => format!(
            "{total}, dont {t} {}",
            plural(lang, f.tokens, "jeton d'accès", "jetons d'accès")
        ),
    }
}

pub fn fact(lang: Lang, k: FactKey) -> &'static str {
    match k {
        FactKey::Protocol => tr(lang, "protocol", "protocole"),
        FactKey::Kind => tr(lang, "kind", "type"),
        FactKey::User => tr(lang, "user", "utilisateur"),
        FactKey::Version => "version",
        FactKey::Cipher => tr(lang, "cipher suite", "suite"),
        FactKey::ServerName => tr(lang, "server name", "nom du serveur"),
        FactKey::Issues => tr(lang, "issues", "problèmes"),
        FactKey::Attempts => tr(lang, "attempts", "tentatives"),
        FactKey::Hosts => tr(lang, "hosts", "hôtes"),
        FactKey::Ports => "ports",
        FactKey::Tool => tr(lang, "tool", "outil"),
        FactKey::Service => "service",
        FactKey::Port => "port",
        FactKey::ClientId => tr(lang, "client id", "identifiant client"),
        FactKey::Channel => tr(lang, "channel", "canal"),
        FactKey::QueueManager => tr(lang, "queue manager", "gestionnaire de files"),
        FactKey::File => tr(lang, "file", "fichier"),
        FactKey::Format => tr(lang, "real format", "format réel"),
        FactKey::DeclaredType => tr(lang, "declared type", "type déclaré"),
        FactKey::Mac => tr(lang, "MAC addresses", "adresses MAC"),
        FactKey::Dialect => tr(lang, "dialect", "dialecte"),
        FactKey::Login => tr(lang, "login", "connexion"),
        FactKey::Share => tr(lang, "share", "partage"),
    }
}

pub fn metric(lang: Lang, k: MetricKey) -> &'static str {
    match k {
        MetricKey::DnsMessages => tr(lang, "Queries", "Requêtes"),
        MetricKey::DnsNames => tr(lang, "Distinct names", "Noms distincts"),
        MetricKey::DnsErrors => tr(lang, "Error answers", "Réponses en erreur"),
        MetricKey::DnsUnanswered => tr(lang, "Unanswered", "Sans réponse"),
        MetricKey::HttpTransactions => tr(lang, "Transactions", "Transactions"),
        MetricKey::HttpHosts => tr(lang, "Distinct hosts", "Hôtes distincts"),
        MetricKey::HttpClientErrors => tr(lang, "Client errors (4xx)", "Erreurs client (4xx)"),
        MetricKey::HttpServerErrors => tr(lang, "Server errors (5xx)", "Erreurs serveur (5xx)"),
        MetricKey::TlsSessions => tr(lang, "Sessions", "Sessions"),
        MetricKey::TlsServerNames => {
            tr(lang, "Distinct server names", "Noms de serveurs distincts")
        }
        MetricKey::TlsObsolete => tr(lang, "Obsolete versions", "Versions obsolètes"),
        MetricKey::TlsWeakCiphers => tr(lang, "Weak cipher suites", "Suites faibles"),
        MetricKey::TlsCertificateIssues => {
            tr(lang, "Certificate problems", "Problèmes de certificats")
        }
        MetricKey::SmbSessions => tr(lang, "Sessions", "Sessions"),
        MetricKey::SmbAccounts => tr(lang, "Accounts", "Comptes"),
        MetricKey::SmbUnsigned => tr(lang, "Signing disabled", "Signature désactivée"),
        MetricKey::SmbAnnouncements => tr(lang, "Host announcements", "Annonces d'hôtes"),
        MetricKey::SmbFiles => tr(lang, "Files read or written", "Fichiers lus ou écrits"),
        MetricKey::SmbFilesRead => tr(lang, "Read", "Lus"),
        MetricKey::SmbFilesWritten => tr(lang, "Written", "Écrits"),
        MetricKey::SmbFilesStored => tr(lang, "Extracted", "Extraits"),
        MetricKey::SmbFilesIncomplete => tr(lang, "Incomplete or refused", "Incomplets ou refusés"),
        MetricKey::SmbFileBytes => tr(lang, "Data carried", "Données transférées"),
        MetricKey::SmbEncryptedSessions => tr(
            lang,
            "Encrypted sessions (not read)",
            "Sessions chiffrées (non lues)",
        ),
        MetricKey::FtpSessions => tr(lang, "Sessions", "Sessions"),
        MetricKey::FtpLogins => tr(lang, "Accepted logins", "Connexions acceptées"),
        MetricKey::FtpDownloads => tr(lang, "Downloads", "Téléchargements"),
        MetricKey::FtpUploads => tr(lang, "Uploads", "Envois"),
        MetricKey::DocumentObjects => tr(lang, "Documents", "Documents"),
        MetricKey::DocumentBytes => tr(lang, "Bytes", "Octets"),
        MetricKey::DocumentMismatches => tr(lang, "Misleading names", "Noms trompeurs"),
        MetricKey::MqttConnections => tr(lang, "Connections", "Connexions"),
        MetricKey::MqttBrokers => "Brokers",
        MetricKey::MqttAnonymous => tr(
            lang,
            "Accepted without credentials",
            "Acceptées sans identifiant",
        ),
        MetricKey::MqttTopics => tr(lang, "Topics", "Sujets"),
        MetricKey::MqttWebSocket => tr(lang, "Over WebSocket", "Sur WebSocket"),
        MetricKey::MqttTlsSessions | MetricKey::IbmMqTlsSessions => tr(
            lang,
            "TLS sessions (not decrypted)",
            "Sessions TLS (non déchiffrées)",
        ),
        MetricKey::MqttSnSessions => tr(lang, "Sessions", "Sessions"),
        MetricKey::MqttSnGateways => tr(lang, "Gateways", "Passerelles"),
        MetricKey::MqttSnClients => tr(lang, "Clients", "Clients"),
        MetricKey::MqttSnPublished => tr(lang, "Messages published", "Messages publiés"),
        MetricKey::MqttSnRejected => tr(lang, "Rejected sessions", "Sessions refusées"),
        MetricKey::MqttSnConnectionless => tr(
            lang,
            "Without connection (QoS -1)",
            "Sans connexion (QoS -1)",
        ),
        MetricKey::IbmMqConnections => tr(lang, "Connections", "Connexions"),
        MetricKey::IbmMqQueueManagers => tr(lang, "Queue managers", "Gestionnaires de files"),
        MetricKey::IbmMqSystemChannels => tr(lang, "On SYSTEM channels", "Sur canaux SYSTEM"),
        MetricKey::IbmMqRejected => tr(lang, "Rejected connections", "Connexions refusées"),
        MetricKey::IbmMqMessages => tr(lang, "Messages put or got", "Messages déposés ou lus"),
        MetricKey::SipMessages => tr(lang, "Messages", "Messages"),
        MetricKey::SipDialogs => tr(lang, "Dialogs", "Dialogues"),
        MetricKey::SipScannerMessages => tr(lang, "From scanning tools", "D'outils de balayage"),
        MetricKey::TelnetSessions => tr(lang, "Sessions", "Sessions"),
        MetricKey::TelnetLogins => tr(lang, "Accepted logins", "Connexions acceptées"),
        MetricKey::ArpMessages => tr(lang, "Messages", "Messages"),
        MetricKey::ArpBindings => tr(lang, "Address bindings", "Correspondances d'adresses"),
        MetricKey::ArpConflicts => tr(lang, "Conflicts", "Conflits"),
        MetricKey::EthernetMacs => tr(lang, "MAC addresses", "Adresses MAC"),
        MetricKey::EthernetVendors => tr(lang, "Vendors", "Constructeurs"),
        MetricKey::EthernetVlans => "VLAN",
        MetricKey::SsdpMessages => tr(lang, "Messages", "Messages"),
        MetricKey::SsdpDevices => tr(lang, "Devices", "Appareils"),
    }
}

pub fn list(lang: Lang, k: ListKey) -> &'static str {
    match k {
        ListKey::DnsNames => tr(lang, "Most queried names", "Noms les plus demandés"),
        ListKey::DnsServers => tr(lang, "DNS servers", "Serveurs DNS"),
        ListKey::DnsCodes => tr(lang, "Response codes", "Codes de réponse"),
        ListKey::HttpHosts => tr(lang, "Hosts", "Hôtes"),
        ListKey::HttpUserAgents => tr(lang, "User agents", "Agents utilisateurs"),
        ListKey::HttpStatus => tr(lang, "Status codes", "Codes de statut"),
        ListKey::TlsVersions => tr(lang, "Negotiated versions", "Versions négociées"),
        ListKey::TlsServerNames => tr(lang, "Server names", "Noms de serveurs"),
        ListKey::SmbDialects => tr(lang, "Dialects", "Dialectes"),
        ListKey::SmbServers => tr(lang, "Servers", "Serveurs"),
        ListKey::SmbFileShares => tr(lang, "Shares", "Partages"),
        ListKey::SmbFilePaths => tr(lang, "Files", "Fichiers"),
        ListKey::FtpServers => tr(lang, "Servers", "Serveurs"),
        ListKey::FtpFiles => tr(lang, "Files transferred", "Fichiers transférés"),
        ListKey::DocumentFormats => tr(lang, "Formats", "Formats"),
        ListKey::DocumentSources => tr(lang, "Origins", "Origines"),
        ListKey::MqttBrokers => "Brokers",
        ListKey::MqttTopics => tr(lang, "Topics by messages", "Sujets par messages"),
        ListKey::MqttTlsBrokers => tr(lang, "Brokers reached over TLS", "Brokers joints en TLS"),
        ListKey::MqttSnGateways => tr(lang, "Gateways", "Passerelles"),
        ListKey::MqttSnTopics => tr(lang, "Topics by messages", "Sujets par messages"),
        ListKey::IbmMqChannels => tr(lang, "Channels", "Canaux"),
        ListKey::IbmMqQueueManagers => tr(lang, "Queue managers", "Gestionnaires de files"),
        ListKey::IbmMqQueues => tr(lang, "Queues by messages", "Files par messages"),
        ListKey::SipUserAgents => tr(lang, "Software", "Logiciels"),
        ListKey::SipMethods => tr(lang, "Methods", "Méthodes"),
        ListKey::TelnetServers => tr(lang, "Servers", "Serveurs"),
        ListKey::ArpSenders => tr(lang, "Senders", "Émetteurs"),
        ListKey::EthernetVendors => tr(lang, "Vendors", "Constructeurs"),
        ListKey::SsdpServers => tr(lang, "Software", "Logiciels"),
    }
}

/// Address category label (`netsift_geo` labels), the label itself when unknown.
pub fn category(lang: Lang, c: &str) -> String {
    match c {
        "private" => tr(lang, "Private", "Privée"),
        "public" => tr(lang, "Public", "Publique"),
        "broadcast" => tr(lang, "Broadcast", "Diffusion"),
        "multicast" => tr(lang, "Multicast", "Multidiffusion"),
        "link_local" => tr(lang, "Link-local", "Lien local"),
        "loopback" => tr(lang, "Loopback", "Bouclage"),
        "cgnat" => "CGNAT",
        "unspecified" => tr(lang, "Unspecified", "Non spécifiée"),
        "reserved" => tr(lang, "Reserved", "Réservée"),
        "" => strings(lang).unknown,
        other => return other.to_owned(),
    }
    .to_owned()
}

/// Credential secret state label: a plain-text secret is a password only when it is one.
pub fn secret_state(lang: Lang, s: &str, kind: SecretKind) -> String {
    match s {
        "plaintext" if kind == SecretKind::Password => {
            tr(lang, "Password in clear", "Mot de passe en clair")
        }
        "plaintext" => tr(lang, "Secret in clear", "Secret en clair"),
        "recoverable" => tr(
            lang,
            "Hash crackable offline",
            "Empreinte cassable hors ligne",
        ),
        "metadata-only" => tr(lang, "No secret captured", "Aucun secret capturé"),
        other => return other.to_owned(),
    }
    .to_owned()
}

/// Credential kind label (the names of the Credentials view), the code itself when unknown.
pub fn credential_kind(lang: Lang, kind: &str) -> String {
    match kind {
        "ntlmv1" => "NetNTLMv1",
        "ntlmv2" => "NetNTLMv2",
        "ntlm" => "NTLM",
        "http-basic" => tr(lang, "Basic authentication", "Authentification Basic"),
        "http-digest" => tr(lang, "Digest authentication", "Authentification Digest"),
        "http-form" => tr(lang, "Login form", "Formulaire de connexion"),
        "oauth-token" => tr(lang, "OAuth token", "Jeton OAuth"),
        "ftp" => "USER / PASS",
        "kerberos" => tr(lang, "Kerberos ticket", "Ticket Kerberos"),
        "mail" => tr(lang, "Mail login", "Connexion mail"),
        "ldap" => tr(lang, "Simple bind", "Bind simple"),
        "snmp" => tr(lang, "Community string", "Communauté"),
        "mqtt" => tr(lang, "CONNECT login", "Connexion CONNECT"),
        "sip-bearer" => tr(lang, "SIP bearer token", "Jeton Bearer SIP"),
        "sip-digest" => tr(lang, "SIP Digest", "Digest SIP"),
        "telnet" => tr(lang, "Login prompt", "Invite de connexion"),
        "ibm-mq" => tr(lang, "User ID data", "Données d'identification"),
        "ibm-mq-csp" => tr(
            lang,
            "MQCSP security parameters",
            "Paramètres de sécurité MQCSP",
        ),
        other => return other.to_owned(),
    }
    .to_owned()
}

/// Certificate problem (`rules::cert_issues` tokens).
pub fn cert_issue(lang: Lang, issue: &str) -> String {
    match issue {
        "expired" => tr(lang, "expired", "expiré"),
        "not-yet-valid" => tr(lang, "not yet valid", "pas encore valide"),
        "self-signed" => tr(lang, "self-signed", "auto-signé"),
        "weak-key" => tr(lang, "short key", "clé courte"),
        other => return other.to_owned(),
    }
    .to_owned()
}

/// Status of a source file (`chunks.status`).
pub fn chunk_status(lang: Lang, status: &str) -> String {
    match status {
        "ok" => tr(lang, "Read", "Lu"),
        "truncated" => tr(lang, "Truncated", "Tronqué"),
        "duplicate" => tr(lang, "Duplicate", "Doublon"),
        "ignored" => tr(lang, "Ignored", "Ignoré"),
        other => return other.to_owned(),
    }
    .to_owned()
}

/// Codec of a chunk (the names of the Sources view), the code itself when unknown.
pub fn codec(lang: Lang, code: &str) -> String {
    match code {
        "lz4" => "LZ4".to_owned(),
        "compressed" => tr(lang, "compressed", "compressé").to_owned(),
        other => other.to_owned(),
    }
}

/// Anomaly label (the names of the Sources view), the code itself when unknown.
pub fn anomaly(lang: Lang, code: &str) -> String {
    match code {
        "missing_sequence" => tr(lang, "Missing files", "Fichiers manquants"),
        "sequence_reused" => tr(
            lang,
            "Sequence number reused",
            "Numéro de séquence réutilisé",
        ),
        "time_gap" => tr(lang, "Time gap", "Trou temporel"),
        "overlap" => tr(lang, "Overlapping chunks", "Chunks qui se chevauchent"),
        "duplicate" => tr(lang, "Duplicate chunk", "Chunk en double"),
        "linktype_change" => tr(lang, "Link type change", "Changement de type de lien"),
        "snaplen_change" => tr(
            lang,
            "Snapshot length change",
            "Changement de longueur de capture",
        ),
        "empty_chunk" => tr(lang, "Empty file", "Fichier vide"),
        "unreadable_chunk" => tr(lang, "Unreadable file", "Fichier illisible"),
        "truncated_tail" => tr(lang, "Truncated last packet", "Dernier paquet tronqué"),
        "timestamp_backwards" => tr(
            lang,
            "Timestamps going backwards",
            "Horodatages qui reculent",
        ),
        "unknown_block" => tr(lang, "Unknown pcapng block", "Bloc pcapng inconnu"),
        "skipped_record" => tr(lang, "Skipped record", "Enregistrement ignoré"),
        "read_error" => tr(lang, "Read error", "Erreur de lecture"),
        "merge_fanout_limit" => tr(
            lang,
            "Too many overlapping chunks",
            "Trop de chunks qui se chevauchent",
        ),
        "out_of_order" => tr(lang, "Packets out of order", "Paquets dans le désordre"),
        "limit_reached" => tr(lang, "Anomaly list capped", "Liste d'anomalies plafonnée"),
        "analyzer_panicked" => tr(
            lang,
            "Analyzer stopped on an error",
            "Analyseur arrêté sur une erreur",
        ),
        other => return other.to_owned(),
    }
    .to_owned()
}

/// Headers of the two columns of a top list of a protocol section: value, count.
pub fn list_columns(lang: Lang, k: ListKey) -> (&'static str, &'static str) {
    let s = strings(lang);
    let messages = tr(lang, "Messages", "Messages");
    let connections = tr(lang, "Connections", "Connexions");
    let server = s.c_server;
    match k {
        ListKey::DnsNames => (s.c_name, s.c_queries),
        ListKey::DnsServers => (server, s.c_queries),
        ListKey::DnsCodes => (tr(lang, "Response code", "Code de réponse"), messages),
        ListKey::HttpHosts => (s.c_host, s.c_transactions),
        ListKey::HttpUserAgents => (
            tr(lang, "User agent", "Agent utilisateur"),
            s.c_transactions,
        ),
        ListKey::HttpStatus => (s.c_status, s.c_transactions),
        ListKey::TlsVersions => ("Version", s.c_sessions),
        ListKey::TlsServerNames => (s.c_name, s.c_sessions),
        ListKey::SmbDialects => (tr(lang, "Dialect", "Dialecte"), s.c_sessions),
        ListKey::SmbServers | ListKey::FtpServers | ListKey::TelnetServers => {
            (server, s.c_sessions)
        }
        ListKey::FtpFiles | ListKey::SmbFilePaths => {
            (s.c_file, tr(lang, "Transfers", "Transferts"))
        }
        ListKey::SmbFileShares => (
            tr(lang, "Share", "Partage"),
            tr(lang, "Transfers", "Transferts"),
        ),
        ListKey::DocumentFormats => (s.c_format, "Documents"),
        ListKey::DocumentSources => (tr(lang, "Protocol", "Protocole"), "Documents"),
        ListKey::MqttBrokers => ("Broker", connections),
        ListKey::MqttTopics | ListKey::MqttSnTopics => (tr(lang, "Topic", "Sujet"), messages),
        ListKey::MqttTlsBrokers => (
            tr(lang, "Broker (server name)", "Broker (nom du serveur)"),
            tr(lang, "TLS sessions", "Sessions TLS"),
        ),
        ListKey::MqttSnGateways => (tr(lang, "Gateway", "Passerelle"), s.c_sessions),
        ListKey::IbmMqChannels => (tr(lang, "Channel", "Canal"), connections),
        ListKey::IbmMqQueueManagers => (
            tr(lang, "Queue manager", "Gestionnaire de files"),
            connections,
        ),
        ListKey::IbmMqQueues => (
            tr(lang, "Queue (queue manager)", "File (gestionnaire)"),
            messages,
        ),
        ListKey::SipUserAgents | ListKey::SsdpServers => {
            (tr(lang, "Software", "Logiciel"), messages)
        }
        ListKey::SipMethods => (tr(lang, "Method", "Méthode"), messages),
        ListKey::ArpSenders => (s.c_address, messages),
        ListKey::EthernetVendors => (
            tr(lang, "Vendor", "Constructeur"),
            tr(lang, "MAC addresses", "Adresses MAC"),
        ),
    }
}

/// Sentences of the "What was observed" part of the summary.
pub mod observed {
    use super::{Lang, plural};
    use crate::text::{bytes, count};

    pub fn volume(lang: Lang, packets: u64, total_bytes: u64, duration: &str) -> String {
        let p = count(lang, packets);
        let b = bytes(lang, total_bytes);
        match lang {
            Lang::En => format!(
                "{p} {} ({b}) were captured over {duration}.",
                plural(lang, packets, "packet", "packets")
            ),
            Lang::Fr => format!(
                "{p} {} ({b}) ont été capturés en {duration}.",
                plural(lang, packets, "paquet", "paquets")
            ),
        }
    }

    pub fn hosts(lang: Lang, hosts: u64, public: u64, flows: u64) -> String {
        let (h, p, f) = (count(lang, hosts), count(lang, public), count(lang, flows));
        match lang {
            Lang::En => format!(
                "{h} {} took part, {p} of them on the Internet (public addresses), in {f} {}.",
                plural(lang, hosts, "machine", "machines"),
                plural(lang, flows, "connection", "connections")
            ),
            Lang::Fr => format!(
                "{h} {} y ont participé, dont {p} sur Internet (adresses publiques), dans {f} {}.",
                plural(lang, hosts, "machine", "machines"),
                plural(lang, flows, "connexion", "connexions")
            ),
        }
    }

    pub fn protocols(lang: Lang, list: &str) -> String {
        match lang {
            Lang::En => format!("Most of the traffic was {list}."),
            Lang::Fr => format!("L'essentiel du trafic était du {list}."),
        }
    }

    pub fn web(lang: Lang, names: u64, sites: u64) -> String {
        let (n, s) = (count(lang, names), count(lang, sites));
        match lang {
            Lang::En => format!(
                "{n} distinct domain {} were looked up and {s} distinct {} reached (web and encrypted connections).",
                plural(lang, names, "name", "names"),
                plural(lang, sites, "server name", "server names")
            ),
            Lang::Fr => format!(
                "{n} {} de domaine distincts ont été recherchés et {s} {} distincts joints (web et connexions chiffrées).",
                plural(lang, names, "nom", "noms"),
                plural(lang, sites, "nom de serveur", "noms de serveurs")
            ),
        }
    }

    pub fn files(lang: Lang, n: u64, size: u64) -> String {
        let (c, b) = (count(lang, n), bytes(lang, size));
        match lang {
            Lang::En => format!(
                "{c} {} ({b}) were extracted from the transfers.",
                plural(lang, n, "document", "documents")
            ),
            Lang::Fr => format!(
                "{c} {} ({b}) ont été extraits des transferts.",
                plural(lang, n, "document", "documents")
            ),
        }
    }

    pub fn credentials(lang: Lang, n: u64, plaintext: u64) -> String {
        let (c, p) = (count(lang, n), count(lang, plaintext));
        match lang {
            Lang::En => format!(
                "{c} {} seen, {p} of them with a secret in clear.",
                plural(lang, n, "credential was", "credentials were")
            ),
            Lang::Fr => format!(
                "{c} {}, dont {p} avec un secret en clair.",
                plural(lang, n, "identifiant a été vu", "identifiants ont été vus")
            ),
        }
    }

    pub fn modules(lang: Lang, list: &str) -> String {
        match lang {
            Lang::En => format!("Protocols analyzed in detail: {list}."),
            Lang::Fr => format!("Protocoles analysés en détail : {list}."),
        }
    }

    pub fn anomalies(lang: Lang, n: u64) -> String {
        let c = count(lang, n);
        match lang {
            Lang::En => format!(
                "{c} {} of the capture files (gaps, missing or overlapping files) {}: some traffic may be missing.",
                plural(lang, n, "anomaly", "anomalies"),
                plural(lang, n, "was noted", "were noted")
            ),
            Lang::Fr => format!(
                "{c} {} des fichiers de capture (trous, fichiers manquants ou qui se chevauchent) {} : une partie du trafic peut manquer.",
                plural(lang, n, "anomalie", "anomalies"),
                plural(lang, n, "a été relevée", "ont été relevées")
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// No French string uses a plain space before `:` `;` `?` `!`, nor a typographic apostrophe.
    #[test]
    fn french_typography() {
        let mut texts: Vec<String> = Vec::new();
        for id in crate::rules::RULES.iter().map(|r| r.id) {
            let (a, b, c) = rule(Lang::Fr, id);
            texts.extend([a, b, c].map(str::to_owned));
            texts.push(rule_logic(Lang::Fr, id));
        }
        for (total, tokens) in [(3, 1), (2, 2)] {
            let f = token_finding(total, tokens);
            let (a, b, c) = finding(Lang::Fr, &f);
            texts.extend([a, b, c].map(str::to_owned));
            texts.push(finding_total_with_tokens(Lang::Fr, &f));
        }
        texts.extend(FR.limits_items.map(str::to_owned));
        texts.extend(
            [
                FR.incomplete,
                FR.no_risk,
                FR.method_text,
                FR.evidence_note,
                FR.credentials_shown,
            ]
            .map(str::to_owned),
        );
        texts.push(observed::modules(Lang::Fr, "DNS"));
        texts.push(observed::anomalies(Lang::Fr, 3));
        for t in &texts {
            for p in [" :", " ;", " ?", " !"] {
                assert!(!t.contains(p), "plain space before punctuation: {t}");
            }
            assert!(!t.contains('\u{2019}'), "typographic apostrophe: {t}");
            assert!(!t.contains("..."), "three dots instead of an ellipsis: {t}");
        }
    }

    fn token_finding(total: u64, tokens: u64) -> Finding {
        Finding {
            rule: RuleId::CleartextCredentials,
            severity: Severity::High,
            total,
            tokens,
            evidence: Vec::new(),
        }
    }

    /// Plain-text credentials with access tokens say so, and recommend revoking them; without
    /// tokens, the texts of the rule.
    #[test]
    fn tokens_change_the_texts_of_plaintext_credentials() {
        let none = token_finding(4, 0);
        assert_eq!(
            finding(Lang::En, &none),
            rule(Lang::En, RuleId::CleartextCredentials)
        );
        assert_eq!(finding_total_with_tokens(Lang::En, &none), "4 credentials");
        let mixed = token_finding(4, 1);
        let (_, explanation, recommendation) = finding(Lang::En, &mixed);
        assert!(explanation.contains("Passwords and access tokens"));
        assert!(recommendation.contains("revoke the exposed tokens"));
        assert!(recommendation.contains("SIPS, WSS"));
        assert_eq!(
            finding_total_with_tokens(Lang::En, &mixed),
            "4 credentials, 1 of them an access token"
        );
        let all = token_finding(2, 2);
        let (_, explanation, recommendation) = finding(Lang::Fr, &all);
        assert!(explanation.starts_with("Des jetons d'accès"));
        assert!(recommendation.starts_with("Révoquer les jetons exposés"));
        assert!(recommendation.contains("SIPS pour SIP sur TLS, WSS"));
        assert_eq!(
            finding_total_with_tokens(Lang::Fr, &all),
            "2 identifiants, dont 2 jetons d'accès"
        );
        // Another rule keeps its texts whatever the field says.
        let other = Finding {
            rule: RuleId::Smb1,
            ..token_finding(2, 2)
        };
        assert_eq!(finding(Lang::En, &other), rule(Lang::En, RuleId::Smb1));
    }

    /// The state of a plain-text secret names a password only for a password.
    #[test]
    fn plaintext_state_names_passwords_only() {
        assert_eq!(
            secret_state(Lang::En, "plaintext", SecretKind::Password),
            "Password in clear"
        );
        assert_eq!(
            secret_state(Lang::En, "plaintext", SecretKind::Token),
            "Secret in clear"
        );
        assert_eq!(
            secret_state(Lang::Fr, "plaintext", SecretKind::Other),
            "Secret en clair"
        );
        assert_eq!(
            secret_state(Lang::Fr, "recoverable", SecretKind::Password),
            "Empreinte cassable hors ligne"
        );
        assert_eq!(
            secret_state(Lang::Fr, "plaintext", SecretKind::Unknown),
            "Secret en clair"
        );
        assert_eq!(credential_kind(Lang::Fr, "sip-bearer"), "Jeton Bearer SIP");
    }

    #[test]
    fn plurals() {
        assert_eq!(finding_total(Lang::En, RuleId::PortScan, 1), "1 source");
        assert_eq!(finding_total(Lang::En, RuleId::Smb1, 3), "3 sessions");
        assert_eq!(
            finding_total(Lang::Fr, RuleId::UnusualPort, 2),
            "2 ports ouverts"
        );
        assert_eq!(
            shown_of(Lang::Fr, 10, 1200),
            "10 sur 1\u{202f}200 affichés."
        );
    }
}
