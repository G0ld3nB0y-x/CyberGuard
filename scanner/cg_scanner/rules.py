"""Turns raw observations into findings. Every finding states WHAT was observed (evidence) and how sure we are:
confidence 'confirmed' = directly observed fact; 'likely' = strong indication we cannot fully prove."""
import re

REF_MOZ_TLS = "https://wiki.mozilla.org/Security/Server_Side_TLS"


def F(check_id, category, severity, title, description, impact, remediation, evidence=None, *,
      confidence="confirmed", disc="", references=None):
    return {"check_id": check_id, "category": category, "severity": severity, "confidence": confidence,
            "title": title, "description": description, "impact": impact, "remediation": remediation,
            "evidence": evidence or {}, "discriminator": disc, "references": references or []}


# ---------------------------------------------------------------- DNS
def dns_findings(asset_type: str, host: str, d: dict, non_public: list[str]) -> list[dict]:
    out = []
    if asset_type == "domain":
        has_mx = bool(d.get("mx"))
        spf = d.get("spf", [])
        if "TXT" not in d.get("failed", []):
            if not spf:
                out.append(F("dns.no_spf", "dns", "medium" if has_mx else "low", "Aucun enregistrement SPF",
                    f"Le domaine {host} ne publie pas d'enregistrement SPF (TXT commençant par v=spf1).",
                    "Des tiers peuvent plus facilement usurper des e-mails au nom de ce domaine.",
                    "Publiez un SPF listant vos serveurs d'envoi, terminé par ~all ou -all (ou « v=spf1 -all » si le domaine n'envoie pas d'e-mail).",
                    {"txt_records": d.get("txt", [])[:10]}))
            elif len(spf) > 1:
                out.append(F("dns.spf_multiple", "dns", "medium", "Plusieurs enregistrements SPF",
                    "Plusieurs TXT v=spf1 existent : la norme exige un seul enregistrement, sinon le SPF est invalide.",
                    "Les contrôles SPF peuvent échouer et les e-mails légitimes être rejetés.",
                    "Fusionnez les enregistrements SPF en un seul.", {"spf": spf}))
            else:
                m = re.search(r"\s([+?~-]?)all\b", spf[0].lower())
                if m and m.group(1) in ("+", "?", ""):
                    out.append(F("dns.spf_permissive", "dns", "high", "SPF trop permissif",
                        "Le SPF se termine par +all ou ?all : il autorise (ou ne restreint pas) l'envoi depuis n'importe quel serveur.",
                        "Le SPF n'offre aucune protection contre l'usurpation du domaine.",
                        "Terminez le SPF par -all (strict) ou ~all après avoir listé tous vos expéditeurs légitimes.", {"spf": spf[0]}))
        if "DMARC" not in d.get("failed", []):
            dmarc = d.get("dmarc", [])
            if not dmarc:
                out.append(F("dns.no_dmarc", "dns", "medium" if has_mx else "low", "Aucune politique DMARC",
                    f"Aucun enregistrement TXT DMARC sur _dmarc.{host}.",
                    "Les e-mails usurpés ne sont pas filtrés selon votre politique et vous ne recevez aucun rapport d'abus.",
                    "Publiez _dmarc avec v=DMARC1; p=none; rua=mailto:... pour observer, puis passez à p=quarantine puis p=reject.", {}))
            elif re.search(r"\bp=none\b", dmarc[0].lower()):
                out.append(F("dns.dmarc_monitor_only", "dns", "low", "DMARC en mode surveillance uniquement",
                    "La politique DMARC est p=none : les e-mails non conformes sont tout de même délivrés.",
                    "Pas de blocage de l'usurpation tant que la politique reste en p=none.",
                    "Après analyse des rapports, passez progressivement à p=quarantine puis p=reject.", {"dmarc": dmarc[0]}))
        if not d.get("caa") and "CAA" not in d.get("failed", []):
            out.append(F("dns.no_caa", "dns", "info", "Aucun enregistrement CAA",
                "Aucun CAA ne limite les autorités de certification autorisées à émettre pour ce domaine.",
                "N'importe quelle autorité peut émettre un certificat pour ce domaine.",
                "Publiez un CAA listant vos autorités de certification (ex. 0 issue \"letsencrypt.org\").", {}))
        if d.get("ns") and len(d["ns"]) < 2:
            out.append(F("dns.single_ns", "dns", "low", "Un seul serveur DNS faisant autorité",
                "Un seul serveur de noms est déclaré pour ce domaine.", "Une panne de ce serveur rend le domaine injoignable.",
                "Déclarez au moins deux serveurs de noms indépendants.", {"ns": d["ns"]}))
        if d.get("dnssec") is False:
            out.append(F("dns.no_dnssec", "dns", "info", "DNSSEC non activé",
                "Aucun enregistrement DS n'est publié pour ce domaine.", "Les réponses DNS ne sont pas authentifiées cryptographiquement.",
                "Activez DNSSEC chez votre registrar si votre extension le permet.", {}))
    for ip in non_public:
        out.append(F("dns.private_ip_record", "dns", "low", "Enregistrement DNS public vers une adresse non publique",
            f"{host} pointe vers {ip}, une adresse privée ou réservée.",
            "Peut révéler votre plan d'adressage interne ou signaler un enregistrement oublié.",
            "Supprimez ou corrigez cet enregistrement s'il n'est pas voulu.", {"address": ip}, disc=ip))
    return out


# ---------------------------------------------------------------- TLS
def tls_findings(host: str, results: list[dict]) -> list[dict]:
    out = []
    for r in results:
        if not r.get("reachable"):
            continue
        ip, cert, ver = r["ip"], r.get("cert"), r.get("verification", {})
        ev_base = {"ip": ip, "port": r["port"]}
        if cert:
            d = cert["days_left"]
            if d < 0:
                out.append(F("tls.cert_expired", "tls", "high", "Certificat TLS expiré",
                    f"Le certificat présenté par {host} ({ip}) a expiré le {cert['not_after'][:10]}.",
                    "Les navigateurs affichent une alerte bloquante ; la confiance des visiteurs est perdue.",
                    "Renouvelez le certificat et déployez-le sur tous les serveurs concernés.", {**ev_base, "not_after": cert["not_after"]}, disc=ip))
            elif d <= 30:
                out.append(F("tls.cert_expiring", "tls", "high" if d <= 7 else "medium", "Certificat TLS bientôt expiré",
                    f"Le certificat expire dans {d} jour(s) ({cert['not_after'][:10]}).", "Une expiration non anticipée interrompt le service HTTPS.",
                    "Renouvelez le certificat et automatisez le renouvellement (ACME).", {**ev_base, "days_left": d, "not_after": cert["not_after"]}, disc=ip))
            if cert["signature_hash"] in ("sha1", "md5"):
                out.append(F("tls.weak_signature", "tls", "medium", "Signature de certificat obsolète",
                    f"Le certificat est signé avec {cert['signature_hash'].upper()}.", "Algorithme considéré comme cassé ; les navigateurs le rejettent.",
                    "Réémettez le certificat avec SHA-256 ou supérieur.", {**ev_base, "signature_hash": cert["signature_hash"]}, disc=ip))
            if cert["key_type"] == "RSA" and cert["key_bits"] < 2048:
                out.append(F("tls.weak_key", "tls", "high", "Clé de certificat trop courte",
                    f"Clé RSA de {cert['key_bits']} bits.", "Les clés RSA inférieures à 2048 bits sont factorisables à un coût raisonnable.",
                    "Générez une clé RSA d'au moins 2048 bits (ou ECDSA P-256).", {**ev_base, "key_bits": cert["key_bits"]}, disc=ip))
        if ver.get("ok") is False:
            msg = (ver.get("error") or "").lower()
            if "hostname mismatch" in msg or "ip address mismatch" in msg:
                out.append(F("tls.hostname_mismatch", "tls", "high", "Le certificat ne correspond pas au nom du site",
                    f"Le certificat présenté ne couvre pas {host}.", "Les visiteurs voient une alerte de sécurité.",
                    "Émettez un certificat incluant ce nom (SAN) et déployez-le.", {**ev_base, "san": (cert or {}).get("san", [])[:10]}, disc=ip))
            elif "self" in msg and "signed" in msg:
                out.append(F("tls.self_signed", "tls", "medium", "Certificat auto-signé",
                    "Le certificat n'est pas émis par une autorité reconnue.", "Les navigateurs refusent la connexion sans exception manuelle.",
                    "Utilisez un certificat d'une autorité reconnue (ex. Let's Encrypt).", {**ev_base, "error": ver.get("error")}, disc=ip))
            elif "expired" not in msg:
                out.append(F("tls.untrusted_chain", "tls", "medium", "Chaîne de certification non reconnue ou incomplète",
                    "La validation de la chaîne a échoué.", "Certains clients peuvent refuser la connexion.",
                    "Servez la chaîne complète (certificat + intermédiaires).", {**ev_base, "error": ver.get("error")},
                    confidence="likely", disc=ip))
        neg = r.get("negotiated") or {}
        if neg.get("version") in ("TLSv1", "TLSv1.1", "SSLv3"):
            out.append(F("tls.old_negotiated", "tls", "high", "Version TLS obsolète négociée",
                f"La connexion a abouti en {neg['version']}.", "Protocole obsolète vulnérable à des attaques connues.",
                "Désactivez TLS 1.0/1.1 ; n'autorisez que TLS 1.2 et 1.3.", {**ev_base, "version": neg["version"]}, disc=ip, references=[REF_MOZ_TLS]))
        if neg.get("cipher") and re.search(r"RC4|3DES|DES-CBC|NULL|EXPORT|MD5", neg["cipher"]):
            out.append(F("tls.weak_cipher", "tls", "medium", "Suite de chiffrement faible négociée",
                f"Suite négociée : {neg['cipher']}.", "Chiffrement affaibli ou obsolète.", "Retirez les suites RC4, 3DES, NULL et EXPORT.",
                {**ev_base, "cipher": neg["cipher"]}, disc=ip, references=[REF_MOZ_TLS]))
        prot = r.get("protocols") or {}
        legacy = [p for p in ("TLSv1", "TLSv1.1") if prot.get(p) is True]
        if legacy:
            out.append(F("tls.legacy_protocol", "tls", "medium", "Protocoles TLS obsolètes acceptés",
                f"Le serveur accepte : {', '.join(legacy)}.", "Surface d'attaque inutile (BEAST, POODLE-TLS…) ; non conforme aux référentiels actuels.",
                "Désactivez TLS 1.0 et 1.1.", {**ev_base, "accepted": legacy}, disc=ip, references=[REF_MOZ_TLS]))
        if prot.get("TLSv1.3") is False:
            out.append(F("tls.no_tls13", "tls", "info", "TLS 1.3 non pris en charge",
                "Le serveur refuse TLS 1.3.", "Performances et sécurité moindres que TLS 1.3.", "Activez TLS 1.3.", ev_base, disc=ip))
    return out


# ---------------------------------------------------------------- ports
RISKY = {
    23: ("Telnet", "high", "Protocole non chiffré : identifiants lisibles sur le réseau."),
    21: ("FTP", "medium", "Protocole historiquement non chiffré."),
    135: ("RPC Windows", "high", "Service d'administration Windows non destiné à Internet."),
    139: ("NetBIOS", "high", "Service de partage Windows non destiné à Internet."),
    445: ("SMB", "high", "Partage de fichiers fréquemment ciblé par des rançongiciels."),
    1433: ("Microsoft SQL Server", "high", "Base de données exposée directement sur Internet."),
    1521: ("Oracle DB", "high", "Base de données exposée directement sur Internet."),
    2375: ("API Docker non protégée", "critical", "Contrôle total de l'hôte possible si l'API n'est pas authentifiée."),
    3306: ("MySQL/MariaDB", "high", "Base de données exposée directement sur Internet."),
    3389: ("RDP", "high", "Bureau à distance très ciblé par les attaques par force brute."),
    5432: ("PostgreSQL", "high", "Base de données exposée directement sur Internet."),
    5900: ("VNC", "high", "Contrôle à distance souvent faiblement protégé."),
    5985: ("WinRM", "medium", "Administration à distance Windows exposée."),
    6379: ("Redis", "high", "Cache souvent sans authentification par défaut."),
    9200: ("Elasticsearch", "high", "Moteur de recherche/données souvent sans authentification."),
    11211: ("Memcached", "high", "Cache sans authentification, abusé pour des attaques par amplification."),
    27017: ("MongoDB", "high", "Base de données exposée directement sur Internet."),
}


def port_findings(host_ip: str, scan: dict) -> list[dict]:
    out = []
    for p in scan.get("open", []):
        info = RISKY.get(p["port"])
        if not info or p.get("proto", "tcp") != "tcp":
            continue
        name, sev, why = info
        out.append(F(f"port.exposed.{p['port']}", "ports", sev, f"Port {p['port']} ({name}) accessible depuis Internet",
            f"Le port TCP {p['port']} répond depuis Internet sur {host_ip}. Cela ne signifie pas que le service est vulnérable, mais il est exposé.",
            why, "Restreignez l'accès par pare-feu (liste d'adresses autorisées, VPN) ou fermez le port s'il n'est pas nécessaire.",
            {"ip": host_ip, "port": p["port"], "service": p.get("service"), "product": p.get("product"), "version": p.get("version")},
            disc=f"{host_ip}:{p['port']}"))
    return out
