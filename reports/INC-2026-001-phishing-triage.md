# Raport Incydentu Bezpieczeństwa: INC-2026-001 (Phishing Triage & IR)

## 1. Metryka Zgłoszenia (Symulacja ITSM / Jira)
* **ID Incydentu:** `INC-2026-001`
* **Data analizy:** `2026-12-14`
* **Data oryginalnej wiadomości:** `Fri, 2024-02-23 11:01:09 -0800`
* **Kategoria:** Phishing / Business Email Compromise (BEC) / Advance Fee Fraud
* **Krytyczność:** Medium (brak złośliwego załącznika lub strony credential harvesting; aktywna kampania socjotechniczna z podszywaniem się pod domenę)
* **Status:** Closed – Mitigated (wskaźniki IoC i rekomendacje przekazane do wdrożenia)
* **Próbka dowodowa:** `sample-4437.eml` (źródło: Github `rf-peixoto/phishing_pot`)
* **SHA-256 próbki (Chain of Custody):** `fe0c1818fe848f1700ed5d99cf2d5cb19acdf04295a0fd43c5798d110e2c7ec3`
* **Mapowanie MITRE ATT&CK:**
  * **Taktyki:** Initial Access (`TA0001`), Execution (`TA0002`)
  * **Techniki:** `T1566` (Phishing), `T1204` (User Execution – nakłonienie ofiary do kontaktu zwrotnego)

---

## 2. Streszczenie Wykonawcze (Executive Summary)
Przeprowadzono analizę śledczą podejrzanej wiadomości e-mail (`sample-4437.eml`) w odizolowanym od sieci środowisku analitycznym (Air-Gap, Kali Linux). Wiadomość jest przykładem kampanii socjotechnicznej typu **Advance Fee Fraud** połączonej z bezpośrednim podszywaniem się pod domenę (**Direct Domain Spoofing**). Sprawca podszył się pod adres `admin[@]office[.]org` (nazwa wyświetlana: *"Mr. Charles Koch"*), obiecując darowiznę w wysokości 2 000 000 USD i kierując korespondencję zwrotną na dwie różne skrzynki w domenie `gmail[.]com`. Nie stwierdzono złośliwych załączników ani linków wyłudzających poświadczenia.

---

## 3. Analiza Techniczna (Śledztwo)

### 3.1. Analiza Nagłówków i Ścieżki Transportowej
* **Spoofing nadawcy i dywersyfikacja kontaktu:** Pole widoczne dla ofiary (`From:`) wskazuje `"Mr. Charles Koch" <admin[@]office[.]org>`, natomiast nagłówek `Reply-To:` kieruje odpowiedź na darmową skrzynkę `charleskoch90[@]gmail[.]com`. Temat (`YOUR URGENT ATTENTION IS NEEDED.REF/400BR/134`) wymusza sztuczną pilność działania.
* **Ścieżka transportowa (`Received:` analizowane od dołu do góry):**
  1. Wiadomość wyszła ze środowiska wewnętrznego (`10.10.132.248` → `PHSHPDCLSTR001B.HPDWINAD.HPD`, `10.10.132.104`).
  2. Trafiła do internetu przez serwer `mail[.]houstonpolice[.]org` (`204[.]235[.]229[.]20`).
  3. Bramka Microsoft (`protection.outlook.com`) zarejestrowała **`Received-SPF: Fail`**, potwierdzając, że `204[.]235[.]229[.]20` nie jest uprawniony do wysyłki poczty w imieniu `office[.]org`.
  4. Podczas dalszego przekierowania przez chmurę Microsoft 365 GCC zadziałał mechanizm **SRS (*Sender Rewriting Scheme*)**, przepisując kopertowy `Return-Path` na `bounces+SRS=1Qgoz=KA[@]houstonpolice[.]onmicrosoft[.]com` (serwer `52[.]100[.]153[.]245`). Ostatni przeskok wykazał `spf=pass` i `dkim=pass` dla domeny przepisanej, jednak kluczowy mechanizm zgodności **`dmarc=fail (action=none) header.from=office.org; compauth=fail reason=001`** jednoznacznie udowodnił sfałszowanie domeny nadawcy.

### 3.2. Analiza Treści HTML i Ekstrakcja Linków
* Treść zakodowano jako `text/html` (`charset="Windows-1251"`, `Content-Transfer-Encoding: quoted-printable`).
* Baner w nagłówku HTML (`[Message Came from Outside the Houston Police Department Mail System]`) potwierdza przejście wiadomości przez bramkę pocztową HPD.
* Automatyczna ekstrakcja i rozbrojenie URL wykazały wyłącznie jeden legalny link (`hxxp://en[.]wikipedia[.]org/wiki/David_H[.]_Koch`), wykorzystany celowo jako przynęta uwiarygodniająca oraz sposób na ominięcie filtrów reputacji URL.
* W treści wiadomości umieszczono alternatywny adres kontaktowy (`charleskoch559[@]gmail[.]com`), inny niż w nagłówku `Reply-To:`.

### 3.3. Biały Wywiad (OSINT)
* **`mail[.]houstonpolice[.]org` (`204[.]235[.]229[.]20` w nagłówku; bieżący rekord DNS: `204[.]235[.]234[.]51`):** Oficjalna infrastruktura City of Houston / Houston Police Department (`AS32457`, USA; `0% Low Risk` w AbuseIPDB, brak pulsów w AlienVault OTX, domena zarejestrowana 2 marca 2000 r.).
* **`52[.]100[.]153[.]245` (`GCC02-BL0-obe.outbound.protection.outlook.com`):** Współdzielony serwer wychodzący Microsoft Corporation (`AS8075`, USA; status *Whitelisted* w AlienVault OTX, `0% Low Risk` w AbuseIPDB z pojedynczym historycznym zgłoszeniem sprzed 3 lat).
* **`office[.]org` (`23[.]88[.]90[.]4`):** Weryfikacja w `urlscan.io` oraz AbuseIPDB (`0% Low Risk`) potwierdziła legalną domenę zarejestrowaną 21 czerwca 1995 r. (hostowaną w `AS24940` Hetzner Online GmbH, Niemcy, serwującą portal OpenOffice/LibreOffice, brak detekcji w Google Safe Browsing). AlienVault OTX wykazał obecność aktywnego rekordu SPF (co wyjaśnia ocenę `Received-SPF: Fail`) oraz 1 puls społecznościowy (*Phish and Scamthreats*, tagi: `email, spam, scam, phishing`) — typowy artefakt częstego nadużywania tej domeny przez atakujących w nagłówkach `From:`.

---

## 4. Rekomendacje Mitygacyjne (Containment & Hardening)
1. **Blokada skrzynek atakującego (SEG / Exchange Online):** Dodać adresy `charleskoch90[@]gmail[.]com` oraz `charleskoch559[@]gmail[.]com` do listy blokowanych nadawców i filtrów nagłówka `Reply-To`.
2. **Utwardzenie weryfikacji DMARC:** Wdrożyć regułę transportową kierującą do kwarantanny wiadomości z wynikiem `dmarc=fail` i `compauth=fail` dla domen zewnętrznych.
3. **Ochrona przed False Positive (Krytyczne):** **Nie blokować** adresów IP `52[.]100[.]153[.]245` (współdzielona infrastruktura Microsoft 365) ani `204[.]235[.]229[.]20` / `204[.]235[.]234[.]51` (legalna infrastruktura instytucji publicznej), aby uniknąć blokady uprawnionej korespondencji.
4. **Higiena użytkowników (User Awareness):** Przeprowadzić krótkie przypomnienie o schematach BEC / Advance Fee Fraud (sztuczna pilność, rozbieżność `From` vs `Reply-To` na darmowe konta Gmail).

---

## 5. Zestawienie Wskaźników Kompromitacji (IoC – Defanged)

| Typ wskaźnika | Wartość (Defanged) | Kontekst / Decyzja SOC |
| :--- | :--- | :--- |
| **File Hash (SHA-256)** | `fe0c1818fe848f1700ed5d99cf2d5cb19acdf04295a0fd43c5798d110e2c7ec3` | Oryginalna próbka `sample-4437.eml` (Chain of Custody) |
| **Email (Reply-To)** | `charleskoch90[@]gmail[.]com` | Główna skrzynka sprawcy — **ZABLOKOWAĆ** |
| **Email (Body Drop-box)** | `charleskoch559[@]gmail[.]com` | Zapasowa skrzynka sprawcy z treści HTML — **ZABLOKOWAĆ** |
| **Email (Spoofed From)** | `admin[@]office[.]org` | Sfałszowany nadawca (`dmarc=fail`) — egzekwować DMARC |
| **IPv4 (Relay / Source)** | `204[.]235[.]229[.]20` | Serwer pośredniczący (`mail[.]houstonpolice[.]org`, `SPF Fail`) — nie blokować globalnie |
| **IPv4 (M365 Forwarder)** | `52[.]100[.]153[.]245` | Serwer Microsoft 365 GCC (SRS) — **NIE BLOKOWAĆ (False Positive)** |
| **URL (Lure / Decoy)** | `hxxp://en[.]wikipedia[.]org/wiki/David_H[.]_Koch` | Legalny link-przynęta — brak zagrożenia technicznego |

---

## 6. Zgromadzone Dowody (Proof of Work)
* Hermetyzacja środowiska (Air-Gap) i hash SHA-256: `docs/33-phishing-triage-sandbox-airgap.png`
* Analiza nagłówków (`Received`, `Received-SPF: Fail`, `dmarc=fail`): `docs/34-phishing-headers-spoofing-analysis.png`
* Rozbrojenie URL i surowa treść HTML (`quoted-printable`): `docs/35-phishing-body-defanged-urls.png`, `docs/36-phishing-raw-html-body.png`
* Biały wywiad OSINT (AbuseIPDB, AlienVault OTX, `urlscan.io`): `docs/37-phishing-osint-abuseipdb-houstonpolice.png` – `docs/43-phishing-osint-otx-office.png`