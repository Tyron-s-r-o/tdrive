// SPDX-License-Identifier: AGPL-3.0-or-later
// EN + SK strings of the share viewer. Language from navigator.languages, switch in the footer,
// stored nowhere. A new language: its strings below and its native name in LANGS (the footer's
// picker lists LANGS; no markup to touch).

const STRINGS = {
  en: {
    opening: "Opening…",
    e2e: "End-to-end encrypted. Decrypted in this browser.",
    missing: "This link is incomplete. Copy the whole link, including the part after #.",
    invalid: "This link is not valid.",
    newer: "This link needs a newer app.",
    notfound: "Link not found. Check that you copied all of it.",
    expired: "This link has expired.",
    revoked: "This link was revoked.",
    removed: "This link was removed.",
    reason: "Reason: {r}",
    egress: "Too many downloads today, try later.",
    rate: "Too many requests. Try again in {s} s.",
    unavailable: "The storage is not answering. Try later.",
    network: "Network error.",
    corrupt: "The content could not be verified.",
    unsupported: "This browser can’t open encrypted links. Use a current Safari, Chrome or Firefox.",
    retry: "Try again",
    photos: "Shared photos",
    files: "Shared files",
    until: "Available until {d}",
    download: "Download",
    downloadOriginal: "Download original",
    downloadOriginalVideo: "Download original video",
    downloading: "Downloading…",
    open: "Open",
    close: "Close",
    prev: "Previous",
    next: "Next",
    live: "LIVE",
    newerItem: "Needs a newer app",
    empty: "This folder is empty.",
    noPreview: "No preview. Download the file.",
    noPlay: "Can’t play here. Download it.",
    tooLarge: "Too large to download in this browser.",
    safariLarge: "Large file: Safari keeps it in memory until the download finishes.",
    failed: "Couldn’t load.",
    folder: "Folder",
    report: "Report",
    source: "Source code",
    reportTitle: "Report this link",
    reportReason: "Reason",
    reportText: "Details (optional)",
    reportContact: "Your contact (optional)",
    reportLink: "Include the full link so the operator can see the content",
    reportLinkHint: "The full link is the key to the content.",
    send: "Send",
    cancel: "Cancel",
    sent: "Thank you. The report was sent.",
    sendFailed: "Sending failed.",
    cat_illegal_content: "Illegal content",
    cat_copyright: "Copyright",
    cat_malware: "Malware",
    cat_abuse: "Abuse",
    cat_other: "Other",
    r_illegal_content: "illegal content",
    r_copyright: "copyright",
    r_malware: "malware",
    r_abuse: "abuse",
    r_terms: "terms of service",
    r_legal_order: "legal order",
    r_account_blocked: "account blocked",
    r_other: "other",
    language: "Language",
    downloadAll: "Download all",
    zipPreparing: "Preparing…",
    zipProgress: "Downloading {n} of {count}",
    zipDone: "Downloaded",
    zipCancelled: "Download cancelled.",
    zipFailed: "Download failed: {r}",
    zipTooLarge: "Too large to download all in this browser. Download the items one by one.",
  },
  sk: {
    opening: "Otváram…",
    e2e: "Šifrované od začiatku do konca. Dešifruje sa v tomto prehliadači.",
    missing: "Odkaz je neúplný. Skopírujte celý odkaz vrátane časti za #.",
    invalid: "Odkaz nie je platný.",
    newer: "Tento odkaz potrebuje novšiu aplikáciu.",
    notfound: "Odkaz sa nenašiel. Skontrolujte, či ste ho skopírovali celý.",
    expired: "Platnosť odkazu vypršala.",
    revoked: "Odkaz bol zrušený.",
    removed: "Odkaz bol odstránený.",
    reason: "Dôvod: {r}",
    egress: "Dnes už bolo príliš veľa sťahovaní, skúste to neskôr.",
    rate: "Príliš veľa požiadaviek. Skúste znova o {s} s.",
    unavailable: "Úložisko neodpovedá. Skúste to neskôr.",
    network: "Chyba siete.",
    corrupt: "Obsah sa nepodarilo overiť.",
    unsupported: "Tento prehliadač nevie otvoriť šifrované odkazy. Použite aktuálny Safari, Chrome alebo Firefox.",
    retry: "Skúsiť znova",
    photos: "Zdieľané fotky",
    files: "Zdieľané súbory",
    until: "Dostupné do {d}",
    download: "Stiahnuť",
    downloadOriginal: "Stiahnuť originál",
    downloadOriginalVideo: "Stiahnuť originálne video",
    downloading: "Sťahujem…",
    open: "Otvoriť",
    close: "Zavrieť",
    prev: "Predchádzajúca",
    next: "Ďalšia",
    live: "LIVE",
    newerItem: "Potrebuje novšiu aplikáciu",
    empty: "Priečinok je prázdny.",
    noPreview: "Bez náhľadu. Stiahnite si súbor.",
    noPlay: "Tu sa nedá prehrať. Stiahnite si ho.",
    tooLarge: "V tomto prehliadači sa taký veľký súbor nedá stiahnuť.",
    safariLarge: "Veľký súbor: Safari ho drží v pamäti, kým sa stiahnutie nedokončí.",
    failed: "Nepodarilo sa načítať.",
    folder: "Priečinok",
    report: "Nahlásiť",
    source: "Zdrojový kód",
    reportTitle: "Nahlásiť odkaz",
    reportReason: "Dôvod",
    reportText: "Podrobnosti (nepovinné)",
    reportContact: "Váš kontakt (nepovinný)",
    reportLink: "Pridať celý odkaz, aby prevádzkovateľ videl obsah",
    reportLinkHint: "Celý odkaz je kľúčom k obsahu.",
    send: "Odoslať",
    cancel: "Zrušiť",
    sent: "Ďakujeme, nahlásenie bolo odoslané.",
    sendFailed: "Odoslanie zlyhalo.",
    cat_illegal_content: "Nezákonný obsah",
    cat_copyright: "Autorské práva",
    cat_malware: "Škodlivý softvér",
    cat_abuse: "Zneužitie",
    cat_other: "Iné",
    r_illegal_content: "nezákonný obsah",
    r_copyright: "autorské práva",
    r_malware: "škodlivý softvér",
    r_abuse: "zneužitie",
    r_terms: "podmienky používania",
    r_legal_order: "úradný alebo súdny príkaz",
    r_account_blocked: "účet zablokovaný",
    r_other: "iný dôvod",
    language: "Jazyk",
    downloadAll: "Stiahnuť všetko",
    zipPreparing: "Pripravujem…",
    zipProgress: "Sťahujem {n} {z} {count}",
    zipDone: "Stiahnuté",
    zipCancelled: "Sťahovanie zrušené.",
    zipFailed: "Sťahovanie zlyhalo: {r}",
    zipTooLarge: "V tomto prehliadači sa všetko naraz stiahnuť nedá. Stiahnite položky jednotlivo.",
  },
};

/** Native names, in the order the picker lists them. */
export const LANGS = { en: "English", sk: "Slovenčina" };

let current = (navigator.languages || [navigator.language || "en"]).some((l) => /^(sk|cs)\b/i.test(l)) ? "sk" : "en";

export const lang = () => current;
export function setLang(l) {
  if (STRINGS[l]) current = l;
  document.documentElement.lang = current;
}

/** The string `key` with `{name}` placeholders filled from `vars`. */
export function t(key, vars = {}) {
  const s = STRINGS[current][key] ?? STRINGS.en[key] ?? key;
  return s.replace(/\{(\w+)\}/g, (_, k) => String(vars[k] ?? ""));
}

/** Slovak "z" or "zo" before the number `n` read aloud ("zo" before s, š, z, ž: 4, 6, 7, 14, 16,
 * 17, 40–49, 60–79, 100–199, 400–499, 600–799, …). */
function zOrZo(n) {
  while (n >= 1000) {
    if (n < 2000) return "z"; // tisíc
    n = Math.floor(n / 1000);
  }
  const h = Math.floor(n / 100);
  if (h) return [1, 4, 6, 7].includes(h) ? "zo" : "z";
  if (n >= 10 && n < 20) return [14, 16, 17].includes(n) ? "zo" : "z";
  const lead = n >= 20 ? Math.floor(n / 10) : n;
  return [4, 6, 7].includes(lead) ? "zo" : "z";
}

/** "Downloading 3 of 14" / "Sťahujem 3 zo 14". */
export const ofCount = (n, count) => t("zipProgress", { n, count, z: zOrZo(count) });

/** "1 item" / "3 položky" / "5 položiek". */
export function items(n) {
  if (current === "sk") {
    const word = n === 1 ? "položka" : n >= 2 && n <= 4 ? "položky" : "položiek";
    return `${n} ${word}`;
  }
  return `${n} ${n === 1 ? "item" : "items"}`;
}

export function size(bytes) {
  const units = current === "sk" ? ["B", "kB", "MB", "GB", "TB"] : ["B", "KB", "MB", "GB", "TB"];
  let v = bytes;
  let i = 0;
  while (v >= 1000 && i < units.length - 1) {
    v /= 1000;
    i++;
  }
  const num = i === 0 ? String(v) : v.toLocaleString(current === "sk" ? "sk-SK" : "en-GB", { maximumFractionDigits: v < 10 ? 1 : 0 });
  return `${num} ${units[i]}`;
}

export function date(d, withTime = false) {
  const opts = withTime ? { dateStyle: "medium", timeStyle: "short" } : { dateStyle: "medium" };
  return d.toLocaleString(current === "sk" ? "sk-SK" : "en-GB", opts);
}

setLang(current);
