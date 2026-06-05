import re

_ALPHA = "abcdefghijklmnopqrstuvwxyz"
_DIGITS = "0123456789"

_KEYBOARD_ROWS = [
    "qwertyuiop",
    "asdfghjkl",
    "zxcvbnm",
    "1234567890",
    "qazwsxedcrfvtgbyhnujmikolp",
]

_LEET_MAP = {
    "@": "a", "3": "e", "1": "i", "0": "o",
    "$": "s", "5": "s", "7": "t", "4": "a",
}

_BAD_PASSWORDS_ES: frozenset[str] = frozenset([
    "contraseña","clave","secreto","hola","amor","jesus","maria","carlos",
    "miguel","antonio","manuel","jose","pedro","juan","lopez","garcia",
    "rodriguez","fernandez","martinez","sanchez","password","123456",
    "qwerty","futbol","barcelona","madrid","espana","mexico","colombia",
    "argentina","chile","peru","venezuela","cuba","dominicana","costarica",
    "habana","bogota","lima","santiago","caracas","buenas","tardes",
    "noches","dias","gracias","favor","amigo","familia","trabajo","dinero",
])

_BAD_PASSWORDS_FR: frozenset[str] = frozenset([
    "motdepasse","bonjour","amour","soleil","maison","france","paris",
    "marseille","lyon","toulouse","nicolas","thomas","christophe","pierre",
    "philippe","patrick","jean","bernard","michel","claude","francois",
    "laurent","eric","pascal","olivier","sebastien","julien","alexandre",
    "loulou","coucou","azerty","qwerty","football","monsieur","madame",
    "merci","sécurité","liberté","égalité","fraternité",
])

_BAD_PASSWORDS_DE: frozenset[str] = frozenset([
    "passwort","kennwort","hallo","geheim","sicher","deutschland","berlin",
    "münchen","hamburg","köln","frankfurt","thomas","michael","andreas",
    "stefan","christian","daniel","markus","tobias","sebastian","matthias",
    "fussball","schatz","liebe","tier","haus","auto","computer","internet",
    "qwertz","asdfgh","zxcvbn","hund","katze","maus",
])

_BAD_PASSWORDS_AR: frozenset[str] = frozenset([
    "كلمةالمرور","مرحبا","احمد","محمد","علي","حسن","حسين","عمر","يوسف",
    "عبدالله","ابراهيم","خالد","سعيد","فاطمة","مريم","زينب","نور","ريم",
    "123456","password","qwerty","123123","111111","654321",
    "مصر","السعودية","الامارات","الكويت","قطر","البحرين","الاردن","سوريا",
    "العراق","لبنان","المغرب","تونس","الجزائر","ليبيا","السودان",
])

_BAD_PASSWORDS: frozenset[str] = frozenset([
    "password", "123456", "12345678", "qwerty", "abc123", "monkey", "1234567",
    "letmein", "trustno1", "dragon", "baseball", "iloveyou", "master",
    "sunshine", "ashley", "bailey", "passw0rd", "shadow", "123123",
    "654321", "superman", "qazwsx", "michael", "football", "password1",
    "password2", "welcome", "hello", "charlie", "donald", "password123",
    "admin", "login", "test", "pass", "guest", "root", "toor", "alpine",
    "changeme", "secret", "qwerty123", "1q2w3e4r", "zxcvbnm", "111111",
    "1234", "12345", "123456789", "1234567890", "000000", "666666", "999999",
    "princess", "starwars", "solo", "passme", "access", "flower", "hottie",
    "loveme", "zaq1zaq1", "abc", "aaa", "aaaaaa", "password!",
    "p@ssword", "p@ssw0rd", "pa$$word", "passw0rd", "p4ssword",
    "spring", "summer", "autumn", "winter", "january", "february",
    "march", "april", "may", "june", "july", "august", "september",
    "october", "november", "december",
])


_ALL_BAD_PASSWORDS = _BAD_PASSWORDS | _BAD_PASSWORDS_ES | _BAD_PASSWORDS_FR | _BAD_PASSWORDS_DE | _BAD_PASSWORDS_AR

_LANG_SETS = {
    "en": _BAD_PASSWORDS,
    "es": _BAD_PASSWORDS_ES,
    "fr": _BAD_PASSWORDS_FR,
    "de": _BAD_PASSWORDS_DE,
    "ar": _BAD_PASSWORDS_AR,
}


def _detect_language(normalized: str, lower: str) -> str | None:
    for lang, word_set in _LANG_SETS.items():
        if normalized in word_set or lower in word_set:
            return lang
    return None


def _normalize_leet(password: str) -> str:
    result = []
    for ch in password.lower():
        result.append(_LEET_MAP.get(ch, ch))
    return "".join(result)


def _has_seq(s: str, alphabet: str, min_len: int = 3) -> bool:
    s = s.lower()
    forward = alphabet
    backward = alphabet[::-1]
    for seq in (forward, backward):
        for i in range(len(seq) - min_len + 1):
            if seq[i:i + min_len] in s:
                return True
    return False


def detect(password: str) -> dict:
    lower = password.lower()
    normalized = _normalize_leet(password)

    seq_letters = _has_seq(lower, _ALPHA, 3)
    seq_numbers = _has_seq(lower, _DIGITS, 3)

    keyboard_walk = False
    for row in _KEYBOARD_ROWS:
        for i in range(len(row) - 3):
            chunk = row[i:i + 4]
            if chunk in lower or chunk[::-1] in lower:
                keyboard_walk = True
                break
        if keyboard_walk:
            break

    repeated_chars = bool(re.search(r"(.)\1{2,}", lower))

    # Limit pattern length to avoid catastrophic backtracking
    safe = lower[:64]
    repeated_patterns = bool(re.search(r"(.{2,})\1+", safe))

    dictionary_word = normalized in _ALL_BAD_PASSWORDS or lower in _ALL_BAD_PASSWORDS
    detected_language = _detect_language(normalized, lower)

    # Check if a leet substitution was used to disguise a bad password
    common_substitution = (
        normalized != lower and normalized in _ALL_BAD_PASSWORDS
    )

    date_pattern = bool(re.search(
        r"(19|20)\d{2}|[0-3]\d[0-1]\d\d{2,4}|\d{2}[0-1]\d(19|20)\d{2}",
        password
    ))

    return {
        "has_sequential_letters": seq_letters,
        "has_sequential_numbers": seq_numbers,
        "has_keyboard_walk": keyboard_walk,
        "has_repeated_chars": repeated_chars,
        "has_repeated_patterns": repeated_patterns,
        "has_dictionary_word": dictionary_word,
        "has_common_substitution": common_substitution,
        "has_date_pattern": date_pattern,
        "detected_language": detected_language,
    }
