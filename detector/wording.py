"""Check 3: suspicious wording."""
import re
import unicodedata

from detector.headers import clean_spaces, remove_invisible
from detector.names import skeleton
from detector.parsing import URL_PATTERN, Email
from detector.scoring import Signal

# What an email may ask for, as (tag, actions, objects). A request is an action close to an object.
# English words also match their plural, and Hebrew words also match with letters such as "ה" and "ל" before them.
# Hebrew words that also have a common innocent meaning appear only with the word after them.
REQUESTS = [
    ("credentials",
     "confirm, verify, validate, update, enter, provide, submit, send, unlock, restore, reactivate, reset, renew, "
     "recover, change, log in, log into, log on, login, sign in, sign into, fill in, fill out, "
     "הזן, הזיני, הזינו, להזין, הזנת, הקלד, הקלידי, הקלידו, להקליד, הקלדת, אשר את, אשרי, אשרו, לאשר, אמת את, אמתי, "
     "אמתו, לאמת, אימות, עדכן, עדכני, עדכנו, לעדכן, עדכון, אפס את, אפסי, אפסו, לאפס, איפוס, מלאו, למלא, "
     "שלח, שלחי, שלחו, לשלוח, התחבר, התחברי, התחברו, להתחבר, התחברות",
     "password, passcode, pin, pin code, account, identity, credential, username, credit card, card number, "
     "card detail, billing, billing detail, bank detail, personal detail, personal information, login detail, "
     "social security, verification code, security code, סיסמה, סיסמא, סיסמת, סיסמתך, סיסמתכם, סיסמאות, חשבון, חשבונך, "
     "חשבונכם, פרטיך, פרטייך, פרטיכם, פרטים שלך, פרטים שלכם, פרטים אישיים, פרטי אשראי, כרטיס אשראי, תעודת זהות, "
     "קוד אימות"),
    ("credentials",  # not with "send" or "provide", because "send an email" is ordinary
     "confirm, verify, validate, revalidate, authenticate, update, upgrade, restore, reactivate, renew, unlock, keep, "
     "recover, secure, release, retrieve, אמת את, אמתי, אמתו, לאמת, אימות, עדכן, עדכני, עדכנו, לעדכן, עדכון, "
     "אשר את, אשרי, אשרו, לאשר, לחדש, לשחרר, לשחזר",
     "email, e mail, mailbox, webmail, email address, access, membership, subscription, storage, "
     "same password, current password, payment detail, payment method, payment information, billing information, "
     "pending message, held message, wallet, תיבת דואר, תיבת הדואר, כתובת המייל, אמצעי תשלום, אמצעי התשלום, "
     "פרטי תשלום, פרטי התשלום, מנוי, ארנק"),
    ("money",
     "send, transfer, wire, pay, buy, purchase, העבר את, העבירי, העבירו, להעביר, שלם את, שלמי, שלמו, לשלם, "
     "קנה, קני, קנו, לקנות, לרכוש, שלח, שלחי, שלחו, לשלוח",
     "money, fund, payment, gift card, bank account, bitcoin, wire transfer, כסף, "
     "תשלום, חשבון בנק, כרטיס מתנה, כרטיסי מתנה, העברה בנקאית"),
    ("money", "pay, settle, שלם את, שלמי, שלמו, לשלם", "invoice, bill, חשבונית"),
    ("open_file",
     "open, download, run, view, review, פתח, פתחי, פתחו, לפתוח, הורד, הורידי, הורידו, להוריד, הפעל, "
     "הפעילו, להפעיל",
     "attachment, attached, file, document, invoice, macro, קובץ, מסמך, חשבונית, צרופה"),
]
REQUEST_MEANINGS = {"credentials": "give personal details", "money": "send money", "open_file": "open a file"}
# Urgency, threats, secrecy and temptation. "#" stands for any number.
PRESSURE = (
    "urgent, urgently, immediately, asap, as soon as possible, act now, final notice, final warning, last warning, "
    "within # hour, next # hour, within one hour, expire today, will expire, suspended, suspension, will be closed, "
    "will be terminated, will be cancelled, will be canceled, will be locked, will be deleted, has been locked, "
    "has been limited, legal action, lose access, unusual activity, suspicious activity, don't tell, do not tell, "
    "don't mention, do not discuss, keep this confidential, keep it confidential, keep this secret, between us, "
    "action required, action needed, attention required, immediate attention, immediate action, final reminder, "
    "last reminder, expires today, expire soon, expires soon, expires in #, has expired, have expired, is expired, "
    "due to expire, set to expire, about to expire, on hold, been suspended, been restricted, been blocked, "
    "been disabled, be disabled, be deactivated, been deactivated, deactivation, signed out, logged out, "
    "storage is full, mailbox is full, avoid losing, payment failed, payment was declined, been declined, "
    "unusual sign in, could not be delivered, undelivered, failure to, "
    "you won, you have won, you've won, lottery, claim your, דחוף, דחופה, בדחיפות, מיידי, מיידית, תוך # שעות, "
    "תוך שעה, תוך שעתיים, תוך יממה, התראה אחרונה, הודעה אחרונה, אזהרה אחרונה, ייחסם, תיחסם, ייחסמו, נחסם, "
    "פג תוקף, פג תוקפה, פג תוקפו, יפוג, תפוג, עומד לפוג, עומדת לפוג, הוגבל, הוגבלה, הושבת, הושבתה, "
    "נדרשת פעולה, תזכורת אחרונה, התשלום נכשל, התשלום נדחה, "
    "נחסמה, יבוטל, תבוטל, יושעה, הושעה, ייסגר, יינעל, ננעל, פעילות חשודה, פעילות חריגה, צעדים משפטיים, אל תספר, "
    "אל תספרי, אל תספרו, לא לספר, סודיות, יישאר בינינו, זכית, זכיתם"
)
# A phrase soon after one of these is harmless: "we never ask you to send...", "if you notice unusual activity".
HARMLESS_AFTER = {
    "action": "never ask you, not ask you, won't ask you, never request, לא נבקש, לא תתבקש, לא תתבקשו",
    "pressure": "no action needed, no action required, no further action needed, no further action required, "
                "לא נדרשת פעולה, if you notice, if you see any, if you suspect, אם תזהה, אם תזהו, אם תבחין, אם תבחינו",
}
# A greeting such as "Dear customer" or "Hi dana@example.com". Real companies usually know the reader's name.
NO_NAME = re.compile(r"\b(?:dear|hi|hello|attention) (?:valued |esteemed )?(?:(?:customer|user|client|member|subscriber|"
                     r"account holder)\b|[\w.+-]{1,64}@\w)|\b(?:לקוח|לקוחה|משתמש|משתמשת) יקרה?\b|\bלקוחות יקרים\b", re.IGNORECASE)
MAX_WORDS_TO_HARMLESS = 3
MAX_WORDS_BETWEEN = 5  # between the action and the object of a request
HEBREW_PREFIXES = "והבלכמש"
WHOLE_WORDS = {"כאשר", "מאשר", "באשר", "מחשבון"}  # here the first letter is not a prefix
SHORT_HOURS = re.compile(r"\b(\d+)(?:h|hrs?|hours?)\b", re.IGNORECASE)  # "24h", "24hrs"
LONG_LIGATURES = str.maketrans("\ufdfa\ufdfb", "  ")  # one such letter becomes 18, which is slow
HEBREW_VOWELS = re.compile("[\u0591-\u05bd\u05bf-\u05c7]")


def make_phrase_index() -> dict[str, list[tuple]]:
    """Arrange all phrases by their first word, as (words, kind, group), so that lookup is quick."""
    phrases = [("pressure", "", PRESSURE)]
    phrases += [("harmless", kind, text) for kind, text in HARMLESS_AFTER.items()]
    for number, (_, actions, objects) in enumerate(REQUESTS):
        phrases += [("action", number, actions), ("object", number, objects)]
    index = {}
    for kind, group, text in phrases:
        for phrase in text.split(", "):
            words = [skeleton(word) for word in phrase.split()]
            index.setdefault(words[0], []).append((words, kind, group))
    return index


PHRASES = make_phrase_index()


def split_words(text: str) -> list[str]:
    """Split a text into words the way a reader sees it, without links, invisible characters or Hebrew vowels."""
    text = URL_PATTERN.sub(" ", remove_invisible(text).translate(LONG_LIGATURES))
    text = SHORT_HOURS.sub(r"\1 hours", unicodedata.normalize("NFKC", text).replace("\u2019", "'"))
    return re.findall(r"[^\W_]+(?:'[^\W_]+)*", HEBREW_VOWELS.sub("", text))


def word_forms(word: str) -> list[str]:
    """Return the forms of a word to look up: a number as "#", no plural "s", and no Hebrew prefixes."""
    if word.isdigit():
        return ["#"]
    forms = [skeleton(word)]
    if len(word) > 3 and forms[0].endswith("s"):
        forms.append(forms[0][:-1])
    for _ in range(2):  # Hebrew can have two prefixes, as in "ולחשבון"
        if len(forms[-1]) > 3 and forms[-1][0] in HEBREW_PREFIXES and forms[-1] not in WHOLE_WORDS:
            forms.append(forms[-1][1:])
    return forms


def phrases_at(forms: list[list[str]], start: int) -> list[tuple]:
    """Return the phrases that begin at this word, as (kind, group, end)."""
    found = []
    for form in forms[start]:
        for words, kind, group in PHRASES.get(form, []):
            end = start + len(words)
            if end <= len(forms) and all(word in forms[start + i] for i, word in enumerate(words[1:], 1)):
                found.append((kind, group, end))
    return found


def read_wording(words: list[str]) -> tuple[dict[str, str], str]:
    """Return the requests, as tag -> quote, and a quote of the first pressure phrase, if any."""
    forms_of = {word: word_forms(word) for word in set(words)}  # each word is prepared once, however often it repeats
    forms = [forms_of[word] for word in words]
    requests, pressure, last = {}, "", {}  # last: where each kind of phrase was last seen, and its quote
    for start in range(len(words)):
        for kind, group, end in phrases_at(forms, start):
            quote = f'"{" ".join(words[start:end])}"'
            harmless_end, _ = last.get(("harmless", kind), (None, ""))
            if harmless_end is not None and start - harmless_end <= MAX_WORDS_TO_HARMLESS:
                continue
            last[kind, group] = (end, quote)
            if kind == "pressure":
                pressure = pressure or quote
            if kind not in ("action", "object"):
                continue
            partner_end, partner = last.get(("object" if kind == "action" else "action", group), (None, ""))
            if partner and 0 <= start - partner_end <= MAX_WORDS_BETWEEN:
                requests.setdefault(REQUESTS[group][0], f"{partner} and {quote}")
    return requests, pressure


def check_wording(email: Email) -> list[Signal]:
    """Check what the email asks the reader to do, and whether it applies pressure."""
    requests, pressure = read_wording(split_words(f"{email.subject}\n{email.text}"))
    asks = " and ".join(f"{REQUEST_MEANINGS[tag]} ({quote})" for tag, quote in requests.items())
    others = []
    if email.has_split_words:
        others.append(Signal("wording_hidden_text", "wording",
                             "The email hides text in the middle of its words, which confuses spam filters."))
    if NO_NAME.search(clean_spaces(remove_invisible(email.text))):
        others.append(Signal("wording_no_name", "wording", "The email does not greet the reader by name."))
    if requests and pressure:
        signal = Signal("wording_request_with_pressure", "wording",
                        f"The text asks the reader to {asks}, and applies pressure ({pressure}).")
    elif requests:
        signal = Signal("wording_request", "wording", f"The text asks the reader to {asks}.")
    elif pressure:
        signal = Signal("wording_pressure", "wording", f"The text applies pressure ({pressure}).")
    else:
        return others
    signal.tags = set(requests)
    return [signal, *others]
