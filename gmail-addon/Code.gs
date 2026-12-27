// Gmail add-on: sends the open email to the phishing detector and shows the result beside it.
// The address of the site and the key are in the project's Script Properties, SITE and API_KEY, and never in this file.

const MAX_REQUEST_SIZE = 10 * 1024 * 1024; // the limit of API Gateway
const REQUEST_EXTRA = 1000; // a request is a little larger than the email inside it
const COLORS = { "Likely phishing": "#b3261e", "Suspicious, worth checking": "#a35c00" };
const NO_ANSWER = "The detector did not answer. It may be switched off, or the address in SITE is old.";
const TOO_LARGE = "This email is too large. The detector accepts up to 10MB.";
const PROBLEMS = {
  401: "The key was not accepted. Copy the current key to API_KEY in the Script Properties.",
  403: "The address of the detector is wrong. Copy the current address to SITE in the Script Properties.",
  413: TOO_LARGE,
  429: "Too many checks in a short time. Wait a few seconds.",
  504: "The check took too long. The result may still appear in the history of the site.",
};

// A problem with a message that is written for the user.
class Problem extends Error {}

// Google calls this when an email is opened. Nothing is read or sent yet.
function onEmailOpen() {
  return buildCard(["Sends this email to your detector, which keeps its text in the history. Links and attachments are never opened."],
    "Scan this email");
}

// Google calls this when the button is clicked.
function checkEmail(event) {
  let card;
  try {
    card = buildCard(describe(scan(readEmail(event))), "Scan again");
  } catch (error) {
    card = buildCard([escapeHtml(error instanceof Problem ? error.message : "Something went wrong.")], "Try again");
  }
  return CardService.newActionResponseBuilder()
    .setNavigation(CardService.newNavigation().updateCard(card))
    .build();
}

// Return the original email, with all its headers. The token opens only the email that is on the screen.
function readEmail(event) {
  try {
    GmailApp.setCurrentMessageAccessToken(event.gmail.accessToken);
    return GmailApp.getMessageById(event.gmail.messageId).getRawContent();
  } catch {
    throw new Problem("Gmail did not give the email to the add-on. Close the email and open it again.");
  }
}

// Send the email to the detector and return its answer.
function scan(email) {
  const settings = PropertiesService.getScriptProperties();
  const site = settings.getProperty("SITE"), key = settings.getProperty("API_KEY");
  if (!key || !/^https:\/\//.test(site)) {
    throw new Problem("The add-on is not set up. Add SITE and API_KEY to the Script Properties.");
  }
  const file = Utilities.newBlob(email, "message/rfc822", "email.eml");
  if (file.getBytes().length > MAX_REQUEST_SIZE - REQUEST_EXTRA) throw new Problem(TOO_LARGE);

  let status, answer;
  try {
    const response = UrlFetchApp.fetch(`${site.replace(/\/+$/, "")}/api/scan`, {
      method: "post",
      headers: { Authorization: `Bearer ${key}` },
      payload: { email: file },
      followRedirects: false, // the key and the email must not travel to another address
      muteHttpExceptions: true,
    });
    status = response.getResponseCode();
    answer = JSON.parse(response.getContentText());
  } catch {
    answer = {};
  }
  if (status === 200 && Array.isArray(answer.signals)) return answer;
  throw new Problem(PROBLEMS[status] || answer.error || NO_ANSWER);
}

// Turn the answer of the detector into paragraphs.
function describe(result) {
  const color = COLORS[result.verdict] || "#2c7a4b";
  const reasons = result.signals.map(signal => `<b>+${signal.points}</b> ${escapeHtml(signal.reason)}`);
  const paragraphs = [
    `<b><font color="${color}">${result.score}/100 · ${escapeHtml(result.verdict)}</font></b>`,
    reasons.join("<br><br>") || "No suspicious signs were found.",
    `<b>What to do:</b> ${escapeHtml(result.advice)}`,
  ];
  if (result.scanned_before) {
    const { count, score, verdict } = result.scanned_before;
    const times = count === 1 ? "once" : `${count} times`;
    paragraphs.splice(1, 0, escapeHtml(`This email was scanned ${times} before. Last result: ${score}/100, ${verdict}.`));
  }
  if (result.attack) paragraphs.splice(1, 0, `Looks like: ${escapeHtml(result.attack)}`);
  if (result.not_checked.length) paragraphs.push(`<b>Not checked:</b> ${escapeHtml(result.not_checked.join(", "))}`);
  return paragraphs;
}

// The text of an email can hold code. Google's cards understand a little HTML, so it must arrive as plain text.
function escapeHtml(text) {
  return String(text).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}

// Build the panel: paragraphs of simple HTML, and a button that checks the email.
function buildCard(paragraphs, button) {
  const section = CardService.newCardSection();
  for (const text of paragraphs) section.addWidget(CardService.newTextParagraph().setText(text));
  section.addWidget(CardService.newTextButton()
    .setText(button)
    .setOnClickAction(CardService.newAction().setFunctionName("checkEmail")));
  return CardService.newCardBuilder().addSection(section).build();
}
