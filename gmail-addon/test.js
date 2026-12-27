// Tests for the add-on, with stand-ins for Google's services. Run: node --test gmail-addon/test.js
const assert = require("node:assert");
const fs = require("node:fs");
const path = require("node:path");
const test = require("node:test");
const vm = require("node:vm");

const SETTINGS = { SITE: "https://abc.execute-api.eu-north-1.amazonaws.com/v1", API_KEY: "secret-key" };
const EVENT = { gmail: { messageId: "m1", accessToken: "token" } };
const SCAN = {
  score: 72, verdict: "Likely phishing", attack: "Credential theft", advice: "Do not reply.",
  signals: [{ points: 35, reason: "The link shows bank.co.il but opens evil.example" }], not_checked: ["Domain age"],
};

// An object that accepts every method of Google's card builder and remembers what was given to it.
function builder(seen) {
  const proxy = new Proxy({}, {
    get: (_, name) => (...values) => {
      for (const value of values) if (typeof value === "string") seen.push([name, value]);
      return proxy;
    },
  });
  return proxy;
}

// Run one function of the add-on. Return the text of the card and the requests that were sent.
function run({ call = "checkEmail", settings = SETTINGS, raw = "From: a@b.com\r\n\r\nHello", status = 200,
               body = JSON.stringify(SCAN), fetchFails = false, gmailFails = false } = {}) {
  const seen = [], requests = [];
  const context = vm.createContext({
    CardService: new Proxy({}, { get: () => () => builder(seen) }),
    PropertiesService: { getScriptProperties: () => ({ getProperty: name => settings[name] ?? null }) },
    GmailApp: {
      setCurrentMessageAccessToken: token => assert.strictEqual(token, "token"),
      getMessageById: id => {
        if (gmailFails) throw new Error("private words");
        assert.strictEqual(id, "m1");
        return { getRawContent: () => raw };
      },
    },
    Utilities: {
      newBlob: (text, type, name) => ({ text, type, name, getBytes: () => Buffer.from(text) }),
    },
    UrlFetchApp: {
      fetch: (address, options) => {
        requests.push({ address, options });
        if (fetchFails) throw new Error("private words");
        if (status >= 400 && !options.muteHttpExceptions) throw new Error("private words"); // as Google does
        return { getResponseCode: () => status, getContentText: () => body };
      },
    },
  });
  vm.runInContext(fs.readFileSync(path.join(__dirname, "Code.gs"), "utf8"), context);
  context[call](EVENT);
  return { text: seen.map(([, value]) => value).join("\n"), requests };
}

test("opening an email shows a button and sends nothing", () => {
  const { text, requests } = run({ call: "onEmailOpen", gmailFails: true });
  assert.match(text, /Scan this email/);
  assert.strictEqual(requests.length, 0);
});

test("a click sends the original email with the key, and shows the whole result", () => {
  const { text, requests } = run();
  const [{ address, options }] = requests;
  assert.strictEqual(address, `${SETTINGS.SITE}/api/scan`);
  assert.strictEqual(options.method, "post");
  assert.strictEqual(options.headers.Authorization, "Bearer secret-key");
  assert.strictEqual(options.payload.email.text, "From: a@b.com\r\n\r\nHello");
  assert.strictEqual(options.followRedirects, false); // the key must not travel to another address
  assert.notStrictEqual(options.validateHttpsCertificates, false);
  for (const part of ["72/100", "Likely phishing", "Credential theft", "+35", "evil.example", "Do not reply.", "Domain age"]) {
    assert.ok(text.includes(part), part);
  }
  assert.ok(!text.includes("secret-key"));
});

test("an email without signs is not called safe", () => {
  const scan = { ...SCAN, score: 0, verdict: "No significant suspicion found", attack: null, signals: [], not_checked: [] };
  const { text } = run({ body: JSON.stringify(scan) });
  assert.match(text, /No suspicious signs were found/);
  assert.doesNotMatch(text, /Not checked|Looks like|null/);
});

test("an email that was scanned before is recognized, in the same words as on the site", () => {
  const again = count => run({ body: JSON.stringify({ ...SCAN, scanned_before: { count, score: 0, verdict: "No significant suspicion found" } }) }).text;
  assert.match(again(1), /This email was scanned once before\. Last result: 0\/100, No significant suspicion found\./);
  assert.match(again(3), /scanned 3 times before/);
  assert.doesNotMatch(run().text, /before/);
  const page = fs.readFileSync(path.join(__dirname, "..", "index.html"), "utf8");
  assert.ok(page.includes("This email was scanned ${times} before. Last result: ${score}/100, ${verdict}."));
});

test("code inside an email is shown as text", () => {
  const signals = [{ points: 35, reason: 'Shows <a href="https://evil.example">bank</a> & more' }];
  const { text } = run({ body: JSON.stringify({ ...SCAN, signals }) });
  assert.ok(text.includes('Shows &lt;a href="https://evil.example"&gt;bank&lt;/a&gt; &amp; more'));
  assert.ok(run({ status: 400, body: '{"error":"Bad <b>file</b>"}' }).text.includes("Bad &lt;b&gt;file"));
});

test("an email that is too large is not sent", () => {
  const { text, requests } = run({ raw: "a".repeat(10 * 1024 * 1024) });
  assert.match(text, /too large/);
  assert.strictEqual(requests.length, 0);
});

for (const [name, options, expected] of [
  ["no settings", { settings: {} }, /not set up/],
  ["an address without encryption", { settings: { ...SETTINGS, SITE: "http://site.example" } }, /not set up/],
  ["the site is down", { fetchFails: true }, /did not answer/],
  ["a wrong key", { status: 401, body: '{"error":"Enter the username and the password."}' }, /key.*not accepted/],
  ["a wrong address", { status: 403, body: '{"message":"Missing Authentication Token"}' }, /address.*wrong/],
  ["the gateway refuses the size", { status: 413, body: '{"message":"Request Too Long"}' }, /too large/],
  ["too many requests", { status: 429, body: '{"message":"Too Many Requests"}' }, /Too many/],
  ["a scan that is too slow", { status: 504, body: '{"message":"Endpoint request timed out"}' }, /took too long/],
  ["no server is left", { status: 503, body: "<html>503</html>" }, /did not answer/],
  ["the server explains the problem", { status: 400, body: '{"error":"This is not an email."}' }, /This is not an email\./],
  ["the history is down", { status: 503, body: '{"error":"The scan history is not available."}' }, /history is not available/],
  ["an answer that is not a scan", { body: "<html>hello</html>" }, /did not answer/],
  ["Gmail does not give the email", { gmailFails: true }, /Gmail did not/],
]) {
  test(`clear message: ${name}`, () => {
    const { text } = run(options);
    assert.match(text, expected);
    assert.match(text, /Try again/);
    assert.doesNotMatch(text, /private words|secret-key|undefined|html/);
  });
}
