# scamcheck: شو يعني هالرسالة؟

الصق رسالة SMS أو واتساب مشبوهة وبتشوف علامات الخطر اللي فيها بالعربي، وشو يعني كل علامة، وشو تعمل بعدها. دليل مش حكم، بلا رفع وبلا حساب.

Paste a suspicious SMS or WhatsApp message and see the danger signs it carries, what each sign means, and what to do next. A guide, not a verdict: no upload, no account, nothing stored.

**[Open the page](https://shakra000.github.io/shakra-web-scamcheck/)** — paste a message, or press one of the three examples (a fake traffic fine, a friend asking for a code, and a real bank alert that must stay calm).

## What it looks at

- **A request for a verification code** — the single most common way an account is stolen.
- **A link that copies a known name** but is not that company's real domain, a shortened link that hides where it goes, a link made of numbers, or a link with hidden lookalike letters.
- **A held parcel with a fee**, a **fine with a deadline**, a **prize you never entered**, a **relative with a new number who needs money**, a **loan or job offer** that is too good.
- **Pressure to act now**, and **a company name sent from an ordinary mobile number**.

For each sign the page says what it means in plain Arabic, and what to do. The top of the page gives five steps for the dangerous case: no link, no code, no money, call the organisation on its own number, delete and report.

## What it does not do

- **It is a guide, not a verdict.** It reads the text only: it cannot see who really sent it, whether a link still works, or what a link will show.
- **No check guarantees safety.** A dangerous message can carry none of these signs, and a real message can carry one.
- **It does not open the links** and does not send the message anywhere. Everything runs in the tab, and the page works offline once loaded.

## How it works

`docs/check.js` holds everything: normalising Arabic (diacritics, alef forms, Arabic digits), pulling the links and domains out of the text, then the sign rules. A red level needs one strong sign (a code request, a lookalike domain, a held parcel with a fee, a new number asking for money). Two medium signs, or one medium sign alone, gives the amber level. Small signs such as "dear customer" or shouting capitals are shown separately and never raise the alarm on their own — a real bank message uses them too.

## Tests

```bash
node tests/check.test.cjs      # 72 checks
```

The scam messages in the tests are shaped after campaigns documented in Lebanon in 2026: the fake traffic fines that the Internal Security Forces and Liban Post warned about, the OMT warning about messages carrying its name, and the WhatsApp code and takeover warnings from the ISF and from banks. Phone numbers and names inside them are made up. Half of the test file is ordinary messages — a real bank alert, a real courier update, a real transfer, a family group — and every one of them must stay out of the red level, because a false alarm costs more than a missed sign.

MIT licence.
