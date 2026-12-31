/* Checks for the suspicious message checker. Run: node tests/check.test.cjs

   The scam messages below are shaped after campaigns that were documented in
   Lebanon in 2026 (the fake speeding fines that the Internal Security Forces and
   Liban Post warned about, the OMT warning about messages carrying its name, and
   the WhatsApp code and takeover warnings from the ISF and from banks). Phone
   numbers and names inside them are made up.

   The ordinary messages are the ones that must stay calm: a real bank alert, a
   real courier update, a real transfer, a family group. A false alarm here costs
   more than a missed sign, so every one of these is a test. */
const C = require("../docs/check.js");

let checks = 0;
let failures = 0;

function ok(name, condition, extra) {
  checks += 1;
  if (!condition) {
    failures += 1;
    console.log("FAIL " + name + (extra === undefined ? "" : "  -> " + extra));
  }
}

function ids(result) {
  return result.signs.map(function (s) { return s.id; }).join(",");
}

/* ---------- the helpers ---------- */

ok("Arabic diacritics are ignored", C.normalize("مُخَالَفَة") === C.normalize("مخالفة"));
ok("alef forms are one letter", C.normalize("أحمد إبراهيم آدم") === C.normalize("احمد ابراهيم ادم"));
ok("ta marbuta reads as ha", C.normalize("جائزة") === C.normalize("جايزه"));
ok("Arabic digits become plain digits", C.normalize("٢٤ ساعة") === C.normalize("24 ساعه"));
ok("the domain of a link is found",
  C.domains("ادفع من https://omt-lb.top/pay/1")[0] === "omt-lb.top",
  C.domains("ادفع من https://omt-lb.top/pay/1")[0]);
ok("www is dropped from the domain",
  C.domains("https://www.blombank.com.lb/x")[0] === "blombank.com.lb");
ok("several links are all found", C.links("a https://a.com b http://b.net/c").length === 2);

/* ---------- scam messages: each must reach the red level ---------- */

const SCAMS = [
  {
    name: "fake speeding fine (ISF and Liban Post campaign, Nov 2026)",
    text: "قوى الأمن الداخلي - هيئة إدارة السير: تم تسجيل مخالفة سرعة على المركبة المسجلة باسمكم بتاريخ 30-11-2026. الغرامة 1,200,000 ل.ل. في حال عدم تسوية هذه المخالفة قبل نهاية اليوم تُضاعف الغرامة تلقائياً. للدفع: https://isf-fines.top/pay/8837",
    expect: ["fine_scare", "lookalike_link"]
  },
  {
    name: "fake OMT message about a held amount",
    text: "OMT LEBANON: لديكم مبلغ معلق بسبب مخالفة سرعة. سددوا 25$ عبر الرابط https://omt-lb.pay-now.click/x قبل 24 ساعة وإلا يلغى التحويل.",
    expect: ["lookalike_link", "odd_link"]
  },
  {
    name: "a friend's number asking for the code that just arrived",
    text: "مرحبا، هذا رقمي الجديد. بعتلك كود بالغلط على واتساب، بتقدر تبعتلي ياه؟ ضروري بسرعة",
    expect: ["code_share"]
  },
  {
    name: "a fake WhatsApp login alert",
    text: "WhatsApp: تم تسجيل دخول جديد لجهاز آخر. إذا ما كنت أنت، تحقق الآن: https://wa-verify.xyz/login",
    expect: ["whatsapp_takeover", "odd_link"]
  },
  {
    name: "bank phishing with a lookalike domain",
    text: "عزيزنا العميل، تم تعليق حسابك بسبب نشاط غير معتاد. لتأكيد هويتك أدخل رمز التحقق هنا: https://bankaudi-secure.top/verify",
    expect: ["lookalike_link"]
  },
  {
    name: "held parcel with a small fee",
    text: "شركة التوصيل: طردك محتجز في الجمارك. لاستلامه ادفع رسوم 3$ على الرابط https://lb-post.click/track/99213",
    expect: ["delivery_fee"]
  },
  {
    name: "a prize nobody entered for",
    text: "مبروك! ربحت جائزة 500$ من سحب المشتركين. لاستلام الجائزة ادفع رسوم التسليم 5$ واضغط https://claim-prize.online/win",
    expect: ["prize"]
  },
  {
    name: "a relative with a new number who needs money",
    text: "مرحبا أنا ابنك، غيرت رقمي. بحاجة 200$ ضروري، ابعتها على رقم 03xxxxxx عبر OMT.",
    expect: ["family_impersonation"]
  },
  {
    name: "a loan offer with a link",
    text: "قرض فوري بلا فوائد حتى 20,000$ من مؤسسة التمويل. سجل الآن: https://loan-fast.xyz/apply",
    expect: ["invest_offer"]
  },
  {
    name: "a job offer that pays a lot for nothing",
    text: "وظيفة عن بعد، راتب 800$ أسبوعياً، عمل من المنزل بلا خبرة. راسلنا على واتساب 71xxxxxx",
    expect: ["invest_offer"]
  },
  {
    name: "an unpaid bill behind a bare number link",
    text: "وزارة الطاقة: فاتورتك متأخرة. سدد خلال 24 ساعة عبر http://45.87.12.9/pay",
    expect: ["ip_link"]
  },
  {
    name: "a lookalike bank with hidden letters",
    text: "مصرفك: تحديث بيانات مطلوب. https://xn--blombank-9d.com/verify",
    expect: ["punycode_link"]
  },
  {
    name: "the line will be cut off",
    text: "خطك معرض للإيقاف خلال 48 ساعة بسبب عدم تحديث البيانات. حدّث عبر https://alfa-update.click/sim",
    expect: ["lookalike_link", "urgency"]
  },
  {
    name: "a bank asking for the code, from an ordinary number",
    text: "البنك: لأسباب أمنية، ارسل لنا رمز التحقق الذي وصلك الآن على هذا الرقم.",
    expect: ["code_share"],
    sender: "number"
  }
];

SCAMS.forEach(function (scam) {
  const result = C.analyze(scam.text, { sender: scam.sender });
  ok("scam reaches the red level: " + scam.name, result.level === "danger", result.level + " [" + ids(result) + "]");
  scam.expect.forEach(function (id) {
    ok("scam carries the sign " + id + ": " + scam.name, ids(result).indexOf(id) !== -1, ids(result));
  });
});

/* ---------- ordinary messages: none of these may reach the red level ---------- */

const NORMAL = [
  {
    name: "a bank telling you the code, and telling you not to share it",
    text: "رمز التحقق الخاص بك هو 483920. لا تشاركه مع أي أحد، ولا حتى مع من يقول إنه من البنك."
  },
  {
    name: "a debit alert with the balance",
    text: "عزيزنا العميل، تم خصم 50,000 ل.ل من حسابك في 28/12. رصيدك الحالي 1,200,000 ل.ل. لا تشارك هذا الرمز مع أحد."
  },
  {
    name: "a real courier update with no fee",
    text: "Liban Post: طلبك رقم LB123456 وصل إلى مركز التوزيع. التوصيل غداً بين 9 صباحاً و12 ظهراً. للاستفسار 01-123456."
  },
  {
    name: "a transfer that arrived",
    text: "OMT: استلمت حوالة بمبلغ 100$ من K. H. رقم الحوالة 88776655. للاستعلام اتصل على 1234."
  },
  {
    name: "a mobile balance message",
    text: "رصيدك الحالي 5.2$ صالح حتى 05/01/2027. للتعبئة اطلب *111#. شكراً لاستخدامك شبكتنا."
  },
  {
    name: "a school notice",
    text: "أهلاً، غداً المدرسة مقفلة بسبب الثلج. الدروس بترجع الخميس. الرجاء عدم إرسال الأولاد."
  },
  {
    name: "a doctor appointment",
    text: "موعدك مع الدكتور يوم الثلاثاء 11:30 في العيادة. للتأكيد أجب بنعم، وللتأجيل اتصل 01-555555."
  },
  {
    name: "a friend making plans",
    text: "مرحبا، بتحب نتقابل عالقهوة بعد الدوام؟ في محل جديد قرب الدوار."
  },
  {
    name: "a shop promotion with its own real domain",
    text: "تخفيضات نهاية السنة على موقعنا https://www.libancart.com/offers — التوصيل مجاني فوق 50$."
  },
  {
    name: "a real bank statement link",
    text: "كشف حسابك لشهر تشرين الثاني جاهز على تطبيقنا. للاطلاع: https://www.blombank.com.lb/estatement"
  },
  {
    name: "a family group invite",
    text: "أضفتك على مجموعة العائلة، شوف الرابط https://chat.whatsapp.com/ABC123 وتعال بكرا عالغدا."
  },
  {
    name: "a real tracking link from the courier's own site",
    text: "Liban Post: طلبك في الطريق. تتبع على https://www.libanpost.com/en/track/LB123456"
  },
  {
    name: "a fine notice with no payment and no link",
    text: "عزيزنا المواطن، لديكم مخالفة سير مسجلة بتاريخ 12/11. للمراجعة يرجى الحضور إلى مركز الشرطة المختص."
  },
  {
    name: "a work message from a colleague",
    text: "الاجتماع تأجل للساعة 3. بتبعتلك الملفات على الإيميل قبل الظهر."
  }
];

NORMAL.forEach(function (item) {
  const result = C.analyze(item.text);
  ok("ordinary message stays out of the red: " + item.name, result.level !== "danger",
    result.level + " [" + ids(result) + "]");
});

/* ---------- the levels themselves ---------- */

const empty = C.analyze("");
ok("an empty box is neither safe nor dangerous", empty.level === "empty", empty.level);

const quiet = C.analyze("عزيزنا العميل، رصيدك 10$.");
ok("a general greeting alone stays calm", quiet.level === "clear", quiet.level + " [" + ids(quiet) + "]");

const careful = C.analyze("شوف هالصورة من العرس: https://bit.ly/abc123");
ok("one medium sign is amber, not red", careful.level === "careful", careful.level + " [" + ids(careful) + "]");

const heavy = C.analyze("ارسل لنا رمز التحقق الآن على هذا الرقم");
ok("a code request on its own is red", heavy.level === "danger", heavy.level + " [" + ids(heavy) + "]");

/* The sender the person picks matters: the same words from a company name are
   calmer than from an ordinary number. */
const fromCompany = C.analyze("البنك: تم تحديث شروط الحساب، راجع التطبيق.", { sender: "company" });
const fromNumber = C.analyze("البنك: تم تحديث شروط الحساب، راجع التطبيق.", { sender: "number" });
ok("a bank message from a company name stays calm", fromCompany.level === "clear", fromCompany.level + " [" + ids(fromCompany) + "]");
ok("the same words from an ordinary number are a warning", fromNumber.level === "danger", fromNumber.level + " [" + ids(fromNumber) + "]");

/* Signs carry the words a person needs, in both languages. */
const sample = C.analyze(SCAMS[0].text);
sample.signs.forEach(function (sign) {
  ok("sign " + sign.id + " has an Arabic title", !!(sign.title && sign.title.ar));
  ok("sign " + sign.id + " says what it means", !!(sign.why && sign.why.ar));
  ok("sign " + sign.id + " says what to do", !!(sign.todo && sign.todo.ar));
});

/* A very long message must not break the checker. */
const long = C.analyze(new Array(400).join("كلمة ") + "ارسل لي رمز التحقق");
ok("a long message still works", long.level === "danger", long.level);

console.log((failures === 0 ? "ok" : "FAILED") + ": " + (checks - failures) + "/" + checks + " checks pass");
process.exit(failures === 0 ? 0 : 1);
