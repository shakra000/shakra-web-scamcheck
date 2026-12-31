/* Shakra suspicious message checker - the rules.
   Everything here reads the text of one message and says which danger signs it
   contains. It never says "this is a scam": a real message can carry one sign,
   and a fake one can look perfect. */
var ScamCheck = (function () {
  "use strict";

  /* ---------------- text helpers ---------------- */

  function normalize(text) {
    return String(text == null ? "" : text)
      .replace(/[\u064B-\u0652\u0670\u0640]/g, "")   /* harakat and tatweel */
      .replace(/[\u0660-\u0669]/g, function (d) {     /* Arabic-Indic digits */
        return String.fromCharCode(d.charCodeAt(0) - 0x0660 + 48);
      })
      .replace(/[\u06F0-\u06F9]/g, function (d) {     /* Persian digits */
        return String.fromCharCode(d.charCodeAt(0) - 0x06F0 + 48);
      })
      .replace(/[أإآٱ]/g, "ا")
      .replace(/[ىي]/g, "ي")
      .replace(/ئ/g, "ي")
      .replace(/ؤ/g, "و")
      .replace(/ة/g, "ه")
      .replace(/\s+/g, " ")
      .toLowerCase()
      .trim();
  }

  function has(text, words) {
    for (var i = 0; i < words.length; i++) {
      if (text.indexOf(normalize(words[i])) !== -1) return true;
    }
    return false;
  }

  /* True when one of the first words appears within `gap` characters of one of
     the second words, in either order. */
  function near(text, first, second, gap) {
    var span = typeof gap === "number" ? gap : 40;
    for (var i = 0; i < first.length; i++) {
      var a = normalize(first[i]);
      var at = text.indexOf(a);
      while (at !== -1) {
        var windowStart = Math.max(0, at - span);
        var windowEnd = Math.min(text.length, at + a.length + span);
        var window = text.slice(windowStart, windowEnd);
        for (var j = 0; j < second.length; j++) {
          if (window.indexOf(normalize(second[j])) !== -1) return true;
        }
        at = text.indexOf(a, at + 1);
      }
    }
    return false;
  }

  var LINK_RE = /(https?:\/\/[^\s<>"']+|www\.[^\s<>"']+|\b[a-z0-9][a-z0-9-]*(?:\.[a-z0-9-]+)+\.[a-z]{2,6}\b(?:\/[^\s<>"']*)?)/gi;

  function links(text) {
    var found = [];
    var match;
    LINK_RE.lastIndex = 0;
    while ((match = LINK_RE.exec(String(text || ""))) !== null) {
      found.push(match[0]);
    }
    return found;
  }

  function domainOf(link) {
    var clean = String(link).replace(/^https?:\/\//i, "").replace(/^www\./i, "");
    return clean.split(/[/?#]/)[0].toLowerCase();
  }

  function domains(text) {
    return links(text).map(domainOf);
  }

  /* ---------------- known real places ---------------- */

  var BRANDS = [
    { token: "omt", names: ["omt"], real: ["omt.com.lb"] },
    { token: "libanpost", names: ["libanpost", "liban post"], real: ["libanpost.com"] },
    { token: "isf", names: ["isf", "قوى الامن", "قوى الأمن"], real: ["isf.gov.lb"] },
    { token: "nfa", names: ["nfa", "النافعه", "النافعة"], real: ["nfa.gov.lb"] },
    { token: "alfa", names: ["alfa", "الفا"], real: ["alfa.com.lb"] },
    { token: "touch", names: ["touch"], real: ["touch.com.lb"] },
    { token: "mtc", names: ["mtc"], real: ["mtc.com.lb"] },
    { token: "blom", names: ["blom", "بلوم"], real: ["blombank.com", "blom.com"] },
    { token: "bankaudi", names: ["bank audi", "audi bank", "بنك عوده", "بنك عودة"], real: ["bankaudi.com.lb", "bankaudi.com"] },
    { token: "byblos", names: ["byblos", "بيبلوس"], real: ["byblosbank.com", "byblosbank.com.lb"] },
    { token: "lgb", names: ["lgb"], real: ["lgbbank.com"] },
    { token: "creditlibanais", names: ["credit libanais"], real: ["creditlibanais.com.lb"] },
    { token: "fransabank", names: ["fransabank"], real: ["fransabank.com"] },
    { token: "sgb", names: ["sgb"], real: ["sgb.com.lb"] },
    { token: "whatsapp", names: ["whatsapp", "واتساب"], real: ["whatsapp.com", "wa.me"] },
    { token: "meta", names: ["meta", "ميتا"], real: ["meta.com", "facebook.com"] },
    { token: "instagram", names: ["instagram", "انستغرام"], real: ["instagram.com"] }
  ];

  var ODD_TLDS = ["top", "xyz", "click", "shop", "site", "online", "buzz", "icu", "cam",
    "cyou", "monster", "lol", "quest", "sbs", "cf", "tk", "ml", "ga", "gq", "rest", "link",
    "live", "store", "info", "biz", "work", "support", "help"];

  var SHORTENERS = ["bit.ly", "tinyurl.com", "t.co", "cutt.ly", "rebrand.ly", "is.gd",
    "ow.ly", "rb.gy", "tiny.cc", "adf.ly", "s.id", "bit.do", "t.ly", "clck.ru", "v.gd",
    "shorturl.at", "shorte.st", "linktr.ee", "l.ead.me", "bl.ink", "x.co"];

  /* ---------------- the rules ---------------- */

  var ASK = ["ارسل", "ابعث", "ابعت", "بعتلي", "بعتلي", "عطني", "اعطني", "خبرني", "قول لي",
    "زودني", "شارك", "بعت", "send", "share", "give me", "forward", "tell me", "reply with"];

  var NEGATION = ["لا تشارك", "لا تعطي", "لا ترسل", "ما تشارك", "ما تعطي", "ما ترسل",
    "لا تفصح", "لا تخبر", "never share", "do not share", "don't share", "do not give",
    "never give", "لا تعطيه", "لا تعطي احد"];

  var CODE_WORDS = ["رمز", "كود", "code", "otp", "pin", "password", "كلمه السر", "كلمة السر",
    "الرمز السري", "رمز التحقق", "verification code"];

  var MONEY = ["حواله", "حولة", "تحويل", "حو ل", "دفع", "ادفع", "رسوم", "مبلغ", "دولار",
    "ليره", "دينار", "payment", "pay", "transfer", "fee", "fees"];

  var URGENCY = ["خلال 24 ساعه", "خلال 48 ساعه", "خلال ساعتين", "خلال ساعات", "اخر تحذير",
    "تحذير اخير", "فورا", "حالا", "اليوم قبل", "قبل نهايه اليوم", "سيتم اغلاق", "سيتم حجب",
    "سيتم ايقاف", "سيتم تعليق", "سيتم الغاء", "سيتم تجميد", "منع التصرف", "مضاعفه الغرامه",
    "within 24 hours", "within 48 hours", "immediately", "urgent", "final warning",
    "will be closed", "will be suspended", "will be blocked", "last warning", "act now"];

  var TARGETS = ["حساب", "حسابك", "بطاقه", "بطاقتك", "اشتراك", "رخصه", "سياره", "مركبه",
    "قرض", "غرامه", "مخالفه", "شريحه", "خطك", "account", "card", "subscription", "licence",
    "license", "fine", "penalty", "loan", "sim"];

  var PRIZE = ["ربحت", "فزت", "كسبت", "مبروك", "جايره", "جايزه", "هديه", "جوايز", "سحب",
    "you have won", "you won", "congratulations", "prize", "lottery", "giveaway", "claim your"];

  var DELIVERY = ["طرد", "طردك", "شحنه", "شحنتك", "بريد", "بريدك", "توصيل", "package",
    "parcel", "shipment", "delivery", "courier", "customs", "جمارك", "جمركيه"];

  var TAKE_OVER = ["واتساب", "whatsapp", "تلغرام", "telegram", "انستغرام", "instagram",
    "فيسبوك", "facebook", "تسجيل الدخول", "login", "log in", "دخول جديد", "new login",
    "web.whatsapp", "واتساب ويب"];

  var INVEST = ["قرض", "تمويل", "وظيفه", "عمل من المنزل", "ربح يومي", "دخل اضافي",
    "ارباح مضمونه", "استثمار", "عملات رقميه", "بيتكوين", "usdt", "عملة رقمية", "تداول",
    "loan", "investment", "guaranteed profit", "work from home", "daily profit", "crypto"];

  var PERSONAL_PAY = ["على الرقم", "على رقم", "على الواتساب", "على واتساب", "ويش", "wish",
    "omt", "western union", "ويسترن يونيون", "moneygram", "بايبال", "paypal"];

  var GREETING = ["عزيزنا العميل", "عزيزي العميل", "عميلنا العزيز", "عزيزي المستخدم",
    "عزيزي الزبون", "صاحب الحساب", "dear customer", "dear client", "dear user", "valued customer"];

  function negatedAround(text, at) {
    var start = Math.max(0, at - 30);
    var slice = text.slice(start, at + 20);
    for (var i = 0; i < NEGATION.length; i++) {
      if (slice.indexOf(normalize(NEGATION[i])) !== -1) return true;
    }
    return false;
  }

  function asksForCode(text) {
    for (var i = 0; i < ASK.length; i++) {
      var ask = normalize(ASK[i]);
      var at = text.indexOf(ask);
      while (at !== -1) {
        var windowEnd = Math.min(text.length, at + ask.length + 45);
        var window = text.slice(Math.max(0, at - 20), windowEnd);
        for (var j = 0; j < CODE_WORDS.length; j++) {
          if (window.indexOf(normalize(CODE_WORDS[j])) !== -1) {
            if (!negatedAround(text, at)) return true;
          }
        }
        at = text.indexOf(ask, at + 1);
      }
    }
    /* "what is the code?" and "your code please" */
    if (near(text, ["الرمز", "الكود", "code"], ["من فضلك", "please", "بسرعه", "quick"], 25)) {
      if (!has(text, NEGATION)) return true;
    }
    return false;
  }

  var RULES = [
    {
      id: "code_share",
      level: "high",
      title: { ar: "فيها طلب رمز تحقق", en: "It asks for a verification code" },
      why: {
        ar: "الرمز اللي بيوصلك بالرسالة هو مفتاح حسابك. ولا بنك ولا شركة ولا موظف بيطلبوا منك تقوله لحدا، ولا حتى «ابن عمك» أو صاحبك.",
        en: "The code that arrives by message is the key to your account. No bank, company or employee will ever ask you for it, not even a friend or a relative."
      },
      todo: {
        ar: "ما تعطي الرمز لأي حدا. إذا الرسالة من صاحبك، اتصل فيه بصوتك: حسابه يمكن يكون مسروق.",
        en: "Do not give the code to anyone. If it looks like a friend, call them: their account may be taken over."
      },
      find: function (text) { return asksForCode(text); }
    },
    {
      id: "whatsapp_takeover",
      level: "high",
      title: { ar: "بتدّعي إنها عن واتساب أو تسجيل دخول", en: "It claims to be about WhatsApp or a login" },
      why: {
        ar: "أشهر طريقة لسرقة واتساب: رسالة بتقول إنه في تسجيل دخول جديد أو إنه لازم تتأكد، وبعدها بيطلبوا الرمز اللي وصلك.",
        en: "The most common way a WhatsApp account is stolen: a message about a new login or a check, and then a request for the code you received."
      },
      todo: {
        ar: "ما تضغط الرابط. افتح واتساب من التطبيق نفسه وشوف الأجهزة المرتبطة، وشيل أي جهاز ما بتعرفه.",
        en: "Do not tap the link. Open WhatsApp itself, check linked devices, and remove any device you do not know."
      },
      find: function (text) {
        var login = ["تسجيل الدخول", "login", "log in", "دخول جديد", "new login", "جهاز جديد",
          "new device", "web.whatsapp", "واتساب ويب", "ربط الجهاز", "linked device"];
        return has(text, TAKE_OVER) && (near(text, TAKE_OVER, CODE_WORDS, 60) || has(text, login));
      }
    },
    {
      id: "lookalike_link",
      level: "high",
      title: { ar: "فيها رابط بيشبه اسم شركة معروفة بس مش موقعها", en: "A link that copies a known name but is not its real site" },
      why: {
        ar: "الرابط بيحمل اسم البنك أو الشركة بس النهاية تبعه مش نهايتهم الحقيقية. هيك بيصطادوا الناس: الاسم بيطمّن، والموقع بياخد بياناتك.",
        en: "The link carries a bank or company name, but its ending is not their real one. That is the trick: the name reassures you, the site collects your details."
      },
      todo: {
        ar: "ما تفتحه. اكتب اسم الشركة بنفسك بمحرك البحث أو افتح تطبيقها الرسمي.",
        en: "Do not open it. Type the company name yourself into a search engine, or open its official app."
      },
      find: function (text, ctx) {
        for (var i = 0; i < ctx.domains.length; i++) {
          var dom = ctx.domains[i];
          for (var b = 0; b < BRANDS.length; b++) {
            var brand = BRANDS[b];
            var real = brand.real;
            var isReal = real.some(function (r) {
              var names = [r, r + ".lb"];
              return names.some(function (name) {
                return dom === name || dom === "www." + name || dom.slice(-(name.length + 1)) === "." + name;
              });
            });
            if (isReal) continue;
            var hit = brand.token.length <= 3
              ? new RegExp("(^|[^a-z])" + brand.token + "([^a-z]|$)").test(dom)
              : dom.indexOf(brand.token) !== -1;
            if (hit) return true;
          }
        }
        return false;
      }
    },
    {
      id: "short_link",
      level: "medium",
      title: { ar: "فيها رابط مختصر بيخبّي وين بيوصل", en: "A shortened link that hides where it goes" },
      why: {
        ar: "الروابط المختصرة بتخفي العنوان الحقيقي، فما بتعرف إذا بتروح على موقع بنك أو على صفحة بتاخد كلمة سرّك.",
        en: "A short link hides the real address, so you cannot tell whether it goes to a bank or to a page that collects your password."
      },
      todo: {
        ar: "ما تضغطه من الرسالة. إذا لازم، افتح موقع الشركة بنفسك.",
        en: "Do not tap it from the message. Open the company's site yourself instead."
      },
      find: function (text, ctx) {
        for (var i = 0; i < ctx.domains.length; i++) {
          if (SHORTENERS.indexOf(ctx.domains[i]) !== -1) return true;
        }
        return false;
      }
    },
    {
      id: "odd_link",
      level: "medium",
      title: { ar: "الرابط على نهاية غريبة", en: "The link ends in an unusual way" },
      why: {
        ar: "البنوك والمؤسسات الرسمية بتستعمل نهايات معروفة (com.lb أو gov.lb). النهايات الرخيصة متل top و xyz و click بيستعملوها كتير بالاحتيال لأنها بتنشرى ببلاش.",
        en: "Banks and official bodies use known endings (com.lb, gov.lb). Cheap endings like top, xyz or click are common in scams because anyone can buy them."
      },
      todo: {
        ar: "ما تعتمد على الرابط. تحقّق من الرقم أو التطبيق الرسمي.",
        en: "Do not rely on the link. Check through the official number or app."
      },
      find: function (text, ctx) {
        for (var i = 0; i < ctx.domains.length; i++) {
          var parts = ctx.domains[i].split(".");
          var tld = parts[parts.length - 1];
          if (ODD_TLDS.indexOf(tld) !== -1) return true;
        }
        return false;
      }
    },
    {
      id: "ip_link",
      level: "high",
      title: { ar: "فيها رابط بأرقام بس، بلا اسم موقع", en: "A link made of numbers instead of a site name" },
      why: {
        ar: "رابط متل 192.168.1.5 أو 45.12.9.3 هو عنوان جهاز، مش موقع شركة. الشركات الحقيقية ما بتبعت هيك روابط.",
        en: "A link like 192.168.1.5 is a machine address, not a company site. Real companies do not send those."
      },
      todo: {
        ar: "ما تفتحه أبداً.",
        en: "Do not open it at all."
      },
      find: function (text) {
        return /https?:\/\/(?:\d{1,3}\.){3}\d{1,3}/i.test(String(text || ""));
      }
    },
    {
      id: "punycode_link",
      level: "high",
      title: { ar: "فيها رابط بحروف مخفية", en: "A link with hidden letters" },
      why: {
        ar: "في حروف عربية أو روسية بتشبه الحروف الإنجليزية. المحتال بيستعملها ليطلع الرابط شكله متل موقع البنك، وهو مش هو.",
        en: "Some Arabic or Cyrillic letters look exactly like Latin ones. Scammers use them so a link looks like the bank's site when it is not."
      },
      todo: {
        ar: "ما تفتحه. اكتب الموقع بنفسك.",
        en: "Do not open it. Type the site yourself."
      },
      find: function (text, ctx) {
        for (var i = 0; i < ctx.domains.length; i++) {
          if (ctx.domains[i].indexOf("xn--") === 0 || ctx.domains[i].indexOf(".xn--") !== -1) return true;
        }
        return false;
      }
    },
    {
      id: "delivery_fee",
      level: "high",
      title: { ar: "طرد محتجز وبدها رسوم", en: "A held parcel and a fee to pay" },
      why: {
        ar: "أشهر رسالة احتيال بالعالم: «طردك محتجز، ادفع رسوم صغيرة». المبلغ صغير فالناس بتدفع، وبعدها بياخدوا بيانات البطاقة.",
        en: "One of the most common scams anywhere: \"your parcel is held, pay a small fee\". The amount is small, people pay, and the card details are taken."
      },
      todo: {
        ar: "تحقّق من رقم التتبع على موقع شركة التوصيل الرسمي. إذا ما عندك طرد منتظر، فهي احتيال.",
        en: "Check the tracking number on the courier's own site. If you are not expecting a parcel, it is a scam."
      },
      find: function (text) {
        return has(text, DELIVERY) && has(text, MONEY) &&
          (has(text, ["محتجز", "معلق", "ممنوع", "ادفع", "دفع", "رسوم", "held", "pay", "fee", "customs", "جمارك"]));
      }
    },
    {
      id: "fine_scare",
      level: "high",
      title: { ar: "مخالفة أو غرامة مع مهلة", en: "A fine or penalty with a deadline" },
      why: {
        ar: "رسائل بتدّعي إنها من قوى الأمن أو ليبان بوست وبتقول إنه في مخالفة سير ولازم تدفعها اليوم. الأجهزة الرسمية حذّرت إنها مزيفة وإنه ما في دفع إلكتروني للغرامات.",
        en: "Messages pretending to be from the police or Liban Post about a traffic fine that must be paid today. The authorities have warned that these are fake and that fines cannot be paid online."
      },
      todo: {
        ar: "ما تدفع وما تضغط الرابط. تحقّق من مخالفاتك على الموقع الرسمي أو من مركز الشرطة.",
        en: "Do not pay and do not tap the link. Check any fine on the official site or at a police station."
      },
      find: function (text) {
        return has(text, ["مخالفه", "غرامه", "مخالفات", "fine", "penalty", "speeding"]) &&
          has(text, ["سياره", "مركبه", "رخصه", "plate", "vehicle", "car"]) &&
          (has(text, URGENCY) || has(text, MONEY) || has(text, ["رابط", "link", "اضغط", "click"]));
      }
    },
    {
      id: "prize",
      level: "high",
      title: { ar: "جائزة أو ربح ما شاركت فيه", en: "A prize you never entered for" },
      why: {
        ar: "ما في جائزة بتيجي بلا مشاركة. الهدف من الرسالة إنك تضغط أو تدفع «رسوم تسليم».",
        en: "Prizes do not arrive unannounced. The point of the message is to make you tap or pay a \"release fee\"."
      },
      todo: {
        ar: "ما تشارك بأي مسابقة ما اشتركت فيها. امسح الرسالة.",
        en: "Do not take part in a draw you never entered. Delete the message."
      },
      find: function (text) {
        return has(text, PRIZE) && (has(text, MONEY) || has(text, ["رابط", "link", "اضغط", "click", "اتصل", "call"]));
      }
    },
    {
      id: "urgency",
      level: "medium",
      title: { ar: "ضغط بالوقت أو تهديد بإغلاق الحساب", en: "Time pressure or a threat to close your account" },
      why: {
        ar: "الاستعجال مقصود: بدهم تقرّر بسرعة بلا ما تسأل حد. البنك الحقيقي ما بيسكّر حسابك برسالة نصية.",
        en: "The rush is deliberate: they want you to act before you check. A real bank does not close your account by text message."
      },
      todo: {
        ar: "خد وقتك. اتصل بالرقم اللي على بطاقتك أو موقع البنك، مش بالرقم اللي بالرسالة.",
        en: "Take your time. Call the number on your card or the bank's site, never the number in the message."
      },
      find: function (text) {
        return has(text, URGENCY) && has(text, TARGETS);
      }
    },
    {
      id: "personal_payment",
      level: "medium",
      title: { ar: "طلب دفع على رقم أو حوالة شخصية", en: "A payment to a number or a personal transfer" },
      why: {
        ar: "المؤسسات ما بتقبض على رقم موبايل شخصي أو بحوالة باسم فرد. الحوالة الشخصية ما بترجع.",
        en: "Institutions do not collect money to a personal phone number or to an individual's transfer. That money does not come back."
      },
      todo: {
        ar: "ما تحوّل. اطلب فاتورة رسمية أو ادفع من التطبيق الرسمي.",
        en: "Do not send money. Ask for an official invoice or pay inside the official app."
      },
      find: function (text) {
        return has(text, PERSONAL_PAY) && has(text, MONEY) &&
          has(text, ["حوّل", "حول", "ابعث", "ارسل", "دفع", "pay", "send", "transfer"]);
      }
    },
    {
      id: "invest_offer",
      level: "high",
      title: { ar: "قرض أو وظيفة أو أرباح مضمونة", en: "A loan, a job, or guaranteed profit" },
      why: {
        ar: "«قرض بلا فوائد»، «ربح يومي من البيت»، «أرباح مضمونة»: ما في أرباح مضمونة، والطلب الحقيقي بيجي من جهة تعرفها وبتقدر تروح لعندها.",
        en: "\"Interest-free loan\", \"daily profit from home\", \"guaranteed returns\": nothing is guaranteed, and a real offer comes from a place you can walk into."
      },
      todo: {
        ar: "ما تدفع مقدّم ولا تشارك أوراقك. تحقّق من الجهة من مصادر مستقلة.",
        en: "Do not pay a deposit and do not share your documents. Check the organisation independently."
      },
      find: function (text, ctx) {
        var tooGood = ["بلا فوائد", "ارباح مضمونه", "ربح يومي", "دخل اضافي", "بلا خبره",
          "مضمونه", "guaranteed", "no experience", "daily profit", "risk free"];
        var toYou = ["راسل", "اتصل", "تواصل", "ارسل", "contact", "call", "send", "whatsapp", "واتساب", "تلغرام", "telegram"];
        var badLink = ctx.domains.some(function (dom) {
          if (SHORTENERS.indexOf(dom) !== -1) return true;
          var tld = dom.split(".").pop();
          return ODD_TLDS.indexOf(tld) !== -1 || /^\d{1,3}(\.\d{1,3}){3}$/.test(dom);
        });
        return has(text, INVEST) && (has(text, tooGood) || (has(text, toYou) && has(text, ["رقم", "واتساب", "whatsapp", "تلغرام", "telegram"])) || badLink);
      }
    },
    {
      id: "sender_mismatch",
      level: "high",
      title: { ar: "من رقم عادي، بس بتدّعي إنها من شركة أو مؤسسة", en: "From an ordinary number, claiming to be a company" },
      why: {
        ar: "البنوك والشركات بتبعت من أسماء مرسلة معروفة، مش من رقم موبايل عادي. الرقم العادي سهل ينتحل.",
        en: "Banks and companies send from known sender names, not from an ordinary mobile number, which anyone can fake."
      },
      todo: {
        ar: "ما ترد على الرقم. اتصل بالجهة على رقمها الرسمي.",
        en: "Do not reply to the number. Call the organisation on its official number."
      },
      find: function (text, ctx) {
        if (ctx.sender !== "number") return false;
        var official = ["البنك", "المصرف", "بنك", "شركه", "مؤسسه", "وزاره", "هيئه", "دائره",
          "bank", "company", "ministry", "authority"];
        if (has(text, official)) return true;
        /* A company name at the very start is how an official sender presents
           itself; the same word in the middle of a chat is not a claim. */
        for (var b = 0; b < BRANDS.length; b++) {
          for (var n = 0; n < BRANDS[b].names.length; n++) {
            var at = text.indexOf(normalize(BRANDS[b].names[n]));
            if (at !== -1 && at < 40) return true;
          }
        }
        return false;
      }
    },
    {
      id: "family_impersonation",
      level: "high",
      title: { ar: "«أنا قريبك، غيرت رقمي» وطلب مبلغ", en: "\"I am your relative, this is my new number\" and a request for money" },
      why: {
        ar: "أشهر احتيال على واتساب: رسالة من رقم غريب بتدّعي إنها من ابنك أو أخوك أو صاحبك، وبعدها طلب مبلغ بسرعة وبسرّية.",
        en: "The most common WhatsApp scam: a message from an unknown number claiming to be your son, brother or friend, then a quick request for money."
      },
      todo: {
        ar: "اتصل بالقريب على رقمه القديم اللي عندك، واسأله. ما تحوّل ولا دولار قبل ما تسمع صوته.",
        en: "Call the relative on the number you already have and ask. Do not send money before you hear their voice."
      },
      find: function (text) {
        var newNumber = ["رقمي الجديد", "غيرت رقمي", "هذا رقمي", "رقم جديد", "new number", "changed my number", "this is my new"];
        var moneyAsk = ["مبلغ", "دولار", "ليره", "حواله", "حوّل", "حول", "ابعث", "ارسل", "بحاجه", "محتاج", "ضروري", "money", "send", "need", "urgent"];
        return has(text, newNumber) && has(text, moneyAsk);
      }
    },
    {
      id: "generic_greeting",
      level: "low",
      title: { ar: "بداية عامة بلا اسمك", en: "A general opening without your name" },
      why: {
        ar: "«عزيزنا العميل» بلا اسمك علامة صغيرة، بس البنوك كمان بتستعملها. لحالها ما بتعني شي.",
        en: "\"Dear customer\" without your name is a small sign, but banks use it too. On its own it means nothing."
      },
      todo: {
        ar: "ما تعتمد عليها لحالها. شوف باقي العلامات.",
        en: "Do not judge by this alone. Look at the other signs."
      },
      find: function (text) { return has(text, GREETING); }
    },
    {
      id: "shouty",
      level: "low",
      title: { ar: "كتابة كلها عالية أو إيموجي كتير", en: "Shouting capitals or too many emojis" },
      why: {
        ar: "الرسائل الرسمية بتكتب بهدوء. الحروف الكبيرة والإيموجي هدفها لفت نظرك بسرعة.",
        en: "Official messages are calm. Capitals and emojis are there to grab you fast."
      },
      todo: {
        ar: "ما تعتمد عليها لحالها.",
        en: "Do not judge by this alone."
      },
      find: function (text, ctx, raw) {
        var letters = String(raw || "").replace(/[^A-Za-z]/g, "");
        var caps = String(raw || "").replace(/[^A-Z]/g, "");
        if (letters.length > 24 && caps.length / letters.length > 0.6) return true;
        var emojis = String(raw || "").match(/[\u{1F300}-\u{1FAFF}\u{2600}-\u{27BF}]/gu);
        return !!(emojis && emojis.length >= 4);
      }
    }
  ];

  var LEVEL_WEIGHT = { high: 3, medium: 2, low: 1 };

  /* ---------------- the verdict ---------------- */

  function analyze(raw, options) {
    var opts = options || {};
    var text = normalize(raw);
    var ctx = {
      sender: opts.sender || "unknown",
      domains: domains(raw),
      links: links(raw)
    };
    var found = [];
    for (var i = 0; i < RULES.length; i++) {
      var rule = RULES[i];
      var hit = false;
      try {
        hit = !!rule.find(text, ctx, raw);
      } catch (e) {
        hit = false;
      }
      if (hit) {
        found.push({
          id: rule.id,
          level: rule.level,
          title: rule.title,
          why: rule.why,
          todo: rule.todo
        });
      }
    }

    var highs = found.filter(function (f) { return f.level === "high"; }).length;
    var mediums = found.filter(function (f) { return f.level === "medium"; }).length;
    var score = found.reduce(function (sum, f) { return sum + LEVEL_WEIGHT[f.level]; }, 0);

    var level = "clear";
    if (highs > 0) level = "danger";
    else if (mediums >= 2 || (mediums === 1 && score >= 3)) level = "careful";
    else if (mediums === 1) level = "careful";

    if (!text.trim()) level = "empty";

    return {
      level: level,
      score: score,
      signs: found.sort(function (a, b) { return LEVEL_WEIGHT[b.level] - LEVEL_WEIGHT[a.level]; }),
      domains: ctx.domains,
      links: ctx.links
    };
  }

  return {
    normalize: normalize,
    links: links,
    domains: domains,
    analyze: analyze,
    rules: RULES,
    brands: BRANDS
  };
})();

if (typeof module === "object" && module.exports) module.exports = ScamCheck;
if (typeof window !== "undefined") window.ScamCheck = ScamCheck;
