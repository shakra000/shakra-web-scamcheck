/* Shakra suspicious message checker - the page around the rules. */
(function () {
  "use strict";

  var msgEl = document.getElementById("msg");
  var senderEl = document.getElementById("sender");
  var verdictEl = document.getElementById("verdict");
  var markEl = document.getElementById("v-mark");
  var titleEl = document.getElementById("v-title");
  var subEl = document.getElementById("v-sub");
  var stepsEl = document.getElementById("steps");
  var stepsListEl = document.getElementById("steps-list");
  var signsEl = document.getElementById("signs");
  var quietEl = document.getElementById("quiet");
  var quietListEl = document.getElementById("quiet-list");

  var TEXT = {
    empty: {
      mark: "؟",
      title: "لسا ما في رسالة",
      sub: "الصق رسالة وبتبيّن النتيجة هون."
    },
    clear: {
      mark: "✓",
      title: "ما لقيت علامات معروفة",
      sub: "هاد مش معناه إنها آمنة: ما في فحص بيضمن. إذا فيها رابط أو طلب دفع، تحقّق من الجهة على رقمها الرسمي قبل ما تعمل أي شي."
    },
    careful: {
      mark: "!",
      title: "في علامات لازم تتأكد منها",
      sub: "ما في علامة خطر واضحة، بس في شغلات بتستاهل وقفة. ما تضغط رابط وما تدفع قبل ما تتحقّق من الجهة."
    },
    danger: {
      mark: "✕",
      title: "في علامات خطر واضحة",
      sub: "هالرسالة فيها علامات معروفة بالاحتيال. ما تضغط أي رابط فيها، وما تعطي أي رمز، وما تحوّل أي مبلغ."
    }
  };

  var STEPS = {
    danger: [
      "ما تضغط الرابط ولا تفتحه من الرسالة.",
      "ما تعطي أي رمز تحقق لأي حدا، ولا حتى لصاحبك أو قريبك.",
      "ما تحوّل ولا تدفع ولا تشارك صورة عن بطاقتك.",
      "اتصل بالجهة على رقمها الرسمي (اللي على بطاقتك أو موقعها) واسألها.",
      "امسح الرسالة، وإذا فيها رابط بلّغ الشركة اللي انتحلت اسمها."
    ],
    careful: [
      "وقّف: ما تضغط الرابط قبل ما تعرف وين بيروح.",
      "افتح تطبيق الجهة أو موقعها بنفسك، مش من الرابط.",
      "إذا طلبوا دفع أو بيانات، اتصل على الرقم الرسمي وتأكّد."
    ],
    clear: [
      "ما في شي تعمله هلق، بس خليك حذر: ما تعطي رمز ولا تدفع على رابط من رسالة."
    ]
  };

  function levelOf(result) {
    return result.level === "empty" ? "empty" : result.level;
  }

  function render(result) {
    var level = levelOf(result);
    var text = TEXT[level] || TEXT.empty;
    verdictEl.className = "verdict v-" + level;
    markEl.textContent = text.mark;
    titleEl.textContent = text.title;
    subEl.textContent = text.sub;

    var high = result.signs.filter(function (s) { return s.level === "high"; });
    var medium = result.signs.filter(function (s) { return s.level === "medium"; });
    var low = result.signs.filter(function (s) { return s.level === "low"; });
    var shown = high.concat(medium);

    stepsListEl.textContent = "";
    if (level === "danger" || level === "careful") {
      STEPS[level].forEach(function (line) {
        var li = document.createElement("li");
        li.textContent = line;
        stepsListEl.appendChild(li);
      });
      stepsEl.hidden = false;
    } else {
      stepsEl.hidden = true;
    }

    signsEl.textContent = "";
    shown.forEach(function (sign) {
      var card = document.createElement("article");
      card.className = "sign s-" + sign.level;

      var head = document.createElement("div");
      head.className = "sign-head";
      var chip = document.createElement("span");
      chip.className = "chip-level";
      chip.textContent = sign.level === "high" ? "خطر" : "انتبه";
      var h = document.createElement("h3");
      h.textContent = sign.title.ar;
      head.appendChild(chip);
      head.appendChild(h);
      card.appendChild(head);

      var en = document.createElement("p");
      en.className = "sign-en";
      en.textContent = sign.title.en;
      card.appendChild(en);

      var why = document.createElement("p");
      why.className = "sign-why";
      why.textContent = sign.why.ar;
      card.appendChild(why);

      var todo = document.createElement("p");
      todo.className = "sign-todo";
      var label = document.createElement("b");
      label.textContent = "شو تعمل: ";
      todo.appendChild(label);
      todo.appendChild(document.createTextNode(sign.todo.ar));
      card.appendChild(todo);

      signsEl.appendChild(card);
    });

    quietListEl.textContent = "";
    if (low.length) {
      low.forEach(function (sign) {
        var li = document.createElement("li");
        li.textContent = sign.title.ar + " — " + sign.why.ar;
        quietListEl.appendChild(li);
      });
      quietEl.hidden = false;
    } else {
      quietEl.hidden = true;
    }
  }

  var timer = null;
  function run() {
    if (timer) clearTimeout(timer);
    timer = setTimeout(function () {
      var result = ScamCheck.analyze(msgEl.value, { sender: senderEl.value });
      render(result);
    }, 120);
  }

  msgEl.addEventListener("input", run);
  senderEl.addEventListener("change", run);

  function fill(text, sender) {
    msgEl.value = text;
    senderEl.value = sender || "unknown";
    render(ScamCheck.analyze(msgEl.value, { sender: senderEl.value }));
  }

  document.getElementById("ex-fine").addEventListener("click", function () {
    fill("قوى الأمن الداخلي - هيئة إدارة السير: تم تسجيل مخالفة سرعة على المركبة المسجلة باسمكم بتاريخ 30-11-2026. الغرامة 1,200,000 ل.ل. في حال عدم تسوية هذه المخالفة قبل نهاية اليوم تُضاعف الغرامة تلقائياً. للدفع: https://isf-fines.top/pay/8837", "number");
  });

  document.getElementById("ex-friend").addEventListener("click", function () {
    fill("مرحبا، هذا رقمي الجديد. بعتلك كود بالغلط على واتساب، بتقدر تبعتلي ياه؟ ضروري بسرعة", "number");
  });

  document.getElementById("ex-real").addEventListener("click", function () {
    fill("عزيزنا العميل، تم خصم 50,000 ل.ل من حسابك في 28/12. رصيدك الحالي 1,200,000 ل.ل. لا تشارك هذا الرمز مع أحد.", "company");
  });

  document.getElementById("clear").addEventListener("click", function () {
    fill("", "unknown");
    msgEl.focus();
  });

  render(ScamCheck.analyze(""));
})();
