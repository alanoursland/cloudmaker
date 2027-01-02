// The preview runs entirely in the page. It never connects to a vault.
const preview = document.querySelector(".window");
const play = preview.querySelector(".demo-play");
const label = play.querySelector("span");
const statusLine = preview.querySelector("#demo-status");
const source = preview.querySelector("#demo-source");
const result = preview.querySelector("#demo-result");
const log = preview.querySelector("#demo-log");
const version = result.cloneNode(true);
version.removeAttribute("id");
version.querySelector("span").textContent = "best.v2.json";
version.hidden = true;
result.after(version);
let demoTimer;

const demoSteps = [
  ["Colab reads scores.csv from IN", source],
  ["Colab finds the best run (model-b)", source],
  ["Colab writes best.json to OUT", result],
  ["A second save creates best.v2.json", version],
  ["Both versions are in OUT on your computer"]
];

function showStep(index) {
  const [message, active] = demoSteps[index];
  source.classList.toggle("active", active === source);
  result.classList.toggle("active", active === result);
  result.classList.toggle("waiting", index < 2);
  log.hidden = index >= 3;
  version.hidden = index < 3;
  version.classList.toggle("active", active === version);
  statusLine.textContent = message;
  if (index < demoSteps.length - 1) {
    demoTimer = setTimeout(() => showStep(index + 1), 1500);
  } else {
    preview.classList.remove("playing");
    label.textContent = "Replay";
  }
}

play.hidden = false;
play.addEventListener("click", () => {
  if (preview.classList.toggle("playing")) {
    preview.scrollIntoView({ block: "nearest" });
    label.textContent = "Skip demo";
    showStep(0);
  } else {
    clearTimeout(demoTimer);
    showStep(demoSteps.length - 1);
  }
});

// Reveal the troubleshooting answer for links from the connection step.
function openLinkedAnswer() {
  const target = document.getElementById(location.hash.slice(1));
  if (target instanceof HTMLDetailsElement) target.open = true;
}
window.addEventListener("hashchange", openLinkedAnswer);
openLinkedAnswer();

for (const snippet of document.querySelectorAll(".snippet")) {
  const code = snippet.querySelector("code");
  const button = document.createElement("button");
  button.type = "button";
  button.setAttribute("aria-live", "polite");
  button.innerHTML = '<svg class="icon"><use href="#copy"/></svg>Copy';
  snippet.firstElementChild.append(button);
  let feedbackTimer;

  button.addEventListener("click", async () => {
    clearTimeout(feedbackTimer);
    try {
      await navigator.clipboard.writeText(code.textContent);
      button.innerHTML = '<svg class="icon"><use href="#check"/></svg>Copied';
    } catch {
      const range = document.createRange();
      range.selectNodeContents(code);
      const selection = window.getSelection();
      selection.removeAllRanges();
      selection.addRange(range);
      button.textContent = /Mac/.test(navigator.platform) ? "Press ⌘C" : "Press Ctrl+C";
    }
    feedbackTimer = setTimeout(() => {
      button.innerHTML = '<svg class="icon"><use href="#copy"/></svg>Copy';
    }, 2600);
  });
}
