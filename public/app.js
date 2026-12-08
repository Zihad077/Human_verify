const API = "https://stop-bots.vercel.app";
const SITE_KEY = "hg_public_v1";

document.querySelectorAll("[data-copy]").forEach(button => {
  button.addEventListener("click", async () => {
    const value = document.getElementById(button.dataset.copy)?.textContent?.trim() || "";
    await copyText(value, button);
  });
});
document.querySelectorAll("[data-text]").forEach(button => {
  button.addEventListener("click", () => copyText(button.dataset.text, button));
});
async function copyText(value, button) {
  const old = button.textContent;
  try {
    await navigator.clipboard.writeText(value);
    button.textContent = "কপি হয়েছে ✓";
  } catch {
    const input = document.createElement("textarea");
    input.value = value; document.body.appendChild(input); input.select();
    document.execCommand("copy"); input.remove();
    button.textContent = "কপি হয়েছে ✓";
  }
  setTimeout(() => button.textContent = old, 1600);
}

const question = document.getElementById("demoQuestion");
const optionsBox = document.getElementById("demoOptions");
const message = document.getElementById("demoMessage");
const status = document.getElementById("demoStatus");
const categorySelect = document.getElementById("challengeCategory");
const difficultySelect = document.getElementById("challengeDifficulty");
const meta = document.getElementById("demoMeta");
const start = document.getElementById("startDemo");
let currentChallenge = null;
let selected = null;

async function sha256(text) {
  const data = new TextEncoder().encode(text);
  return new Uint8Array(await crypto.subtle.digest("SHA-256", data));
}
async function findNonce(seed, bits) {
  for (let nonce = 0; nonce < 2000000; nonce++) {
    const hash = await sha256(`${seed}:${nonce}`);
    let zeroBits = 0;
    for (const byte of hash) {
      if (byte === 0) zeroBits += 8;
      else { zeroBits += Math.clz32(byte) - 24; break; }
      if (zeroBits >= bits) break;
    }
    if (zeroBits >= bits) return String(nonce);
  }
  throw new Error("Proof-of-work timed out. Try again.");
}
async function post(path, body) {
  const response = await fetch(`${API}${path}`, {
    method: "POST",
    headers: { "Content-Type": "application/json", "x-hg-site-key": SITE_KEY },
    body: JSON.stringify(body)
  });
  const data = await response.json();
  if (!response.ok) throw new Error(data.message || data.error || "API request failed");
  return data;
}
start.addEventListener("click", async () => {
  if (currentChallenge) return finishDemo();
  start.disabled = true;
  message.textContent = "API থেকে প্রশ্ন আনা হচ্ছে…";
  status.textContent = "Loading";
  optionsBox.innerHTML = "";
  try {
    currentChallenge = await post("/api/v1/challenge", { category: categorySelect.value, difficulty: difficultySelect.value });
    selected = null;
    meta.textContent = `${currentChallenge.challenge.category.toUpperCase()} · ${currentChallenge.challenge.type} · ${currentChallenge.challenge.difficulty.toUpperCase()}`;
    question.textContent = currentChallenge.challenge.question;
    currentChallenge.challenge.options.forEach((label, index) => {
      const button = document.createElement("button");
      button.className = "option";
      button.textContent = label;
      button.addEventListener("click", () => {
        selected = index;
        optionsBox.querySelectorAll("button").forEach(b => b.classList.remove("selected"));
        button.classList.add("selected");
      });
      optionsBox.appendChild(button);
    });
    message.textContent = "একটি সঠিক উত্তর নির্বাচন করুন।";
    status.textContent = "Waiting";
    start.textContent = "উত্তর যাচাই করুন";
    start.disabled = false;
  } catch (error) {
    message.textContent = `সমস্যা: ${error.message}`;
    status.textContent = "Error";
    start.textContent = "আবার চেষ্টা করুন";
    start.disabled = false;
  }
});
async function finishDemo() {
  if (selected === null) { message.textContent = "আগে একটি উত্তর নির্বাচন করুন।"; return; }
  start.disabled = true;
  status.textContent = "Checking";
  message.textContent = "উত্তর ও নিরাপত্তা পরীক্ষা হচ্ছে…";
  try {
    const nonce = await findNonce(currentChallenge.proofOfWork.seed, currentChallenge.proofOfWork.leadingZeroBits);
    const result = await post("/api/v1/verify", {
      challengeToken: currentChallenge.challengeToken,
      answer: selected,
      workNonce: nonce
    });
    message.textContent = result.verified ? "সফল! API একটি Verification Token দিয়েছে।" : "যাচাই হয়নি।";
    status.textContent = result.verified ? "Verified ✓" : "Failed";
    question.textContent = "Human verification complete";
    optionsBox.innerHTML = "";
    start.textContent = "আবার পরীক্ষা করুন";
    start.disabled = false;
    currentChallenge = null;
    start.onclick = null;
  } catch (error) {
    message.textContent = `যাচাই ব্যর্থ: ${error.message}`;
    status.textContent = "Failed";
    start.textContent = "আবার শুরু করুন";
    start.disabled = false;
    currentChallenge = null;
    start.onclick = null;
  }
}