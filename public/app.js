const key = "hg_public_v1";
document.getElementById("sitekey").textContent = key;
document.getElementById("copykey").addEventListener("click", async () => {
  try {
    await navigator.clipboard.writeText(key);
    document.getElementById("copykey").textContent = "Copied!";
    setTimeout(() => document.getElementById("copykey").textContent = "Copy key", 1400);
  } catch {
    document.getElementById("copykey").textContent = "Select and copy";
  }
});
