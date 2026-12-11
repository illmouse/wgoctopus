(() => {
  let saved = null;
  try { saved = localStorage.getItem("wgoctopus-theme"); } catch (_) { /* storage blocked: use system */ }
  const theme = saved === "light" || saved === "dark"
    ? saved
    : matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
  document.documentElement.setAttribute("data-bs-theme", theme);
})();
