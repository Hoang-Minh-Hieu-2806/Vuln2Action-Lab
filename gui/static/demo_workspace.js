document.addEventListener("DOMContentLoaded", () => {
  const form = document.getElementById("demo-workspace-form");
  if (!form) return;
  form.addEventListener("submit", () => {
    const status = document.getElementById("demo-loading");
    if (status) status.hidden = false;
    for (const button of form.querySelectorAll('button[type="submit"]')) button.disabled = true;
  });
});
