document.querySelectorAll(".demo").forEach(btn => {
  btn.addEventListener("click", () => {
    const v = btn.getAttribute("data-demo");
    const input = document.getElementById("target_url");
    if (input) { input.value = v; input.focus(); }
  });
});
