(async () => {
  const language = navigator.language.split('-')[0];
  const response = await fetch(`../assets/i18n/${language}.json`);
  if (!response.ok) return

  const json = await response.json();

  document.documentElement.lang = language;

  document.querySelectorAll("[data-i18n]").forEach(el => {
    if (el.innerText in json) {
      el.innerText = json[el.innerText];
    }
  });
})();
