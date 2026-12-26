"use strict";

const toggle = document.querySelector(".menu-toggle");
const menu = document.getElementById("mobile-menu");

function setMenu(open) {
  if (!toggle || !menu) return;
  toggle.setAttribute("aria-expanded", String(open));
  menu.hidden = !open;
}

if (toggle && menu) {
  toggle.addEventListener("click", () => {
    setMenu(toggle.getAttribute("aria-expanded") !== "true");
  });
  menu.addEventListener("click", (event) => {
    if (event.target instanceof HTMLAnchorElement) setMenu(false);
  });
  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape") setMenu(false);
  });
}

const docsToggle = document.querySelector(".docs-menu-toggle");
const docsSidebar = document.querySelector(".docs-sidebar");

function setDocs(open) {
  if (!docsToggle || !docsSidebar) return;
  docsToggle.setAttribute("aria-expanded", String(open));
  docsSidebar.classList.toggle("is-open", open);
}

if (docsToggle && docsSidebar) {
  docsToggle.addEventListener("click", () => {
    setDocs(docsToggle.getAttribute("aria-expanded") !== "true");
  });
  docsSidebar.addEventListener("click", (event) => {
    if (event.target instanceof HTMLAnchorElement) setDocs(false);
  });
  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape") setDocs(false);
  });
}
