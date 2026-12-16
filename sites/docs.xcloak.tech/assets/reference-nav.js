const opener = document.querySelector('#mobileNavBtn');
const menu = document.querySelector('#mobileNav');
const closer = document.querySelector('#mobileNavClose');

function setMenu(open) {
  menu.classList.toggle('hidden', !open);
  opener.setAttribute('aria-expanded', String(open));
  (open ? closer : opener).focus();
}

opener.addEventListener('click', () => setMenu(true));
closer.addEventListener('click', () => setMenu(false));
menu.addEventListener('keydown', (event) => {
  if (event.key === 'Escape') setMenu(false);
});

document.addEventListener('keydown', (event) => {
  if (event.key === '/' && !event.altKey && !event.ctrlKey && !event.metaKey &&
      !event.target.closest('input, textarea, select, [contenteditable]')) {
    event.preventDefault();
    location.assign('/search.html');
  }
});
